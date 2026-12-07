//! OpenAI-compatible `/v1/chat/completions` backend for Decisions (`yes_no`, `choice`,
//! `score`, and multi-question batches) and structured JSON extraction.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use crate::cli_v21::{parse_json_no_duplicate_keys, parse_json_slice_no_duplicate_keys};
use crate::config::{OPENAI_COMPAT_DEFAULT_BASE_URL, Provider};
use crate::egress::parse_http_url;
use crate::media::ContentBlock;
pub use crate::param_profiles::is_no_temperature_model;
use crate::param_profiles::{ModelParamProfile, ReasoningPolicy};
pub(crate) use crate::param_profiles::{
    build_extract_chat_payload, resolve_route_dispatch, route_backend_for,
};
use crate::types::{Answer, AnswerValue, DecisionResponse, Question};
use crate::wire::WireInput;

const MEMORY_SCORE_RUBRIC: [&str; 4] = [
    "0: irrelevant to the task",
    "1: tangential background",
    "2: directly relevant context or constraint",
    "3: critical invariant, bug, or requirement for the task",
];

const PLAYBOOK_SCORE_RUBRIC: [&str; 4] = [
    "0: irrelevant to this task brief",
    "1: tangential or unnecessary for this brief",
    "2: directly helpful playbook for this brief",
    "3: essential playbook directly matching this brief's core risk or workflow",
];

const DECISION_MAX_TOKENS_MIN: usize = 256;
const DECISION_MAX_TOKENS_MAX: usize = 2048;
const DECISION_TOKENS_PER_QUESTION: usize = 64;
const DECISION_TOKENS_OVERHEAD: usize = 128;

const DECISION_SYSTEM_PROMPT: &str = "\
You are a deterministic structured decision evaluator. \
Evaluate every listed question against the provided Input and return ONLY a single valid JSON object \
with the exact shape {\"answers\":[...]}. Do not include commentary or markdown.\n\
Rules per question kind:\n\
- yes_no: {\"id\": \"<exact string id>\", \"yes\": true|false, \"prob\": <float 0.0..=1.0>}. \
If yes is true, prob must be >= 0.5.\n\
- choice: {\"id\": \"<exact string id>\", \"choice\": \"<exact option label>\", \"prob\": <float 0.0..=1.0>}.\n\
- score: {\"id\": \"<exact string id>\", \"score\": <float within [0, max_level]>}.\n\
Standard score rubrics (referenced by \"rubric\" in questions):\n\
- memory_relevance: [\"0: irrelevant to the task\", \"1: tangential background\", \"2: directly relevant context or constraint\", \"3: critical invariant, bug, or requirement for the task\"]\n\
- playbook_relevance: [\"0: irrelevant to this task brief\", \"1: tangential or unnecessary for this brief\", \"2: directly helpful playbook for this brief\", \"3: essential playbook directly matching this brief's core risk or workflow\"]\n\
Return the exact string \"id\" for every question; include exactly one entry per question id.";

/// Derive `<base_url>/chat/completions` for an OpenAI-compatible server.
pub fn derive_openai_compat_chat_url(base_url: &str) -> String {
    let trimmed = base_url.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return format!("{OPENAI_COMPAT_DEFAULT_BASE_URL}/chat/completions");
    }
    if trimmed.ends_with("/chat/completions") {
        return trimmed.to_owned();
    }
    format!("{trimmed}/chat/completions")
}

/// Build an OpenAI-compatible `/chat/completions` JSON body for a batched `DecisionRequest`.
pub(crate) fn build_decision_chat_payload(
    model: &str,
    content: &WireInput,
    questions: &BTreeMap<String, Question>,
    target_url: &str,
) -> Result<Vec<u8>, String> {
    let input_text = extract_text_input(content)?;
    let user_prompt = render_decision_user_prompt(&input_text, questions);
    let mut body = Map::new();
    body.insert("model".to_owned(), Value::String(model.trim().to_owned()));
    body.insert(
        "messages".to_owned(),
        json!([
            { "role": "system", "content": DECISION_SYSTEM_PROMPT },
            { "role": "user", "content": user_prompt }
        ]),
    );
    body.insert(
        "response_format".to_owned(),
        json!({ "type": "json_object" }),
    );
    let max_tokens = questions
        .len()
        .saturating_mul(DECISION_TOKENS_PER_QUESTION)
        .saturating_add(DECISION_TOKENS_OVERHEAD)
        .clamp(DECISION_MAX_TOKENS_MIN, DECISION_MAX_TOKENS_MAX);
    body.insert("max_tokens".to_owned(), json!(max_tokens));
    apply_model_params(&mut body, model, is_openrouter_target(target_url));
    serde_json::to_vec(&Value::Object(body))
        .map_err(|err| format!("failed to serialize openai-compatible decision request: {err}"))
}

/// Parse and strictly validate an OpenAI-compatible `/chat/completions` response into a
/// normalized `DecisionResponse`.
pub(crate) fn parse_decision_chat_response(
    requested_model: &str,
    elapsed_ms: u64,
    questions: &BTreeMap<String, Question>,
    raw_bytes: &[u8],
) -> Result<DecisionResponse, String> {
    let envelope: Value = parse_json_slice_no_duplicate_keys(raw_bytes)
        .map_err(|_| "provider returned invalid JSON response".to_owned())?;
    let resolved_model = envelope
        .get("model")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(requested_model)
        .to_owned();
    let input_tokens = envelope
        .get("usage")
        .and_then(Value::as_object)
        .and_then(|u| u.get("prompt_tokens").or_else(|| u.get("input_tokens")))
        .and_then(Value::as_u64);
    let raw_content = envelope
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|c| c.get("message"))
        .and_then(|m| m.get("content"))
        .and_then(Value::as_str)
        .ok_or_else(|| {
            "openai-compatible response missing choices[0].message.content string".to_owned()
        })?;

    let stripped = strip_markdown_json_fence(raw_content);
    let parsed: Value = parse_json_no_duplicate_keys(stripped)
        .map_err(|_| "openai-compatible response content is not valid JSON".to_owned())?;
    let raw_answers = parsed
        .as_object()
        .and_then(|obj| obj.get("answers"))
        .and_then(Value::as_array)
        .ok_or_else(|| "openai-compatible decision JSON missing 'answers' array".to_owned())?;

    let mut answers = BTreeMap::new();
    for entry in raw_answers {
        let obj = entry
            .as_object()
            .ok_or_else(|| "openai-compatible answer entry must be a JSON object".to_owned())?;
        let qid = resolve_answer_qid(obj.get("id"), questions)?;
        if answers.contains_key(&qid) {
            return Err("duplicate answer id in model response".to_owned());
        }
        let spec = questions
            .get(&qid)
            .ok_or_else(|| "unknown answer id in model response".to_owned())?;
        answers.insert(qid, parse_typed_answer(spec, obj)?);
    }

    if answers.len() != questions.len() {
        return Err(format!(
            "incomplete openai-compatible response: expected {} answers, got {}",
            questions.len(),
            answers.len()
        ));
    }

    Ok(DecisionResponse {
        ok: true,
        provider: Provider::OpenAiCompatible,
        model: resolved_model,
        latency_ms: elapsed_ms,
        cost_usd: None,
        input_tokens,
        answers,
        error: None,
        offline: false,
    })
}

fn is_openrouter_target(target_url: &str) -> bool {
    parse_http_url(target_url)
        .map(|parsed| parsed.is_trusted_openrouter())
        .unwrap_or(false)
}

fn apply_model_params(body: &mut Map<String, Value>, model: &str, is_openrouter: bool) {
    if is_openrouter {
        let profile = ModelParamProfile::for_model(model);
        if profile.reasoning == ReasoningPolicy::Disable {
            body.insert("reasoning".to_owned(), json!({ "enabled": false }));
        }
        let mut provider = Map::new();
        provider.insert("sort".to_owned(), Value::String("latency".to_owned()));
        provider.insert(
            "data_collection".to_owned(),
            Value::String("deny".to_owned()),
        );
        if profile.strict_zdr {
            provider.insert("zdr".to_owned(), Value::Bool(true));
        }
        body.insert("provider".to_owned(), Value::Object(provider));
    } else if !is_no_temperature_model(model) {
        body.insert("temperature".to_owned(), json!(0));
    }
}

fn extract_text_input(content: &WireInput) -> Result<String, String> {
    match content {
        WireInput::Text(text) => Ok(text.clone()),
        WireInput::Blocks(blocks) => {
            let mut parts = Vec::new();
            for block in blocks {
                match block {
                    ContentBlock::Text { text } => parts.push(text.as_str()),
                    _ => {
                        return Err(
                            "openai-compatible decision backend supports text inputs only"
                                .to_owned(),
                        );
                    }
                }
            }
            if parts.is_empty() {
                return Err("input cannot be empty".to_owned());
            }
            Ok(parts.join("\n"))
        }
    }
}

fn matches_static_rubric(criteria: &[String], expected: &[&str]) -> bool {
    criteria.len() == expected.len()
        && criteria
            .iter()
            .zip(expected.iter())
            .all(|(actual, exp)| actual == exp)
}

fn static_rubric_name(criteria: &[String]) -> Option<&'static str> {
    if matches_static_rubric(criteria, &MEMORY_SCORE_RUBRIC) {
        Some("memory_relevance")
    } else if matches_static_rubric(criteria, &PLAYBOOK_SCORE_RUBRIC) {
        Some("playbook_relevance")
    } else {
        None
    }
}

fn render_decision_user_prompt(input_text: &str, questions: &BTreeMap<String, Question>) -> String {
    let mut custom_counts: BTreeMap<&[String], usize> = BTreeMap::new();
    for spec in questions.values() {
        if let Question::Score { criteria, .. } = spec
            && static_rubric_name(criteria).is_none()
        {
            *custom_counts.entry(criteria.as_slice()).or_insert(0) += 1;
        }
    }
    let mut hoisted_custom: BTreeMap<&[String], String> = BTreeMap::new();
    let mut hoisted_defs = Map::new();
    for (criteria, count) in custom_counts {
        if count >= 2 {
            let name = format!("custom_rubric_{}", hoisted_custom.len() + 1);
            hoisted_defs.insert(name.clone(), json!(criteria));
            hoisted_custom.insert(criteria, name);
        }
    }

    let specs: Vec<Value> = questions
        .iter()
        .map(|(qid, spec)| match spec {
            Question::Noul {
                instructions,
                criteria,
            } => json!({
                "id": qid, "kind": "yes_no",
                "prompt": instructions, "criteria": criteria,
            }),
            Question::Choice {
                instructions,
                criteria,
            } => {
                let options: Vec<&String> = criteria.keys().collect();
                json!({
                    "id": qid, "kind": "choice",
                    "prompt": instructions, "options": options, "criteria": criteria,
                })
            }
            Question::Score {
                instructions,
                criteria,
            } => {
                let range = [0, criteria.len().saturating_sub(1)];
                if let Some(rubric) = static_rubric_name(criteria) {
                    json!({
                        "id": qid, "kind": "score",
                        "prompt": instructions, "range": range, "rubric": rubric,
                    })
                } else if let Some(rubric) = hoisted_custom.get(criteria.as_slice()) {
                    json!({
                        "id": qid, "kind": "score",
                        "prompt": instructions, "range": range, "rubric": rubric,
                    })
                } else {
                    json!({
                        "id": qid, "kind": "score",
                        "prompt": instructions, "range": range, "levels": criteria,
                    })
                }
            }
        })
        .collect();
    let questions_json = serde_json::to_string(&specs).unwrap_or_else(|_| "[]".to_owned());
    if hoisted_defs.is_empty() {
        format!("Input:\n{input_text}\n\nQuestions:\n{questions_json}")
    } else {
        let rubrics_json =
            serde_json::to_string(&Value::Object(hoisted_defs)).unwrap_or_else(|_| "{}".to_owned());
        format!("Input:\n{input_text}\n\nRubrics:\n{rubrics_json}\n\nQuestions:\n{questions_json}")
    }
}

fn strip_markdown_json_fence(raw: &str) -> &str {
    let trimmed = raw.trim();
    let Some(after_open) = trimmed.strip_prefix("```") else {
        return trimmed;
    };
    let Some(nl) = after_open.find('\n') else {
        return trimmed;
    };
    after_open[nl + 1..]
        .trim_end()
        .strip_suffix("```")
        .map_or(trimmed, str::trim)
}

fn resolve_answer_qid(
    raw_id: Option<&Value>,
    questions: &BTreeMap<String, Question>,
) -> Result<String, String> {
    let id_val = raw_id.ok_or_else(|| "openai-compatible answer entry missing 'id'".to_owned())?;
    let Some(s) = id_val.as_str() else {
        return Err("openai-compatible answer 'id' must be an exact question string id".to_owned());
    };
    if questions.contains_key(s) {
        return Ok(s.to_owned());
    }
    Err("unknown answer id in model response".to_owned())
}

fn parse_typed_answer(spec: &Question, obj: &Map<String, Value>) -> Result<Answer, String> {
    match spec {
        Question::Noul { .. } => parse_noul_answer(obj),
        Question::Choice { criteria, .. } => parse_choice_answer(criteria, obj),
        Question::Score { criteria, .. } => parse_score_answer(criteria, obj),
    }
}

fn parse_noul_answer(obj: &Map<String, Value>) -> Result<Answer, String> {
    let yes = obj
        .get("yes")
        .and_then(Value::as_bool)
        .ok_or_else(|| "yes_no answer missing boolean 'yes' field".to_owned())?;
    let prob = obj
        .get("prob")
        .and_then(Value::as_f64)
        .ok_or_else(|| "yes_no answer missing numeric 'prob' field".to_owned())?;
    if !prob.is_finite() || !(0.0..=1.0).contains(&prob) {
        return Err("yes_no answer 'prob' outside finite 0.0..=1.0 range".to_owned());
    }
    if yes && prob < 0.5 {
        return Err("yes_no answer inconsistent: yes=true with prob < 0.5".to_owned());
    }
    let p_true = if yes {
        prob
    } else if prob > 0.5 {
        (1.0 - prob).clamp(0.0, 1.0)
    } else {
        prob
    };
    let p_false = (1.0 - p_true).clamp(0.0, 1.0);
    let mut probabilities = BTreeMap::new();
    probabilities.insert("true".to_owned(), p_true);
    probabilities.insert("false".to_owned(), p_false);
    Ok(Answer {
        kind: "noul".to_owned(),
        value: AnswerValue::Bool(yes),
        probabilities,
        confidence: p_true.max(p_false),
        legend: None,
    })
}

fn parse_choice_answer(
    criteria: &BTreeMap<String, String>,
    obj: &Map<String, Value>,
) -> Result<Answer, String> {
    let choice = obj
        .get("choice")
        .and_then(Value::as_str)
        .ok_or_else(|| "choice answer missing string 'choice' field".to_owned())?;
    if !criteria.contains_key(choice) {
        return Err("choice answer is not a valid option".to_owned());
    }
    let prob = obj
        .get("prob")
        .and_then(Value::as_f64)
        .ok_or_else(|| "choice answer missing numeric 'prob' field".to_owned())?;
    if !prob.is_finite() || !(0.0..=1.0).contains(&prob) {
        return Err("choice answer 'prob' outside finite 0.0..=1.0 range".to_owned());
    }
    let mut probabilities = BTreeMap::new();
    probabilities.insert(choice.to_owned(), prob);
    Ok(Answer {
        kind: "choice".to_owned(),
        value: AnswerValue::Text(choice.to_owned()),
        probabilities,
        confidence: prob,
        legend: None,
    })
}

fn parse_score_answer(criteria: &[String], obj: &Map<String, Value>) -> Result<Answer, String> {
    let score = obj
        .get("score")
        .and_then(Value::as_f64)
        .ok_or_else(|| "score answer missing numeric 'score' field".to_owned())?;
    let max_score = criteria.len().saturating_sub(1) as f64;
    if !score.is_finite() || !(0.0..=max_score).contains(&score) {
        return Err(format!(
            "score answer outside finite 0.0..={max_score} range"
        ));
    }
    let legend = criteria
        .iter()
        .enumerate()
        .map(|(i, desc)| (i.to_string(), desc.clone()))
        .collect();
    Ok(Answer {
        kind: "score".to_owned(),
        value: AnswerValue::Score(score),
        probabilities: BTreeMap::new(),
        confidence: 1.0,
        legend: Some(legend),
    })
}
