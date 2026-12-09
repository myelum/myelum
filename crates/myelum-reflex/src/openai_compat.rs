//! OpenAI-compatible `/v1/chat/completions` backend for text Decisions (`yes_no`, `choice`,
//! `score`, and multi-question batches).

use std::collections::BTreeMap;
use std::fmt;

use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value, json};

use crate::config::{OPENAI_COMPAT_DEFAULT_BASE_URL, Provider};
use crate::egress::parse_http_url;
pub use crate::param_profiles::is_no_temperature_model;
use crate::param_profiles::{ModelParamProfile, ReasoningPolicy};
use crate::types::{Answer, AnswerValue, DecisionResponse, Question};
use crate::wire::WireInput;

const MEMORY_SCORE_RUBRIC: [&str; 4] = [
    "0: irrelevant to the task",
    "1: tangential background",
    "2: directly relevant context or constraint",
    "3: critical invariant, bug, or requirement for the task",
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
    let user_prompt = render_decision_user_prompt(content.as_str(), questions);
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
    let is_openrouter = parse_http_url(target_url).is_ok_and(|p| p.is_trusted_openrouter());
    apply_model_params(&mut body, model, is_openrouter);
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
    let parsed: Value = parse_json_slice_no_duplicate_keys(stripped.as_bytes())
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

fn apply_model_params(body: &mut Map<String, Value>, model: &str, is_openrouter: bool) {
    if is_openrouter {
        let profile = ModelParamProfile::for_model(model);
        if profile.reasoning == ReasoningPolicy::Disable {
            body.insert("reasoning".to_owned(), json!({ "enabled": false }));
        }
        let mut provider = json!({ "sort": "latency", "data_collection": "deny" });
        if profile.strict_zdr {
            provider["zdr"] = Value::Bool(true);
        }
        body.insert("provider".to_owned(), provider);
    } else if !is_no_temperature_model(model) {
        body.insert("temperature".to_owned(), json!(0));
    }
}

fn is_memory_rubric(criteria: &[String]) -> bool {
    criteria.len() == MEMORY_SCORE_RUBRIC.len()
        && criteria
            .iter()
            .zip(MEMORY_SCORE_RUBRIC)
            .all(|(a, e)| a == e)
}

fn render_decision_user_prompt(input_text: &str, questions: &BTreeMap<String, Question>) -> String {
    let mut custom_counts: BTreeMap<&[String], usize> = BTreeMap::new();
    for spec in questions.values() {
        if let Question::Score { criteria, .. } = spec
            && !is_memory_rubric(criteria)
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
                let rubric = is_memory_rubric(criteria)
                    .then_some("memory_relevance")
                    .or_else(|| hoisted_custom.get(criteria.as_slice()).map(String::as_str));
                if let Some(rubric) = rubric {
                    json!({ "id": qid, "kind": "score", "prompt": instructions, "range": range, "rubric": rubric })
                } else {
                    json!({ "id": qid, "kind": "score", "prompt": instructions, "range": range, "levels": criteria })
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

fn parse_prob(obj: &Map<String, Value>, label: &str) -> Result<f64, String> {
    let prob = obj
        .get("prob")
        .and_then(Value::as_f64)
        .ok_or_else(|| format!("{label} answer missing numeric 'prob' field"))?;
    if !prob.is_finite() || !(0.0..=1.0).contains(&prob) {
        return Err(format!(
            "{label} answer 'prob' outside finite 0.0..=1.0 range"
        ));
    }
    Ok(prob)
}

fn parse_noul_answer(obj: &Map<String, Value>) -> Result<Answer, String> {
    let yes = obj
        .get("yes")
        .and_then(Value::as_bool)
        .ok_or_else(|| "yes_no answer missing boolean 'yes' field".to_owned())?;
    let prob = parse_prob(obj, "yes_no")?;
    if yes && prob < 0.5 {
        return Err("yes_no answer inconsistent: yes=true with prob < 0.5".to_owned());
    }
    let p_true = if yes || prob <= 0.5 {
        prob
    } else {
        (1.0 - prob).clamp(0.0, 1.0)
    };
    let p_false = (1.0 - p_true).clamp(0.0, 1.0);
    let probabilities =
        BTreeMap::from([("true".to_owned(), p_true), ("false".to_owned(), p_false)]);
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
    let prob = parse_prob(obj, "choice")?;
    let probabilities = BTreeMap::from([(choice.to_owned(), prob)]);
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

fn parse_json_slice_no_duplicate_keys(raw: &[u8]) -> Result<Value, String> {
    serde_json::from_slice::<StrictValue>(raw)
        .map(|v| v.0)
        .map_err(|err| err.to_string())
}

struct StrictValue(Value);

impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(StrictValueVisitor).map(Self)
    }
}

struct StrictValueVisitor;

impl<'de> Visitor<'de> for StrictValueVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any valid JSON value without duplicate object keys")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Value, E> {
        Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite JSON number"))
    }

    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(elem) = seq.next_element::<StrictValue>()? {
            out.push(elem.0);
        }
        Ok(Value::Array(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Value, A::Error> {
        let mut map = Map::new();
        while let Some((key, val)) = access.next_entry::<String, StrictValue>()? {
            if map.contains_key(&key) {
                return Err(serde::de::Error::custom(format!(
                    "duplicate JSON key {key:?}"
                )));
            }
            map.insert(key, val.0);
        }
        Ok(Value::Object(map))
    }
}
