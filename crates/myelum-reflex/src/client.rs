//! Blocking HTTP Decisions API & OpenRouter ZDR Chat client.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::client_http::{
    AttemptOutcome, DecisionCallMeta, DecisionTransport, ExecuteErr, build_provider_call,
    elapsed_millis, error_attempt, is_retryable_status, offline_attempt,
    resolve_optional_api_key_for_url, resolve_validated_target_url, send_decision_call,
};
use crate::config::{
    Config, EgressPermit, OPENAI_COMPAT_DEFAULT_BASE_URL, Provider, is_no_paid_fallback_os_env,
};
use crate::egress::check_cwd_and_pwd_sentinel_with;
use crate::openai_compat::derive_openai_compat_chat_url;
use crate::param_profiles::{derive_chat_completions_url, is_paid_fallback_model};
use crate::secret::SecretString;
use crate::types::{DecisionRequest, DecisionResponse, normalize_questions};
use crate::wire::build_input_content;

/// OpenRouter & Gemini Direct Decisions API endpoints.
pub const OPENROUTER_URL: &str = "https://openrouter.ai/api/alpha/decisions";
pub const GEMINI_URL: &str = "https://generativelanguage.googleapis.com/v1beta/decisions";

/// Result of a failover-aware Decisions API call, preserving whether fallback succeeded
/// and the exact number of transport attempts dialed (`0`, `1`, or `2`).
#[derive(Debug, Clone)]
pub struct FailoverDecision {
    pub response: DecisionResponse,
    pub failover_used: bool,
    pub attempts: u8,
}

struct ExecuteSpec<'a> {
    req: &'a DecisionRequest,
    provider: Provider,
    model: &'a str,
    deadline: Option<Instant>,
    started: Instant,
}

/// Unified blocking Decisions API client supporting OpenRouter, Gemini Direct, and OpenAI-compatible servers.
#[derive(Debug, Clone)]
pub struct Client {
    config: Config,
    agent: ureq::Agent,
    openrouter_url: String,
    gemini_url: String,
    allow_custom_endpoints: bool,
    api_key_overrides: HashMap<Provider, SecretString>,
    egress_permit: EgressPermit,
    custom_transport: Option<Arc<dyn DecisionTransport>>,
    offline: bool,
    offline_reason: Option<String>,
    sockets_dialed: Arc<AtomicU64>,
}

impl Client {
    /// Create a validated client from configuration (redirects and env proxies disabled).
    pub fn new(mut config: Config) -> Result<Self, String> {
        config.validate()?;
        if is_no_paid_fallback_os_env(|name| std::env::var_os(name)) {
            config.allow_paid_fallback = false;
        }
        let openrouter_url = config
            .base_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(OPENROUTER_URL)
            .to_owned();
        let allow_custom_endpoints = config.allow_custom_base_url;
        let egress_permit = config.egress_permit;
        let offline = config.offline;
        let offline_reason = offline.then(|| "offline mode enabled (zero-egress)".to_owned());
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .proxy(None)
            .build()
            .into();
        Ok(Self {
            config,
            agent,
            openrouter_url,
            gemini_url: GEMINI_URL.to_owned(),
            allow_custom_endpoints,
            api_key_overrides: HashMap::new(),
            egress_permit,
            custom_transport: None,
            offline,
            offline_reason,
            sockets_dialed: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Create a client by loading default or `DECIDE_CONFIG` configuration.
    pub fn from_default_config() -> Result<Self, String> {
        Self::new(Config::load(None)?)
    }

    /// Authorize this client with an explicit `EgressPermit` (offline flags/sentinels still win).
    pub fn with_egress_permit(mut self, permit: EgressPermit) -> Self {
        self.egress_permit = permit;
        self
    }

    /// Return the configured `EgressPermit` on this client.
    pub const fn egress_permit(&self) -> EgressPermit {
        self.egress_permit
    }

    /// Inject a custom `DecisionTransport` (e.g., a counting mock transport in tests).
    pub fn with_transport(mut self, transport: Arc<dyn DecisionTransport>) -> Self {
        self.custom_transport = Some(transport);
        self
    }

    /// Override provider base URLs (explicit opt-in for local loopback integration tests).
    pub fn with_endpoints(
        mut self,
        openrouter_url: impl Into<String>,
        gemini_url: impl Into<String>,
    ) -> Self {
        self.openrouter_url = openrouter_url.into();
        self.gemini_url = gemini_url.into();
        self.allow_custom_endpoints = true;
        self
    }

    /// Inject an explicit API key for a provider (takes precedence over env/file).
    pub fn with_api_key(mut self, provider: Provider, key: SecretString) -> Self {
        self.api_key_overrides.insert(provider, key);
        self
    }

    /// Enable or disable explicit offline mode (never overrides env flags or `.engram/no-egress`).
    pub fn with_offline(mut self, offline: bool) -> Self {
        self.offline = offline;
        self.offline_reason = offline.then(|| {
            self.offline_reason
                .take()
                .unwrap_or_else(|| "offline mode enabled (zero-egress)".to_owned())
        });
        self
    }

    /// Enable zero-egress offline mode with a specific human-readable reason.
    pub fn with_offline_reason(mut self, reason: impl Into<String>) -> Self {
        self.offline = true;
        self.offline_reason = Some(reason.into());
        self
    }

    /// Compute the effective zero-egress offline reason at dispatch time (cannot be cleared by
    /// `with_offline(false)` when env flags or `.engram/no-egress` are active).
    pub fn effective_offline_reason(&self) -> Option<String> {
        let cwd = std::env::current_dir();
        self.effective_offline_reason_with_os(|name| std::env::var_os(name), cwd.as_deref().ok())
    }

    /// Injectable variant of `effective_offline_reason` for deterministic library-boundary testing.
    pub fn effective_offline_reason_with<F>(
        &self,
        env_lookup: F,
        cwd: Option<&std::path::Path>,
    ) -> Option<String>
    where
        F: Fn(&str) -> Option<String>,
    {
        self.effective_offline_reason_with_os(
            |name| env_lookup(name).map(std::ffi::OsString::from),
            cwd,
        )
    }

    fn effective_offline_reason_with_os<F>(
        &self,
        env_lookup: F,
        cwd: Option<&std::path::Path>,
    ) -> Option<String>
    where
        F: Fn(&str) -> Option<std::ffi::OsString>,
    {
        if self.offline {
            return Some(
                self.offline_reason
                    .clone()
                    .unwrap_or_else(|| "offline mode enabled (zero-egress)".to_owned()),
            );
        }
        if let Some(reason) = myelum_core::offline_env_reason_with_env(&env_lookup) {
            return Some(reason);
        }
        if let Some(reason) = match cwd {
            Some(dir) => check_cwd_and_pwd_sentinel_with(dir, &env_lookup).offline_reason(),
            None => Some("offline mode (fail-closed): failed to read current_dir".to_owned()),
        } {
            return Some(reason);
        }
        if !self.egress_permit.is_allowed() {
            return Some(
                "egress denied: explicit reflex consent is required \
                 (run `myelum consent set local|remote` or pass `--reflex=local|remote`)"
                    .to_owned(),
            );
        }
        None
    }

    pub fn is_offline(&self) -> bool {
        self.effective_offline_reason().is_some()
    }

    /// Return whether OpenRouter paid failover is permitted after applying `DECIDE_NO_PAID_FALLBACK`.
    pub fn effective_allow_paid_fallback(&self) -> bool {
        self.effective_allow_paid_fallback_with_os(|name| std::env::var_os(name))
    }

    /// Injectable variant of `effective_allow_paid_fallback` for deterministic library testing.
    pub fn effective_allow_paid_fallback_with<F: Fn(&str) -> Option<String>>(
        &self,
        env_lookup: F,
    ) -> bool {
        self.effective_allow_paid_fallback_with_os(|name| {
            env_lookup(name).map(std::ffi::OsString::from)
        })
    }

    fn effective_allow_paid_fallback_with_os<F: Fn(&str) -> Option<std::ffi::OsString>>(
        &self,
        env_lookup: F,
    ) -> bool {
        self.config.allow_paid_fallback && !is_no_paid_fallback_os_env(env_lookup)
    }

    pub fn offline_reason(&self) -> Option<&str> {
        self.offline_reason.as_deref()
    }

    pub fn openrouter_url(&self) -> &str {
        &self.openrouter_url
    }

    pub fn chat_completions_url(&self) -> String {
        derive_chat_completions_url(&self.openrouter_url)
    }

    pub fn openai_compat_chat_url(&self) -> String {
        let base = self
            .config
            .base_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(OPENAI_COMPAT_DEFAULT_BASE_URL);
        derive_openai_compat_chat_url(base)
    }

    pub fn gemini_url(&self) -> &str {
        &self.gemini_url
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Return the cumulative count of HTTP sockets dialed by this client (including error paths).
    pub fn sockets_dialed(&self) -> u64 {
        self.sockets_dialed.load(Ordering::Relaxed)
    }

    /// Select `(provider, model)` using configured defaults and explicit overrides.
    pub fn resolve_route(&self, req: &DecisionRequest) -> (Provider, String) {
        let provider = req.provider.unwrap_or(self.config.default_text_provider);
        if let Some(model) = &req.model {
            return (provider, model.clone());
        }
        if provider == self.config.default_multimodal_provider {
            return (provider, self.config.default_multimodal_model.clone());
        }
        (provider, self.config.default_text_model.clone())
    }

    /// Evaluate a `DecisionRequest` and return a normalized `DecisionResponse` (never panics).
    pub fn decide(&self, req: &DecisionRequest) -> DecisionResponse {
        let dl = Instant::now()
            + Duration::from_millis(req.timeout_ms.unwrap_or(self.config.timeout_ms));
        self.decide_attempt(req, Some(dl)).response
    }

    /// Evaluate a `DecisionRequest` with automatic failover bounded by a single shared deadline.
    pub fn decide_with_failover_deadline(
        &self,
        req: &DecisionRequest,
        primary_model: &str,
        fallback_model: &str,
        deadline: Instant,
    ) -> FailoverDecision {
        let started = Instant::now();
        let mut primary_req = req.clone();
        if primary_req.model.is_none() {
            primary_req.model = Some(primary_model.to_owned());
        }
        let primary = self.decide_attempt(&primary_req, Some(deadline));
        let primary_attempts = u8::from(primary.dialed);
        let retryable = is_retryable_status(primary.http_status) || primary.transport_retryable;
        let fallback_url = self.validated_target_url(primary.response.provider);
        let fallback_allowed = !is_paid_fallback_model(
            primary.response.provider,
            fallback_model,
            fallback_url.as_deref().unwrap_or(""),
        ) || self.effective_allow_paid_fallback();
        let can_failover = !primary.response.ok
            && !primary.response.offline
            && req.model.is_none()
            && !fallback_model.trim().is_empty()
            && primary.response.model != fallback_model
            && retryable
            && fallback_allowed
            && !deadline.saturating_duration_since(Instant::now()).is_zero();
        if !can_failover {
            return FailoverDecision {
                response: primary.response,
                failover_used: false,
                attempts: primary_attempts,
            };
        }

        let mut fallback_req = req.clone();
        fallback_req.model = Some(fallback_model.to_owned());
        let mut fallback = self.decide_attempt(&fallback_req, Some(deadline));
        let total_attempts = primary_attempts.saturating_add(u8::from(fallback.dialed));
        let failover_used = fallback.response.ok;
        fallback.response.latency_ms = elapsed_millis(started);
        if !failover_used && let Some(primary_err) = &primary.response.error {
            let fb_err = fallback
                .response
                .error
                .as_deref()
                .unwrap_or("unknown error");
            fallback.response.error = Some(format!("{primary_err}; fallback failed: {fb_err}"));
        }
        FailoverDecision {
            response: fallback.response,
            failover_used,
            attempts: total_attempts,
        }
    }

    /// Evaluate a `DecisionRequest` with automatic failover from `primary_model` to `fallback_model`.
    pub fn decide_with_failover(
        &self,
        req: &DecisionRequest,
        primary_model: &str,
        fallback_model: &str,
    ) -> DecisionResponse {
        let dl = Instant::now()
            + Duration::from_millis(req.timeout_ms.unwrap_or(self.config.timeout_ms));
        self.decide_with_failover_deadline(req, primary_model, fallback_model, dl)
            .response
    }

    pub(crate) fn validated_target_url(&self, provider: Provider) -> Result<String, String> {
        resolve_validated_target_url(
            provider,
            &self.openrouter_url,
            &self.gemini_url,
            &self.openai_compat_chat_url(),
            self.allow_custom_endpoints,
        )
    }

    fn decide_attempt(&self, req: &DecisionRequest, deadline: Option<Instant>) -> AttemptOutcome {
        let started = Instant::now();
        let (provider, model) = self.resolve_route(req);
        if let Some(reason) = self.effective_offline_reason() {
            return offline_attempt(provider, model, started, reason);
        }
        let mut loaded_secrets: Vec<SecretString> = Vec::new();
        let spec = ExecuteSpec {
            req,
            provider,
            model: &model,
            deadline,
            started,
        };
        match self.execute(spec, &mut loaded_secrets) {
            Ok(response) => AttemptOutcome {
                response,
                http_status: Some(200),
                transport_retryable: false,
                dialed: true,
            },
            Err(err) => error_attempt(provider, model, started, err, &loaded_secrets),
        }
    }

    fn execute(
        &self,
        spec: ExecuteSpec<'_>,
        loaded_secrets: &mut Vec<SecretString>,
    ) -> Result<DecisionResponse, ExecuteErr> {
        let pre_err = |message: String| ExecuteErr::Other {
            dialed: false,
            message,
        };
        let questions = normalize_questions(&spec.req.questions).map_err(pre_err)?;
        let content = build_input_content(spec.req).map_err(pre_err)?;
        let target_url = self.validated_target_url(spec.provider).map_err(pre_err)?;
        self.egress_permit
            .allows_url(&target_url)
            .map_err(ExecuteErr::PermitDenied)?;
        let api_key = resolve_optional_api_key_for_url(
            &self.api_key_overrides,
            &self.config,
            spec.provider,
            &target_url,
            self.egress_permit,
        )?;
        loaded_secrets.extend(api_key.iter().cloned());
        let timeout_ms = spec.req.timeout_ms.unwrap_or(self.config.timeout_ms);
        if timeout_ms == 0 {
            return Err(pre_err("timeout_ms must be positive".to_owned()));
        }
        let call = build_provider_call(
            spec.provider,
            &target_url,
            spec.model,
            api_key.as_ref(),
            &content,
            &questions,
        )
        .map_err(pre_err)?;
        let meta = DecisionCallMeta {
            provider: spec.provider,
            model: spec.model,
            questions: &questions,
            deadline: spec.deadline,
            timeout_ms,
            started: spec.started,
            permit: self.egress_permit,
            custom_transport: self.custom_transport.as_deref(),
            sockets_dialed: &self.sockets_dialed,
        };
        send_decision_call(&self.agent, &call, &meta)
    }
}
