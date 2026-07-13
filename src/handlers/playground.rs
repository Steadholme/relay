use std::collections::BTreeSet;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::auth::{self, Identity};
use crate::config::STUB_MODEL;
use crate::error::AppError;
use crate::gateway::{self, ChatMessage, ChatRequest};
use crate::handlers::dashboard;
use crate::handlers::v1::{
    enabled_model_union, enforce_limits, serve_completion, stream_completion,
};
use crate::handlers::{esc, html_with_csrf, json_error, json_ok, page, Section};
use crate::model::{ApiKey, GroupRatio};
use crate::{now_secs, AppState};

#[derive(Debug, Deserialize)]
pub struct PlaygroundQuery {
    #[serde(default)]
    pub key: String,
}

pub async fn playground(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<PlaygroundQuery>,
) -> Result<Response, AppError> {
    let who = auth::identity(&headers);
    let theme = odyssey::resolve_theme(
        headers
            .get(axum::http::header::COOKIE)
            .and_then(|v| v.to_str().ok()),
    );
    let loc = odyssey::resolve_locale(
        headers
            .get(axum::http::header::COOKIE)
            .and_then(|v| v.to_str().ok()),
        headers
            .get(axum::http::header::ACCEPT_LANGUAGE)
            .and_then(|v| v.to_str().ok()),
    );
    let csrf = auth::new_csrf_token();
    let keys = usable_keys(&state, &who).await;
    let models = available_models(&state).await;
    let body = render_playground(
        &keys,
        &models,
        &q.key,
        &csrf,
        &PlaygroundView::default(),
        None,
    );
    Ok(html_with_csrf(
        StatusCode::OK,
        page(Section::Playground, "Playground", Some(&who.email), theme, loc, &body),
        &csrf,
    ))
}

#[derive(Debug, Deserialize)]
pub struct RunForm {
    #[serde(default)]
    pub csrf_token: String,
    #[serde(default)]
    pub key_id: String,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub system: String,
    #[serde(default)]
    pub temperature: String,
    #[serde(default)]
    pub max_tokens: String,
    #[serde(default)]
    pub stream: String,
    #[serde(default)]
    pub transcript: String,
    #[serde(default)]
    pub prompt: String,
}

pub async fn run(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<RunForm>,
) -> Result<Response, AppError> {
    if !auth::verify_csrf(&headers, &form.csrf_token) {
        return Err(AppError::BadRequest(
            "Your session token expired. Reload the page and submit again.".to_string(),
        ));
    }
    let who = auth::identity(&headers);
    let theme = odyssey::resolve_theme(
        headers
            .get(axum::http::header::COOKIE)
            .and_then(|v| v.to_str().ok()),
    );
    let loc = odyssey::resolve_locale(
        headers
            .get(axum::http::header::COOKIE)
            .and_then(|v| v.to_str().ok()),
        headers
            .get(axum::http::header::ACCEPT_LANGUAGE)
            .and_then(|v| v.to_str().ok()),
    );
    let csrf = auth::new_csrf_token();
    let keys = usable_keys(&state, &who).await;
    let models = available_models(&state).await;
    let selected = form.key_id.clone();
    let view = PlaygroundView::from_form(&form);
    let (status, result) = match execute_buffered(&state, &who, &form).await {
        Ok(result) => (StatusCode::OK, Some(result)),
        Err(e) => (e.status, Some(RunResult::error(&form, &e.message))),
    };
    let body = render_playground(&keys, &models, &selected, &csrf, &view, result.as_ref());
    Ok(html_with_csrf(
        status,
        page(Section::Playground, "Playground", Some(&who.email), theme, loc, &body),
        &csrf,
    ))
}

pub async fn run_json(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<RunForm>,
) -> Response {
    if !auth::verify_csrf(&headers, &form.csrf_token) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "Your session token expired. Reload the page.",
        );
    }
    let who = auth::identity(&headers);
    let stream = form.stream == "1" || form.stream == "on" || form.stream == "true";
    if stream {
        match prepare(&state, &who, &form, true).await {
            Ok((key, req, prompt_hash, _)) => match gates(&state, &key).await {
                Ok(()) => stream_completion(&state, &key, &req, &prompt_hash).await,
                Err(e) => json_error(e.status, &e.message),
            },
            Err(e) => json_error(e.status, &e.message),
        }
    } else {
        match execute_buffered(&state, &who, &form).await {
            Ok(result) => json_ok(json!({
                "ok": true,
                "content": result.content,
                "prompt_tokens": result.prompt_tokens,
                "completion_tokens": result.completion_tokens,
                "cost_micro": result.cost_micro,
                "latency_ms": result.latency_ms,
                "cached": result.cached,
                "raw": result.raw,
                "transcript": result.transcript_json,
            })),
            Err(e) => json_error(e.status, &e.message),
        }
    }
}

async fn execute_buffered(
    state: &AppState,
    who: &Identity,
    form: &RunForm,
) -> Result<RunResult, PlaygroundError> {
    let (key, req, prompt_hash, mut transcript) = prepare(state, who, form, false).await?;
    gates(state, &key).await?;
    let started = std::time::Instant::now();
    let (raw, prompt_tokens, completion_tokens, cached) =
        match serve_completion(state, &key, &req, &prompt_hash).await {
            Ok(v) => v,
            Err(_) => {
                return Err(PlaygroundError::new(
                    StatusCode::BAD_GATEWAY,
                    "The model gateway could not complete this request.",
                ))
            }
        };
    let latency_ms = (started.elapsed().as_millis() as i64).max(0);
    let (content, _, _) = gateway::extract_content_and_usage(&raw);
    transcript.push(TranscriptMessage {
        role: "user".to_string(),
        content: form.prompt.trim().to_string(),
    });
    transcript.push(TranscriptMessage {
        role: "assistant".to_string(),
        content: content.clone(),
    });
    let transcript_json = serde_json::to_string(&transcript).unwrap_or_else(|_| "[]".to_string());
    let cost_micro =
        estimate_cost_micro(state, &key, &req.model, prompt_tokens, completion_tokens).await;
    Ok(RunResult {
        model: req.model,
        content,
        raw,
        prompt_tokens,
        completion_tokens,
        cost_micro,
        latency_ms,
        cached,
        transcript,
        transcript_json,
        error: None,
    })
}

async fn prepare(
    state: &AppState,
    who: &Identity,
    form: &RunForm,
    stream: bool,
) -> Result<(ApiKey, ChatRequest, String, Vec<TranscriptMessage>), PlaygroundError> {
    let key = match state.store.find_api_key_by_id(form.key_id.trim()).await {
        Ok(Some(key)) => key,
        Ok(None) => {
            return Err(PlaygroundError::new(
                StatusCode::BAD_REQUEST,
                "Choose a valid API key.",
            ))
        }
        Err(e) => {
            tracing::warn!(error = %e, "playground key lookup failed");
            return Err(PlaygroundError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Key lookup failed.",
            ));
        }
    };
    if key.owner_sub != who.subject {
        return Err(PlaygroundError::new(
            StatusCode::FORBIDDEN,
            "That API key belongs to another owner.",
        ));
    }
    if !key.is_active() {
        return Err(PlaygroundError::new(
            StatusCode::BAD_REQUEST,
            "That API key has been revoked.",
        ));
    }
    if key.is_expired(now_secs()) {
        return Err(PlaygroundError::new(
            StatusCode::BAD_REQUEST,
            "That API key has expired.",
        ));
    }
    let model = form.model.trim();
    if model.is_empty() {
        return Err(PlaygroundError::new(
            StatusCode::BAD_REQUEST,
            "Choose a model.",
        ));
    }
    let prompt = form.prompt.trim();
    if prompt.is_empty() {
        return Err(PlaygroundError::new(
            StatusCode::BAD_REQUEST,
            "Enter a message.",
        ));
    }

    let mut transcript = parse_transcript(&form.transcript);
    let mut messages = Vec::new();
    let system = form.system.trim();
    if !system.is_empty() {
        messages.push(ChatMessage {
            role: "system".to_string(),
            content: system.chars().take(16_000).collect(),
        });
    }
    messages.extend(transcript.iter().map(|m| ChatMessage {
        role: m.role.clone(),
        content: m.content.clone(),
    }));
    messages.push(ChatMessage {
        role: "user".to_string(),
        content: prompt.to_string(),
    });
    transcript = trim_transcript(transcript);

    let temperature = form
        .temperature
        .trim()
        .parse::<f64>()
        .ok()
        .map(|v| v.clamp(0.0, 2.0));
    let max_tokens = match form.max_tokens.trim().parse::<i64>() {
        Ok(v) => Some(v.clamp(1, 32_768)),
        Err(_) => Some(1024),
    };
    let req = ChatRequest {
        model: model.to_string(),
        messages,
        temperature,
        max_tokens,
        stream: Some(stream),
        stream_options: if stream {
            Some(json!({ "include_usage": true }))
        } else {
            None
        },
        reasoning_effort: None,
    };
    let prompt_hash =
        gateway::prompt_hash(&req.model, &req.messages, req.temperature, req.max_tokens);
    Ok((key, req, prompt_hash, transcript))
}

async fn gates(state: &AppState, key: &ApiKey) -> Result<(), PlaygroundError> {
    if enforce_limits(state, key).await.is_some() {
        return Err(PlaygroundError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "This API key is over its configured limit.",
        ));
    }
    if !state.rate.allow(&key.id) {
        return Err(PlaygroundError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "Rate limit exceeded for this API key. Slow down and retry.",
        ));
    }
    Ok(())
}

async fn usable_keys(state: &AppState, who: &Identity) -> Vec<ApiKey> {
    let now = now_secs();
    state
        .store
        .list_api_keys(&who.subject)
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|key| key.is_active() && !key.is_expired(now))
        .collect()
}

async fn available_models(state: &AppState) -> Vec<String> {
    let channels = state.store.list_channels().await.unwrap_or_default();
    let names: BTreeSet<String> = if channels.is_empty() {
        match &state.config.upstream {
            Some(u) if !u.advertised_models().is_empty() => {
                u.advertised_models().into_iter().collect()
            }
            _ => [STUB_MODEL.to_string()].into_iter().collect(),
        }
    } else {
        enabled_model_union(&channels)
    };
    names.into_iter().collect()
}

async fn estimate_cost_micro(
    state: &AppState,
    key: &ApiKey,
    model: &str,
    prompt_tokens: i64,
    completion_tokens: i64,
) -> i64 {
    let base = match state.store.find_model_price(model).await {
        Ok(Some(price)) if price.enabled => price.cost_micro(prompt_tokens, completion_tokens),
        _ => (state
            .config
            .price_map
            .cost(model, prompt_tokens, completion_tokens)
            * 1_000_000.0)
            .round() as i64,
    };
    if key.group.is_empty() {
        return base;
    }
    match state.store.find_group_ratio(&key.group).await {
        Ok(Some(multiplier)) => GroupRatio::apply(multiplier, base),
        _ => base,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct TranscriptMessage {
    role: String,
    content: String,
}

fn parse_transcript(raw: &str) -> Vec<TranscriptMessage> {
    let Ok(mut messages) = serde_json::from_str::<Vec<TranscriptMessage>>(raw) else {
        return Vec::new();
    };
    messages.retain(|m| matches!(m.role.as_str(), "system" | "user" | "assistant"));
    for m in messages.iter_mut() {
        if m.content.len() > 16_000 {
            m.content.truncate(16_000);
        }
    }
    trim_transcript(messages)
}

fn trim_transcript(mut messages: Vec<TranscriptMessage>) -> Vec<TranscriptMessage> {
    if messages.len() > 40 {
        messages = messages.split_off(messages.len() - 40);
    }
    while messages.iter().map(|m| m.content.len()).sum::<usize>() > 64 * 1024 {
        if messages.is_empty() {
            break;
        }
        messages.remove(0);
    }
    messages
}

#[derive(Clone, Debug, Default)]
struct PlaygroundView {
    model: String,
    system: String,
    temperature: String,
    max_tokens: String,
    stream: bool,
    prompt: String,
    transcript_json: String,
    transcript: Vec<TranscriptMessage>,
}

impl PlaygroundView {
    fn from_form(form: &RunForm) -> Self {
        let transcript = parse_transcript(&form.transcript);
        Self {
            model: form.model.clone(),
            system: form.system.clone(),
            temperature: if form.temperature.trim().is_empty() {
                "0.7".to_string()
            } else {
                form.temperature.clone()
            },
            max_tokens: if form.max_tokens.trim().is_empty() {
                "1024".to_string()
            } else {
                form.max_tokens.clone()
            },
            stream: form.stream == "1" || form.stream == "on" || form.stream == "true",
            prompt: form.prompt.clone(),
            transcript_json: serde_json::to_string(&transcript)
                .unwrap_or_else(|_| "[]".to_string()),
            transcript,
        }
    }
}

#[derive(Clone, Debug)]
struct RunResult {
    model: String,
    content: String,
    raw: String,
    prompt_tokens: i64,
    completion_tokens: i64,
    cost_micro: i64,
    latency_ms: i64,
    cached: bool,
    transcript: Vec<TranscriptMessage>,
    transcript_json: String,
    error: Option<String>,
}

impl RunResult {
    fn error(form: &RunForm, message: &str) -> Self {
        let transcript = parse_transcript(&form.transcript);
        Self {
            model: form.model.clone(),
            content: String::new(),
            raw: String::new(),
            prompt_tokens: 0,
            completion_tokens: 0,
            cost_micro: 0,
            latency_ms: 0,
            cached: false,
            transcript_json: serde_json::to_string(&transcript)
                .unwrap_or_else(|_| "[]".to_string()),
            transcript,
            error: Some(message.to_string()),
        }
    }
}

#[derive(Clone, Debug)]
struct PlaygroundError {
    status: StatusCode,
    message: String,
}

impl PlaygroundError {
    fn new(status: StatusCode, message: &str) -> Self {
        Self {
            status,
            message: message.to_string(),
        }
    }
}

fn render_playground(
    keys: &[ApiKey],
    models: &[String],
    selected_key: &str,
    csrf: &str,
    view: &PlaygroundView,
    result: Option<&RunResult>,
) -> String {
    let key_options = key_select_options(keys);
    let key_option_refs = key_options
        .iter()
        .map(|(value, label)| (value.as_str(), label.as_str()))
        .collect::<Vec<_>>();
    let model_options = model_select_options(models);
    let model_option_refs = model_options
        .iter()
        .map(|(value, label)| (value.as_str(), label.as_str()))
        .collect::<Vec<_>>();
    let transcript_json = result
        .map(|r| r.transcript_json.as_str())
        .unwrap_or(view.transcript_json.as_str());
    let messages = render_messages(view, result);
    let temperature = if view.temperature.trim().is_empty() {
        "0.7"
    } else {
        view.temperature.trim()
    };
    let max_tokens = if view.max_tokens.trim().is_empty() {
        "1024"
    } else {
        view.max_tokens.trim()
    };
    let selected_key = selected_key.trim();
    let selected_model = view.model.trim();
    let key_field = odyssey::field(
        "API key",
        odyssey::select(
            "key_id",
            &key_option_refs,
            (!selected_key.is_empty()).then_some(selected_key),
            &[],
        ),
    );
    let model_field = odyssey::field(
        "Model",
        odyssey::select(
            "model",
            &model_option_refs,
            (!selected_model.is_empty()).then_some(selected_model),
            &[],
        ),
    );
    let temperature_field = odyssey::range_field(
        "Temperature",
        "temperature",
        "0",
        "2",
        "0.1",
        temperature,
        true,
    );
    let max_tokens_field = odyssey::field(
        "Max tokens",
        odyssey::number_input("max_tokens", "1", "32768", max_tokens),
    );
    let stream_field = odyssey::checkbox_field("stream", "Stream", view.stream);
    let system_field = odyssey::field(
        "System prompt",
        odyssey::textarea("system", 3, &view.system, &[]),
    );
    format!(
        r##"<header class="rl-pagehead">
  <div class="rl-pagehead__lead"><span class="eyebrow">Developer workspace</span><h1>Playground</h1><p>Test a chat request through the same routing, limits, and metering as <code>/v1/chat/completions</code>.</p></div>
  <div class="rl-pagehead__actions"><a class="btn btn-secondary" href="/models">Browse models</a></div>
</header>
<div class="pg"><form class="pg__layout" method="post" action="/playground/run" id="pg-form">
  <input type="hidden" name="csrf_token" value="{csrf}">
  <input type="hidden" name="transcript" id="pg-transcript" value="{transcript}">
  <aside class="pg__params card">
    <div class="card__head"><h2>Parameters</h2></div>
    <div class="card__body">
      {key_field}
      {model_field}
      {temperature_field}
      {max_tokens_field}
      {stream_field}
      {system_field}
    </div>
  </aside>
  <section class="pg__main card">
    <div class="pg__msgs" id="pg-msgs">{messages}</div>
    <div class="pg__composer"><textarea name="prompt" rows="3" required placeholder="Send a message...">{prompt}</textarea>
      <button class="btn btn-primary" type="submit">Send</button><a class="btn btn-ghost" href="/playground">Clear</a></div>
  </section>
</form></div>"##,
        csrf = esc(csrf),
        transcript = esc(transcript_json),
        key_field = key_field,
        model_field = model_field,
        temperature_field = temperature_field,
        max_tokens_field = max_tokens_field,
        stream_field = stream_field,
        system_field = system_field,
        messages = messages,
        prompt = esc(&view.prompt),
    )
}

fn key_select_options(keys: &[ApiKey]) -> Vec<(String, String)> {
    if keys.is_empty() {
        return vec![("".to_string(), "No active keys".to_string())];
    }
    keys.iter()
        .map(|key| {
            let group = if key.group.is_empty() {
                "any"
            } else {
                key.group.as_str()
            };
            let quota = if key.token_quota >= 0 {
                format!(" · {}", dashboard::usd(key.token_quota))
            } else {
                String::new()
            };
            (
                key.id.clone(),
                format!("{} · group {}{}", key.name, group, quota),
            )
        })
        .collect()
}

fn model_select_options(models: &[String]) -> Vec<(String, String)> {
    if models.is_empty() {
        return vec![("".to_string(), "No models".to_string())];
    }
    models
        .iter()
        .map(|model| (model.clone(), model.clone()))
        .collect()
}

fn render_messages(view: &PlaygroundView, result: Option<&RunResult>) -> String {
    let mut out = String::new();
    let transcript = result
        .map(|r| r.transcript.as_slice())
        .unwrap_or(view.transcript.as_slice());
    let render_len = match result {
        Some(r)
            if r.error.is_none()
                && transcript.last().map(|m| m.role.as_str()) == Some("assistant") =>
        {
            transcript.len().saturating_sub(1)
        }
        _ => transcript.len(),
    };
    for message in transcript.iter().take(render_len) {
        out.push_str(&render_message(&message.role, &message.content, None));
    }
    if let Some(result) = result {
        if let Some(error) = &result.error {
            out.push_str(&format!(
                r#"<div class="alert alert-danger" role="alert">{}</div>"#,
                esc(error)
            ));
        } else {
            out.push_str(&render_message(
                "assistant",
                &result.content,
                Some(&render_meta(result)),
            ));
        }
    }
    if out.is_empty() {
        r#"<div class="empty"><p>Choose an API key and model, then send your first message.</p></div>"#.to_string()
    } else {
        out
    }
}

fn render_message(role: &str, content: &str, meta: Option<&str>) -> String {
    let class = if role == "assistant" {
        "msg--assistant"
    } else {
        "msg--user"
    };
    let label = if role == "assistant" {
        "Assistant"
    } else if role == "system" {
        "System"
    } else {
        "You"
    };
    format!(
        r#"<div class="msg {class}"><div class="msg__role">{label}</div><div class="msg__body">{content}</div>{meta}</div>"#,
        class = class,
        label = esc(label),
        content = esc(content),
        meta = meta.unwrap_or(""),
    )
}

fn render_meta(result: &RunResult) -> String {
    let cached = if result.cached {
        r#"<span class="pill pill-info">cached</span>"#
    } else {
        ""
    };
    format!(
        r##"<div class="msg__meta">{model} · {tokens} tokens · {cost} · {latency} ms {cached}</div>
<details class="msg__raw"><summary>Raw response</summary><pre class="mono">{raw}</pre></details>"##,
        model = esc(&result.model),
        tokens = result.prompt_tokens + result.completion_tokens,
        cost = esc(&dashboard::usd(result.cost_micro)),
        latency = result.latency_ms,
        cached = cached,
        raw = esc(&result.raw),
    )
}
