//! did-com-o-tron server (milestone 1): upload an image, see its Content
//! Credentials, re-sign it as an edit by did-com-o-tron, download the result.
//! Assets are held in memory only and expire after `SESSION_TTL_SECS`.

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    extract::{DefaultBodyLimit, Multipart, Path, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::Serialize;
use serde_json::json;
use signer::{Engine, Inspection, Pki};
use tower_http::{
    services::{ServeDir, ServeFile},
    trace::TraceLayer,
};
use uuid::Uuid;

const MAX_UPLOAD_BYTES: usize = 50 * 1024 * 1024;
const MAX_SESSIONS: usize = 200;

struct Session {
    created: Instant,
    filename: String,
    format: &'static str,
    original: Arc<Vec<u8>>,
    signed: Option<Arc<Vec<u8>>>,
}

#[derive(Clone)]
struct AppState {
    engine: Arc<Engine>,
    sessions: Arc<Mutex<HashMap<Uuid, Session>>>,
}

#[derive(Serialize)]
struct SessionView {
    session_id: Uuid,
    filename: String,
    format: &'static str,
    size: usize,
    inspection: Inspection,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info,tower_http=info".into()))
        .init();

    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    let pki_dir = env("PKI_DIR").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("pki"));
    let web_dist = env("WEB_DIST").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("web/dist"));
    let port: u16 = env("PORT").and_then(|p| p.parse().ok()).unwrap_or(8080);
    let ttl = Duration::from_secs(env("SESSION_TTL_SECS").and_then(|s| s.parse().ok()).unwrap_or(3600));

    let engine = Engine::new(&Pki::load(&pki_dir)?, env("TSA_URL"))?;
    let state = AppState { engine: Arc::new(engine), sessions: Arc::default() };

    // Evict expired sessions.
    let sessions = state.sessions.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            sessions.lock().unwrap().retain(|_, s| s.created.elapsed() < ttl);
        }
    });

    let index = web_dist.join("index.html");
    let app = Router::new()
        .route("/api/health", get(|| async { Json(json!({ "ok": true })) }))
        .route("/api/sessions", post(upload))
        .route("/api/sessions/{id}", get(session))
        .route("/api/sessions/{id}/sign", post(sign))
        .route("/api/sessions/{id}/original", get(original))
        .route("/api/sessions/{id}/asset", get(signed_asset))
        .layer(DefaultBodyLimit::max(MAX_UPLOAD_BYTES + 64 * 1024))
        .fallback_service(ServeDir::new(&web_dist).not_found_service(ServeFile::new(index)))
        .layer(TraceLayer::new_for_http())
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(("0.0.0.0", port)).await?;
    tracing::info!("did-com-o-tron listening on http://localhost:{port}");
    axum::serve(listener, app).await?;
    Ok(())
}

/// `POST /api/sessions` — multipart field `file`.
async fn upload(State(state): State<AppState>, mut multipart: Multipart) -> Result<impl IntoResponse, ApiError> {
    let mut file = None;
    while let Some(field) = multipart.next_field().await.map_err(|e| ApiError::bad_request(e.to_string()))? {
        if field.name() == Some("file") {
            let filename = field.file_name().unwrap_or("upload").to_string();
            let content_type = field.content_type().map(str::to_string);
            let bytes = field.bytes().await.map_err(|e| ApiError::bad_request(e.to_string()))?;
            file = Some((filename, content_type, bytes));
        }
    }
    let (filename, content_type, bytes) = file.ok_or_else(|| ApiError::bad_request("missing multipart field `file`"))?;
    if bytes.is_empty() {
        return Err(ApiError::bad_request("empty file"));
    }
    if bytes.len() > MAX_UPLOAD_BYTES {
        return Err(ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, "file too large"));
    }
    let format = content_type
        .as_deref()
        .and_then(signer::supported_format)
        .or_else(|| format_from_name(&filename))
        .ok_or_else(|| ApiError::new(StatusCode::UNSUPPORTED_MEDIA_TYPE, "supported formats: JPEG, PNG, WebP"))?;

    let original = Arc::new(bytes.to_vec());
    let engine = state.engine.clone();
    let data = original.clone();
    let inspection = tokio::task::spawn_blocking(move || engine.inspect(format, &data)).await??;

    let id = Uuid::new_v4();
    {
        let mut sessions = state.sessions.lock().unwrap();
        if sessions.len() >= MAX_SESSIONS {
            return Err(ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "too many active sessions; try again later"));
        }
        sessions.insert(id, Session { created: Instant::now(), filename: filename.clone(), format, original: original.clone(), signed: None });
    }
    Ok((StatusCode::CREATED, Json(SessionView { session_id: id, filename, format, size: original.len(), inspection })))
}

/// `GET /api/sessions/{id}` — the session's current asset (signed if available).
async fn session(State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<Json<SessionView>, ApiError> {
    let (filename, format, data) = {
        let sessions = state.sessions.lock().unwrap();
        let s = sessions.get(&id).ok_or_else(ApiError::not_found)?;
        (s.filename.clone(), s.format, s.signed.clone().unwrap_or_else(|| s.original.clone()))
    };
    let engine = state.engine.clone();
    let d = data.clone();
    let inspection = tokio::task::spawn_blocking(move || engine.inspect(format, &d)).await??;
    Ok(Json(SessionView { session_id: id, filename, format, size: data.len(), inspection }))
}

/// `POST /api/sessions/{id}/sign` — re-sign the original upload as an edit.
async fn sign(State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<Json<SessionView>, ApiError> {
    let (filename, format, original) = {
        let sessions = state.sessions.lock().unwrap();
        let s = sessions.get(&id).ok_or_else(ApiError::not_found)?;
        (s.filename.clone(), s.format, s.original.clone())
    };
    let engine = state.engine.clone();
    let title = filename.clone();
    let (signed, inspection) = tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
        let signed = engine.sign_edit(format, &original, Some(&title))?;
        let inspection = engine.inspect(format, &signed)?;
        Ok((signed, inspection))
    })
    .await?
    .map_err(|e| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, format!("signing failed: {e}")))?;

    let size = signed.len();
    if let Some(s) = state.sessions.lock().unwrap().get_mut(&id) {
        s.signed = Some(Arc::new(signed));
    }
    Ok(Json(SessionView { session_id: id, filename, format, size, inspection }))
}

/// `GET /api/sessions/{id}/original` — the uploaded bytes (for preview).
async fn original(State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<Response, ApiError> {
    let sessions = state.sessions.lock().unwrap();
    let s = sessions.get(&id).ok_or_else(ApiError::not_found)?;
    Ok(([(header::CONTENT_TYPE, s.format)], s.original.to_vec()).into_response())
}

/// `GET /api/sessions/{id}/asset` — the signed asset, as a download.
async fn signed_asset(State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<Response, ApiError> {
    let sessions = state.sessions.lock().unwrap();
    let s = sessions.get(&id).ok_or_else(ApiError::not_found)?;
    let signed = s.signed.clone().ok_or_else(|| ApiError::new(StatusCode::CONFLICT, "not signed yet"))?;
    let disposition = format!("attachment; filename=\"{}\"", signed_filename(&s.filename, s.format));
    Ok(([(header::CONTENT_TYPE, s.format.to_string()), (header::CONTENT_DISPOSITION, disposition)], signed.to_vec()).into_response())
}

fn format_from_name(name: &str) -> Option<&'static str> {
    let ext = name.rsplit_once('.')?.1.to_ascii_lowercase();
    let ext = if ext == "jpeg" { "jpg".to_string() } else { ext };
    signer::SUPPORTED_FORMATS.iter().find(|(_, e)| *e == ext).map(|(m, _)| *m)
}

/// `photo.jpg` → `photo-signed.jpg`, restricted to safe header characters.
fn signed_filename(name: &str, format: &str) -> String {
    let stem = name.rsplit_once('.').map_or(name, |(s, _)| s);
    let stem: String = stem.chars().filter(|c| c.is_ascii_alphanumeric() || "-_ ".contains(*c)).take(80).collect();
    let stem = if stem.is_empty() { "asset".to_string() } else { stem };
    let ext = signer::SUPPORTED_FORMATS.iter().find(|(m, _)| *m == format).map_or("bin", |(_, e)| *e);
    format!("{stem}-signed.{ext}")
}

struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self { status, message: message.into() }
    }
    fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }
    fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, "session not found or expired")
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        tracing::error!("{e:#}");
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
    }
}

impl From<tokio::task::JoinError> for ApiError {
    fn from(e: tokio::task::JoinError) -> Self {
        tracing::error!("task failed: {e}");
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(format_from_name("A.JPEG"), Some("image/jpeg"));
        assert_eq!(format_from_name("x.gif"), None);
        assert_eq!(signed_filename("my \"photo\".jpg", "image/jpeg"), "my photo-signed.jpg");
        assert_eq!(signed_filename("...", "image/png"), "asset-signed.png");
    }
}
