//! did-com-o-tron server: upload an image, see its Content Credentials,
//! re-sign it as an edit by did-com-o-tron (optionally with a CAWG identity
//! assertion from the test wallet), download the result. Milestone 3 adds
//! the DIDComm v2 agent: did:web document, `/didcomm` (HTTP and WebSocket),
//! OOB invitations with a QR code, and live connection status over SSE.
//! Milestone 4 runs flow 1 over DIDComm: CAWG Sign-off 1.0 `direct` mode
//! ([`signoff`]). Milestone 5 adds consent: a consent credential
//! (consent-a-tron's model, [`consent`]) cosigned by the person and
//! carried in `cawg.consent`, which the identity assertion references.
//! Milestone 6 adds flow 2 ([`grants`]): the person delegates to
//! did-com-o-tron, which then signs many images with its agent
//! certificate under that grant, with a hosted status list for revocation.
//! Assets are held in memory only and expire after `SESSION_TTL_SECS`.

use std::{
    collections::HashMap,
    convert::Infallible,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    extract::{
        ws::{Message as WsMessage, WebSocket, WebSocketUpgrade},
        DefaultBodyLimit, Multipart, Path, State,
    },
    http::{header, StatusCode},
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse, Response,
    },
    routing::{get, post},
    Json, Router,
};
use didcomm_agent::{envelope::MEDIA_TYPE_ENCRYPTED, Agent, ConnectionInfo, KeyPair, Transport};
use futures_util::{Stream, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::json;
use signer::{wallet::StubWallet, Engine, IdentityRequest, Inspection, Pki};
use tokio::sync::mpsc;
use tokio_stream::wrappers::BroadcastStream;
use tower_http::{
    services::{ServeDir, ServeFile},
    trace::TraceLayer,
};
use uuid::Uuid;

pub mod casekit;
pub mod consent;
pub mod delegated;
mod grants;
mod signoff;
pub mod verify;

const MAX_UPLOAD_BYTES: usize = 50 * 1024 * 1024;
const MAX_SESSIONS: usize = 200;

struct Session {
    created: Instant,
    filename: String,
    format: &'static str,
    original: Arc<Vec<u8>>,
    /// The upload's active manifest label, if it had Content Credentials.
    active_manifest: Option<String>,
    signed: Option<Arc<Vec<u8>>>,
    signoff: Option<signoff::SignoffStatus>,
    consent: Option<consent::ConsentView>,
    /// The delegation the signed asset was signed under (flow 2), and the
    /// human → agent → consent chain as verified in it.
    delegation: Option<delegated::DelegationView>,
}

#[derive(Clone)]
struct AppState {
    engine: Arc<Engine>,
    agent: Arc<Agent>,
    sessions: Arc<Mutex<HashMap<Uuid, Session>>>,
    /// Consent templates (consent-a-tron's), from `<consent_root>/templates`.
    templates: Arc<Vec<consent::Template>>,
    /// Holds `schemas/` (and `pki/` unless `PKI_*` is set) for consent
    /// verification.
    consent_root: PathBuf,
    /// Delegations held, the status list and the signing log (flow 2).
    grants: Arc<grants::Grants>,
    grant_requests: grants::GrantRequests,
    /// Test participant wallet (flow 1 offline, milestone 2). Present when
    /// the test PKI has `participant.*` and `STUB_WALLET` isn't `0`.
    stub_wallet: Option<Arc<StubKeys>>,
}

struct StubKeys {
    key_pem: String,
    chain: Vec<Vec<u8>>,
}

#[derive(Deserialize, Default)]
struct SignOptions {
    /// `"stub"`: add a CAWG identity assertion signed by the test wallet.
    identity: Option<String>,
}

#[derive(Serialize)]
struct SessionView {
    session_id: Uuid,
    filename: String,
    format: &'static str,
    size: usize,
    inspection: Inspection,
    /// The session's DIDComm connection, once an invitation exists.
    connection: Option<ConnectionInfo>,
    /// Sign-off progress (flow 1 over DIDComm), once requested.
    signoff: Option<signoff::SignoffStatus>,
    /// The consent credential requested with the sign-off, if any.
    consent: Option<consent::ConsentView>,
    /// The delegation the signed asset was signed under (flow 2), and the
    /// human → agent → consent chain as verified in it.
    delegation: Option<delegated::DelegationView>,
    /// Whether `inspection` is of the signed asset.
    signed: bool,
}

/// Server configuration, normally from the environment.
pub struct Config {
    pub port: u16,
    /// Public origin, e.g. `https://did-tron.cognitive-proof.com`. The
    /// did:web, DIDComm endpoints and invitation URLs derive from it.
    pub public_origin: String,
    pub pki_dir: PathBuf,
    pub web_dist: PathBuf,
    pub tsa_url: Option<String>,
    pub session_ttl: Duration,
    pub stub_wallet: bool,
    /// Directory with consent `templates/` and `schemas/` (consent-a-tron's).
    pub consent_root: PathBuf,
    /// Where grants, the status list and the signing log are kept
    /// (`grants.json`).
    pub data_dir: PathBuf,
}

impl Config {
    pub fn from_env() -> Self {
        let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
        let port: u16 = env("PORT").and_then(|p| p.parse().ok()).unwrap_or(8080);
        Self {
            port,
            public_origin: env("PUBLIC_ORIGIN").unwrap_or_else(|| format!("http://localhost:{port}")),
            pki_dir: env("PKI_DIR").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("pki")),
            web_dist: env("WEB_DIST").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("web/dist")),
            tsa_url: env("TSA_URL"),
            session_ttl: Duration::from_secs(env("SESSION_TTL_SECS").and_then(|s| s.parse().ok()).unwrap_or(3600)),
            stub_wallet: env("STUB_WALLET").as_deref() != Some("0"),
            consent_root: env("CONSENT_ROOT").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(".")),
            data_dir: env("DATA_DIR").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("data")),
        }
    }
}

/// Builds the router and starts session eviction. Needs a Tokio runtime.
pub fn app(config: &Config) -> anyhow::Result<Router> {
    let pki = Pki::load(&config.pki_dir)?;
    let engine = Engine::new(&pki, config.tsa_url.clone())?;
    let stub_wallet = match (&pki.participant_key, &pki.participant_chain) {
        (Some(key), Some(chain)) if config.stub_wallet => {
            Some(Arc::new(StubKeys { key_pem: key.clone(), chain: signer::x509::pem_chain_to_der(chain)? }))
        }
        _ => None,
    };
    tracing::info!("test wallet: {}", if stub_wallet.is_some() { "enabled" } else { "disabled" });

    let service_keys = match (pki.get("service-ed25519.key"), pki.get("service-x25519.key")) {
        (Ok(ed), Ok(x)) => KeyPair::from_pems(&ed, &x)?,
        _ => {
            tracing::warn!("service DID keys missing from the PKI; using throwaway keys (the did:web changes on restart)");
            KeyPair::generate()
        }
    };
    let service_key = service_keys.ed25519.clone();
    let agent = Agent::new(&config.public_origin, service_keys);
    let agent_keys = match (pki.get("agent.key"), pki.get("agent.chain.pem")) {
        (Ok(key_pem), Ok(chain_pem)) => {
            use ed25519_dalek::pkcs8::DecodePrivateKey as _;
            let key = ed25519_dalek::SigningKey::from_pkcs8_pem(&key_pem).map_err(|e| anyhow::anyhow!("agent.key: {e}"))?;
            let chain = signer::x509::pem_chain_to_der(&chain_pem)?;
            let leaf = signer::x509::verify_chain(&chain, &pki.cawg_root)?;
            anyhow::ensure!(leaf.ed25519_key == key.verifying_key().to_bytes(), "agent.key does not match agent.chain.pem");
            let did_key = didcomm_agent::keys::did_key(&leaf.ed25519_key);
            Some(grants::AgentKeys { key, key_pem, chain, did_key })
        }
        _ => {
            tracing::warn!("agent certificate missing from the PKI; flow 2 (delegation) is off");
            None
        }
    };
    let grants = grants::Grants::new(
        Box::new(grants::JsonFile(config.data_dir.join("grants.json"))),
        agent_keys,
        service_key,
        &config.public_origin,
    )?;
    tracing::info!("service DID: {}", agent.web_did().did);
    let templates = consent::load_templates(&config.consent_root.join("templates"))?;
    tracing::info!("consent templates: {}", templates.iter().map(|t| t.id.as_str()).collect::<Vec<_>>().join(", "));
    let state = AppState {
        engine: Arc::new(engine),
        agent: Arc::new(agent),
        sessions: Arc::default(),
        stub_wallet,
        templates: Arc::new(templates),
        consent_root: config.consent_root.clone(),
        grants: Arc::new(grants),
        grant_requests: Arc::default(),
    };
    grants::spawn_notice_flusher(state.clone());

    // Evict expired sessions and their DIDComm connections.
    let (sessions, agent, ttl, grant_requests) = (state.sessions.clone(), state.agent.clone(), config.session_ttl, state.grant_requests.clone());
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            let expired: Vec<Uuid> = {
                let mut sessions = sessions.lock().unwrap();
                let expired = sessions.iter().filter(|(_, s)| s.created.elapsed() >= ttl).map(|(id, _)| *id).collect();
                sessions.retain(|_, s| s.created.elapsed() < ttl);
                expired
            };
            for id in expired {
                agent.remove_session(&id.to_string());
            }
            grant_requests.lock().unwrap().retain(|_, (created, _)| created.elapsed() < grants::GRANT_REQUEST_TTL);
        }
    });

    let index = config.web_dist.join("index.html");
    Ok(Router::new()
        .route("/api/health", get(|| async { Json(json!({ "ok": true })) }))
        .route("/api/config", get(config_view))
        .route("/api/sessions", post(upload))
        .route("/api/sessions/{id}", get(session))
        .route("/api/sessions/{id}/sign", post(sign))
        .route("/api/sessions/{id}/original", get(original))
        .route("/api/sessions/{id}/asset", get(signed_asset))
        .route("/api/sessions/{id}/invitation", post(create_invitation))
        .route("/api/sessions/{id}/signoff", post(request_signoff))
        .route("/api/consent/templates", get(consent_templates))
        .route("/api/sessions/{id}/sign-under-grant", post(sign_under_grant))
        .route("/api/grants", post(create_grant).get(list_grants))
        .route("/api/grants/{id}", get(grant_detail))
        .route("/api/grants/{id}/revoke", post(revoke_grant))
        .route("/api/grant-requests/{id}/events", get(grant_request_events))
        .route("/api/verify", post(verify_upload))
        .route("/status/{list}", get(status_list))
        .route("/api/sessions/{id}/events", get(events))
        .route("/.well-known/did.json", get(did_json))
        .route("/didcomm", post(didcomm_http))
        .route("/didcomm/ws", get(didcomm_ws))
        .layer(DefaultBodyLimit::max(MAX_UPLOAD_BYTES + 64 * 1024))
        .fallback_service(ServeDir::new(&config.web_dist).fallback(ServeFile::new(index)))
        .layer(TraceLayer::new_for_http())
        .with_state(state))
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
        let active_manifest = inspection.active_manifest.clone();
        sessions.insert(
            id,
            Session {
                created: Instant::now(),
                filename: filename.clone(),
                format,
                original: original.clone(),
                active_manifest,
                signed: None,
                signoff: None,
                consent: None,
                delegation: None,
            },
        );
    }
    Ok((
        StatusCode::CREATED,
        Json(SessionView {
            session_id: id,
            filename,
            format,
            size: original.len(),
            inspection,
            connection: None,
            signoff: None,
            consent: None,
            delegation: None,
            signed: false,
        }),
    ))
}

/// `GET /api/sessions/{id}` — the session's current asset (signed if available).
async fn session(State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<Json<SessionView>, ApiError> {
    let (filename, format, data, signed, signoff, consent, delegation) = {
        let sessions = state.sessions.lock().unwrap();
        let s = sessions.get(&id).ok_or_else(ApiError::not_found)?;
        (
            s.filename.clone(),
            s.format,
            s.signed.clone().unwrap_or_else(|| s.original.clone()),
            s.signed.is_some(),
            s.signoff.clone(),
            s.consent.clone(),
            s.delegation.clone(),
        )
    };
    let engine = state.engine.clone();
    let d = data.clone();
    let inspection = tokio::task::spawn_blocking(move || engine.inspect(format, &d)).await??;
    let connection = state.agent.connection(&id.to_string());
    Ok(Json(SessionView { session_id: id, filename, format, size: data.len(), inspection, connection, signoff, consent, delegation, signed }))
}

/// `GET /api/consent/templates` — consent templates the person can be asked to cosign.
async fn consent_templates(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(json!({ "templates": *state.templates }))
}

/// `GET /api/config` — what this deployment offers.
async fn config_view(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(json!({ "stub_wallet": state.stub_wallet.is_some(), "service_did": state.agent.web_did().did }))
}

/// `POST /api/sessions/{id}/sign` — re-sign the original upload as an edit.
/// Optional JSON body `{"identity": "stub"}` adds a CAWG identity assertion
/// signed by the test wallet.
async fn sign(State(state): State<AppState>, Path(id): Path<Uuid>, options: Option<Json<SignOptions>>) -> Result<Json<SessionView>, ApiError> {
    let options = options.map(|Json(o)| o).unwrap_or_default();
    let identity = match options.identity.as_deref() {
        None => None,
        Some("stub") => {
            let keys = state.stub_wallet.clone().ok_or_else(|| ApiError::bad_request("the test wallet is not enabled"))?;
            let referenced: Vec<String> = signer::DEFAULT_REFERENCED.iter().map(|s| s.to_string()).collect();
            let wallet = StubWallet::new(&keys.key_pem, keys.chain.clone(), referenced.clone())?;
            Some(IdentityRequest { wallet: Arc::new(wallet), referenced, roles: vec!["cawg.creator".into()] })
        }
        Some(other) => return Err(ApiError::bad_request(format!("unknown identity option `{other}`"))),
    };
    let (filename, format, original) = {
        let sessions = state.sessions.lock().unwrap();
        let s = sessions.get(&id).ok_or_else(ApiError::not_found)?;
        (s.filename.clone(), s.format, s.original.clone())
    };
    let engine = state.engine.clone();
    let title = filename.clone();
    let (signed, inspection) = tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
        let signed = engine.sign_edit_with_identity(format, &original, Some(&title), identity)?;
        let inspection = engine.inspect(format, &signed)?;
        Ok((signed, inspection))
    })
    .await?
    .map_err(|e| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, format!("signing failed: {e}")))?;

    let size = signed.len();
    if let Some(s) = state.sessions.lock().unwrap().get_mut(&id) {
        s.signed = Some(Arc::new(signed));
    }
    let connection = state.agent.connection(&id.to_string());
    let (signoff, consent) = {
        let mut sessions = state.sessions.lock().unwrap();
        let s = sessions.get_mut(&id);
        s.map(|s| {
            s.delegation = None;
            (s.signoff.clone(), s.consent.clone())
        })
        .unwrap_or_default()
    };
    Ok(Json(SessionView { session_id: id, filename, format, size, inspection, connection, signoff, consent, delegation: None, signed: true }))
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

#[derive(Serialize)]
struct InvitationView {
    invitation_id: String,
    invitation_url: String,
    our_did: String,
    qr_svg: String,
    connection: Option<ConnectionInfo>,
}

/// `POST /api/sessions/{id}/invitation` — a new OOB 2.0 invitation (and QR
/// code) for this session. Replaces any earlier one.
async fn create_invitation(State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<Json<InvitationView>, ApiError> {
    if !state.sessions.lock().unwrap().contains_key(&id) {
        return Err(ApiError::not_found());
    }
    Ok(Json(new_invitation(&state, id)?))
}

/// `POST /api/sessions/{id}/signoff` — flow 1 over DIDComm: a new
/// invitation, and once the wallet connects (WebSocket) a CAWG Sign-off
/// `request` for this image. Optional JSON body `{purpose?, roles?}`.
/// Progress arrives as `signoff` events on `/events`.
async fn request_signoff(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    options: Option<Json<signoff::SignoffOptions>>,
) -> Result<Json<InvitationView>, ApiError> {
    let options = options.map(|Json(o)| o).unwrap_or_default();
    options.validate().map_err(ApiError::bad_request)?;
    let (format, original) = {
        let sessions = state.sessions.lock().unwrap();
        let s = sessions.get(&id).ok_or_else(ApiError::not_found)?;
        (s.format, s.original.clone())
    };
    // Flow 3: the grant must be usable now and be for a remote agent.
    let refused = |(code, e): grants::Refused| ApiError::new(StatusCode::FORBIDDEN, format!("{code}: {e}"));
    let grant = match options.under_grant() {
        None => None,
        Some(req) => {
            let (grant, _) = grants::authorize(&state.grants, &req, &state.agent.web_did().did).map_err(refused)?;
            if state.grants.is_ours(&grant) {
                return Err(ApiError::bad_request("this grant is for did-com-o-tron's own agent: use sign-under-grant (flow 2)"));
            }
            Some(grant)
        }
    };
    // Issue the consent credential (did-com-o-tron's proof) up front, so
    // bad terms are reported now rather than after the wallet connects.
    // Under a delegation it carries the delegation as evidence and must be
    // within the grant.
    let issued = match options.consent.clone() {
        None => None,
        Some(form) => {
            let templates = state.templates.clone();
            let key = state.agent.web_did().keys.ed25519.clone();
            let producer = format!("did-com-o-tron ({})", state.agent.web_did().did);
            let evidence = grant.as_ref().map(|g| delegated::evidence(&g.credential));
            let issued = tokio::task::spawn_blocking(move || consent::issue(&templates, &form, format, &original, &key, &producer, evidence))
                .await?
                .map_err(|e| ApiError::bad_request(format!("consent: {e:#}")))?;
            if let Some(grant) = &grant {
                delegated::check_consent(&issued.credential, grant).map_err(refused)?;
            }
            Some(issued)
        }
    };
    if let Some(s) = state.sessions.lock().unwrap().get_mut(&id) {
        s.consent = issued.as_ref().map(consent::ConsentView::new);
        s.delegation = None;
    }
    let view = new_invitation(&state, id)?;
    signoff::spawn(state.clone(), id, view.our_did.clone(), options, issued);
    Ok(Json(view))
}

fn new_invitation(state: &AppState, id: Uuid) -> anyhow::Result<InvitationView> {
    invitation_for(state, &id.to_string(), didcomm_agent::agent::GOAL_SIGNOFF, "Sign off on an image with did-com-o-tron")
}

/// An invitation (and QR code) for an agent session key.
fn invitation_for(state: &AppState, session: &str, goal_code: &str, goal: &str) -> anyhow::Result<InvitationView> {
    let session = session.to_string();
    let (invitation, url) = state.agent.create_invitation_for(&session, goal_code, goal);
    let qr = qrcode::QrCode::with_error_correction_level(url.as_bytes(), qrcode::EcLevel::L)
        .map_err(|e| anyhow::anyhow!("QR code: {e}"))?
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(280, 280)
        .quiet_zone(true)
        .build();
    Ok(InvitationView {
        invitation_id: invitation.id,
        invitation_url: url,
        our_did: invitation.from,
        qr_svg: qr,
        connection: state.agent.connection(&session),
    })
}

/// `GET /api/sessions/{id}/events` — Server-Sent Events: `connection`
/// events with the current connection state, sent at once and on every
/// DIDComm event for this session.
async fn events(State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    if !state.sessions.lock().unwrap().contains_key(&id) {
        return Err(ApiError::not_found());
    }
    let session = id.to_string();
    let updates = BroadcastStream::new(state.agent.subscribe());
    let agent = state.agent.clone();
    let sessions = state.sessions.clone();
    let signoff_of = move |id: &Uuid| sessions.lock().unwrap().get(id).and_then(|s| s.signoff.clone());
    let initial = json!({ "event": null, "connection": agent.connection(&session), "signoff": signoff_of(&id) });
    let first = futures_util::stream::once(async move { Ok(Event::default().event("connection").data(initial.to_string())) });
    let rest = updates.filter_map(move |event| {
        let (agent, session, signoff_of) = (agent.clone(), session.clone(), signoff_of.clone());
        async move {
            let event = event.ok().filter(|e| e.session == session)?;
            let data = json!({ "event": event, "connection": agent.connection(&session), "signoff": signoff_of(&id) });
            Some(Ok(Event::default().event("connection").data(data.to_string())))
        }
    });
    Ok(Sse::new(first.chain(rest)).keep_alive(KeepAlive::default()))
}

/// `POST /api/grants` — start flow 2a: an invitation, and once the
/// person's wallet connects, a `delegate` request for this scope.
async fn create_grant(State(state): State<AppState>, Json(form): Json<grants::GrantForm>) -> Result<Json<serde_json::Value>, ApiError> {
    let delegation = grants::plan(&state.grants, &form).map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
    let request = Uuid::new_v4();
    let view = invitation_for(&state, &grants::session_key(request), didcomm_agent::agent::GOAL_DELEGATE, "Let did-com-o-tron sign images for you")?;
    grants::spawn_exchange(state.clone(), request, view.our_did.clone(), delegation.clone());
    Ok(Json(json!({ "request_id": request, "invitation": view, "delegation": delegation })))
}

/// `GET /api/grant-requests/{id}/events` — SSE for a grant request:
/// `grant` events with the connection and the request's status.
async fn grant_request_events(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    if !state.grant_requests.lock().unwrap().contains_key(&id) {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "grant request not found or expired"));
    }
    let session = grants::session_key(id);
    let updates = BroadcastStream::new(state.agent.subscribe());
    let (agent, requests) = (state.agent.clone(), state.grant_requests.clone());
    let status_of = move |id: &Uuid| requests.lock().unwrap().get(id).map(|(_, s)| s.clone());
    let initial = json!({ "event": null, "connection": agent.connection(&session), "request": status_of(&id) });
    let first = futures_util::stream::once(async move { Ok(Event::default().event("grant").data(initial.to_string())) });
    let rest = updates.filter_map(move |event| {
        let (agent, session, status_of) = (agent.clone(), session.clone(), status_of.clone());
        async move {
            let event = event.ok().filter(|e| e.session == session)?;
            let data = json!({ "event": event, "connection": agent.connection(&session), "request": status_of(&id) });
            Some(Ok(Event::default().event("grant").data(data.to_string())))
        }
    });
    Ok(Sse::new(first.chain(rest)).keep_alive(KeepAlive::default()))
}

/// `GET /api/grants` — delegations held, newest first, with how many
/// assets each has signed.
async fn list_grants(State(state): State<AppState>) -> Json<serde_json::Value> {
    let data = state.grants.snapshot();
    let mut out: Vec<serde_json::Value> = data
        .grants
        .iter()
        .map(|g| {
            let signed = data.log.iter().filter(|l| l.grant_id == g.id).count();
            json!({ "grant": g, "signed": signed, "agent": g.agent(), "remote": !state.grants.is_ours(g) })
        })
        .collect();
    out.reverse();
    Json(json!({ "grants": out, "agent": state.grants.agent.as_ref().map(|a| a.did_key.clone()), "status_list": state.grants.list_url() }))
}

/// `GET /api/grants/{id}` — a grant and the assets signed under it.
async fn grant_detail(State(state): State<AppState>, Path(id): Path<String>) -> Result<Json<serde_json::Value>, ApiError> {
    let data = state.grants.snapshot();
    let grant = data.grants.iter().find(|g| g.id == id).ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "no such grant"))?;
    let log: Vec<_> = data.log.iter().filter(|l| l.grant_id == id).collect();
    Ok(Json(json!({ "grant": grant, "log": log })))
}

#[derive(Deserialize, Default)]
struct RevokeForm {
    reason: Option<String>,
}

/// `POST /api/grants/{id}/revoke` — revoke a grant (sets its status bit)
/// and tell the person's wallet if it is connected.
async fn revoke_grant(State(state): State<AppState>, Path(id): Path<String>, form: Option<Json<RevokeForm>>) -> Result<Json<serde_json::Value>, ApiError> {
    let reason = form.and_then(|Json(f)| f.reason).filter(|r| !r.trim().is_empty());
    if state.grants.get(&id).is_none() {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "no such grant"));
    }
    if state.grants.revoke(&id, "did-com-o-tron", reason.clone())? {
        if let Some(grant) = state.grants.get(&id) {
            grants::notify_revoked(&state.agent, &grant, reason).await;
        }
    }
    Ok(Json(json!({ "grant": state.grants.get(&id) })))
}

/// `POST /api/sessions/{id}/sign-under-grant` — flow 2b: sign with
/// did-com-o-tron's agent certificate under a grant, after checking the
/// grant's window, status and scope. With `consent`, did-com-o-tron issues
/// the consent credential (delegation as evidence) and the agent adds the
/// participant proof (milestone 7). The result is verified on the way out:
/// c2pa, consent-a-tron's `verify_asset` and the human → agent → consent
/// chain.
async fn sign_under_grant(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(req): Json<grants::SignUnderGrant>,
) -> Result<Json<SessionView>, ApiError> {
    let (filename, format, original) = {
        let sessions = state.sessions.lock().unwrap();
        let s = sessions.get(&id).ok_or_else(ApiError::not_found)?;
        (s.filename.clone(), s.format, s.original.clone())
    };
    let agent_keys = state.grants.agent.as_ref().ok_or_else(|| ApiError::bad_request("flow 2 is off: no agent certificate"))?;
    let refused = |(code, e): grants::Refused| ApiError::new(StatusCode::FORBIDDEN, format!("{code}: {e}"));
    let (grant, status_check) = grants::authorize(&state.grants, &req, &state.agent.web_did().did).map_err(refused)?;
    if !state.grants.is_ours(&grant) {
        return Err(refused((
            didcomm_agent::signoff::problem::DELEGATION_INVALID,
            format!("this grant is for a remote agent ({}); ask it to sign (flow 3)", grant.agent()),
        )));
    }
    if req.roles.len() > 5 || req.roles.iter().any(|r| r.is_empty() || r.len() > 64) {
        return Err(ApiError::bad_request("up to 5 roles of 1–64 characters"));
    }

    // Consent on the principal's behalf: issued by did-com-o-tron with the
    // delegation as evidence, checked against the grant, then the agent's
    // participant proof.
    let issued = match req.consent.clone() {
        None => None,
        Some(form) => {
            let templates = state.templates.clone();
            let key = state.agent.web_did().keys.ed25519.clone();
            let producer = format!("did-com-o-tron ({})", state.agent.web_did().did);
            let evidence = delegated::evidence(&grant.credential);
            let asset = original.clone();
            let mut issued = tokio::task::spawn_blocking(move || consent::issue(&templates, &form, format, &asset, &key, &producer, Some(evidence)))
                .await?
                .map_err(|e| ApiError::bad_request(format!("consent: {e:#}")))?;
            delegated::check_consent(&issued.credential, &grant).map_err(refused)?;
            cawg_consent_test::add_proof(&mut issued.credential, &agent_keys.key, &cawg_consent_test::now())?;
            Some(issued)
        }
    };

    let mut referenced = vec!["c2pa.actions.v2".to_string(), grants::DELEGATION_LABEL.to_string()];
    let mut assertions = vec![(grants::DELEGATION_LABEL.to_string(), grants::delegation_assertion(&grant, status_check, &req))];
    if let Some(issued) = &issued {
        referenced.push(consent::CONSENT_LABEL.to_string());
        assertions.push((consent::CONSENT_LABEL.to_string(), json!({ "credentials": [issued.credential] })));
    }
    let wallet = StubWallet::new(&agent_keys.key_pem, agent_keys.chain.clone(), referenced.clone())?;
    let identity = IdentityRequest { wallet: Arc::new(wallet), referenced, roles: req.roles.clone() };
    let engine = state.engine.clone();
    let title = filename.clone();
    let consent_root = state.consent_root.clone();
    let with_consent = issued.is_some();
    let (signed, inspection, report) = tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
        let signed = engine.sign_edit_with_assertions(format, &original, Some(&title), Some(identity), &assertions)?;
        let inspection = engine.inspect(format, &signed)?;
        let report = if with_consent { Some(cawg_consent_test::verify::verify_asset(&consent_root, format, &signed, &Default::default())?) } else { None };
        Ok((signed, inspection, report))
    })
    .await?
    .map_err(|e| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, format!("signing failed: {e:#}")))?;

    // Verify on the way out.
    let identity_ok = !inspection.identities.is_empty() && inspection.identities.iter().all(|i| i.chain_ok && i.status != "invalid");
    if inspection.validation_state.as_deref() == Some("Invalid") || !identity_ok {
        return Err(ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "the signed asset did not validate"));
    }
    let grants = state.grants.clone();
    let list_url = grants.list_url().to_string();
    let lookup = move |url: &str, index: usize| (url == list_url).then(|| grants.is_revoked(index));
    let chain = delegated::verify(&inspection, state.engine.cawg_root(), Some(&lookup))
        .ok_or_else(|| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "the signed asset has no cawg.delegation"))?;
    if !chain.valid {
        let failed: Vec<String> = chain.verification.iter().filter(|o| !o.pass).map(|o| format!("{}: {}", o.code, o.explanation)).collect();
        return Err(ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, format!("the delegation chain did not verify: {}", failed.join("; "))));
    }
    let consent_view = match (&issued, &report) {
        (Some(issued), Some(report)) => {
            let mut view = consent::ConsentView::new(issued);
            view.verification = delegated::merge_consent_outcomes(consent::ConsentView::verified(report), &chain);
            let valid = view.verification.iter().all(|o| o.pass);
            view.valid = Some(valid);
            if !valid {
                return Err(ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "the consent credential did not verify in the signed asset"));
            }
            Some(view)
        }
        _ => None,
    };

    let label = inspection.active_manifest.clone().unwrap_or_default();
    grants::record(&state, &grant, &filename, &signed, &label, &req.uses).await;
    let size = signed.len();
    let signoff = {
        let mut sessions = state.sessions.lock().unwrap();
        let s = sessions.get_mut(&id).ok_or_else(ApiError::not_found)?;
        s.signed = Some(Arc::new(signed));
        s.delegation = Some(chain.clone());
        s.consent = consent_view.clone();
        s.signoff.clone()
    };
    let connection = state.agent.connection(&id.to_string());
    Ok(Json(SessionView {
        session_id: id,
        filename,
        format,
        size,
        inspection,
        connection,
        signoff,
        consent: consent_view,
        delegation: Some(chain),
        signed: true,
    }))
}

/// `POST /api/verify` — multipart `file` (the asset) and optional
/// `agreement` (a revealed private agreement, JSON). Verifies C2PA, CAWG
/// identity, consent and delegation; a delegation's status is looked up
/// live when it's on did-com-o-tron's own list, otherwise reported
/// unchecked (the server doesn't fetch other status lists).
async fn verify_upload(State(state): State<AppState>, mut multipart: Multipart) -> Result<Json<verify::Report>, ApiError> {
    let (mut file, mut agreement) = (None, None);
    while let Some(field) = multipart.next_field().await.map_err(|e| ApiError::bad_request(e.to_string()))? {
        match field.name() {
            Some("file") => {
                let filename = field.file_name().unwrap_or("upload").to_string();
                let content_type = field.content_type().map(str::to_string);
                let bytes = field.bytes().await.map_err(|e| ApiError::bad_request(e.to_string()))?;
                file = Some((filename, content_type, bytes));
            }
            Some("agreement") => {
                let text = field.text().await.map_err(|e| ApiError::bad_request(e.to_string()))?;
                if !text.trim().is_empty() {
                    agreement = Some(serde_json::from_str::<serde_json::Value>(&text).map_err(|e| ApiError::bad_request(format!("agreement: {e}")))?);
                }
            }
            _ => {}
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
    let report = tokio::task::spawn_blocking(move || {
        let grants = state.grants.clone();
        let lookup = move |url: &str, index: usize| (url == grants.list_url()).then(|| grants.is_revoked(index));
        verify::verify(&state.engine, &state.consent_root, format, &bytes, verify::Status::Live(&lookup), agreement)
    })
    .await??;
    Ok(Json(report))
}

/// `GET /status/{list}` — the delegation status list (Bitstring Status
/// List credential, signed by did-com-o-tron's did:key).
async fn status_list(State(state): State<AppState>, Path(list): Path<String>) -> Result<Response, ApiError> {
    if list != grants::STATUS_LIST_ID {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "no such status list"));
    }
    let credential = state.grants.status_list()?;
    Ok(([(header::CONTENT_TYPE, "application/vc+json"), (header::CACHE_CONTROL, "no-store")], credential.to_string()).into_response())
}

/// `GET /.well-known/did.json` — did-com-o-tron's did:web document.
async fn did_json(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(state.agent.web_did().did_json())
}

/// `POST /didcomm` — inbound DIDComm v2 (authcrypt). A reply comes back in
/// the response body when the message asks for `return_route: all`.
async fn didcomm_http(State(state): State<AppState>, body: String) -> Response {
    match state.agent.receive(&body, Transport::Http).await {
        Ok(Some(reply)) => ([(header::CONTENT_TYPE, MEDIA_TYPE_ENCRYPTED)], reply).into_response(),
        Ok(None) => StatusCode::ACCEPTED.into_response(),
        Err(e) => {
            tracing::warn!("DIDComm message refused: {e:#}");
            ApiError::bad_request(format!("DIDComm message refused: {e:#}")).into_response()
        }
    }
}

/// `GET /didcomm/ws` — DIDComm v2 over a WebSocket. Replies, and messages
/// did-com-o-tron sends on its own, go back on the socket.
async fn didcomm_ws(State(state): State<AppState>, ws: WebSocketUpgrade) -> Response {
    let agent = state.agent.clone();
    ws.max_message_size(1 << 20).on_upgrade(move |socket| ws_session(agent, socket))
}

async fn ws_session(agent: Arc<Agent>, socket: WebSocket) {
    use futures_util::SinkExt;
    let (mut sink, mut stream) = socket.split();
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    let writer = tokio::spawn(async move {
        while let Some(packed) = rx.recv().await {
            if sink.send(WsMessage::Text(packed.into())).await.is_err() {
                break;
            }
        }
    });
    while let Some(Ok(frame)) = stream.next().await {
        let text = match frame {
            WsMessage::Text(t) => t.to_string(),
            WsMessage::Binary(b) => String::from_utf8_lossy(&b).into_owned(),
            WsMessage::Close(_) => break,
            _ => continue,
        };
        if let Err(e) = agent.receive(&text, Transport::WebSocket(tx.clone())).await {
            tracing::warn!("DIDComm message refused on WebSocket: {e:#}");
        }
    }
    writer.abort();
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
