// Client for the did-com-o-tron API (server/crates/api).

export type ValidationState = "Invalid" | "Valid" | "Trusted";

export interface Inspection {
  has_manifest: boolean;
  active_manifest: string | null;
  validation_state: ValidationState | null;
  manifest_store: ManifestStore | null;
  error: string | null;
  identities: IdentitySummary[];
}

export interface IdentitySummary {
  label: string;
  sig_type: string;
  signer: string | null;
  /** A professional name, not a legal one. */
  pseudonym: string | null;
  issuer: string | null;
  emails: string[];
  /** DIDs that the certificate names. */
  dids: string[];
  roles: string[];
  referenced: string[];
  status: "trusted" | "valid" | "invalid";
  codes: string[];
  chain_ok: boolean;
  chain_error: string | null;
}

export interface Config {
  stub_wallet: boolean;
  service_did?: string;
}

export function getConfig(): Promise<Config> {
  return call("/api/config");
}

export interface SessionView {
  session_id: string;
  filename: string;
  format: string;
  size: number;
  inspection: Inspection;
  connection: ConnectionInfo | null;
  signoff: SignoffStatus | null;
  consent: ConsentView | null;
  /** The delegation the asset was signed under (flow 2), as verified in it. */
  delegation: DelegationView | null;
  /** Whether `inspection` is of the signed asset. */
  signed: boolean;
}

export interface ConsentView {
  template: string;
  subject: string;
  credential_id: string;
  public_terms: Record<string, string | string[]> | null;
  valid_from: string;
  valid_until: string | null;
  agreement_text: string;
  verification: { code: string; pass: boolean; explanation: string }[];
  valid: boolean | null;
}

export interface TemplateField {
  name: string;
  label: string;
  type: "text" | "select" | "multiselect" | string;
  options: string[];
  default: string | string[] | null;
}

export interface ConsentTemplate {
  id: string;
  title: string;
  description: string;
  category: string;
  public: TemplateField[];
  private: TemplateField[];
  expiry: boolean;
  credentialType?: string;
}

export interface ConsentForm {
  template: string;
  /** An email or a DID, as in their certificate. */
  subject: string;
  public: Record<string, string | string[]>;
  private: Record<string, string | string[]>;
  valid_until?: string;
}

export async function getTemplates(): Promise<ConsentTemplate[]> {
  return (await call<{ templates: ConsentTemplate[] }>("/api/consent/templates")).templates;
}

export type SignoffState = "waiting" | "requested" | "consented" | "signing" | "signed" | "declined" | "failed";

export interface SignoffStatus {
  status: SignoffState;
  detail: string | null;
  signer: { common_name: string | null; pseudonym: string | null; emails: string[]; dids: string[]; did_key: string } | null;
}

export interface ConnectionInfo {
  session: string;
  invitation_id: string;
  our_did: string;
  their_did: string | null;
  state: "invited" | "connected";
  websocket: boolean;
}

export interface InvitationView {
  invitation_id: string;
  invitation_url: string;
  our_did: string;
  qr_svg: string;
  connection: ConnectionInfo | null;
}

export interface AgentEventView {
  event: string;
  their_did?: string;
  message_type?: string;
  status?: string;
  detail?: string | null;
}

export interface ConnectionUpdate {
  event: AgentEventView | null;
  connection: ConnectionInfo | null;
  signoff: SignoffStatus | null;
}

/** Flow 1 over DIDComm: an invitation, then a CAWG Sign-off request once the wallet connects. */
export function requestSignoff(
  sessionId: string,
  options: {
    purpose?: string;
    roles?: string[];
    consent?: ConsentForm;
    /** Flow 3: a remote agent signs under this grant. */
    delegated?: { grant_id: string; production: string; uses: string[] };
  } = {},
): Promise<InvitationView> {
  return call(`/api/sessions/${sessionId}/signoff`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(options),
  });
}

export function getSession(sessionId: string): Promise<SessionView> {
  return call(`/api/sessions/${sessionId}`);
}

export function createInvitation(sessionId: string): Promise<InvitationView> {
  return call(`/api/sessions/${sessionId}/invitation`, { method: "POST" });
}

/** Subscribes to a session's connection updates (SSE). Returns an unsubscribe function. */
export function watchConnection(sessionId: string, onUpdate: (u: ConnectionUpdate) => void): () => void {
  const source = new EventSource(`/api/sessions/${sessionId}/events`);
  source.addEventListener("connection", (e) => onUpdate(JSON.parse((e as MessageEvent).data)));
  return () => source.close();
}

export interface ManifestStore {
  active_manifest?: string;
  manifests: Record<string, Manifest>;
}

export interface Manifest {
  title?: string;
  claim_generator_info?: { name: string; version?: string }[];
  signature_info?: { issuer?: string; common_name?: string; time?: string; alg?: string };
  ingredients?: { title?: string; relationship?: string; active_manifest?: string }[];
  assertions?: { label: string; data?: unknown }[];
}

async function call<T>(input: string, init?: RequestInit): Promise<T> {
  const res = await fetch(input, init);
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.error ?? `${res.status} ${res.statusText}`);
  return body as T;
}

export function upload(file: File): Promise<SessionView> {
  const form = new FormData();
  form.append("file", file, file.name);
  return call("/api/sessions", { method: "POST", body: form });
}

export function sign(sessionId: string, options: { identity?: "stub" } = {}): Promise<SessionView> {
  return call(`/api/sessions/${sessionId}/sign`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(options),
  });
}

export const originalUrl = (id: string) => `/api/sessions/${id}/original`;
export const assetUrl = (id: string) => `/api/sessions/${id}/asset`;

// ---- Flow 2: delegation to did-com-o-tron ----

/** The human → agent → consent chain in an asset signed under a delegation. */
export interface DelegationView {
  grant_id: string;
  principal: string;
  principal_key: string;
  agent: string;
  verification: { code: string; pass: boolean; explanation: string }[];
  valid: boolean;
}

export interface Scope {
  domain: string;
  production: string;
  uses: string[];
}

export interface Grant {
  id: string;
  /** `pending`: a remote agent has not accepted it yet. `failed`: it never became active. */
  status: "pending" | "active" | "revoked" | "failed";
  credential: Record<string, unknown>;
  principal: string;
  principal_name: string | null;
  /** Set when that is a professional name, not a legal one. */
  principal_pseudonym: string | null;
  principal_key: string;
  scope: Scope;
  valid_from: string;
  valid_until: string;
  status_index: number;
  created: string;
  revoked_at: string | null;
  revoked_by: string | null;
  revoke_reason: string | null;
  pending_notices: unknown[];
}

export interface GrantList {
  /** `remote`: the grant is to a remote agent (flow 3), not did-com-o-tron's own (flow 2). */
  grants: { grant: Grant; signed: number; agent: string; remote: boolean }[];
  /** The agent certificate's did:key, or null when flow 2 is off. */
  agent: string | null;
  status_list: string;
}

export interface LogEntry {
  grant_id: string;
  filename: string;
  asset_sha256: string;
  manifest_label: string;
  signed_at: string;
  uses: string[];
  notice_delivered: boolean;
}

export type GrantRequestState = "waiting" | "requested" | "accepting" | "granted" | "declined" | "failed";

export interface GrantRequestStatus {
  status: GrantRequestState;
  detail: string | null;
  grant_id: string | null;
  scope: Scope;
  valid_until: string;
  /** While `accepting`: the invitation for the remote agent's wallet. */
  agent_invitation: InvitationView | null;
}

export interface GrantRequestUpdate {
  event: AgentEventView | null;
  connection: ConnectionInfo | null;
  request: GrantRequestStatus | null;
}

export interface GrantRequestView {
  request_id: string;
  invitation: InvitationView;
}

/** Flow 2a: an invitation, then a `delegate` request once the wallet connects. */
export function createGrant(form: { production: string; uses: string[]; days: number; agent?: string }): Promise<GrantRequestView> {
  return call("/api/grants", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(form) });
}

export function listGrants(): Promise<GrantList> {
  return call("/api/grants");
}

export function getGrant(id: string): Promise<{ grant: Grant; log: LogEntry[] }> {
  return call(`/api/grants/${encodeURIComponent(id)}`);
}

export function revokeGrant(id: string, reason?: string): Promise<{ grant: Grant }> {
  return call(`/api/grants/${encodeURIComponent(id)}/revoke`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ reason }),
  });
}

export function watchGrantRequest(requestId: string, onUpdate: (u: GrantRequestUpdate) => void): () => void {
  const source = new EventSource(`/api/grant-requests/${requestId}/events`);
  source.addEventListener("grant", (e) => onUpdate(JSON.parse((e as MessageEvent).data)));
  return () => source.close();
}

/** Flow 2b: sign with did-com-o-tron's agent certificate under a grant. */
export function signUnderGrant(
  sessionId: string,
  body: { grant_id: string; production: string; uses: string[]; roles?: string[]; consent?: ConsentForm },
): Promise<SessionView> {
  return call(`/api/sessions/${sessionId}/sign-under-grant`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
}

// ---- Verify ----

export interface Outcome {
  code: string;
  pass: boolean;
  explanation: string;
}

export interface ConsentReport {
  id: string;
  issuer: string;
  subject: string;
  public_terms: Record<string, string | string[]> | null;
  outcomes: Outcome[];
  valid: boolean;
}

export interface VerifyReport {
  has_manifest: boolean;
  active_manifest: string | null;
  c2pa_state: ValidationState | null;
  error: string | null;
  identities: IdentitySummary[];
  consent: ConsentReport[];
  delegation: DelegationView | null;
  /** Delegation status: `live` (did-com-o-tron's own list), `file`, `unchecked` or `none`. */
  status_source: string;
  valid: boolean;
  manifest_store: ManifestStore | null;
}

/** Verifies an asset; `agreement` is a revealed private agreement (JSON). */
export function verifyAsset(file: File, agreement?: string): Promise<VerifyReport> {
  const form = new FormData();
  form.append("file", file, file.name);
  if (agreement?.trim()) form.append("agreement", agreement);
  return call("/api/verify", { method: "POST", body: form });
}
