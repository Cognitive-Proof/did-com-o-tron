// Client for the did-com-o-tron API (server/crates/api).

export type ValidationState = "Invalid" | "Valid" | "Trusted";

export interface Inspection {
  has_manifest: boolean;
  active_manifest: string | null;
  validation_state: ValidationState | null;
  manifest_store: ManifestStore | null;
  error: string | null;
}

export interface SessionView {
  session_id: string;
  filename: string;
  format: string;
  size: number;
  inspection: Inspection;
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

export function sign(sessionId: string): Promise<SessionView> {
  return call(`/api/sessions/${sessionId}/sign`, { method: "POST" });
}

export const originalUrl = (id: string) => `/api/sessions/${id}/original`;
export const assetUrl = (id: string) => `/api/sessions/${id}/asset`;
