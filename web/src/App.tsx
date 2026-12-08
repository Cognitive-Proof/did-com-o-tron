import { useRef, useState } from "react";
import { assetUrl, Inspection, Manifest, originalUrl, SessionView, sign, upload } from "./api";

export default function App() {
  const [session, setSession] = useState<SessionView | null>(null);
  const [signed, setSigned] = useState<SessionView | null>(null);
  const [busy, setBusy] = useState<"upload" | "sign" | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function onFile(file: File) {
    setError(null);
    setSigned(null);
    setBusy("upload");
    try {
      setSession(await upload(file));
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(null);
    }
  }

  async function onSign() {
    if (!session) return;
    setError(null);
    setBusy("sign");
    try {
      setSigned(await sign(session.session_id));
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(null);
    }
  }

  return (
    <main>
      <header>
        <h1>did-com-o-tron</h1>
        <p className="muted">Drop an image, check its Content Credentials, and sign it.</p>
      </header>

      <DropZone onFile={onFile} busy={busy === "upload"} />

      {error && <p className="error" role="alert">{error}</p>}

      {session && (
        <section className="card">
          <div className="asset">
            <img src={originalUrl(session.session_id)} alt={session.filename} />
            <div>
              <h2>{session.filename}</h2>
              <p className="muted">
                {session.format} · {formatBytes(session.size)}
              </p>
              <Credentials inspection={session.inspection} heading="Uploaded" />
            </div>
          </div>
          <div className="actions">
            <button onClick={onSign} disabled={busy !== null}>
              {busy === "sign" ? "Signing…" : signed ? "Sign again" : "Sign as did-com-o-tron"}
            </button>
          </div>
        </section>
      )}

      {signed && (
        <section className="card">
          <Credentials inspection={signed.inspection} heading="Signed" />
          <div className="actions">
            <a className="button" href={assetUrl(signed.session_id)} download>
              Download signed image ({formatBytes(signed.size)})
            </a>
          </div>
          {signed.inspection.manifest_store && (
            <details>
              <summary>Manifest store JSON</summary>
              <pre>{JSON.stringify(signed.inspection.manifest_store, null, 2)}</pre>
            </details>
          )}
        </section>
      )}
    </main>
  );
}

function DropZone({ onFile, busy }: { onFile: (f: File) => void; busy: boolean }) {
  const input = useRef<HTMLInputElement>(null);
  const [over, setOver] = useState(false);
  return (
    <div
      className={`drop ${over ? "over" : ""}`}
      onClick={() => input.current?.click()}
      onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && input.current?.click()}
      onDragOver={(e) => {
        e.preventDefault();
        setOver(true);
      }}
      onDragLeave={() => setOver(false)}
      onDrop={(e) => {
        e.preventDefault();
        setOver(false);
        const f = e.dataTransfer.files[0];
        if (f) onFile(f);
      }}
      role="button"
      tabIndex={0}
    >
      <input
        ref={input}
        type="file"
        accept="image/jpeg,image/png,image/webp"
        hidden
        onChange={(e) => {
          const f = e.target.files?.[0];
          if (f) onFile(f);
          e.target.value = "";
        }}
      />
      {busy ? "Reading Content Credentials…" : "Drop a JPEG, PNG or WebP here, or click to choose"}
    </div>
  );
}

function Credentials({ inspection, heading }: { inspection: Inspection; heading: string }) {
  if (!inspection.has_manifest) {
    return (
      <div className="creds">
        <h3>
          {heading}: <span className="badge none">No Content Credentials</span>
        </h3>
      </div>
    );
  }
  const store = inspection.manifest_store;
  const active: Manifest | undefined = store && inspection.active_manifest ? store.manifests[inspection.active_manifest] : undefined;
  const state = inspection.validation_state ?? "Invalid";
  return (
    <div className="creds">
      <h3>
        {heading}: <span className={`badge ${state.toLowerCase()}`}>{state}</span>
      </h3>
      {inspection.error && <p className="error">{inspection.error}</p>}
      {active && (
        <dl>
          <dt>Claim generator</dt>
          <dd>{active.claim_generator_info?.map((g) => `${g.name} ${g.version ?? ""}`).join(", ") || "—"}</dd>
          <dt>Signed by</dt>
          <dd>{active.signature_info?.common_name ?? active.signature_info?.issuer ?? "—"}</dd>
          {active.signature_info?.time && (
            <>
              <dt>Time-stamp</dt>
              <dd>{active.signature_info.time}</dd>
            </>
          )}
          <dt>Ingredients</dt>
          <dd>
            {active.ingredients?.length
              ? active.ingredients.map((i, n) => (
                  <div key={n}>
                    {i.title ?? "untitled"} <span className="muted">({i.relationship}{i.active_manifest ? ", has Content Credentials" : ""})</span>
                  </div>
                ))
              : "none"}
          </dd>
          <dt>Manifests in store</dt>
          <dd>{store ? Object.keys(store.manifests).length : 0}</dd>
        </dl>
      )}
    </div>
  );
}

function formatBytes(n: number) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}
