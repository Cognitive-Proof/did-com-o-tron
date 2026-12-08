import { useEffect, useState } from "react";
import { ConsentSummary } from "./Consent";
import { DelegationSummary, Delegations, SignUnderGrant } from "./Delegations";
import { Credentials, DropZone, formatBytes } from "./Credentials";
import { Signoff } from "./Signoff";
import { Verify } from "./Verify";
import {
  assetUrl,
  Config,
  getConfig,
  GrantList,
  listGrants,
  originalUrl,
  SessionView,
  sign,
  upload,
} from "./api";

export default function App() {
  const [page, setPage] = useState<"sign" | "verify">(() =>
    location.hash === "#verify" ? "verify" : "sign",
  );
  const go = (p: "sign" | "verify") => {
    setPage(p);
    history.replaceState(
      null,
      "",
      p === "verify" ? "#verify" : location.pathname,
    );
  };
  const [session, setSession] = useState<SessionView | null>(null);
  const [signed, setSigned] = useState<SessionView | null>(null);
  const [busy, setBusy] = useState<"upload" | "sign" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [config, setConfig] = useState<Config>({ stub_wallet: false });
  const [withIdentity, setWithIdentity] = useState(true);

  const [grants, setGrants] = useState<GrantList | null>(null);
  const refreshGrants = () => {
    listGrants()
      .then(setGrants)
      .catch(() => {});
  };

  useEffect(() => {
    getConfig()
      .then(setConfig)
      .catch(() => {});
    refreshGrants();
  }, []);

  function onSigned(s: SessionView) {
    setSigned(s);
    if (s.delegation) refreshGrants();
  }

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
      setSigned(
        await sign(
          session.session_id,
          config.stub_wallet && withIdentity ? { identity: "stub" } : {},
        ),
      );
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
        <nav className="tabs" aria-label="Pages">
          <button
            className={page === "sign" ? "active" : ""}
            aria-current={page === "sign"}
            onClick={() => go("sign")}
          >
            Sign
          </button>
          <button
            className={page === "verify" ? "active" : ""}
            aria-current={page === "verify"}
            onClick={() => go("verify")}
          >
            Verify
          </button>
        </nav>
        <p className="muted">
          {page === "sign"
            ? "Drop an image, check its Content Credentials, and sign it."
            : "Drop a signed image to check its Content Credentials, CAWG identity, consent and delegation."}
        </p>
      </header>

      {page === "verify" ? (
        <Verify />
      ) : (
        <>
          <DropZone onFile={onFile} busy={busy === "upload"} />

          {error && (
            <p className="error" role="alert">
              {error}
            </p>
          )}

          {session && (
            <section className="card">
              <div className="asset">
                <img
                  src={originalUrl(session.session_id)}
                  alt={session.filename}
                />
                <div>
                  <h2>{session.filename}</h2>
                  <p className="muted">
                    {session.format} · {formatBytes(session.size)}
                  </p>
                  <Credentials
                    inspection={session.inspection}
                    heading="Uploaded"
                  />
                </div>
              </div>
              {config.stub_wallet && (
                <label className="option">
                  <input
                    type="checkbox"
                    checked={withIdentity}
                    onChange={(e) => setWithIdentity(e.target.checked)}
                  />
                  Add a CAWG identity assertion signed by the test wallet (Pat
                  Participant)
                </label>
              )}
              <div className="actions">
                <button onClick={onSign} disabled={busy !== null}>
                  {busy === "sign"
                    ? "Signing…"
                    : signed
                      ? "Sign again"
                      : "Sign as did-com-o-tron"}
                </button>
              </div>
            </section>
          )}

          {session && (
            <Signoff session={session} grants={grants} onSigned={onSigned} />
          )}

          {session && (
            <SignUnderGrant
              session={session}
              grants={grants}
              onSigned={onSigned}
            />
          )}

          {signed && (
            <section className="card">
              <Credentials inspection={signed.inspection} heading="Signed" />
              {signed.consent && <ConsentSummary consent={signed.consent} />}
              {signed.delegation && (
                <DelegationSummary delegation={signed.delegation} />
              )}
              <div className="actions">
                <a
                  className="button"
                  href={assetUrl(signed.session_id)}
                  download
                >
                  Download signed image ({formatBytes(signed.size)})
                </a>
              </div>
              {signed.inspection.manifest_store && (
                <details>
                  <summary>Manifest store JSON</summary>
                  <pre>
                    {JSON.stringify(signed.inspection.manifest_store, null, 2)}
                  </pre>
                </details>
              )}
            </section>
          )}

          <Delegations grants={grants} refresh={refreshGrants} />
        </>
      )}
    </main>
  );
}
