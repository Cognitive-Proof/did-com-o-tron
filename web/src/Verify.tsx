import { useEffect, useState } from "react";
import { Credentials, DropZone, formatBytes } from "./Credentials";
import { DelegationSummary } from "./Delegations";
import { ConsentReport, Outcome, verifyAsset, VerifyReport } from "./api";

/** The Verify page: any asset, checked for C2PA, CAWG identity, consent and delegation. */
export function Verify() {
  const [file, setFile] = useState<File | null>(null);
  const [preview, setPreview] = useState<string | null>(null);
  const [agreement, setAgreement] = useState("");
  const [report, setReport] = useState<VerifyReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(
    () => () => void (preview && URL.revokeObjectURL(preview)),
    [preview],
  );

  async function run(f: File, agreementText = agreement) {
    setError(null);
    setReport(null);
    setBusy(true);
    try {
      setReport(await verifyAsset(f, agreementText));
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  function onFile(f: File) {
    setFile(f);
    setPreview(URL.createObjectURL(f));
    run(f);
  }

  return (
    <>
      <DropZone
        onFile={onFile}
        busy={busy}
        label="Drop a signed JPEG, PNG or WebP here to verify it"
      />
      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
      {file && report && (
        <section className="card">
          <div className="asset">
            {preview && <img src={preview} alt={file.name} />}
            <div>
              <h2>
                {file.name}{" "}
                <span
                  className={`badge ${report.valid ? "trusted" : report.has_manifest ? "invalid" : "none"}`}
                >
                  {report.valid
                    ? "verified"
                    : report.has_manifest
                      ? "failed"
                      : "no Content Credentials"}
                </span>
              </h2>
              <p className="muted">
                {formatBytes(file.size)}
                {report.delegation &&
                  ` · delegation status ${statusText(report.status_source)}`}
              </p>
              <Credentials
                heading="C2PA"
                inspection={{
                  has_manifest: report.has_manifest,
                  active_manifest: report.active_manifest,
                  validation_state: report.c2pa_state,
                  manifest_store: report.manifest_store,
                  error: report.error,
                  identities: report.identities,
                }}
              />
            </div>
          </div>
          {report.delegation && (
            <DelegationSummary delegation={report.delegation} />
          )}
          {report.consent.map((c) => (
            <ConsentChecks key={c.id} consent={c} />
          ))}
          {report.consent.length > 0 && (
            <details>
              <summary>Check a private agreement</summary>
              <p className="muted">
                Paste the revealed agreement (
                <code>{"{ salt, agreement }"}</code>) to check it against the
                credential's commitment.
              </p>
              <textarea
                rows={6}
                value={agreement}
                onChange={(e) => setAgreement(e.target.value)}
                placeholder='{"salt": "…", "agreement": "…"}'
              />
              <div className="actions">
                <button
                  onClick={() => run(file)}
                  disabled={busy || !agreement.trim()}
                >
                  {busy ? "Verifying…" : "Verify with agreement"}
                </button>
              </div>
            </details>
          )}
          {report.manifest_store && (
            <details>
              <summary>Manifest store JSON</summary>
              <pre>{JSON.stringify(report.manifest_store, null, 2)}</pre>
            </details>
          )}
        </section>
      )}
    </>
  );
}

function statusText(source: string) {
  if (source === "live") return "checked against did-com-o-tron's list";
  if (source === "file") return "checked against a supplied list";
  return "not checked";
}

function ConsentChecks({ consent }: { consent: ConsentReport }) {
  const terms = Object.entries(consent.public_terms ?? {});
  return (
    <div className="identity">
      <h4>
        CAWG consent{" "}
        <span className={`badge ${consent.valid ? "trusted" : "invalid"}`}>
          {consent.valid ? "verified" : "failed"}
        </span>
      </h4>
      <dl>
        <dt>Given by</dt>
        <dd>{consent.subject.replace(/^mailto:/, "")}</dd>
        <dt>Issuer</dt>
        <dd>
          <code>{consent.issuer}</code>
        </dd>
        {terms.map(([k, v]) => (
          <div key={k} style={{ display: "contents" }}>
            <dt>{k}</dt>
            <dd>{Array.isArray(v) ? v.join(", ") : v}</dd>
          </div>
        ))}
      </dl>
      <Checks outcomes={consent.outcomes} />
    </div>
  );
}

function Checks({ outcomes }: { outcomes: Outcome[] }) {
  return (
    <ul className="checks">
      {outcomes.map((o, i) => (
        <li
          key={`${o.code}-${i}`}
          className={o.pass ? "ok" : "error"}
          title={o.code}
        >
          {o.pass ? "✓" : "✗"} {o.explanation}
        </li>
      ))}
    </ul>
  );
}
