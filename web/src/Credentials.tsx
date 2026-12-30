import { useRef, useState } from "react";
import { IdentitySummary, Inspection, Manifest } from "./api";
import { Name } from "./Name";

export function DropZone({
  onFile,
  busy,
  label = "Drop a JPEG, PNG or WebP here, or click to choose",
}: {
  onFile: (f: File) => void;
  busy: boolean;
  label?: string;
}) {
  const input = useRef<HTMLInputElement>(null);
  const [over, setOver] = useState(false);
  return (
    <div
      className={`drop ${over ? "over" : ""}`}
      onClick={() => input.current?.click()}
      onKeyDown={(e) =>
        (e.key === "Enter" || e.key === " ") && input.current?.click()
      }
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
      {busy ? "Reading Content Credentials…" : label}
    </div>
  );
}

export function Credentials({
  inspection,
  heading,
}: {
  inspection: Inspection;
  heading: string;
}) {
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
  const active: Manifest | undefined =
    store && inspection.active_manifest
      ? store.manifests[inspection.active_manifest]
      : undefined;
  const state = inspection.validation_state ?? "Invalid";
  return (
    <div className="creds">
      <h3>
        {heading}:{" "}
        <span className={`badge ${state.toLowerCase()}`}>{state}</span>
      </h3>
      {inspection.error && <p className="error">{inspection.error}</p>}
      {active && (
        <dl>
          <dt>Claim generator</dt>
          <dd>
            {active.claim_generator_info
              ?.map((g) => `${g.name} ${g.version ?? ""}`)
              .join(", ") || "—"}
          </dd>
          <dt>Signed by</dt>
          <dd>
            {active.signature_info?.common_name ??
              active.signature_info?.issuer ??
              "—"}
          </dd>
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
                    {i.title ?? "untitled"}{" "}
                    <span className="muted">
                      ({i.relationship}
                      {i.active_manifest ? ", has Content Credentials" : ""})
                    </span>
                  </div>
                ))
              : "none"}
          </dd>
          <dt>Manifests in store</dt>
          <dd>{store ? Object.keys(store.manifests).length : 0}</dd>
        </dl>
      )}
      {inspection.identities.map((id) => (
        <Identity key={id.label} identity={id} />
      ))}
    </div>
  );
}

function Identity({ identity: id }: { identity: IdentitySummary }) {
  return (
    <div className="identity">
      <h4>
        CAWG identity{" "}
        <span
          className={`badge ${id.status === "trusted" ? "trusted" : id.status === "valid" ? "valid" : "invalid"}`}
        >
          {id.status}
        </span>
      </h4>
      <dl>
        <dt>Signed by</dt>
        <dd>
          <Name name={id.signer} pseudonym={id.pseudonym} />
          {id.emails.length > 0 && (
            <span className="muted"> &lt;{id.emails.join(", ")}&gt;</span>
          )}
          {id.dids.some((did) => did !== id.signer) && <span className="muted"> &lt;{id.dids.filter((did) => did !== id.signer).join(", ")}&gt;</span>}
        </dd>
        <dt>Issuer</dt>
        <dd>{id.issuer ?? "—"}</dd>
        <dt>Signature type</dt>
        <dd>
          <code>{id.sig_type}</code>
        </dd>
        {id.roles.length > 0 && (
          <>
            <dt>Roles</dt>
            <dd>{id.roles.join(", ")}</dd>
          </>
        )}
        <dt>Covers</dt>
        <dd>
          {id.referenced.map((r) => (
            <code key={r}>{r} </code>
          ))}
        </dd>
        <dt>Our chain check</dt>
        <dd className={id.chain_ok ? "ok" : "error"}>
          {id.chain_ok ? "passed" : id.chain_error}
        </dd>
      </dl>
    </div>
  );
}

export function formatBytes(n: number) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}
