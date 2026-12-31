import { useEffect, useState } from "react";
import { ConsentForm, ConsentTemplate, ConsentView, getTemplates, TemplateField } from "./api";

type Values = Record<string, string | string[]>;

const defaults = (fields: TemplateField[]): Values =>
  Object.fromEntries(fields.map((f) => [f.name, f.default ?? (f.type === "multiselect" ? [] : "")]));

/**
 * The consent part of a sign-off request: a consent-a-tron template, the
 * person's email or DID (as in their certificate), and the terms. Calls
 * `onChange` with the form, or null when consent is off.
 */
export function ConsentFields({
  onChange,
  fixedSubject,
  label = "Also ask for their consent (a CAWG consent assertion they cosign)",
}: {
  onChange: (form: ConsentForm | null) => void;
  /** Consent under a delegation is always for the principal. */
  fixedSubject?: string;
  label?: string;
}) {
  const [templates, setTemplates] = useState<ConsentTemplate[]>([]);
  const [enabled, setEnabled] = useState(false);
  const [templateId, setTemplateId] = useState("");
  const [subject, setSubject] = useState("");
  const [pub, setPub] = useState<Values>({});
  const [priv, setPriv] = useState<Values>({});
  const [validUntil, setValidUntil] = useState("");
  const template = templates.find((t) => t.id === templateId);

  useEffect(() => {
    getTemplates()
      .then((ts) => {
        setTemplates(ts);
        const first = ts.find((t) => t.id === "editorial-release") ?? ts[0];
        if (first) choose(first);
      })
      .catch(() => {});
  }, []);

  function choose(t: ConsentTemplate) {
    setTemplateId(t.id);
    setPub(defaults(t.public));
    setPriv(defaults(t.private));
    setValidUntil("");
  }

  useEffect(() => {
    onChange(
      enabled && template
        ? { template: template.id, subject: (fixedSubject ?? subject).trim(), public: pub, private: priv, valid_until: validUntil || undefined }
        : null,
    );
    // onChange is the parent's state setter.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [enabled, template, subject, fixedSubject, pub, priv, validUntil]);

  if (templates.length === 0) return null;
  return (
    <div className="consent-form">
      <label className="option">
        <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
        {label}
      </label>
      {enabled && template && (
        <>
          <label className="field">
            <span>Template</span>
            <select value={templateId} onChange={(e) => choose(templates.find((t) => t.id === e.target.value)!)}>
              {templates.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.title}
                </option>
              ))}
            </select>
          </label>
          <p className="muted">{template.description}</p>
          {fixedSubject === undefined ? (
            <label className="field">
              <span>Their email or DID, as in their certificate (it will be public in the file)</span>
              <input
                value={subject}
                placeholder="name@example.com or did:…"
                autoCapitalize="none"
                spellCheck={false}
                onChange={(e) => setSubject(e.target.value)}
              />
            </label>
          ) : (
            <p className="muted">Consent for {fixedSubject}, the person who granted the delegation.</p>
          )}
          {template.public.length > 0 && <h4>Public terms (in the credential)</h4>}
          {template.public.map((f) => (
            <FieldInput key={f.name} field={f} value={pub[f.name]} onChange={(v) => setPub({ ...pub, [f.name]: v })} />
          ))}
          {template.private.length > 0 && <h4>Private terms (only a salted digest is published)</h4>}
          {template.private.map((f) => (
            <FieldInput key={f.name} field={f} value={priv[f.name]} onChange={(v) => setPriv({ ...priv, [f.name]: v })} />
          ))}
          {template.expiry && (
            <label className="field">
              <span>Consent ends (optional)</span>
              <input type="date" value={validUntil} onChange={(e) => setValidUntil(e.target.value)} />
            </label>
          )}
          {template.credentialType && (
            <p className="muted">
              Issued under consent-a-tron's example guild framework. It can't be withdrawn yet: did-com-o-tron has no consent status
              list.
            </p>
          )}
        </>
      )}
    </div>
  );
}

function FieldInput({ field, value, onChange }: { field: TemplateField; value: string | string[] | undefined; onChange: (v: string | string[]) => void }) {
  if (field.type === "multiselect") {
    const selected = Array.isArray(value) ? value : [];
    return (
      <fieldset className="field">
        <span>{field.label}</span>
        <div className="chips">
          {field.options.map((o) => (
            <label key={o}>
              <input
                type="checkbox"
                checked={selected.includes(o)}
                onChange={(e) => onChange(e.target.checked ? [...selected, o] : selected.filter((s) => s !== o))}
              />
              {o}
            </label>
          ))}
        </div>
      </fieldset>
    );
  }
  if (field.type === "select") {
    return (
      <label className="field">
        <span>{field.label}</span>
        <select value={String(value ?? "")} onChange={(e) => onChange(e.target.value)}>
          {field.options.map((o) => (
            <option key={o}>{o}</option>
          ))}
        </select>
      </label>
    );
  }
  return (
    <label className="field">
      <span>{field.label}</span>
      <input value={String(value ?? "")} maxLength={500} onChange={(e) => onChange(e.target.value)} />
    </label>
  );
}

/** The consent credential in a signed asset, with consent-a-tron's verification outcomes. */
export function ConsentSummary({ consent }: { consent: ConsentView }) {
  const terms = Object.entries(consent.public_terms ?? {});
  return (
    <div className="identity">
      <h4>
        CAWG consent{" "}
        {consent.valid !== null && <span className={`badge ${consent.valid ? "trusted" : "invalid"}`}>{consent.valid ? "verified" : "failed"}</span>}
      </h4>
      <dl>
        <dt>Template</dt>
        <dd>{consent.template}</dd>
        <dt>Given by</dt>
        <dd>{consent.subject.replace(/^mailto:/, "")}</dd>
        {terms.map(([k, v]) => (
          <div key={k} style={{ display: "contents" }}>
            <dt>{k}</dt>
            <dd>{Array.isArray(v) ? v.join(", ") : v}</dd>
          </div>
        ))}
        <dt>Valid</dt>
        <dd>
          from {consent.valid_from}
          {consent.valid_until ? ` until ${consent.valid_until}` : ""}
        </dd>
      </dl>
      {consent.verification.length > 0 && (
        <ul className="checks">
          {consent.verification.map((o) => (
            <li key={o.code} className={o.pass ? "ok" : "error"} title={o.code}>
              {o.pass ? "✓" : "✗"} {o.explanation}
            </li>
          ))}
        </ul>
      )}
      <details>
        <summary>Private agreement</summary>
        <pre className="agreement">{consent.agreement_text}</pre>
      </details>
    </div>
  );
}
