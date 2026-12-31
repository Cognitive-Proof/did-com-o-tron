import { useEffect, useState } from "react";
import { ConsentFields } from "./Consent";
import { Name, nameText } from "./Name";
import {
  ConsentForm,
  DelegationView,
  ConnectionInfo,
  createGrant,
  getGrant,
  Grant,
  GrantList,
  GrantRequestStatus,
  GrantRequestView,
  LogEntry,
  revokeGrant,
  SessionView,
  signUnderGrant,
  watchGrantRequest,
} from "./api";

// The consent templates' permitted uses, plus the two an agent may only
// consent to if the grant names them.
const USES = ["editorial", "promotional", "commercial", "archival", "aiTraining", "digitalReplica"];

/**
 * Flow 2a: the person delegates to did-com-o-tron. A grant invitation (QR
 * and link); their wallet gets a `delegate` request for one production and
 * a set of uses, for up to 31 days, and answers with a signed delegation
 * credential. Below it, the delegations held, each with its signing log and
 * a revoke button.
 */
export function Delegations({ grants, refresh }: { grants: GrantList | null; refresh: () => void }) {
  const [production, setProduction] = useState("urn:example:production:summer-shoot");
  const [uses, setUses] = useState<string[]>(["editorial", "archival"]);
  const [days, setDays] = useState(30);
  const [toRemote, setToRemote] = useState(false);
  const [agent, setAgent] = useState("");
  const [request, setRequest] = useState<GrantRequestView | null>(null);
  const [status, setStatus] = useState<GrantRequestStatus | null>(null);
  const [connection, setConnection] = useState<ConnectionInfo | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!request) return;
    return watchGrantRequest(request.request_id, (u) => {
      setConnection(u.connection);
      setStatus(u.request);
      if (u.request?.status === "granted") refresh();
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [request]);

  async function onCreate() {
    setError(null);
    setStatus(null);
    try {
      const r = await createGrant({ production: production.trim(), uses, days, agent: toRemote ? agent.trim() : undefined });
      setRequest(r);
      setConnection(r.invitation.connection);
    } catch (e) {
      setError((e as Error).message);
    }
  }

  if (grants && !grants.agent) {
    return (
      <section className="card">
        <h2>Delegations</h2>
        <p className="muted">Flow 2 is off: did-com-o-tron has no agent certificate (agent.key, agent.chain.pem in the PKI).</p>
      </section>
    );
  }

  // A remote agent accepts with its own wallet, once the person approved
  const forAgent = status?.status === "accepting" ? status.agent_invitation : null;
  const invitation = forAgent ?? request?.invitation;
  const finished = status && ["granted", "declined", "failed"].includes(status.status);
  const toggle = (u: string) => setUses((cur) => (cur.includes(u) ? cur.filter((x) => x !== u) : [...cur, u]));

  return (
    <section className="card">
      <h2>Delegations</h2>
      <p className="muted">
        Ask a person to let did-com-o-tron sign images for them, within one production and set of uses, for up to a month. Each image is
        signed with did-com-o-tron's agent certificate and carries their delegation; they are told about each one and can revoke at any
        time.
      </p>
      {error && <p className="error">{error}</p>}
      {!invitation || finished ? (
        <>
          {status && <p className={status.status === "granted" ? "ok" : "error"}>{grantMessage(status)}</p>}
          <fieldset className="field">
            <span>Delegate to</span>
            <div className="chips">
              <label>
                <input type="radio" checked={!toRemote} onChange={() => setToRemote(false)} /> did-com-o-tron (it signs for them)
              </label>
              <label>
                <input type="radio" checked={toRemote} onChange={() => setToRemote(true)} /> a remote agent wallet
              </label>
            </div>
          </fieldset>
          {toRemote && (
            <label className="field">
              <span>Agent's did:key (the key of its CAWG certificate)</span>
              <input value={agent} placeholder="did:key:z6Mk…" onChange={(e) => setAgent(e.target.value)} />
            </label>
          )}
          <label className="field">
            <span>Production (a URI)</span>
            <input value={production} maxLength={512} onChange={(e) => setProduction(e.target.value)} />
          </label>
          <fieldset className="field">
            <span>Uses</span>
            <div className="chips">
              {USES.map((u) => (
                <label key={u}>
                  <input type="checkbox" checked={uses.includes(u)} onChange={() => toggle(u)} /> {u}
                </label>
              ))}
            </div>
          </fieldset>
          <label className="field">
            <span>Days (1–31)</span>
            <input type="number" min={1} max={31} value={days} onChange={(e) => setDays(Number(e.target.value))} />
          </label>
          <div className="actions">
            <button onClick={onCreate} disabled={uses.length === 0 || (toRemote && !agent.trim().startsWith("did:key:"))}>
              Create delegation invitation
            </button>
          </div>
        </>
      ) : (
        <div className="invite">
          <div className="qr" dangerouslySetInnerHTML={{ __html: invitation.qr_svg }} aria-label={forAgent ? "Invitation QR code for the agent" : "Delegation invitation QR code"} />
          <div>
            <p>
              <strong>{statusLabel(status, connection)}</strong>
            </p>
            {status?.detail && <p className="muted">{status.detail}</p>}
            <p className="muted">
              {production} · {uses.join(", ")} · {days} days
            </p>
            <div className="actions">
              <button onClick={() => navigator.clipboard.writeText(invitation.invitation_url)}>Copy link</button>
              <button className="secondary" onClick={() => setRequest(null)}>
                Cancel
              </button>
            </div>
          </div>
        </div>
      )}

      {grants && grants.grants.length > 0 && (
        <>
          <h3>Held</h3>
          {grants.grants.map(({ grant, signed, remote, agent }) => (
            <GrantRow key={grant.id} grant={grant} signed={signed} remote={remote} agent={agent} refresh={refresh} />
          ))}
          <p className="muted">
            Status list: <a href={new URL(grants.status_list).pathname}>{grants.status_list}</a>
          </p>
        </>
      )}
    </section>
  );
}

function GrantRow({
  grant,
  signed,
  remote,
  agent,
  refresh,
}: {
  grant: Grant;
  signed: number;
  remote: boolean;
  agent: string;
  refresh: () => void;
}) {
  const [log, setLog] = useState<LogEntry[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const active = grant.status === "active" && new Date(grant.valid_until) > new Date();

  async function onRevoke() {
    const reason = window.prompt("Reason for revoking (optional)") ?? undefined;
    try {
      await revokeGrant(grant.id, reason || undefined);
      refresh();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  async function onLog(open: boolean) {
    if (open) setLog((await getGrant(grant.id)).log);
  }

  return (
    <div className="identity">
      <h4>
        <Name name={grant.principal_name} pseudonym={grant.principal_pseudonym} fallback={grant.principal} />{" "}
        <span className={`badge ${active ? "trusted" : "invalid"}`}>{grantLabel(grant)}</span>
      </h4>
      {error && <p className="error">{error}</p>}
      <dl>
        <dt>Principal</dt>
        <dd>{grant.principal}</dd>
        <dt>Agent</dt>
        <dd>
          {remote ? "remote agent " : "did-com-o-tron "}
          <code title={agent}>{agent.length > 40 ? `${agent.slice(0, 24)}…${agent.slice(-8)}` : agent}</code>
        </dd>
        <dt>Scope</dt>
        <dd>
          {grant.scope.production} · {grant.scope.uses.join(", ")}
        </dd>
        <dt>Valid</dt>
        <dd>
          {grant.valid_from} → {grant.valid_until}
        </dd>
        <dt>Signed</dt>
        <dd>
          {signed} image{signed === 1 ? "" : "s"}
          {grant.pending_notices.length > 0 && ` (${grant.pending_notices.length} notice(s) waiting for their wallet)`}
        </dd>
        {grant.revoked_at && (
          <>
            <dt>Revoked</dt>
            <dd>
              {grant.revoked_at} by {grant.revoked_by === "principal" ? "the person" : "did-com-o-tron"}
              {grant.revoke_reason && `: ${grant.revoke_reason}`}
            </dd>
          </>
        )}
        <dt>Credential</dt>
        <dd>
          <code>{grant.id}</code>
        </dd>
      </dl>
      <details onToggle={(e) => onLog((e.target as HTMLDetailsElement).open)}>
        <summary>Signing log and credential</summary>
        {log && log.length === 0 && <p className="muted">Nothing signed yet.</p>}
        {log && log.length > 0 && (
          <ul className="log">
            {log.map((l) => (
              <li key={l.manifest_label}>
                {l.signed_at} · {l.filename} · {l.uses.join(", ")} · {l.notice_delivered ? "person notified" : "notice queued"}
              </li>
            ))}
          </ul>
        )}
        <pre>{JSON.stringify(grant.credential, null, 2)}</pre>
      </details>
      {active && (
        <div className="actions">
          <button className="secondary" onClick={onRevoke}>
            Revoke
          </button>
        </div>
      )}
    </div>
  );
}

/**
 * Flow 2b: sign the uploaded image under a delegation, with no one in the
 * loop. did-com-o-tron checks the window, status and scope first.
 */
export function SignUnderGrant({
  session,
  grants,
  onSigned,
}: {
  session: SessionView;
  grants: GrantList | null;
  onSigned: (s: SessionView) => void;
}) {
  const active = (grants?.grants ?? [])
    .filter((g) => !g.remote)
    .map((g) => g.grant)
    .filter((g) => g.status === "active" && new Date(g.valid_until) > new Date());
  const [grantId, setGrantId] = useState<string>("");
  const [production, setProduction] = useState("");
  const [uses, setUses] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [consent, setConsent] = useState<ConsentForm | null>(null);
  const grant = active.find((g) => g.id === grantId) ?? active[0];

  useEffect(() => {
    if (!grant) return;
    setProduction(grant.scope.production);
    setUses(grant.scope.uses.slice(0, 1));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [grant?.id]);

  useEffect(() => setError(null), [session.session_id]);

  if (!grant) return null;

  async function onSign() {
    setError(null);
    setBusy(true);
    try {
      onSigned(
        await signUnderGrant(session.session_id, {
          grant_id: grant!.id,
          production: production.trim(),
          uses,
          roles: ["cawg.creator"],
          consent: consent ?? undefined,
        }),
      );
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const toggle = (u: string) => setUses((cur) => (cur.includes(u) ? cur.filter((x) => x !== u) : [...cur, u]));
  const choices = Array.from(new Set([...grant.scope.uses, ...USES]));

  return (
    <section className="card">
      <h2>Sign under a delegation</h2>
      <p className="muted">did-com-o-tron signs with its agent certificate on the person's behalf, adding their delegation to the image.</p>
      {error && <p className="error">{error}</p>}
      <label className="field">
        <span>Delegation</span>
        <select value={grant.id} onChange={(e) => setGrantId(e.target.value)}>
          {active.map((g) => (
            <option key={g.id} value={g.id}>
              {nameText({ name: g.principal_name, pseudonym: g.principal_pseudonym }, g.principal)} — {g.scope.production} (until {g.valid_until.slice(0, 10)})
            </option>
          ))}
        </select>
      </label>
      <label className="field">
        <span>Production</span>
        <input value={production} onChange={(e) => setProduction(e.target.value)} />
      </label>
      <fieldset className="field">
        <span>Uses (granted: {grant.scope.uses.join(", ")})</span>
        <div className="chips">
          {choices.map((u) => (
            <label key={u}>
              <input type="checkbox" checked={uses.includes(u)} onChange={() => toggle(u)} /> {u}
            </label>
          ))}
        </div>
      </fieldset>
      <ConsentFields
        key={grant.id}
        onChange={setConsent}
        fixedSubject={grant.principal.replace(/^mailto:/, "")}
        label="Also give consent on their behalf (did-com-o-tron's agent cosigns, within the grant's uses)"
      />
      <div className="actions">
        <button onClick={onSign} disabled={busy || uses.length === 0}>
          {busy ? "Signing…" : "Sign under delegation"}
        </button>
      </div>
    </section>
  );
}

function grantLabel(grant: Grant): string {
  if (grant.status === "pending") return "waiting for the agent";
  if (grant.status === "failed") return "not accepted";
  if (grant.status === "revoked") return "revoked";
  return new Date(grant.valid_until) > new Date() ? "active" : "expired";
}

function statusLabel(status: GrantRequestStatus | null, connection: ConnectionInfo | null): string {
  if (status?.status === "accepting") return "Approved. Now share this invitation with the agent, who has to accept in its own wallet";
  if (status?.status === "requested") return "Waiting for the person to approve in their wallet";
  if (connection?.state === "connected") return "Wallet connected";
  return "Scan with a DIDComm v2 wallet, or share the link";
}

function grantMessage(status: GrantRequestStatus): string {
  switch (status.status) {
    case "granted":
      return `Delegation granted until ${status.valid_until}.`;
    case "declined":
      return `The person declined${status.detail ? `: ${status.detail}` : "."}`;
    default:
      return `The delegation failed${status.detail ? `: ${status.detail}` : "."}`;
  }
}

/** The chain human → agent → consent, as verified in a signed asset. */
export function DelegationSummary({ delegation }: { delegation: DelegationView }) {
  return (
    <div className="identity">
      <h4>
        CAWG delegation{" "}
        <span className={`badge ${delegation.valid ? "trusted" : "invalid"}`}>{delegation.valid ? "verified" : "failed"}</span>
      </h4>
      <dl>
        <dt>Principal</dt>
        <dd>{delegation.principal}</dd>
        <dt>Agent</dt>
        <dd>
          <code>{delegation.agent}</code>
        </dd>
        <dt>Delegation</dt>
        <dd>
          <code>{delegation.grant_id}</code>
        </dd>
      </dl>
      <ul className="checks">
        {delegation.verification.map((o) => (
          <li key={o.code} className={o.pass ? "ok" : "error"} title={o.code}>
            {o.pass ? "✓" : "✗"} {o.explanation}
          </li>
        ))}
      </ul>
    </div>
  );
}
