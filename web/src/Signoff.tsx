import { useEffect, useState } from "react";
import { ConsentFields } from "./Consent";
import { Name, nameText } from "./Name";
import {
  AgentEventView,
  GrantList,
  ConnectionInfo,
  ConsentForm,
  getSession,
  InvitationView,
  requestSignoff,
  SessionView,
  SignoffState,
  SignoffStatus,
  watchConnection,
} from "./api";

const STEPS: { key: SignoffState; label: string }[] = [
  { key: "waiting", label: "Wallet connects" },
  { key: "requested", label: "Person approves" },
  { key: "consented", label: "Certificate checked" },
  { key: "signing", label: "Wallet signs" },
  { key: "signed", label: "Signed" },
];

/**
 * "Request sign-off" (flow 1 over DIDComm): an OOB invitation as a QR code
 * and link. When the person's wallet connects, did-com-o-tron sends a CAWG
 * Sign-off request; the card follows the exchange live until the image is
 * signed with their CAWG identity assertion.
 */
export function Signoff({ session, grants, onSigned }: { session: SessionView; grants: GrantList | null; onSigned: (s: SessionView) => void }) {
  const sessionId = session.session_id;
  // Flow 3: a remote agent signs under one of its grants instead of the person.
  const remoteGrants = (grants?.grants ?? []).filter((g) => g.remote && g.grant.status === "active" && new Date(g.grant.valid_until) > new Date());
  const [byAgent, setByAgent] = useState(false);
  const [grantId, setGrantId] = useState("");
  const [uses, setUses] = useState<string[]>([]);
  const grant = remoteGrants.find((g) => g.grant.id === grantId)?.grant ?? remoteGrants[0]?.grant;
  const delegated = byAgent && grant ? grant : null;
  const [purpose, setPurpose] = useState("");
  const [consent, setConsent] = useState<ConsentForm | null>(null);
  const [invitation, setInvitation] = useState<InvitationView | null>(null);
  const [connection, setConnection] = useState<ConnectionInfo | null>(null);
  const [signoff, setSignoff] = useState<SignoffStatus | null>(null);
  const [log, setLog] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    setPurpose(`Confirm that you created ${session.filename}`);
    setInvitation(null);
    setConnection(null);
    setSignoff(null);
    setLog([]);
  }, [sessionId, session.filename]);

  useEffect(() => {
    if (!invitation) return;
    return watchConnection(sessionId, (u) => {
      setConnection(u.connection);
      setSignoff(u.signoff);
      if (u.event) setLog((l) => [...l, describe(u.event!)]);
      if (u.event?.event === "signoff" && u.event.status === "signed") {
        getSession(sessionId).then(onSigned).catch((e) => setError((e as Error).message));
      }
    });
    // onSigned is stable enough for this purpose; re-subscribing on every render would drop events.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sessionId, invitation]);

  async function onRequest() {
    setError(null);
    setLog([]);
    setSignoff(null);
    try {
      const inv = await requestSignoff(sessionId, {
        // Under a delegation the server words the purpose for the agent.
        purpose: delegated ? undefined : purpose.trim() || undefined,
        consent: consent ?? undefined,
        delegated: delegated ? { grant_id: delegated.id, production: delegated.scope.production, uses: uses.length ? uses : delegated.scope.uses.slice(0, 1) } : undefined,
      });
      setInvitation(inv);
      setConnection(inv.connection);
    } catch (e) {
      setError((e as Error).message);
    }
  }

  async function onCopy() {
    if (!invitation) return;
    await navigator.clipboard.writeText(invitation.invitation_url);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  }

  const finished = signoff && ["signed", "declined", "failed"].includes(signoff.status);

  return (
    <section className="card">
      <h2>Request sign-off</h2>
      <p className="muted">
        Ask a person to add their CAWG identity to this image from their DIDComm v2 wallet. They scan the code or open the link, see the
        image and what they are signing, and approve.
      </p>
      {error && <p className="error">{error}</p>}
      {!invitation ? (
        <>
          {remoteGrants.length > 0 && (
            <label className="option">
              <input type="checkbox" checked={byAgent} onChange={(e) => setByAgent(e.target.checked)} />
              A remote agent signs for them, under their delegation (flow 3)
            </label>
          )}
          {delegated ? (
            <>
              <label className="field">
                <span>Delegation</span>
                <select value={delegated.id} onChange={(e) => setGrantId(e.target.value)}>
                  {remoteGrants.map(({ grant: g }) => (
                    <option key={g.id} value={g.id}>
                      {nameText({ name: g.principal_name, pseudonym: g.principal_pseudonym }, g.principal)} — {g.scope.production} (until {g.valid_until.slice(0, 10)})
                    </option>
                  ))}
                </select>
              </label>
              <fieldset className="field">
                <span>Uses for this image (granted: {delegated.scope.uses.join(", ")})</span>
                <div className="chips">
                  {delegated.scope.uses.map((u) => (
                    <label key={u}>
                      <input
                        type="checkbox"
                        checked={uses.length ? uses.includes(u) : u === delegated.scope.uses[0]}
                        onChange={() => {
                          const cur = uses.length ? uses : delegated.scope.uses.slice(0, 1);
                          setUses(cur.includes(u) ? cur.filter((x) => x !== u) : [...cur, u]);
                        }}
                      />{" "}
                      {u}
                    </label>
                  ))}
                </div>
              </fieldset>
              <ConsentFields
                key={delegated.id}
                onChange={setConsent}
                fixedSubject={delegated.principal.replace(/^mailto:/, "")}
                label="Also give consent on their behalf (the agent cosigns, within the grant's uses)"
              />
            </>
          ) : (
            <>
              <label className="field">
                <span>What they are confirming</span>
                <input value={purpose} maxLength={500} onChange={(e) => setPurpose(e.target.value)} />
              </label>
              <ConsentFields key="direct" onChange={setConsent} />
            </>
          )}
          <div className="actions">
            <button onClick={onRequest}>Create invitation</button>
          </div>
        </>
      ) : (
        <div className="invite">
          {!finished ? (
            <div className="qr" dangerouslySetInnerHTML={{ __html: invitation.qr_svg }} aria-label="Invitation QR code" />
          ) : (
            <img className="thumb" src={`/api/sessions/${sessionId}/original`} alt="" />
          )}
          <div>
            <Progress signoff={signoff} />
            <Status connection={connection} signoff={signoff} />
            <div className="actions">
              {!finished && <button onClick={onCopy}>{copied ? "Copied" : "Copy link"}</button>}
              <button className="secondary" onClick={onRequest}>
                New invitation
              </button>
            </div>
            {log.length > 0 && (
              <ul className="log">
                {log.map((l, i) => (
                  <li key={i}>{l}</li>
                ))}
              </ul>
            )}
            {!finished && (
              <details>
                <summary>Sign with the test agent</summary>
                <pre>{`cargo run -p didcomm_agent --bin test-agent -- '${invitation.invitation_url}' --sign${delegated ? " --as remote-agent" : ""}`}</pre>
              </details>
            )}
          </div>
        </div>
      )}
    </section>
  );
}

function Progress({ signoff }: { signoff: SignoffStatus | null }) {
  if (!signoff) return null;
  if (signoff.status === "declined" || signoff.status === "failed") {
    return (
      <p>
        <span className="badge invalid">{signoff.status === "declined" ? "Declined" : "Failed"}</span>{" "}
        {signoff.detail && <span className="muted">{signoff.detail}</span>}
      </p>
    );
  }
  const current = STEPS.findIndex((s) => s.key === signoff.status);
  return (
    <ol className="steps">
      {STEPS.map((s, i) => (
        <li key={s.key} className={i < current || signoff.status === "signed" ? "done" : i === current ? "current" : ""}>
          {s.label}
        </li>
      ))}
    </ol>
  );
}

function Status({ connection, signoff }: { connection: ConnectionInfo | null; signoff: SignoffStatus | null }) {
  if (!connection) return null;
  return (
    <dl>
      <dt>Connection</dt>
      <dd>
        {connection.state === "connected" ? (
          <>
            connected{connection.websocket && <span className="muted"> · WebSocket</span>}
          </>
        ) : (
          <span className="muted">waiting for a wallet</span>
        )}
      </dd>
      {connection.their_did && (
        <>
          <dt>Wallet DID</dt>
          <dd>
            <code title={connection.their_did}>{shortDid(connection.their_did)}</code>
          </dd>
        </>
      )}
      {signoff?.signer && (
        <>
          <dt>Signer</dt>
          <dd>
            <Name name={signoff.signer.common_name} pseudonym={signoff.signer.pseudonym} />
            {signoff.signer.emails.length > 0 && <span className="muted"> &lt;{signoff.signer.emails.join(", ")}&gt;</span>}
            {signoff.signer.dids
              .filter((did) => did !== signoff.signer!.common_name)
              .map((did) => (
                <span key={did} className="muted">
                  {" "}
                  &lt;{did}&gt;
                </span>
              ))}
          </dd>
          <dt>Signer key</dt>
          <dd>
            <code title={signoff.signer.did_key}>{shortDid(signoff.signer.did_key)}</code>
          </dd>
        </>
      )}
    </dl>
  );
}

function describe(e: AgentEventView) {
  switch (e.event) {
    case "connected":
      return "Wallet connected";
    case "trust_ping":
      return "Trust ping received";
    case "message":
      return `Received ${e.message_type?.split("/").pop()}`;
    case "signoff":
      return `Sign-off: ${e.status}${e.detail ? ` (${e.detail})` : ""}`;
    default:
      return e.event;
  }
}

export function shortDid(did: string) {
  return did.length > 40 ? `${did.slice(0, 24)}…${did.slice(-8)}` : did;
}
