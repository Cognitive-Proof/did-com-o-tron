import { useEffect, useState } from "react";
import { ConnectionInfo, createInvitation, InvitationView, watchConnection } from "./api";

/** "Request sign-off": an OOB invitation as a QR code and link, with live connection status. */
export function Signoff({ sessionId }: { sessionId: string }) {
  const [invitation, setInvitation] = useState<InvitationView | null>(null);
  const [connection, setConnection] = useState<ConnectionInfo | null>(null);
  const [log, setLog] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    setInvitation(null);
    setConnection(null);
    setLog([]);
  }, [sessionId]);

  useEffect(() => {
    if (!invitation) return;
    return watchConnection(sessionId, (u) => {
      setConnection(u.connection);
      if (u.event) setLog((l) => [...l, describe(u.event!)]);
    });
  }, [sessionId, invitation]);

  async function onCreate() {
    setError(null);
    setLog([]);
    try {
      const inv = await createInvitation(sessionId);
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

  return (
    <section className="card">
      <h2>Request sign-off</h2>
      <p className="muted">
        Send this invitation to the person who should sign off. Their DIDComm v2 wallet scans the code or opens the link to connect.
      </p>
      {error && <p className="error">{error}</p>}
      {!invitation ? (
        <div className="actions">
          <button onClick={onCreate}>Create invitation</button>
        </div>
      ) : (
        <div className="invite">
          <div className="qr" dangerouslySetInnerHTML={{ __html: invitation.qr_svg }} aria-label="Invitation QR code" />
          <div>
            <Status connection={connection} />
            <div className="actions">
              <button onClick={onCopy}>{copied ? "Copied" : "Copy link"}</button>
              <button className="secondary" onClick={onCreate}>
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
            <details>
              <summary>Connect the test agent</summary>
              <pre>{`cargo run -p didcomm_agent --bin test-agent -- '${invitation.invitation_url}' --ws --listen 60`}</pre>
            </details>
          </div>
        </div>
      )}
    </section>
  );
}

function Status({ connection }: { connection: ConnectionInfo | null }) {
  if (!connection) return null;
  if (connection.state === "invited") {
    return (
      <p>
        <span className="badge valid">Waiting for wallet</span>
      </p>
    );
  }
  return (
    <div>
      <p>
        <span className="badge trusted">Connected</span> {connection.websocket && <span className="muted">via WebSocket</span>}
      </p>
      <dl>
        <dt>Wallet DID</dt>
        <dd>
          <code title={connection.their_did ?? ""}>{shortDid(connection.their_did ?? "")}</code>
        </dd>
        <dt>Our DID</dt>
        <dd>
          <code title={connection.our_did}>{shortDid(connection.our_did)}</code>
        </dd>
      </dl>
    </div>
  );
}

function describe(e: { event: string; their_did?: string; message_type?: string }) {
  switch (e.event) {
    case "connected":
      return "Wallet connected";
    case "trust_ping":
      return "Trust ping received";
    case "message":
      return `Message: ${e.message_type}`;
    default:
      return e.event;
  }
}

export function shortDid(did: string) {
  return did.length > 40 ? `${did.slice(0, 24)}…${did.slice(-8)}` : did;
}
