import { shortDid } from "./Signoff";

/** Landing page for invitation links (`/oob?_oob=…`) opened in a browser. */
export function OobLanding() {
  const param = new URLSearchParams(window.location.search).get("_oob");
  let invitation: { id?: string; from?: string; body?: { goal?: string; goal_code?: string } } | null = null;
  try {
    if (param) invitation = JSON.parse(atob(param.replace(/-/g, "+").replace(/_/g, "/")));
  } catch {
    invitation = null;
  }

  return (
    <main>
      <header>
        <h1>did-com-o-tron</h1>
      </header>
      <section className="card">
        {invitation ? (
          <>
            <h2>You've been asked to sign off</h2>
            <p>{invitation.body?.goal ?? "A did-com-o-tron sign-off request."}</p>
            <p className="muted">
              Open this link with a DIDComm v2 wallet that supports CAWG Sign-off, or scan the QR code on the requester's screen.
            </p>
            <dl>
              <dt>Goal</dt>
              <dd>
                <code>{invitation.body?.goal_code}</code>
              </dd>
              <dt>From</dt>
              <dd>
                <code title={invitation.from}>{shortDid(invitation.from ?? "")}</code>
              </dd>
            </dl>
            <details>
              <summary>Invitation</summary>
              <pre>{JSON.stringify(invitation, null, 2)}</pre>
            </details>
          </>
        ) : (
          <p className="error">This link doesn't contain a valid invitation.</p>
        )}
      </section>
    </main>
  );
}
