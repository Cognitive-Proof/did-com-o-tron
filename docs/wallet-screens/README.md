# Bifold Android wallet: CAWG screens

The web side (did-com-o-tron and the CA) is in [../web-screens/README.md](../web-screens/README.md).

Screenshots of the Bifold wallet (`../bifold-wallet`, branch `feat/cawg-signoff`) on the Android emulator
(Medium Phone, API 37) against did-com-o-tron on `127.0.0.1:8080` and ca-example-cawg on `localhost:4011`. Taken
2026-12-10. The wallet holds a certificate for `photographer@example.com`.

Every screen has an ID (**E3**, **C2**, …) to refer to in suggestions. Notes under a screen are things seen while
capturing it, not decisions.

Contents: [A. Getting a request in](#a-getting-a-request-in) ·
[E. Certificate enrollment](#e-certificate-enrollment) · [D. Direct sign-off](#d-direct-sign-off) ·
[C. Direct sign-off with consent](#c-direct-sign-off-with-consent) · [G. Delegate (flow 2)](#g-delegate-flow-2) ·
[A3. Delegated (flow 3)](#a3-delegated-flow-3-the-phone-is-the-agent) · [S. Settings](#s-settings) ·
[Notes](#notes-across-screens)

## A. Getting a request in

| ID | Screen | |
|---|---|---|
| **A1** | Home (Notifications tab) | <img src="00-home.png" width="220"> |
| **A2** | Scan. The link icon (top right) only appears with the developer options *connection inviter* and *shareable links* on | <img src="01-scan.png" width="220"> |
| **A3** | Paste a URL | <img src="02-paste-url.png" width="220"> |

- A2/A3: on a real phone the person scans a QR code; pasting is how invitations got in here.

## E. Certificate enrollment

CAWG Certificate Enrollment 1.0, email-code proofing. Starts from the CA's `/wallet` invitation.

| ID | Screen | |
|---|---|---|
| **E1** | Get a signing certificate: email | <img src="10-enroll-email.png" width="220"> |
| **E2** | Email entered | <img src="11-enroll-email-filled.png" width="220"> |
| **E3** | Enter the code | <img src="12-enroll-code.png" width="220"> |
| **E4** | Wrong code | <img src="13-enroll-wrong-code.png" width="220"> |
| **E5** | Certificate issued | <img src="14-enroll-issued.png" width="220"> |
| **E6** | Web enrollment: started on the CA's website (web screens X10–X12), the wallet still asks for the email | <img src="15-enroll-web-email.png" width="220"> |
| **E7** | Web enrollment: "Confirm on the website" with the key fingerprint (matches web screen X13); then E5 | <img src="16-enroll-web-fingerprint.png" width="220"> |

- E1 doesn't say which CA it is (name or domain) or which roots it issues under.
- E4: the CA's message starts lower-case ("that code isn't right; 4 tries left") and is shown as-is.
- E5: after this the certificate isn't visible anywhere in the wallet (see S4).
- E6: the email was already given and verified on the website; the wallet can't know it from the invitation.
- E7: the spinner and "Keep this screen open" rely on the WebSocket staying up while the person switches to the
  website.

## D. Direct sign-off

`POST /api/sessions/{id}/signoff` with no consent.

| ID | Screen | |
|---|---|---|
| **D1** | Sign-off request, top: purpose, requester, thumbnail, SHA-256, what the signature covers | <img src="20-direct-request-1.png" width="220"> |
| **D2** | Scrolled: role, "You sign as", Approve and sign / Decline | <img src="20-direct-request-2.png" width="220"> |
| **D3** | Signed | <img src="22-direct-signed.png" width="220"> |
| **D4** | Declined (Decline on D2; no confirmation) | <img src="33-declined.png" width="220"> |

- D1: the requester is shown as `127.0.0.1:8080` and `did:web:127.0.0.1%3A8080` (the percent-encoding shows).
- D1: the image SHA-256 is shown in full, in base64url.
- D3: the result shows the manifest URN, not something a person would recognise (file name, thumbnail).
- D3, D4 and every other result screen: **Done** goes back to the Paste-a-URL screen (A3), not home.

## C. Direct sign-off with consent

`consent: { template: "editorial-release", subject_email: "photographer@example.com", public: { territory: "GB",
permittedUses: ["editorial","archival"] }, private: { fee: "750.00", engagement: "Portrait session" } }`

| ID | Screen | |
|---|---|---|
| **C1** | Top: the summary now lists the consent (cawg.consent) | <img src="30-consent-request-1.png" width="220"> |
| **C2** | Consent terms (public) and private agreement | <img src="30-consent-request-2.png" width="220"> |
| **C3** | End of the agreement text, Approve and sign | <img src="30-consent-request-3.png" width="220"> |
| **C4** | Signed (server: consent valid, Trusted) | <img src="31-consent-signed.png" width="220"> |
| **C5** | Consent for another email: refused | <img src="32-consent-email-mismatch.png" width="220"> |

- C2: consent terms are raw keys and values (`permittedUses`, `aiTraining: notAllowed`).
- C2/C3: the private agreement is shown twice: as key/value terms, then as the rendered release text.
- C5: the refusal names both emails, and the request was never shown to the person.

## G. Delegate (flow 2)

The person grants did-com-o-tron's agent a delegation (`POST /api/grants`).

| ID | Screen | |
|---|---|---|
| **G1** | Let an agent sign for you: scope, period, agent | <img src="40-grant-request.png" width="220"> |
| **G2** | Delegation granted | <img src="41-granted.png" width="220"> |
| **G3** | Home after two assets were signed under the grant: no notification | <img src="42-home-after-notices.png" width="220"> |
| **G4** | Settings → Signing delegations: the grant and the 2 assets (notices) | <img src="43-delegations-list.png" width="220"> |
| **G5** | After **Revoke** on G4 (no confirmation) | <img src="44-revoked-by-wallet.png" width="220"> |
| **G6** | A second grant, revoked by did-com-o-tron ("shoot cancelled") | <img src="45-revoked-by-requester.png" width="220"> |

- G1/G4: the agent is a truncated `did:key`; the wallet doesn't say that it is did-com-o-tron's own key.
- G1: "Domain: identity" is shown with no explanation.
- G1: the period is shown twice, as ISO 8601 in the heading and as local time below.
- G3: notices are only in Settings → Signing delegations; nothing on the Notifications tab.
- G4: notices list a time and manifest URN per asset, with no thumbnail, use or file name.
- G5: revoking is immediate, with no confirmation, and can't be undone.

## A3. Delegated (flow 3): the phone is the agent

A Credo test wallet (`participant@example.com`, from `pki/participant.*`) granted the phone's key
`editorial`, `archival` in `urn:example:production:summer-shoot`.

| ID | Screen | |
|---|---|---|
| **R1** | Sign for participant@example.com: top | <img src="50-delegated-request-1.png" width="220"> |
| **R2** | Scrolled: "Under the delegation", "You sign as" | <img src="50-delegated-request-2.png" width="220"> |
| **R3** | Signed (server: delegation valid, Trusted) | <img src="51-delegated-signed.png" width="220"> |
| **R4** | With consent: top | <img src="52-delegated-consent-1.png" width="220"> |
| **R5** | With consent: consent terms, private agreement | <img src="52-delegated-consent-2.png" width="220"> |
| **R6** | With consent: delegation, Approve and sign | <img src="52-delegated-consent-3.png" width="220"> |
| **R7** | A delegation to another agent: refused | <img src="53-delegated-not-this-agent.png" width="220"> |
| **R8** | Settings → Signing delegations as the agent | <img src="54-delegations-as-agent.png" width="220"> |

- R1: "Sign for mailto:participant@example.com" shows the `mailto:` prefix.
- R2: "You sign as photographer@example.com" while the heading says "Sign for participant@example.com"; nothing
  explains that the person is signing as an agent.
- R7: the refusal is technical ("no certificate for the delegation's agent key").
- R8: delegations the phone *holds* as agent aren't listed; the list only has grants it gave.

## S. Settings

| ID | Screen | |
|---|---|---|
| **S1** | Settings: Signing delegations under Contacts | <img src="60-settings.png" width="220"> |
| **S2** | Settings, lower half | <img src="61-settings-lower.png" width="220"> |
| **S3** | Developer options used for these screens | <img src="62-developer-options.png" width="220"> |
| **S4** | Credentials tab: empty although the wallet holds three CAWG certificates | <img src="63-credentials-tab.png" width="220"> |

- S1: there's no entry for the wallet's CAWG certificates (see, renew or revoke them).
- S3: DIDComm v2 (and so CAWG) is off by default and only reachable through developer mode.

## Notes across screens

- **Done** on every sign-off and enrollment result returns to the Paste-a-URL screen, not home.
- The header is always "Sign-off request", including for granting a delegation (G1) and refusals.
- Nothing asks for the PIN or biometrics before signing, granting or revoking.
- The wallet now holds three certificates for the same email (enrolled three times). Nothing shows which one a request will
  use. "You sign as" shows only the email.
