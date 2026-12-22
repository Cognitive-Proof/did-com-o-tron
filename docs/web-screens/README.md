# Web screens: did-com-o-tron and the example CA

Screenshots of did-com-o-tron's web app (`web/`, served on `127.0.0.1:8080`) and of ca-example-cawg (NotSSL Example,
`localhost:4011`). Taken 2026-12-10 with headless Chromium at 1280 px wide (2× pixels). The wallet on the other end
of each exchange was the Bifold app on the Android emulator. Its screens are in
[../wallet-screens/README.md](../wallet-screens/README.md).

Every screen has an ID (**W5**, **X3**, …) to refer to in suggestions. Notes under a table are things seen while
capturing, not decisions. Card shots show one section of the page; "page" shots show the whole window.

Contents: [Sign page](#w-did-com-o-tron-sign-page) · [Request sign-off](#request-sign-off) ·
[Delegations](#delegations) · [Verify](#verify) · [Invitation link](#invitation-link-opened-in-a-browser) ·
[CA](#x-the-example-ca-notssl)

The Held list under Delegations includes every grant made by the e2e tests on this server, so it is long.

## W. did-com-o-tron: Sign page

| ID | Screen | |
|---|---|---|
| **W1** | Sign page, empty (page) | <img src="W01-sign-empty.png" width="420"> |
| **W2** | After dropping `sample.jpg` (page, top) | <img src="W02-sign-uploaded.png" width="420"> |
| **W3** | The uploaded-image card | <img src="W03-uploaded-asset.png" width="420"> |
| **W12** | **Sign as did-com-o-tron** with the stub test wallet (Pat Participant): result card | <img src="W12-sign-as-did-com-o-tron-result.png" width="420"> |

- W3: the checkbox "Add a CAWG identity assertion signed by the test wallet (Pat Participant)" is on by default.
  It is the server's built-in stub, not a real wallet.

### Request sign-off

| ID | Screen | |
|---|---|---|
| **W4** | Request sign-off form | <img src="W04-request-signoff.png" width="420"> |
| **W5** | With "Also ask for their consent" on: template, email, public and private terms | <img src="W05-request-signoff-consent.png" width="420"> |
| **W13** | With "A remote agent signs for them" on (flow 3) | <img src="W13-request-signoff-remote-agent.png" width="420"> |
| **W6** | Invitation created: QR, steps, "waiting for a wallet" | <img src="W06-waiting.png" width="420"> |
| **W7** | Wallet connected; the person is looking at the request | <img src="W07-person-approving.png" width="420"> |
| **W8** | Signed: all steps done, signer and key, the event log | <img src="W08-signed.png" width="420"> |
| **W9** | The signed-image result card | <img src="W09-signed-result.png" width="420"> |
| **W10** | Result card for a sign-off with consent | <img src="W10-signed-consent-result.png" width="420"> |
| **W11** | Declined in the wallet | <img src="W11-declined.png" width="420"> |

- W5: the consent form is long and sits inside the request card. The subject email starts empty, and a wrong one
  only shows up when the wallet refuses it (wallet screen C5).
- W6–W8: the steps (Wallet connects → Person approves → Certificate checked → Wallet signs → Signed) are repeated by
  the bullet log below them in different words.
- W6/W7: the Wallet DID is a `did:peer`, which means nothing to the person running the page.
- W6: "Sign with the test agent" shows a `cargo run` command line.
- W8: "Signer photographer@example.com <photographer@example.com>" repeats the email.
- W10: consent public terms are shown as raw keys (`permittedUses`, `aiTraining`), and the check list is mostly
  internal codes in words ("offline: TRQP registry not queried").
- W13: the delegation list only offers remote-agent grants. Its uses default to the first granted use.

### Delegations

| ID | Screen | |
|---|---|---|
| **W15** | Delegations card: the form and the top of Held | <img src="W15-delegations.png" width="420"> |
| **W16** | Delegation invitation created (QR) | <img src="W16-delegation-invitation.png" width="420"> |
| **W17** | "Delegation granted until …" and the new grant in Held | <img src="W17-delegation-granted.png" width="420"> |
| **W14** | Sign under a delegation (default selection) | <img src="W14-sign-under-delegation.png" width="420"> |
| **W18** | Sign under a delegation, the new grant chosen | <img src="W18-sign-under-delegation-filled.png" width="420"> |
| **W19** | Result card for an image signed under the delegation | <img src="W19-signed-under-delegation-result.png" width="420"> |
| **W20** | A held grant with "Signing log and credential" open | <img src="W20-held-grant-expanded.png" width="420"> |
| **W21** | The same grant after **Revoke** | <img src="W21-held-grant-revoked.png" width="420"> |

- W15: "Delegate to: a remote agent wallet" needs a pasted `did:key`; nothing helps find one.
- W15/W17: the agent is shown as a truncated `did:key`, and the valid period as raw ISO 8601 timestamps.
- W18: Production is an editable text box although the grant fixes it. Uses lists all six uses, not only the
  granted ones (the label says "granted: editorial, archival").
- W20: the credential is shown as raw JSON.
- W21: **Revoke** asks for the reason in a native browser `prompt()` dialog (not captured).
- W17–W21: the Held list puts the newest first, but has no filter or search, and the e2e grants fill it.

### Verify

| ID | Screen | |
|---|---|---|
| **W22** | Verify page, empty (page) | <img src="W22-verify-empty.png" width="420"> |
| **W23** | An image signed by an agent under a delegation, with consent (page) | <img src="W23-verify-delegated-consent.png" width="420"> |
| **W24** | "Check a private agreement", open | <img src="W24-verify-agreement-box.png" width="420"> |
| **W25** | An image with no Content Credentials (page) | <img src="W25-verify-no-credentials.png" width="420"> |
| **W26** | The W23 image with one byte changed (page) | <img src="W26-verify-tampered.png" width="420"> |

- W23: the delegation and consent checks are long lists of green sentences. There is no summary of "who signed for
  whom" at the top.
- W26: the file is marked **failed** and C2PA **Invalid**, but the CAWG identity still shows **trusted** and the
  delegation **verified** in green underneath. The reason for Invalid (the hash mismatch) isn't next to the badge.
- W24: the agreement has to be pasted as JSON.

### Invitation link opened in a browser

| ID | Screen | |
|---|---|---|
| **W27** | A sign-off invitation link opened in a browser instead of a wallet (page) | <img src="W27-invitation-link-in-browser.png" width="420"> |

- W27: it shows the goal code and a `did:peer`, but no QR code, so a person on a computer can't hand it to their
  phone from here.

## X. The example CA (NotSSL)

| ID | Screen | |
|---|---|---|
| **X1** | Home (page, full length) | <img src="X01-ca-home.png" width="420"> |
| **X2** | Enroll from your wallet: invitation (page) | <img src="X02-ca-wallet.png" width="420"> |
| **X3** | Issued certificates (page, top) | <img src="X03-ca-certificates.png" width="420"> |
| **X4** | Sent emails (outbox) (page, top) | <img src="X04-ca-outbox.png" width="420"> |

### Web enrollment (the person starts on the website, the phone finishes it)

| ID | Screen | |
|---|---|---|
| **X10** | Step 1, email | <img src="X10-ca-enroll-1.png" width="420"> |
| **X11** | Step 2, the emailed code | <img src="X11-ca-enroll-2-code.png" width="420"> |
| **X12** | Step 3, connect your wallet (QR and link) | <img src="X12-ca-enroll-3-connect-wallet.png" width="420"> |
| **X13** | Step 4, is this your wallet's key? (fingerprint) | <img src="X13-ca-enroll-4-confirm-key.png" width="420"> |
| **X14** | Step 5, your certificate is ready | <img src="X14-ca-enroll-5-certificate.png" width="420"> |

On the phone at the same time: the wallet asked for the email again (wallet screen **E6**), then showed the same
fingerprint with "Confirm on the website" (**E7**), then "Certificate issued" (as **E5**).

- X12: under the QR is a large dark box with a test-wallet command line.
- X12 → wallet E6: the person has already given and verified their email on the website, but the wallet asks for it
  again.
- X13: the fingerprint is 8 characters. The page and wallet show it in the same monospace style.
- X3/X4: these lists are public pages showing every certificate and email the example CA has issued or sent (it's a
  demo CA).
