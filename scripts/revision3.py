"""Generate deterministic offline protocol vectors. All keys are public test material."""

import base64
import json
import sys
import uuid
from copy import deepcopy
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from urllib.parse import quote

import cbor2
from base58 import b58encode
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier

root = Path(__file__).resolve().parents[1]
out = root / "docs/protocols/revision-3-vectors"
now = 1800000000
service = "did:web:example.org"
status_did = service + ":status"
ca_did = "did:web:ca.example"
email = "test@example.org"
vc = "https://www.w3.org/ns/credentials/v2"
extension = "https://cawg.io/delegation/status/v3"
# Given on a web page, or before the disclosure caveat
earlier_zcap_context = [
    "https://w3id.org/zcap/v1",
    "https://w3id.org/security/data-integrity/v2",
    "https://cawg.io/identity/1.5/delegation/context/",
    extension,
]
zcap_context = [*earlier_zcap_context, "https://cawg.io/delegation/disclosure/v3"]
expired_certs_on_crl = ObjectIdentifier("2.5.29.60")
citizen_card_type = "https://citizens.utopia-world.dev/credentials/CitizenCard/v1"
web_keys = {
    "service": service + "#request",
    "status": status_did + "#key-1",
    "ca": ca_did + "#key-1",
}


def digest(data):
    return sha256(data).digest()


def j(obj):
    # The vectors contain only ASCII keys, strings, booleans and safe integers.
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()


def b(data):
    return base64.b64encode(data).decode()


def u(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def dt(seconds):
    return datetime.fromtimestamp(seconds, UTC)


def iso(seconds):
    return dt(seconds).strftime("%Y-%m-%dT%H:%M:%SZ")


def uid(name):
    return "urn:uuid:" + str(
        uuid.uuid5(uuid.NAMESPACE_URL, "https://example.org/" + name)
    )


def key(name):
    return Ed25519PrivateKey.from_private_bytes(
        digest(("public fixture " + name).encode())
    )


def did(name):
    return (
        "did:key:z"
        + b58encode(b"\xed\x01" + key(name).public_key().public_bytes_raw()).decode()
    )


def kid(name):
    return web_keys.get(name) or did(name) + "#" + did(name)[8:]


def did_document(name):
    method = web_keys[name]
    controller = method.split("#")[0]
    # Consent credentials are issued by the requester's key as a did:key.
    known = {"alsoKnownAs": [did(name)]} if name == "service" else {}
    return {
        "id": controller,
        **known,
        "assertionMethod": [
            {
                "id": method,
                "controller": controller,
                "type": "JsonWebKey2020",
                "publicKeyJwk": {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "x": u(key(name).public_key().public_bytes_raw()),
                },
            }
        ],
    }


document_signing = ObjectIdentifier("1.3.6.1.5.5.7.3.36")


def with_extensions(builder, name, uses):
    """What every certificate has. `uses` is None for the CA."""
    ca = uses is None
    builder = (
        builder.add_extension(x509.BasicConstraints(ca, None), True)
        .add_extension(
            x509.KeyUsage(not ca, False, False, False, False, ca, ca, None, None), True
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key(name).public_key()), False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                key("root").public_key()
            ),
            False,
        )
    )
    return builder if ca else builder.add_extension(x509.ExtendedKeyUsage(uses), False)


def cert(name, serial):
    ca = name == "root"
    subject = x509.Name(
        [
            x509.NameAttribute(
                NameOID.COMMON_NAME,
                "Fixture CA"
                if ca
                else email
                if name != "agent"
                else "agent@example.org",
            )
        ]
    )
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject if ca else authority.subject)
        .serial_number(serial)
        .public_key(key(name).public_key())
        .not_valid_before(dt(now - 86400 if ca else now))
        .not_valid_after(dt(now + 31536000 if ca else now + 864000))
    )
    uses = None if ca else [ExtendedKeyUsageOID.EMAIL_PROTECTION, document_signing]
    builder = with_extensions(builder, name, uses)
    if not ca:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.RFC822Name(
                        subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
                    )
                ]
            ),
            False,
        )
    return builder.sign(key("root"), None)


authority = cert("root", 1)
leaves = {n: cert(n, i) for i, n in enumerate(["wallet", "new", "agent"], 16)}


def der(c):
    return c.public_bytes(Encoding.DER)


def chain(n):
    return [der(leaves[n]), der(authority)]


def attachment(id, value, media="application/json"):
    return {
        "id": id,
        "media_type": media,
        "data": {"base64": u(value)} if isinstance(value, bytes) else {"json": value},
    }


def x5(n="wallet", id="x5c"):
    return attachment(id, list(map(b, chain(n))), "application/pkix-cert")


def key_fingerprint(n):
    spki = key(n).public_key().public_bytes(
        Encoding.DER, PublicFormat.SubjectPublicKeyInfo
    )
    text = digest(spki)[:16].hex().upper()
    return " ".join(text[i : i + 4] for i in range(0, 32, 4))


def data_proof(doc, n, purpose="assertionMethod", **options):
    config = {
        "@context": doc["@context"],
        "type": "DataIntegrityProof",
        "cryptosuite": "eddsa-jcs-2022",
        "verificationMethod": did(n) + "#" + did(n)[8:],
        "proofPurpose": purpose,
        "created": iso(now),
        **options,
    }
    raw = digest(j(config)) + digest(j(doc))
    return dict(config, proofValue="z" + b58encode(key(n).sign(raw)).decode())


def peer(n):
    return "did:peer:2." + n


def statement(msg, excluded):
    return {
        "type": msg["type"].rsplit("/", 1)[0] + "/proof",
        "revision": 3,
        "message": {k: v for k, v in msg.items() if k not in ("attachments", "body")},
        "body_sha256": u(digest(j(msg["body"]))),
        "attachments_sha256": {
            a["id"]: u(digest(j(a["data"])))
            for a in msg.get("attachments", [])
            if a["id"] not in excluded
        },
    }


def message(
    thread,
    kind,
    body,
    attachments=(),
    proofs=None,
    *,
    reverse=False,
    wallet="wallet",
    enroll=False,
):
    family = "cert-enroll" if enroll else "signoff"
    sender, recipient = peer("ca" if enroll else "service"), peer(wallet)
    if reverse:
        sender, recipient = recipient, sender
    m = {
        "id": thread + "-" + kind,
        "type": "https://cawg.io/protocols/cawg-" + family + "/1.0/" + kind,
        "from": sender,
        "to": [recipient],
        "created_time": now,
        "expires_time": now + 300,
        "body": body,
    }
    if kind in ("request", "withdraw", "revoke", "notice"):
        m["id"] = thread
    else:
        m["thid"] = thread
    if kind == "request":
        if thread in ("remote", "accept"):
            m["expires_time"] = now + (900 if thread == "remote" else 600)
        m["pthid"] = thread + "-invitation"
    if attachments or proofs:
        m["attachments"] = list(attachments)
    if proofs:
        s = statement(m, proofs)
        for label, n in proofs.items():
            h = u(j({"alg": "EdDSA", "kid": kid(n)}))
            signature = key(n).sign((h + "." + u(j(s))).encode())
            m["attachments"].append(
                {
                    "id": label,
                    "media_type": "application/json",
                    "data": {"json": s, "jws": h + ".." + u(signature)},
                }
            )
    return m


def challenge(t):
    return u(digest(t.encode()))


def request(t, mode, attachments=(), wallet="wallet", **options):
    body = dict(
        mode=mode,
        purpose="Test " + t,
        requester_did=service,
        challenge=challenge(t),
        x509={"accepted_roots": [u(digest(der(authority)))], "alg": ["Ed25519"]},
        **options,
    )
    return message(
        t, "request", body, attachments, {"requester-proof": "service"}, wallet=wallet
    )


def enrollment(t, method="presentation"):
    renew = method == "renewal"
    n = "new" if renew else "wallet"
    csr = der(
        x509.CertificateSigningRequestBuilder()
        .subject_name(leaves[n].subject)
        .add_extension(x509.SubjectAlternativeName([x509.RFC822Name(email)]), False)
        .sign(key(n), None)
    )
    body = {
        "profile": "participant",
        "identifier": "mailto:" + email,
        "key": did(n),
        "proofing": ["presentation" if renew else method],
    }
    nonce = challenge(t)
    q = {
        "ca_did": ca_did,
        "nonce": nonce,
        "method": method,
        "alg": ["EdDSA"],
    }
    response = {"nonce": nonce}
    proofs = {"proof": n}
    extra = {}
    if renew:
        body["renews"] = "10"
        proofs["prior-proof"] = "wallet"
    elif method == "email-code":
        q["sent_to"] = email
        response["code"] = "482910"
        extra = {
            "email": {
                "to": email,
                "domain": ca_did.split(":")[2],
                "fingerprint": key_fingerprint(n),
                "code": response["code"],
            }
        }
    else:
        q["presentation"] = {"issuers": [did("issuer")], "types": ["EmailCredential"]}
        response["presentation_thid"] = "nested-1"
        record = dict(
            **response,
            applicant=peer("wallet"),
            ca=peer("ca"),
            request_id=t,
            audience=ca_did,
            csr_sha256=u(digest(csr)),
            expires_time=now + 300,
            **{k: body[k] for k in ("profile", "identifier", "key")},
        )
        credential = {
            "@context": [vc],
            "type": ["VerifiableCredential", "EmailCredential"],
            "issuer": did("issuer"),
            "credentialSubject": {"id": did("holder"), "email": email},
        }
        credential["proof"] = data_proof(credential, "issuer")
        vp = {
            "@context": [vc],
            "type": ["VerifiablePresentation"],
            "holder": did("holder"),
            "verifiableCredential": [credential],
        }
        vp["proof"] = data_proof(
            vp, "holder", "authentication", challenge=nonce, domain=ca_did
        )
        extra = {
            "pending": record,
            "nested": {
                "thid": "nested-1",
                "pthid": t,
                "from": peer("wallet"),
                "to": [peer("ca")],
                "presentation": vp,
            },
        }
    serial = format(leaves[n].serial_number, "x")
    pem = leaves[n].public_bytes(Encoding.PEM) + authority.public_bytes(Encoding.PEM)
    return dict(
        **extra,
        messages=[
            message(
                t,
                "request",
                body,
                [attachment("csr", csr, "application/pkcs10")],
                reverse=True,
                enroll=True,
            ),
            message(t, "challenge", q, proofs={"ca-proof": "ca"}, enroll=True),
            message(t, "response", response, proofs=proofs, reverse=True, enroll=True),
            message(
                t,
                "issue",
                {"serial": serial, "not_after": iso(now + 864000)},
                [attachment("chain", pem, "application/pem-certificate-chain")],
                enroll=True,
            ),
            message(t, "ack", {"serial": serial}, reverse=True, enroll=True),
        ],
    )


def status(index):
    return {
        "statusListIssuer": status_did,
        "statusListIndex": str(index),
        "statusListCredential": "https://example.org/status/1",
    }


def card():
    doc = {
        "@context": [vc],
        "type": ["VerifiableCredential", "NameCard"],
        "issuer": did("issuer"),
        "validFrom": iso(now),
        "validUntil": iso(now + 31536000),
        "credentialStatus": {
            "type": "BitstringStatusListEntry",
            "statusPurpose": "revocation",
            "statusListIndex": "5",
            "statusListCredential": "https://cards.example/status/1",
        },
        "credentialSubject": {"id": did("holder"), "name": "Test Person"},
    }
    return dict(doc, proof=data_proof(doc, "issuer"))


def disclosure(mode, evidence=None, by=service):
    caveat = {
        "type": "CawgDelegationDisclosure",
        "delegationService": by,
        "attribution": mode,
    }
    if mode == "pseudonymous":
        return caveat
    if isinstance(evidence, dict):
        return dict(caveat, evidenceType="card", evidenceDigest=u(digest(j(evidence))))
    return dict(caveat, evidenceType="x5c", evidenceDigest=u(digest(j(evidence))))


# Gzipped here and not by the script: other zlib versions give other bytes
empty_list = (
    "uH4sIAAAAAAAC_-3BMQEAAADCoPVPbQwfoAAAAAAAAAAAAAAAAAAAAIC3AYbSVKsAQAAA"
)
fifth_revoked = (
    "uH4sIAAAAAAAC_-3BIQEAAAACIIP_NzvDAjQAAAAAAAAAAAAAAAAAAADA2wC5foOwAEAAAA"
)


def card_status_list(encoded=empty_list, start=now, made=None):
    """What the card's issuer said of its cards for a day. `made` is when it signed, if not at the start."""
    url = "https://cards.example/status/1"
    doc = {
        "@context": [vc],
        "id": url,
        "type": ["VerifiableCredential", "BitstringStatusListCredential"],
        "issuer": did("issuer"),
        "validFrom": iso(start),
        "validUntil": iso(start + 86400),
        "credentialSubject": {
            "id": url + "#list",
            "type": "BitstringStatusList",
            "statusPurpose": "revocation",
            "encodedList": encoded,
        },
    }
    return dict(doc, proof=data_proof(doc, "issuer", created=iso(made or start)))


cards = [{"issuer": did("issuer"), "type": "NameCard"}]


def zcap(mode, index, by_card=False):
    t = "zcap-" + ("card-" if by_card else "") + mode
    signer = "holder" if by_card else "wallet"
    principal = signer if mode == "public" else "fresh" + (" card" if by_card else "")
    evidence = attachment("card", card(), "application/vc") if by_card else x5()
    # Only a card holder can be unlinked.
    link = {"link_url": "https://example.org/link/" + str(index)} if by_card else {}
    target = did(principal)
    parent = "urn:zcap:root:" + quote(target, safe="")
    d = {
        "format": "zcap",
        "agent": did("agent"),
        "delegate_type": "cawg.human",
        "delegate_name": "Fixture agent",
        "allowed_action": ["cawg.editor"],
        "valid_until": iso(now + 86400),
        "status": status(index),
    }
    cap = {
        "@context": zcap_context,
        "id": uid(t),
        "invocationTarget": target,
        "parentCapability": parent,
        "controller": d["agent"],
        "allowedAction": d["allowed_action"],
        "expires": d["valid_until"],
        "caveat": [
            {
                "type": "CawgDelegatePolicy",
                "delegateType": d["delegate_type"],
                "delegateName": d["delegate_name"],
            },
            dict(
                type="CawgDelegationStatus", statusPurpose="revocation", **d["status"]
            ),
            disclosure(mode, evidence["data"]["json"]),
        ],
    }
    cap["proof"] = data_proof(
        cap, principal, "capabilityDelegation", capabilityChain=[parent]
    )
    proofs = {"proof": signer}
    if mode != "public":
        proofs["principal-proof"] = principal
    return {
        "messages": [
            request(
                t,
                "delegate",
                cards=cards,
                delegation=d,
            ),
            message(
                t,
                "grant",
                {
                    "challenge": challenge(t),
                    "attribution": mode,
                    "signer_key": did(signer),
                    "principal_key": target,
                },
                [attachment("delegation", cap), evidence],
                proofs,
                reverse=True,
            ),
            message(
                t,
                "ack",
                {
                    "status": "granted",
                    "attribution": mode,
                    "grant_id": uid(t),
                    "delegation_url": "https://example.org/grants/" + str(index),
                    **link,
                },
            ),
        ]
    }


def revocation_date(revoked_at, index=5, by="issuer", **more):
    url = "https://cards.example/status/1"
    doc = {
        "@context": [vc, "https://cawg.io/delegation/revocation-date/v3"],
        "id": url + "/dates/" + str(index),
        "type": ["VerifiableCredential", "RevocationDateCredential"],
        "issuer": did("issuer"),
        "validFrom": iso(revoked_at),
        "credentialSubject": {
            "id": url,
            "type": "RevocationDate",
            "statusListIndex": str(index),
            "revokedAt": iso(revoked_at),
            **more,
        },
    }
    return dict(doc, proof=data_proof(doc, by, created=iso(revoked_at)))


def card_evidence():
    """ICA credentials as a file verifier reads them, with the outcome it must report."""
    citizen = json.loads((out / "citizen-card.json").read_text())
    citizen_card, signed_at = citizen["card"], now + 60
    name_card, certificates = card(), list(map(b, chain("wallet")))
    ada = {
        "type": "cawg.document_verification",
        "name": "Ada Example",
        "provider": {"id": "https://cards.example", "name": "Example Card Office"},
        "verifiedAt": iso(now),
    }
    unnamed = {
        "type": "dev.utopia-world.pseudonym",
        "provider": {"id": "https://example.org", "name": "Example service"},
        "verifiedAt": iso(now),
    }

    def credential(
        t, principal, caveats, evidence=(), identity=ada, issuer=service, others=(), used_as=None,
        granted=("cawg.editor",), action="cawg.editor", role="cawg.editor", invoked=now,
    ):
        target = did(principal)
        parent = "urn:zcap:root:" + quote(target, safe="")
        context = zcap_context if caveats else earlier_zcap_context
        cap = {
            "@context": context,
            "id": uid("card-evidence-" + t),
            "invocationTarget": target,
            "parentCapability": parent,
            "controller": did("agent"),
            "allowedAction": list(granted),
            "expires": iso(now + 86400),
            "caveat": [
                {
                    "type": "CawgDelegatePolicy",
                    "delegateType": "cawg.ai_agent",
                    "delegateName": "Fixture agent",
                },
                dict(
                    type="CawgDelegationStatus", statusPurpose="revocation", **status(20)
                ),
                *caveats,
            ],
        }
        cap["proof"] = data_proof(
            cap, principal, "capabilityDelegation", capabilityChain=[parent]
        )
        asset = {
            "referenced_assertions": [
                {
                    "url": "self#jumbf=c2pa.assertions/c2pa.hash.data",
                    "hash": b(digest(b"card evidence asset")),
                }
            ],
            "sig_type": "cawg.identity_claims_aggregation",
            "role": [role],
        }
        invocation = {
            "@context": used_as or context,
            "id": uid("card-evidence-use-" + t),
            "type": "CawgSignerPayloadInvocation",
            "c2paAsset": asset,
        }
        invocation["proof"] = data_proof(
            invocation,
            "agent",
            "capabilityInvocation",
            invocationTarget=target,
            capabilityAction=action,
            capability=cap,
            created=iso(invoked),
        )
        return {
            "@context": [
                vc,
                "https://cawg.io/identity/1.1/ica/context/",
                "https://cawg.io/identity/1.5/delegation/context/",
            ],
            "type": ["VerifiableCredential", "IdentityClaimsAggregationCredential"],
            "issuer": issuer,
            "validFrom": iso(now),
            "credentialSubject": {
                "id": target,
                "verifiedIdentities": [identity, *others],
                "c2paAsset": asset,
            },
            "evidence": [
                {"type": ["CawgDelegationEvidence"], "invocation": invocation},
                *evidence,
            ],
        }

    def shown(value, **more):
        return {"type": ["CawgPrincipalCardEvidence"], "card": value, **more}

    def signed(by="issuer", **changes):
        doc = {k: v for k, v in card().items() if k != "proof"} | changes
        return dict(doc, proof=data_proof(doc, by))

    later = {
        "checked_at": iso(now + 7210),
        "status_list": card_status_list(start=now + 7200),
        "revocation_date": None,
        "crl": crl(start=now + 7200),
        # No key of this issuer is left to sign a list with
        "supplied": {citizen_card["credentialStatus"]["id"]: "active"},
    }

    def dated(revoked_at, **more):
        return {
            "status_list": card_status_list(fifth_revoked, now + 7200),
            "revocation_date": revocation_date(revoked_at, **more),
        }

    test_person = dict(ada, name="Test Person")
    by_service = {"id": "https://example.org", "name": "Example service"}
    certified = {
        "type": "dev.utopia-world.certificate",
        "name": email,
        "provider": by_service,
        "verifiedAt": iso(now),
    }
    citizen_office = {
        "id": "https://citizens.utopia-world.dev",
        "name": "Utopia Citizenship Office",
    }
    ada_citizen = dict(ada, provider=citizen_office)
    chain_evidence = {
        "type": ["CawgPrincipalCertificateEvidence"],
        "x5c": certificates,
    }
    cases = []

    def case(title, outcome, *args, later=None, **kwargs):
        made = credential(str(len(cases)), *args, **kwargs)
        cases.append(
            {
                "case": title,
                "outcome": outcome,
                **({"later": later} if later else {}),
                "credential": made,
            }
        )

    def by_card(title, outcome, value, **kwargs):
        case(
            title,
            outcome,
            kwargs.pop("principal", "holder"),
            [disclosure("public", value)],
            [shown(value, **kwargs.pop("more", {}))],
            kwargs.pop("identity", test_person),
            **kwargs,
        )

    public_citizen = [disclosure("public", citizen_card)]
    by_card(
        "a Citizen Card",
        "confirmed",
        citizen_card,
        principal="citizen",
        identity=ada_citizen,
    )
    by_card("a name card", "confirmed", name_card)
    case(
        "a certificate",
        "confirmed",
        "wallet",
        [disclosure("public", certificates)],
        [chain_evidence],
        certified,
    )
    case("the card was left out", "invalid", "citizen", public_citizen, (), ada_citizen)
    case(
        "two cards",
        "invalid",
        "citizen",
        public_citizen,
        [shown(citizen_card), shown(citizen_card)],
        ada_citizen,
    )
    case(
        "a certificate instead of the card",
        "invalid",
        "citizen",
        public_citizen,
        [chain_evidence],
        ada_citizen,
    )
    renamed = deepcopy(citizen_card)
    renamed["credentialSubject"]["given_name"] = "Eve"
    case(
        "the card was changed after approval",
        "invalid",
        "citizen",
        public_citizen,
        [shown(renamed)],
        dict(ada_citizen, name="Eve Example"),
    )
    case(
        "another good card of the same person, not the approved one",
        "invalid",
        "holder",
        [disclosure("public", name_card)],
        [shown(signed(validFrom=iso(now - 1)))],
        test_person,
    )
    by_card("the card of somebody else", "invalid", citizen_card, identity=ada_citizen)
    by_card("another name than the card's", "invalid", name_card, identity=ada)
    by_card(
        "the card ended before signing", "invalid", signed(validUntil=iso(now + 30))
    )
    by_card(
        "the card says more than the name",
        "invalid",
        signed(
            credentialSubject={
                "id": did("holder"),
                "name": "Test Person",
                "birth_date": "1990-01-01",
            }
        ),
    )
    forged = signed()
    forged["proof"] = dict(forged["proof"], proofValue=name_card["proof"]["proofValue"])
    forged["validFrom"] = iso(now - 2)
    by_card("the card's proof doesn't match", "invalid", forged)
    by_card(
        "a card of an issuer the verifier doesn't trust",
        "undetermined",
        signed("stranger", issuer=did("stranger")),
    )
    by_card(
        "a card of an untrusted issuer, and another name",
        "invalid",
        signed("stranger", issuer=did("stranger")),
        identity=ada,
    )
    by_card(
        "an extra member in the card's status entry",
        "invalid",
        signed(
            credentialStatus=dict(name_card["credentialStatus"], note="UT-00000001")
        ),
    )
    by_card(
        "the card was revoked before signing",
        "invalid",
        name_card,
        later=dated(now + 30),
    )
    by_card(
        "a status list in the file, beside the card",
        "invalid",
        name_card,
        more={"statusList": card_status_list()},
    )
    by_card(
        "the card was revoked after signing",
        "confirmed",
        name_card,
        later=dated(now + 3600),
    )
    by_card(
        "revoked after signing, for a key compromised before it",
        "invalid",
        name_card,
        later=dated(now + 3600, keyCompromised=True, compromisedSince=iso(now + 30)),
    )
    by_card(
        "revoked after signing, for a key compromised after it",
        "confirmed",
        name_card,
        later=dated(now + 3600, keyCompromised=True, compromisedSince=iso(now + 90)),
    )
    by_card(
        "revoked after signing for a compromised key, since an unknown time",
        "undetermined",
        name_card,
        later=dated(now + 3600, keyCompromised=True),
    )
    by_card(
        "the card is revoked, without a date",
        "undetermined",
        name_card,
        later={
            "status_list": card_status_list(fifth_revoked, now + 7200),
            "revocation_date": None,
        },
    )
    by_card(
        "the card is revoked, and its date can't be fetched",
        "undetermined",
        name_card,
        later=dict(dated(now + 3600), revocation_date="unavailable"),
    )
    by_card(
        "the card is revoked, and the date is another card's",
        "undetermined",
        name_card,
        later=dict(
            dated(now + 3600), revocation_date=revocation_date(now + 3600, index=6)
        ),
    )
    by_card(
        "the card is good, so its date doesn't matter",
        "confirmed",
        name_card,
        later={"revocation_date": "unavailable"},
    )
    early = {
        "checked_at": iso(now + 600),
        "status_list": card_status_list(),
    }
    by_card(
        "the latest list is from before signing",
        "provisionally_confirmed",
        name_card,
        later=early,
    )
    by_card(
        "the list is from before signing, and the name is another",
        "invalid",
        name_card,
        identity=ada,
        later=early,
    )
    by_card(
        "a list dated after signing that was made before it",
        "provisionally_confirmed",
        name_card,
        later={"status_list": card_status_list(start=now + 7200, made=now)},
    )
    by_card(
        "revoked in a list from before signing, with a date after signing",
        "undetermined",
        name_card,
        later=dict(
            dated(now + 300),
            checked_at=iso(now + 600),
            status_list=card_status_list(fifth_revoked),
        ),
    )
    by_card(
        "the revocation date is by somebody else",
        "undetermined",
        name_card,
        later=dict(
            dated(now + 3600),
            revocation_date=revocation_date(now + 3600, by="stranger"),
        ),
    )
    by_card(
        "the card's status list can't be fetched",
        "undetermined",
        name_card,
        later={"status_list": "unavailable"},
    )
    by_card(
        "the card's status list has ended",
        "undetermined",
        name_card,
        later={"status_list": card_status_list(start=now - 86400)},
    )

    def by_certificate(title, outcome, identity=certified, **later):
        case(
            title,
            outcome,
            "wallet",
            [disclosure("public", certificates)],
            [chain_evidence],
            identity,
            later=later,
        )

    compromised = x509.ReasonFlags.key_compromise
    after = now + 7200
    ended = now + 900000
    by_certificate(
        "the certificate was revoked before signing",
        "invalid",
        crl=crl(now + 30, start=after),
    )
    by_certificate(
        "the certificate was revoked after signing",
        "confirmed",
        crl=crl(now + 3600, start=after),
    )
    by_certificate(
        "the certificate was revoked after signing for a compromised key, since an unknown time",
        "undetermined",
        crl=crl(now + 3600, start=after, reason=compromised),
    )
    by_certificate(
        "the certificate was revoked after signing, for a key compromised before it",
        "invalid",
        crl=crl(now + 3600, start=after, reason=compromised, invalid_from=now + 30),
    )
    by_certificate(
        "the latest CRL is from before signing, and still current",
        "provisionally_confirmed",
        crl=crl(),
        checked_at=iso(now + 600),
    )
    by_certificate(
        "revoked in a CRL from before signing, with a date after signing",
        "undetermined",
        crl=crl(now + 300),
        checked_at=iso(now + 600),
    )
    by_certificate("the CRL can't be fetched", "undetermined", crl="unavailable")
    by_certificate(
        "the CRL can't be fetched, and the name is another",
        "invalid",
        dict(certified, name="other@example.org"),
        crl="unavailable",
    )
    by_certificate(
        "the latest CRL is not current any more", "undetermined", crl=crl()
    )
    by_certificate(
        "only a delta CRL", "undetermined", crl=crl(start=after, delta=True)
    )
    by_certificate(
        "the certificate has ended, and the CRL doesn't keep ended ones",
        "undetermined",
        crl=crl(start=ended),
        checked_at=iso(ended + 10),
    )
    by_certificate(
        "the certificate has ended, and the CRL keeps ended ones",
        "confirmed",
        crl=crl(start=ended, keeps_from=now - 86400),
        checked_at=iso(ended + 10),
    )
    case(
        "another chain than the approved one, with the same leaf",
        "invalid",
        "wallet",
        [disclosure("public", certificates)],
        [dict(chain_evidence, x5c=certificates[:1])],
        certified,
    )

    def other_certificate(
        name, principal, common_names, uri, outcome, shown_name, use=document_signing
    ):
        builder = (
            x509.CertificateBuilder()
            .subject_name(
                x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, n) for n in common_names])
            )
            .issuer_name(authority.subject)
            .serial_number(40 + len(cases))
            .public_key(key(principal).public_key())
            .not_valid_before(dt(now))
            .not_valid_after(dt(now + 864000))
            .add_extension(
                x509.SubjectAlternativeName([x509.UniformResourceIdentifier(uri)]),
                critical=not common_names,
            )
        )
        leaf = with_extensions(builder, principal, [use]).sign(key("root"), None)
        x5c = [b(der(leaf)), certificates[1]]
        case(
            name,
            outcome,
            principal,
            [disclosure("public", x5c)],
            [dict(chain_evidence, x5c=x5c)],
            dict(certified, name=shown_name),
        )

    long_did = "did:web:people.example:" + "a-long-name-" * 5 + "1"
    other_certificate(
        "a certificate for a DID that is too long for a common name",
        "did-person",
        [],
        long_did,
        "confirmed",
        long_did,
    )
    other_certificate(
        "the same, and another name",
        "did-person",
        [],
        long_did,
        "invalid",
        "Ada Example",
    )
    other_certificate(
        "a certificate that gives no name by the rules",
        "did-person",
        ["Ada Example", "Eve Example"],
        "did:web:people.example",
        "undetermined",
        "Ada Example",
    )
    other_certificate(
        "the certificate of a service, not a person",
        "did-person",
        ["Example service"],
        "https://example.org",
        "invalid",
        "Example service",
    )
    other_certificate(
        "a certificate for email only",
        "did-person",
        ["did:web:people.example"],
        "did:web:people.example",
        "invalid",
        "did:web:people.example",
        ExtendedKeyUsageOID.EMAIL_PROTECTION,
    )
    elsewhere = service + ":other"
    case(
        "issued by another service on the same host",
        "invalid",
        "holder",
        [disclosure("public", name_card)],
        [shown(name_card)],
        test_person,
        issuer=elsewhere,
    )
    case(
        "no name, issued by another service on the same host",
        "invalid",
        "fresh",
        [disclosure("pseudonymous")],
        identity=unnamed,
        issuer=elsewhere,
    )
    case(
        "a second identity beside the confirmed one",
        "invalid",
        "holder",
        [disclosure("public", name_card)],
        [shown(name_card)],
        test_person,
        others=[ada],
    )
    more = {"username": "ada", "uri": "https://social.example/ada"}
    by_card(
        "a username and a profile beside the confirmed name",
        "invalid",
        name_card,
        identity=dict(test_person, **more),
    )
    by_card(
        "another provider than the card's",
        "invalid",
        name_card,
        identity=dict(test_person, provider=citizen_office),
    )
    case(
        "a username and a profile of a person without a name",
        "invalid",
        "fresh",
        [disclosure("pseudonymous")],
        identity=dict(unnamed, **more),
    )
    case(
        "a username and a profile, without a disclosure caveat",
        "invalid",
        "fresh",
        [],
        identity=dict(ada, **more),
    )
    case(
        "an invocation with another context than its ZCAP",
        "invalid",
        "fresh",
        [disclosure("pseudonymous")],
        identity=unnamed,
        used_as=earlier_zcap_context,
    )
    for title, use in (
        ("a role that was not delegated", dict(action="cawg.creator", role="cawg.creator")),
        (
            "an invocation for another role than the file's",
            dict(granted=("cawg.editor", "cawg.creator"), role="cawg.creator"),
        ),
        ("an invocation from before the ZCAP", dict(invoked=now - 10)),
    ):
        case(title, "invalid", "fresh", [disclosure("pseudonymous")], identity=unnamed, **use)
    case("no name, and none given", "not_named", "fresh", [disclosure("pseudonymous")], identity=unnamed)
    case("a name that was to be left out", "invalid", "fresh", [disclosure("pseudonymous")])
    case(
        "a card that was to be left out",
        "invalid",
        "holder",
        [disclosure("pseudonymous")],
        [shown(name_card)],
        unnamed,
    )
    case(
        "a digest in a grant without a name",
        "invalid",
        "holder",
        [dict(disclosure("public", name_card), attribution="pseudonymous")],
        identity=unnamed,
    )
    case("two disclosure caveats", "invalid", "fresh", [disclosure("pseudonymous")] * 2, identity=unnamed)
    case("no disclosure caveat, a name", "asserted", "fresh", [])
    case("no disclosure caveat, no name", "not_named", "fresh", [], identity=unnamed)
    case(
        "no disclosure caveat, but a card",
        "invalid",
        "holder",
        [],
        [shown(name_card)],
        test_person,
    )
    return {
        "signed_at": iso(signed_at),
        "trusted": {
            "cards": [
                {"issuer": citizen["issuer"]["id"], "type": citizen_card_type},
                *cards,
            ],
            "root": b(der(authority)),
        },
        "did_documents": [citizen["issuer"]],
        "later": later,
        "cases": cases,
    }


def remote():
    t = "remote"
    a = "accept"
    d = {
        "agent": did("agent"),
        "scope": {
            "domain": "identity",
            "production": "urn:example:production",
            "uses": ["editorial"],
        },
        "valid_from": iso(now),
        "valid_until": iso(now + 86400),
        "status": status(1),
    }
    principal = "mailto:" + email
    doc = {
        "@context": [vc, "https://cawg.io/delegation/v1", extension],
        "type": ["VerifiableCredential", "CawgDelegationCredential"],
        "id": uid(t),
        "issuer": did("wallet"),
        "validFrom": d["valid_from"],
        "validUntil": d["valid_until"],
        "credentialSubject": {
            "id": d["agent"],
            "principal": principal,
            "scope": d["scope"],
            "onwardDelegation": False,
        },
        "credentialStatus": dict(
            id=d["status"]["statusListCredential"] + "#1",
            type="BitstringStatusListEntry",
            statusPurpose="revocation",
            **d["status"],
        ),
        "evidence": [
            {"type": "CawgSignoffRequest", "request": t, "challenge": challenge(t)}
        ],
    }
    proofs = [data_proof(doc, n) for n in ("wallet", "agent")]
    pending, complete = [
        attachment("delegation", dict(doc, proof=proofs[:i]), "application/vc")
        for i in (1, 2)
    ]
    ack = {"status": "granted", "grant_id": uid(t)}
    return {
        "messages": [
            request(t, "delegate", delegation=d),
            message(
                t,
                "grant",
                {"challenge": challenge(t), "signer_key": did("wallet")},
                [pending, x5()],
                {"proof": "wallet"},
                reverse=True,
            ),
            request(
                a,
                "accept",
                [pending, x5(id="principal_x5c")],
                wallet="agent",
                delegation=dict(d, principal=principal),
            ),
            message(
                a,
                "acceptance",
                {
                    "challenge": challenge(a),
                    "grant_id": uid(t),
                    "signer_key": did("agent"),
                },
                [complete, x5("agent")],
                {"proof": "agent"},
                reverse=True,
                wallet="agent",
            ),
            message(a, "ack", ack, [complete], wallet="agent"),
            message(t, "ack", ack, [complete]),
        ]
    }


def revoke(kind):
    field = "grant_id" if kind == "revoke" else "consent_id"
    body = {field: uid("remote" if kind == "revoke" else "consent")}
    return {
        "stored": dict(**body, authorized_key=did("wallet")),
        "messages": [
            message(kind, kind, body, proofs={"proof": "wallet"}, reverse=True),
            message(kind, "ack", dict(status="revoked", **body)),
        ],
    }


def ca_revoke():
    """The CA tells the wallet. The key is one of the DID stored at enrollment."""
    return {
        "stored": {"serial": "10", "ca_did": ca_did, "peer": peer("ca")},
        "messages": [
            message(
                "cert-revoke-ca",
                "revoke",
                {"serial": "10", "reason": "keyCompromise"},
                proofs={"proof": "ca"},
                enroll=True,
            )
        ],
    }


def box(name, data):
    return (len(data) + 8).to_bytes(4, "big") + name + data


def payload(label, data):
    kind = b"json" if label in ("cawg.consent", "cawg.delegation") else b"cbor"
    desc = (
        kind
        + bytes.fromhex("00110010800000aa00389b71")
        + b"\x03"
        + label.encode()
        + b"\0"
    )
    return box(b"jumd", desc) + box(kind, j(data) if kind == b"json" else cbor2.dumps(data))


salt = digest(b"synthetic salt")
agreement = {"term": "one year", "fee": "100"}
terms_digest = {"alg": "sha256", "digest": b(digest(salt + j(agreement)))}


def private_terms(id="agreement"):
    return attachment(id, {"salt": b(salt), "agreement": agreement})


def binding():
    original = (out / "original.jpg").read_bytes()
    return {
        "bindingType": "c2pa.hash.data",
        "alg": "sha256",
        "hash": b(digest(original)),
    }


def consent(t, issuer, subject, index, **extra):
    """A consent credential without proofs."""
    entry = status(index)
    return {
        "@context": [vc, "https://cawg.io/consent/v1", extension],
        "type": ["VerifiableCredential", "CawgConsentCredential"],
        "id": uid(t + "-consent"),
        "issuer": did(issuer),
        "validFrom": iso(now),
        "credentialSchema": [
            {
                "id": "https://cawg.io/consent/schemas/cawg-consent-credential.schema.json",
                "type": "JsonSchema",
            }
        ],
        "credentialSubject": {
            "id": subject,
            "consentDomain": "identity",
            "assetBinding": binding(),
            "privateTermsDigest": terms_digest,
            "consent": {"permittedUses": ["editorial"]},
        },
        "credentialStatus": dict(
            id=entry["statusListCredential"] + "#" + str(index),
            type="BitstringStatusListEntry",
            statusPurpose="revocation",
            **entry,
        ),
        **extra,
    }


def signed(doc, *names, **options):
    """Adds one proof per name, each over the credential without its proofs."""
    unsigned = {k: v for k, v in doc.items() if k != "proof"}
    added = [data_proof(unsigned, n, **options) for n in names]
    return dict(doc, proof=doc.get("proof", []) + added)


def sign_file(
    t,
    level,
    n="wallet",
    mode="direct",
    extra=(),
    request_attachments=(),
    consent_attachments=(),
    ack_fields=None,
    **options,
):
    """request to ack for one file. `extra` maps JSON assertion labels to contents."""
    extra = dict(extra)
    original = (out / "original.jpg").read_bytes()
    # JPEG APP11 slot. The output is an opaque digest sample, not a C2PA claim.
    slot = b"\xff\xeb\x10\x02" + bytes(4096)
    layout = original[:2] + slot + original[2:]
    action = "c2pa.actions.v2"
    hard = "c2pa.hash.data"
    actions = {"actions": [{"action": "c2pa.opened"}]}
    boxes = {
        action: payload(action, actions),
        hard: payload(
            hard,
            {
                "exclusions": [{"start": 2, "length": len(slot)}],
                "alg": "sha256",
                "hash": digest(original),
                "pad": b"",
            },
        ),
        **{k: payload(k, v) for k, v in extra.items()},
    }
    signer = {
        "referenced_assertions": [
            {"url": "self#jumbf=c2pa.assertions/" + k, "hash": digest(v)}
            for k, v in (reversed(boxes.items()) if level == "all" else boxes.items())
        ],
        "sig_type": "cawg.x509.cose",
    }
    if "role" in options:
        signer["role"] = options["role"]
    protected = cbor2.dumps({1: -8, 33: chain(n)})
    to_sign = cbor2.dumps(["Signature1", protected, b"", cbor2.dumps(signer)])
    sig = key(n).sign(to_sign)
    cose = cbor2.dumps(cbor2.CBORTag(18, [protected, {}, None, sig]))
    identity = cbor2.dumps(
        {"signer_payload": signer, "signature": cose, "pad1": bytes(16)}
    )
    output = layout[:6] + identity + layout[6 + len(identity) :]
    evidence, before_consent = [], []
    if level != "preview":
        evidence = [
            attachment("asset-layout", layout, "image/jpeg"),
            attachment(hard, boxes[hard], "application/x-jumbf-payload"),
        ]
    if "cawg.consent" in extra:
        # Before the consent, and then not again
        evidence, before_consent = [], evidence
    if level == "all":
        evidence += [
            attachment(k, boxes[k], "application/x-jumbf-payload")
            for k in boxes
            if k != hard
        ]
    asset = {
        "format": "image/jpeg",
        "sha256": u(digest(original)),
        "thumbnail": "#thumb",
    }
    ack = {
        "status": "signed",
        "identity_label": "cawg.identity",
        "manifest_label": uid(t),
        "asset_sha256": u(digest(output)),
        **(ack_fields or {}),
    }
    return {
        "output_sample": u(output),
        "messages": [
            request(
                t,
                mode,
                [
                    attachment("thumb", original, "image/jpeg"),
                    *request_attachments,
                    *before_consent,
                ],
                wallet=n,
                asset=asset,
                assertions=[{"label": action, "summary": "Opened"}]
                + [{"label": k, "summary": "Fixture " + k} for k in extra],
                **options,
            ),
            message(
                t,
                "consent",
                {"challenge": challenge(t), "signer_key": did(n)},
                [x5(n), *consent_attachments],
                {"proof": n},
                reverse=True,
                wallet=n,
            ),
            message(
                t,
                "sign-request",
                {"alg": "Ed25519", "to_be_signed": u(to_sign)},
                evidence,
                wallet=n,
            ),
            message(t, "signature", {"signature": u(sig)}, reverse=True, wallet=n),
            message(
                t,
                "ack",
                ack,
                [attachment("identity", identity, "application/cbor")],
                wallet=n,
            ),
        ],
    }


def direct(level):
    return sign_file("direct-" + level, level)


def direct_consent():
    t = "direct-consent"
    issued = signed(consent(t, "service", "mailto:" + email, 5), "service")
    cosigned = signed(issued, "wallet")
    return sign_file(
        t,
        "all",
        extra={"cawg.consent": {"credentials": [cosigned]}},
        request_attachments=[
            attachment("consent", issued, "application/vc"),
            private_terms(),
        ],
        consent_attachments=[attachment("consent", cosigned, "application/vc")],
        role=["cawg.creator"],
        consent="#consent",
    )


def delegated():
    """The agent of the remote grant signs, and consents for the principal."""
    t = "delegated"
    grant = remote()["messages"]
    params = grant[2]["body"]["delegation"]
    countersigned = grant[-1]["attachments"][0]
    doc = countersigned["data"]["json"]
    issued = signed(
        consent(
            t,
            "service",
            params["principal"],
            6,
            evidence=[{"type": "DelegationEvidence", "delegationCredential": doc}],
        ),
        "service",
    )
    cosigned = signed(issued, "agent")
    assertion = {
        "delegation": doc,
        "principal_x5c": x5()["data"]["json"],
        "status_check": {
            "statusListCredential": params["status"]["statusListCredential"],
            "statusListIndex": params["status"]["statusListIndex"],
            "checked_at": iso(now),
            "result": "active",
            "checked_by": service,
        },
        "use": params["scope"],
    }
    v = sign_file(
        t,
        "all",
        "agent",
        "delegated",
        extra={
            "cawg.consent": {"credentials": [cosigned]},
            "cawg.delegation": assertion,
        },
        request_attachments=[
            countersigned,
            attachment("consent", issued, "application/vc"),
            private_terms(),
        ],
        consent_attachments=[
            attachment("consent", cosigned, "application/vc"),
            countersigned,
        ],
        ack_fields={"grant_id": doc["id"]},
        delegation=params,
        role=["cawg.creator"],
        consent="#consent",
    )
    ack = v["messages"][-1]["body"]
    v["messages"].append(
        message(
            "delegated-notice",
            "notice",
            {
                "grant_id": doc["id"],
                "asset_sha256": ack["asset_sha256"],
                "manifest_label": ack["manifest_label"],
                "signed_at": iso(now),
                "agent": did("agent"),
            },
        )
    )
    return v


def answer(t, request_message, n, attachments):
    """consent and ack for the modes that sign no file."""
    return {
        "messages": [
            request_message,
            message(
                t,
                "consent",
                {"challenge": challenge(t), "signer_key": did(n)},
                attachments,
                {"proof": n},
                reverse=True,
                wallet=n,
            ),
            message(t, "ack", {"status": "signed"}, wallet=n),
        ]
    }


def identify():
    t = "identify"
    return answer(
        t,
        request(t, "identify", wallet="holder", cards=cards),
        "holder",
        [attachment("card", card(), "application/vc")],
    )


def cosign(stage):
    """The one who asks signs first, then the one who consents, with a card."""
    t = "cosign-" + stage
    doc = consent("cosign", "wallet", "https://example.org/p/abc", 7)
    asked = signed(doc, "wallet")
    if stage == "issuer":
        n, before, after = "wallet", doc, asked
    else:
        n, before = "holder", asked
        identity = {"type": "credential", "credential": card()}
        after = signed(asked, n, signerIdentity=identity)
    original = (out / "original.jpg").read_bytes()
    return answer(
        t,
        request(
            t,
            "cosign",
            [
                attachment("thumb", original, "image/jpeg"),
                attachment("credential-0", before, "application/vc"),
                private_terms("agreement-0"),
            ],
            wallet=n,
            asset={
                "format": "image/jpeg",
                "sha256": u(digest(original)),
                "thumbnail": "#thumb",
                "binding": binding(),
            },
            **({"cards": cards} if n == "holder" else {"signer_key": did(n)}),
        ),
        n,
        ([x5()] if n == "wallet" else [])
        + [attachment("credential-0", after, "application/vc")],
    )


def crl(
    revoked=None, start=now, reason=None, invalid_from=None, delta=False, keeps_from=None
):
    builder = (x509.CertificateRevocationListBuilder()
               .issuer_name(authority.subject)
               .last_update(dt(start))
               .next_update(dt(start + 3600)))
    if revoked:
        entry = (x509.RevokedCertificateBuilder()
                 .serial_number(leaves["wallet"].serial_number)
                 .revocation_date(dt(revoked)))
        if reason:
            entry = entry.add_extension(x509.CRLReason(reason), critical=False)
        if invalid_from:
            # The library wants this one without a time zone
            at = dt(invalid_from).replace(tzinfo=None)
            entry = entry.add_extension(x509.InvalidityDate(at), critical=False)
        builder = builder.add_revoked_certificate(entry.build())
    if delta:
        builder = builder.add_extension(x509.DeltaCRLIndicator(1), critical=True)
    if keeps_from:
        # A GeneralizedTime
        when = dt(keeps_from).strftime("%Y%m%d%H%M%SZ").encode()
        value = x509.UnrecognizedExtension(expired_certs_on_crl, b"\x18\x0f" + when)
        builder = builder.add_extension(value, critical=False)
    return b(der(builder.sign(key("root"), None)))


def vectors():
    yield (
        "agreement",
        {
            "salt": b(salt),
            "agreement": agreement,
            "privateTermsDigest": terms_digest,
        },
    )
    yield (
        "trust",
        {
            "now": now + 10,
            "requester": did_document("service"),
            "status_authority": did_document("status"),
            "ca": did_document("ca"),
            "root": b(der(authority)),
            "status": "active",
            "wallet_leaf": b(der(leaves["wallet"])),
            "active_crl": crl(),
            "revoked_crl": crl(now),
        },
    )
    yield "enrollment", enrollment("enrollment")
    yield "renewal", enrollment("renewal", "renewal")
    yield "email-code", enrollment("email-code", "email-code")
    yield "cert-revoke", {
        "stored": {"serial": "10", "authorized_key": did("wallet")},
        "messages": [
            message("cert-revoke", "revoke", {"serial": "10"},
                    proofs={"proof": "wallet"}, reverse=True, enroll=True),
            message("cert-revoke", "ack", {"serial": "10"}, enroll=True),
        ],
    }
    yield "cert-revoke-ca", ca_revoke()
    yield "remote", remote()
    for kind in ("withdraw", "revoke"):
        yield kind, revoke(kind)
    for i, mode in enumerate(("public", "pseudonymous"), 2):
        yield "zcap-" + mode, zcap(mode, i)
        yield "zcap-card-" + mode, zcap(mode, i + 6, by_card=True)
    yield "card-evidence", card_evidence()
    for level in ("preview", "asset", "all"):
        yield "direct-" + level, direct(level)
    yield "direct-consent", direct_consent()
    yield "delegated", delegated()
    yield "identify", identify()
    for stage in ("issuer", "participant"):
        yield "cosign-" + stage, cosign(stage)


if __name__ == "__main__":
    if sys.argv[1:] != ["--write"]:
        sys.exit("Pass --write to regenerate test vectors")
    for name, vector in vectors():
        (out / (name + ".json")).write_text(json.dumps(vector, indent=2) + "\n")
