"""Check committed vectors, independent message signatures and mutation outcomes."""

import base64
import gzip
import json
from copy import deepcopy
from datetime import datetime, timedelta
from urllib.parse import unquote

import cbor2
from base58 import b58decode
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.x509.oid import NameOID
from jsonschema import Draft202012Validator as Validator
from revision3 import (
    b,
    ca_did,
    citizen_card_type,
    digest,
    disclosure,
    earlier_zcap_context,
    expired_certs_on_crl,
    j,
    key,
    key_fingerprint,
    kid,
    message,
    out,
    payload,
    root,
    service,
    statement,
    status_did,
    u,
    vectors,
    did,
    document_signing,
)


def read(path):
    return json.loads(path.read_text())


def decode(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def public(d):
    raw = b58decode(d.split(":")[-1][1:])
    assert raw[:2] == b"\xed\x01"
    return Ed25519PublicKey.from_public_bytes(raw[2:])


def attachments(m):
    return {a["id"]: a["data"] for a in m.get("attachments", [])}


def raw(k):
    return k.public_bytes_raw()


def rejected(check, *args):
    try:
        check(*args)
    except (AssertionError, KeyError, InvalidSignature):
        return True
    return False


def host(d):
    return d.split(":")[2]


PROOFS = {"proof", "principal-proof", "requester-proof", "prior-proof", "ca-proof"}


def expected_signers(m, opening, stored):
    """The proofs `m` must carry, each with the DID that must have signed it.

    `opening` is the message that opened the thread. `stored` is what the
    receiver kept from an earlier exchange: the key or DID allowed to revoke,
    or the old certificate's key on a renewal.
    """
    kind = m["type"].rsplit("/", 1)[1]
    body = m["body"]
    if "/cawg-cert-enroll/" in m["type"]:
        if kind == "challenge":
            return {"ca-proof": body["ca_did"]}
        if kind == "response":
            signers = {"proof": opening["body"]["key"]}
            if "renews" in opening["body"]:
                signers["prior-proof"] = stored["authorized_key"]
            return signers
    elif kind == "request":
        return {"requester-proof": body["requester_did"]}
    elif kind in ("consent", "grant", "acceptance"):
        signers = {"proof": body["signer_key"]}
        if kind == "grant" and opening["body"]["delegation"].get("format") == "zcap":
            public_grant = body["attribution"] == "public"
            assert public_grant or body["attribution"] == "pseudonymous"
            assert (body["principal_key"] == body["signer_key"]) == public_grant
            if not public_grant:
                signers["principal-proof"] = body["principal_key"]
        return signers
    if kind in ("revoke", "withdraw"):
        for field in ("authorized_key", "ca_did", "requester_did"):
            if field in stored:
                return {"proof": stored[field]}
        raise AssertionError("no stored authority")
    return {}


def verify_message(m, methods, opening=None, stored=None):
    """Requires exactly the expected proofs, each by the expected key.

    `methods` maps each did:web to its document's assertion keys."""
    a = attachments(m)
    assert len(a) == len(m.get("attachments", []))
    expected = expected_signers(m, opening or m, stored or {})
    assert set(a) & PROOFS == set(expected)
    if "signer_key" in m["body"] and "x5c" in a:
        leaf = x509.load_der_x509_certificate(base64.b64decode(a["x5c"]["json"][0]))
        assert leaf.public_key() == public(m["body"]["signer_key"])
    if "challenge" in m["body"] and opening:
        assert m["body"]["challenge"] == opening["body"]["challenge"]
    for label, signer in expected.items():
        data = a[label]
        assert data["json"] == statement(m, expected)
        h, empty, sig = data["jws"].split(".")
        header = json.loads(decode(h))
        assert not empty and header["alg"] == "EdDSA"
        kid = header["kid"]
        d, fragment = kid.split("#")
        assert d == signer
        if d.startswith("did:web:"):
            key = methods[d][kid]
        else:
            assert d[8:] == fragment
            key = public(d)
        key.verify(decode(sig), (h + "." + u(j(data["json"]))).encode())


def verify_di(doc, expected):
    unsigned = dict(doc)
    proofs = unsigned.pop("proof")
    if isinstance(proofs, dict):
        proofs = [proofs]
    assert len(expected) == len(proofs)
    for proof, key in zip(proofs, expected):
        config = dict(proof)
        sig = b58decode(config.pop("proofValue")[1:])
        assert config["verificationMethod"] == key + "#" + key[8:]
        public(key).verify(sig, digest(j(config)) + digest(j(unsigned)))


def schema(name):
    s = read(root / "schemas" / (name + ".schema.json"))
    Validator.check_schema(s)
    return Validator(s)


wire = schema("revision-3")
consent_schema = read(root / "schemas/cawg-consent-credential.schema.json")
schema("cawg-consent-credential")
card_evidence_schema = schema("card-evidence").schema
ica_schema = schema("delegated-ica").schema
subject = consent_schema["properties"]["credentialSubject"]["properties"]
consent_credential = Validator(consent_schema)
consent = Validator(subject["privateTermsDigest"])
consent_subject = Validator(subject["id"])
consent_status = Validator(
    {
        "dependentSchemas": consent_schema["dependentSchemas"],
        "properties": {
            "credentialStatus": {
                k: v
                for k, v in consent_schema["properties"]["credentialStatus"].items()
                if k in ("required", "properties")
            }
        },
    }
)
zcap_context = [
    "https://w3id.org/zcap/v1",
    "https://w3id.org/security/data-integrity/v2",
    "https://cawg.io/identity/1.5/delegation/context/",
    "https://cawg.io/delegation/status/v3",
    "https://cawg.io/delegation/disclosure/v3",
]
delegation = schema("cawg-delegation-credential")


def valid(part, obj):
    return wire.evolve(schema=wire.schema["$defs"][part]).is_valid(obj)


def load(name):
    return read(out / (name + ".json"))


def authorized(status, requester, methods):
    """The status authority rules, on the entry's DID and both documents."""
    d = status["statusListIssuer"]
    if d == requester or host(d) != host(requester) or not methods.get(d):
        return False
    keys = [{raw(k) for k in methods[x].values()} for x in (d, requester)]
    return not keys[0] & keys[1]


def on_time(m, opening, at):
    return (
        m["created_time"] <= at + 60
        and at < m["expires_time"] <= opening["expires_time"]
    )


def audience(ca, offer):
    return "didcomm:" + ca if offer else ca


def check_presentation(v):
    p = v["pending"]
    req, q, r = v["messages"][:3]
    n = v["nested"]
    vp = n["presentation"]
    credential = vp["verifiableCredential"][0]
    subject = credential["credentialSubject"]
    verify_di(vp, [subject["id"]])
    verify_di(credential, [credential["issuer"]])
    csr = decode(attachments(req)["csr"]["base64"])
    return (
        valid("presentation", p)
        and p["nonce"]
        == q["body"]["nonce"]
        == r["body"]["nonce"]
        == vp["proof"]["challenge"]
        and p["audience"]
        == vp["proof"]["domain"]
        == audience(q["body"]["ca_did"], "offer" in q["body"])
        and vp["holder"] == subject["id"]
        and p["identifier"] == "mailto:" + subject["email"]
        and credential["issuer"] in q["body"]["presentation"]["issuers"]
        and p["request_id"] == n["pthid"] == req["id"] == r["thid"]
        and p["presentation_thid"] == n["thid"] == r["body"]["presentation_thid"]
        and p["csr_sha256"] == u(digest(csr))
        and p["applicant"] == n["from"] == req["from"] == r["from"]
        and [p["ca"]] == n["to"] == req["to"] == r["to"]
        and p["expires_time"] == q["expires_time"] > load("trust")["now"]
        and all(p[k] == req["body"][k] for k in ("identifier", "profile", "key"))
    )


ASSET_EVIDENCE = {"asset-layout", "c2pa.hash.data"}


def unbox(label, box):
    """The content of an assertion, from the payload of its JUMBF superbox."""
    offset = int.from_bytes(box[:4], "big")
    kind = b"json" if label in ("cawg.consent", "cawg.delegation") else b"cbor"
    assert (
        box[4:8] == b"jumd"
        and box[8:24] == kind + bytes.fromhex("00110010800000aa00389b71")
        and box[25:offset] == label.encode() + b"\0"
        and int.from_bytes(box[offset : offset + 4], "big") == len(box) - offset
        and box[offset + 4 : offset + 8] == kind
    )
    body = box[offset + 8 :]
    return json.loads(body) if kind == b"json" else cbor2.loads(body)


def check_layout(layout, hard, original):
    """The file to be signed is the original, with room for the manifest."""
    (exclusion,) = hard["exclusions"]
    start = exclusion["start"]
    bound = layout[:start] + layout[start + exclusion["length"] :]
    assert bound == original and hard["hash"] == digest(bound)


def check_before_consent(asked, original):
    """What a wallet that wants a verified asset checks before it adds its proof."""
    assert ASSET_EVIDENCE <= set(asked)
    hard = unbox("c2pa.hash.data", decode(asked["c2pa.hash.data"]["base64"]))
    check_layout(decode(asked["asset-layout"]["base64"]), hard, original)
    bound = asked["consent"]["json"]["credentialSubject"]["assetBinding"]
    assert bound["bindingType"] == "c2pa.hash.data" and bound["alg"] == hard["alg"]
    assert base64.b64decode(bound["hash"]) == hard["hash"]


def check_direct(name, v):
    req, consent, sign, reply, ack = v["messages"]
    early = {k: a for k, a in attachments(req).items() if k in ASSET_EVIDENCE}
    assert set(early) == (ASSET_EVIDENCE if "consent" in req["body"] else set())
    assert not set(early) & set(attachments(sign))
    evidence = attachments(sign) | early
    expected = {
        "preview": set(),
        "asset": ASSET_EVIDENCE,
    }
    everything = ASSET_EVIDENCE | {
        a["label"] for a in req["body"]["assertions"]
    }
    assert set(evidence) == expected.get(name.split("-")[-1], everything)
    assert consent["body"]["signer_key"] == attachments(req).get("delegation", {}).get(
        "json", {"credentialSubject": {"id": consent["body"]["signer_key"]}}
    )["credentialSubject"]["id"]
    original = (out / "original.jpg").read_bytes()
    assert req["body"]["asset"]["sha256"] == u(digest(original))
    final = ack["body"]["asset_sha256"]
    assert (
        valid("sha256", final)
        and final == u(digest(decode(v["output_sample"])))
        and final != u(digest(original))
    )
    raw = decode(sign["body"]["to_be_signed"])
    sig = decode(reply["body"]["signature"])
    context, protected, aad, payload = cbor2.loads(raw)
    assert context == "Signature1" and not aad
    header = cbor2.loads(protected)
    assert (
        header[1] == -8
        and list(map(b, header[33])) == attachments(consent)["x5c"]["json"]
    )
    x509.load_der_x509_certificate(header[33][0]).public_key().verify(sig, raw)
    identity = cbor2.loads(decode(attachments(ack)["identity"]["base64"]))
    assert identity["signer_payload"] == cbor2.loads(payload)
    cose = cbor2.loads(identity["signature"])
    assert cose.tag == 18 and list(cose.value) == [protected, {}, None, sig]
    assert identity["signer_payload"].get("role") == req["body"].get("role")
    refs = identity["signer_payload"]["referenced_assertions"]
    labels = [ref["url"].split("/")[-1] for ref in refs]
    expected_labels = [a["label"] for a in req["body"]["assertions"]] + ["c2pa.hash.data"]
    assert sorted(labels) == sorted(expected_labels) and len(labels) == len(set(labels))
    contents = {}
    for ref in refs:
        label = ref["url"].split("/")[-1]
        if label not in evidence:
            continue
        box = decode(evidence[label]["base64"])
        assert digest(box) == ref["hash"]
        obj = contents[label] = unbox(label, box)
        if label == "c2pa.hash.data":
            check_layout(decode(evidence["asset-layout"]["base64"]), obj, original)
        elif label == "c2pa.actions.v2":
            assert obj == {"actions": [{"action": "c2pa.opened"}]}
    return contents


def check_terms(credential, agreement):
    """The private agreement behind the digest."""
    d = credential["credentialSubject"]["privateTermsDigest"]
    consent.validate(d)
    assert d["digest"] == b(digest(base64.b64decode(agreement["salt"]) + j(agreement["agreement"])))


def without_proof(doc):
    return {k: v for k, v in doc.items() if k != "proof"}


def check_stage(doc, signers):
    """A draft has no signers, an issued credential one, a finished one two."""
    if len(signers) < 2:
        assert consent_credential.is_valid(without_proof(doc))
    else:
        assert consent_credential.is_valid(doc)
    if signers:
        assert isinstance(doc["proof"], list)
        verify_di(doc, signers)
    else:
        assert "proof" not in doc


def check_domain(consented, scope):
    assert consented["consentDomain"] == scope["domain"]


def check_withdrawal(consent, signer, held=None):
    """Whether the key `signer` may withdraw. `held` is its current grant, if it is an agent."""
    (given,) = [e["delegationCredential"] for e in consent["evidence"]]
    if signer == given["issuer"]:
        return
    mine, was = held["credentialSubject"], given["credentialSubject"]
    assert signer == mine["id"] == was["id"] and held["issuer"] == given["issuer"]
    assert mine["principal"] == was["principal"]
    assert all(mine["scope"][k] == was["scope"][k] for k in ("domain", "production"))
    assert "consent.withdraw" in mine["scope"]["uses"]


def check_added_proof(before, after, signers):
    """`after` is `before` with one proof added. `signers` signed, in order."""
    assert without_proof(before) == without_proof(after)
    assert after["proof"][:-1] == before.get("proof", [])
    verify_di(after, signers)


def check_binding(credential, original):
    bound = credential["credentialSubject"]["assetBinding"]
    assert bound["bindingType"] == "c2pa.hash.data" and bound["alg"] == "sha256"
    assert base64.b64decode(bound["hash"]) == digest(original)


def check_file_consent(v, contents, issuer_keys):
    """Consent cosigned while signing a file, also under a delegation."""
    req, reply = v["messages"][:2]
    asked, given = attachments(req), attachments(reply)
    before, after = asked["consent"]["json"], given["consent"]["json"]
    signer = reply["body"]["signer_key"]
    assert before["issuer"] in issuer_keys
    check_added_proof(before, after, [before["issuer"], signer])
    check_stage(before, [before["issuer"]])
    check_stage(after, [before["issuer"], signer])
    assert rejected(check_stage, after, [before["issuer"]])
    assert rejected(check_stage, before, [before["issuer"], signer])
    check_terms(after, asked["agreement"]["json"])
    original = (out / "original.jpg").read_bytes()
    check_binding(after, original)
    check_before_consent(asked, original)
    layout = decode(asked["asset-layout"]["base64"])
    other = deepcopy(asked["consent"])
    other["json"]["credentialSubject"]["assetBinding"]["hash"] = b(digest(b"other"))
    for change in (
        {"asset-layout": {"base64": u(layout[:-1] + b"\0")}},
        {"c2pa.hash.data": {"base64": u(payload("c2pa.hash.data", dict(
            unbox("c2pa.hash.data", decode(asked["c2pa.hash.data"]["base64"])),
            hash=digest(b"other"))))}},
        {"consent": other},
    ):
        assert rejected(check_before_consent, {**asked, **change}, original)
    for label in ASSET_EVIDENCE:
        rest = {k: a for k, a in asked.items() if k != label}
        assert rejected(check_before_consent, rest, original)
    assert contents["cawg.consent"] == {"credentials": [after]}
    subject = after["credentialSubject"]
    if req["body"]["mode"] == "direct":
        assert subject["id"] == "mailto:test@example.org"
        return
    grant = asked["delegation"]["json"]
    assert grant == given["delegation"]["json"]
    delegation.validate(grant)
    verify_di(grant, [grant["issuer"], signer])
    allowed = grant["credentialSubject"]
    wanted = req["body"]["delegation"]
    assert allowed["principal"] == wanted["principal"] == subject["id"]
    check_domain(subject, allowed["scope"])
    for a, z in (("identity", "asset"), ("asset", "identity")):
        assert rejected(check_domain, {"consentDomain": a}, {"domain": z})
    # The principal always may. The agent needs a grant that says so, for the same production.
    check_withdrawal(after, grant["issuer"])
    assert rejected(check_withdrawal, after, signer, grant)
    later = deepcopy(grant)
    later["credentialSubject"]["scope"]["uses"] = ["consent.withdraw"]
    check_withdrawal(after, signer, later)
    assert rejected(check_withdrawal, after, did("stranger"), later)
    for path, value in (
        ("production", "urn:example:production:other"),
        ("domain", "asset"),
    ):
        unrelated = deepcopy(later)
        unrelated["credentialSubject"]["scope"][path] = value
        assert rejected(check_withdrawal, after, signer, unrelated)
    assert rejected(check_withdrawal, after, signer, dict(later, issuer=did("stranger")))
    use = contents["cawg.delegation"]["use"]
    for scope in (wanted["scope"], use):
        assert all(scope[k] == allowed["scope"][k] for k in ("domain", "production"))
        assert set(scope["uses"]) <= set(allowed["scope"]["uses"])
    # One set of names: a consent's uses are compared with the grant's directly.
    assert set(subject["consent"]["permittedUses"]) <= set(allowed["scope"]["uses"])
    assert after["evidence"] == [
        {"type": "DelegationEvidence", "delegationCredential": grant}
    ]
    assert contents["cawg.delegation"]["delegation"] == grant
    ack, notice = v["messages"][-2:]
    assert ack["body"]["grant_id"] == notice["body"]["grant_id"] == grant["id"]
    assert notice["body"]["agent"] == signer
    for field in ("asset_sha256", "manifest_label"):
        assert notice["body"][field] == ack["body"][field]


def check_disclosure(cap, grant):
    """The one disclosure caveat of a new grant fits its attribution and evidence."""
    a = attachments(grant)
    mode = grant["body"]["attribution"]
    evidence = a["card" if "card" in a else "x5c"]["json"]
    caveats = [c for c in cap["caveat"] if c["type"] == "CawgDelegationDisclosure"]
    assert caveats == [disclosure(mode, evidence)]
    assert valid("disclosure", caveats[0])


CARDS = {
    "CitizenCardCredential": (
        "citizenCard",
        citizen_card_type,
        ("given_name", "family_name"),
        {
            "id": "https://citizens.utopia-world.dev",
            "name": "Utopia Citizenship Office",
        },
    ),
    "NameCard": (
        "nameCard",
        "NameCard",
        ("name",),
        {"id": "https://cards.example", "name": "Example Card Office"},
    ),
}
# A check that passes by a list from before the file was signed
FOR_NOW = "for now"


def outcome(credential, vector, later=None):
    """What a file verifier reports about the person. The ICA signature, its issuer and the
    time stamp are taken as checked. `later` is what status lists and CRLs say now."""
    try:
        results = check_person(credential, vector, {**vector["later"], **(later or {})})
    except (AssertionError, KeyError, ValueError, InvalidSignature):
        return "invalid"
    if isinstance(results, str):
        return results
    if False in results.values():
        return "invalid"
    if None in results.values():
        return "undetermined"
    return "provisionally_confirmed" if FOR_NOW in results.values() else "confirmed"


def holds(check, *args):
    return not rejected(check, *args)


def check_person(credential, vector, later):
    """An outcome, or for a public grant each check: True, FOR_NOW, False, or None if it can't
    be done."""
    about, signed_at = credential["credentialSubject"], vector["signed_at"]
    evidence = {}
    for e in credential["evidence"]:
        evidence.setdefault(e["type"][0], []).append(e)
    (used,) = evidence.pop("CawgDelegationEvidence")
    invocation = used["invocation"]
    cap = invocation["proof"]["capability"]
    principal = cap["invocationTarget"]
    verify_di(cap, [principal])
    verify_di(invocation, [cap["controller"]])
    assert invocation["c2paAsset"] == about["c2paAsset"]
    assert about["id"] == invocation["proof"]["invocationTarget"] == principal
    used = invocation["proof"]
    assert cap["proof"]["created"] <= used["created"] <= signed_at < cap["expires"]
    assert about["c2paAsset"]["role"] == [used["capabilityAction"]]
    assert used["capabilityAction"] in cap["allowedAction"]
    # A file's delegation is invalid without this
    contexts = {json.dumps(x["@context"]) for x in (cap, cap["proof"])}
    contexts |= {json.dumps(x["@context"]) for x in (invocation, invocation["proof"])}
    assert len(contexts) == 1
    (identity,) = about["verifiedIdentities"]
    caveats = cap["caveat"][2:]
    if cap["@context"] == earlier_zcap_context:
        assert not caveats and not evidence
        assert fits("earlier", credential, ica_schema)
        return "asserted" if "name" in identity else "not_named"
    assert cap["@context"] == zcap_context
    (caveat,) = caveats
    assert valid("disclosure", caveat)
    assert caveat["delegationService"] == credential["issuer"] == service
    if caveat["attribution"] == "pseudonymous":
        assert not evidence and fits("pseudonymous", credential, ica_schema)
        assert identity["provider"]["id"] == web_origin(credential["issuer"])
        return "not_named"
    kind = {"card": "Card", "x5c": "Certificate"}[caveat["evidenceType"]]
    assert list(evidence) == ["CawgPrincipal" + kind + "Evidence"]
    ((shown,),) = evidence.values()
    assert fits(kind.lower(), credential, ica_schema)
    value = shown[caveat["evidenceType"]]
    assert caveat == disclosure("public", value)
    check = check_shown_certificate if kind == "Certificate" else check_shown_card
    return check(value, principal, identity, vector, later)


def web_origin(did):
    return "https://" + unquote(did.split(":")[2])


def fits(definition, value, within=card_evidence_schema):
    return Validator(
        {"$ref": "#/$defs/" + definition, "$defs": within["$defs"]}
    ).is_valid(value)


def check_shown_card(card, principal, identity, vector, later):
    definition, kind, fields, provider = CARDS[card["type"][1]]
    signed_at = vector["signed_at"]
    subject = card["credentialSubject"]
    results = {
        "schema": fits(definition, card) and len(j(card)) <= 8192,
        "holder": subject["id"] == principal,
        "name": " ".join(str(subject.get(f)) for f in fields) == identity.get("name"),
        "provider": identity["provider"] == provider,
        "dates": card["validFrom"] <= signed_at < card["validUntil"],
        "issuer": {"issuer": card["issuer"], "type": kind} in vector["trusted"]["cards"]
        or None,
        "status": card_status(card, signed_at, later),
    }
    # scripts/citizen_card.mjs checks the proof of a Citizen Card
    if card["proof"]["cryptosuite"] == "eddsa-jcs-2022":
        results["proof"] = holds(verify_di, card, [card["issuer"]])
    return results


def card_status(card, signed_at, later):
    """Whether the card was good at the time of signing, by what its issuer says now."""
    entry = card["credentialStatus"]
    if entry.get("id") in later["supplied"]:
        return {"active": True}[later["supplied"][entry["id"]]]

    def current(doc, url):
        return (
            isinstance(doc, dict)
            and doc["issuer"] == card["issuer"]
            and doc["id"] == url
            and doc["validFrom"] <= later["checked_at"] < doc.get("validUntil", "9999")
            and holds(verify_di, doc, [card["issuer"]])
        )

    url, listed = entry["statusListCredential"], later["status_list"]
    if not current(listed, url):
        return None
    assert listed["credentialSubject"]["statusPurpose"] == "revocation"
    bits = gzip.decompress(decode(listed["credentialSubject"]["encodedList"][1:]))
    # A list can be signed long before it becomes valid
    made = listed["proof"].get("created", "")
    listed_at = min(listed["validFrom"], made)
    index = int(entry["statusListIndex"])
    revoked = bool(bits[index // 8] & (0x80 >> index % 8))
    if not revoked:
        return fresh(signed_at, listed_at)
    # None if the issuer has no such document
    date = later["revocation_date"]
    if not current(date, url + "/dates/" + str(index)) or not fits("revocationDate", date):
        return None
    about = date["credentialSubject"]
    if about["id"] != url or about["statusListIndex"] != entry["statusListIndex"]:
        return None
    since = about.get("compromisedSince")
    return good_at(
        signed_at, about["revokedAt"], since, about.get("keyCompromised"), listed_at
    )


def fresh(signed_at, listed_at):
    return True if listed_at > signed_at else FOR_NOW


def good_at(signed_at, revoked_at, since, compromised, listed_at):
    if min(filter(None, (revoked_at, since))) <= signed_at:
        return False
    # A list from before signing can't know of a revocation after it
    contradiction = listed_at <= signed_at
    return None if contradiction or (compromised and not since) else True


def certified_name(leaf):
    """The name by the certificate's profile, None without one, False if it's no person's."""
    names = leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    uris = san.get_values_for_type(x509.UniformResourceIdentifier)
    if any(uri.startswith("https:") for uri in uris):
        return False
    if len(names) == 1:
        return names[0].value
    dids = [uri for uri in uris if uri.startswith("did:")]
    return dids[0] if not list(leaf.subject) and len(dids) == 1 else None


def check_shown_certificate(x5c, principal, identity, vector, later):
    certs = [x509.load_der_x509_certificate(base64.b64decode(c)) for c in x5c]
    anchor = x509.load_der_x509_certificate(
        base64.b64decode(vector["trusted"]["root"])
    )
    at = datetime.fromisoformat(vector["signed_at"])
    leaf = certs[0]
    name = certified_name(leaf)
    for cert, issuer in zip(certs, [*certs[1:], anchor]):
        cert.verify_directly_issued_by(issuer)
    return {
        "dates": all(
            c.not_valid_before_utc <= at < c.not_valid_after_utc for c in certs
        ),
        "key": leaf.public_key() == public(principal),
        "purpose": document_signing
        in leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value,
        "name": name and identity["name"] == name,
        "provider": identity["provider"]["id"] == web_origin(service),
        # The chain has the leaf and the root, so there is one CRL
        "status": certificate_status(leaf, anchor, at, later),
    }


def certificate_status(cert, issuer, at, later):
    """Whether the certificate was good at the time of signing, by the latest CRL."""
    if later["crl"] == "unavailable":
        return None
    checked_at = datetime.fromisoformat(later["checked_at"])
    latest = x509.load_der_x509_crl(base64.b64decode(later["crl"]))
    if (
        latest.issuer != issuer.subject
        or not latest.is_signature_valid(issuer.public_key())
        or not latest.last_update_utc <= checked_at < latest.next_update_utc
    ):
        return None
    found = {e.oid: e.value for e in latest.extensions}
    # Delta and partial CRLs say nothing about a certificate that isn't on them
    oid = x509.oid.ExtensionOID
    if oid.DELTA_CRL_INDICATOR in found or oid.ISSUING_DISTRIBUTION_POINT in found:
        return None
    end = cert.not_valid_after_utc
    if latest.last_update_utc > end:
        keeps = found.get(expired_certs_on_crl)
        if not keeps:
            return None
        kept_from = datetime.strptime(keeps.value[2:].decode(), "%Y%m%d%H%M%SZ")
        if kept_from.replace(tzinfo=end.tzinfo) > end:
            return None
    entry = latest.get_revoked_certificate_by_serial_number(cert.serial_number)
    if entry is None:
        return fresh(at, latest.last_update_utc)
    about = {type(e.value): e.value for e in entry.extensions}
    since = about.get(x509.InvalidityDate)
    reason = about.get(x509.CRLReason)
    return good_at(
        at,
        entry.revocation_date_utc,
        since and since.invalidity_date_utc,
        reason and reason.reason == x509.ReasonFlags.key_compromise,
        latest.last_update_utc,
    )


def check_card(card, request, holder):
    verify_di(card, [card["issuer"]])
    assert any(
        c["issuer"] == card["issuer"] and c["type"] in card["type"]
        for c in request["body"]["cards"]
    )
    assert card["credentialSubject"]["id"] == holder


def check_cosign(name, v):
    req, reply, ack = v["messages"]
    asked, given = attachments(req), attachments(reply)
    before, after = asked["credential-0"]["json"], given["credential-0"]["json"]
    signer = reply["body"]["signer_key"]
    assert ack["body"] == {"status": "signed"}
    check_terms(before, asked["agreement-0"]["json"])
    check_binding(before, (out / "original.jpg").read_bytes())
    assert (
        req["body"]["asset"]["binding"] == before["credentialSubject"]["assetBinding"]
    )
    subject = before["credentialSubject"]["id"]
    assert subject.startswith("https://" + host(req["body"]["requester_did"]) + "/")
    if name == "cosign-issuer":
        assert before["issuer"] == signer and "x5c" in given
        check_stage(before, [])
        check_stage(after, [signer])
        assert rejected(check_stage, after, [])
        check_added_proof(before, after, [signer])
        assert "signerIdentity" not in after["proof"][-1]
    else:
        check_added_proof(before, after, [before["issuer"], signer])
        check_stage(before, [before["issuer"]])
        check_stage(after, [before["issuer"], signer])
        identity = after["proof"][-1]["signerIdentity"]
        assert identity["type"] == "credential" and "card" not in given
        check_card(identity["credential"], req, signer)
        changed = deepcopy(after)
        del changed["proof"][-1]["signerIdentity"]
        assert rejected(check_added_proof, before, changed, [before["issuer"], signer])


def check_recovery(case):
    messages = {m["id"]: m for m in load(case["exchange"])["messages"]}
    trigger = messages[case["retry"]]
    lost = messages[case["lost"]]
    assert lost["thid"] == trigger.get("thid", trigger["id"])
    assert lost["to"] == [trigger["from"]] and trigger["to"] == [lost["from"]]
    receipt = (j(trigger), j(lost))
    opening = messages[trigger.get("thid", trigger["id"])]
    deadline = opening["expires_time"]
    if case["exchange"] == "remote":
        deadline = max(messages[t]["expires_time"] for t in ("remote", "accept"))
        assert trigger["expires_time"] < messages["accept"]["expires_time"] < deadline

    def retry(msg, at):
        if (
            msg["id"] != trigger["id"]
            or j(msg) != receipt[0]
            or at >= deadline + 86400
        ):
            return None
        return receipt[1]

    assert retry(deepcopy(trigger), trigger["expires_time"] + 1) == receipt[1]
    assert retry(trigger, deadline + 86399) == receipt[1]
    assert retry(trigger, deadline + 86400) is None
    assert retry(dict(trigger, body={}), trigger["created_time"]) is None


def check_issue(body, leaf):
    assert body["serial"] == format(leaf.serial_number, "x")
    assert body["not_after"] == leaf.not_valid_after_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    if "assurance" in body:
        policies = {p.policy_identifier.dotted_string for ext in leaf.extensions
                    if isinstance(ext.value, x509.CertificatePolicies) for p in ext.value}
        assert body["assurance"] in policies


def check_ack(opening, ack, serial):
    assert ack["type"] == opening["type"].rsplit("/", 1)[0] + "/ack"
    assert ack["thid"] == opening["id"] and ack["body"] == {"serial": serial}
    sender, recipient = opening["from"], opening["to"][0]
    if opening["type"].endswith("/revoke"):
        sender, recipient = recipient, sender
    assert ack["from"] == sender and ack["to"] == [recipient]


def other_signature(m, label):
    """The same statement as `label`, validly signed by an unrelated test key."""
    s = attachments(m)[label]["json"]
    h = u(j({"alg": "EdDSA", "kid": kid("stranger")}))
    sig = u(key("stranger").sign((h + "." + u(j(s))).encode()))
    return {"id": label, "data": {"json": s, "jws": h + ".." + sig}}


def run():
    for case in load("recovery"):
        check_recovery(case)
    print("PASS lost replies and changed replays")
    trust = load("trust")
    methods = {
        doc["id"]: {
            m["id"]: Ed25519PublicKey.from_public_bytes(decode(m["publicKeyJwk"]["x"]))
            for m in doc["assertionMethod"]
        }
        for doc in (trust["requester"], trust["status_authority"], trust["ca"])
    }
    fixture = read(out.parent / "revision-3-fixture.json")
    notify = fixture["document"]["assertionMethod"][0]
    notifier = {
        fixture["document"]["id"]: {
            notify["id"]: Ed25519PublicKey.from_public_bytes(
                decode(notify["publicKeyJwk"]["x"])
            )
        }
    }
    verify_message(fixture["plaintext"], notifier, stored=fixture["stored"])
    other = dict(fixture["stored"], requester_did="did:web:other.example")
    assert rejected(verify_message, fixture["plaintext"], notifier, None, other)
    for name, expected in vectors():
        v = load(name)
        assert v == expected, name
        messages = v.get("messages", [])
        openings = {m["id"]: m for m in messages if "thid" not in m}
        for m in messages:
            if m["type"].endswith("/request"):
                assert m["pthid"] == m["id"] + "-invitation"
            opening = openings[m.get("thid", m["id"])]
            stored = v.get("stored", {})
            if name == "renewal":
                stored = {"authorized_key": did("wallet")}
            verify_message(m, methods, opening, stored)
            for label in set(attachments(m)) & PROOFS:
                # A missing proof, then a valid one by a key that isn't allowed.
                rest = [a for a in m["attachments"] if a["id"] != label]
                missing = dict(m, attachments=rest)
                assert rejected(verify_message, missing, methods, opening, stored)
                wrong = dict(m, attachments=[*rest, other_signature(m, label)])
                assert rejected(verify_message, wrong, methods, opening, stored)
            assert on_time(m, opening, trust["now"])
            assert on_time(m, opening, m["created_time"] - 60)
            assert not on_time(m, opening, m["created_time"] - 61)
            late = dict(m, expires_time=opening["expires_time"] + 1)
            assert not on_time(late, opening, trust["now"])
        if name.startswith("direct-") or name == "delegated":
            exchange = dict(v, messages=messages[:5])
            contents = check_direct(name, exchange)
            if "cawg.consent" in contents:
                check_file_consent(v, contents, trust["requester"]["alsoKnownAs"])
        if name.startswith("cosign-"):
            check_cosign(name, v)
        if name == "identify":
            req, reply, ack = messages
            card = attachments(reply)["card"]["json"]
            check_card(card, req, reply["body"]["signer_key"])
            assert ack["body"] == {"status": "signed"}
            assert rejected(check_card, card, req, did("wallet"))
        if name == "email-code":
            sent, q, reply = v["email"], messages[1]["body"], messages[2]["body"]
            assert "mailto:" + sent["to"] == messages[0]["body"]["identifier"]
            assert q["sent_to"] == sent["to"] and q["method"] == "email-code"
            assert sent["domain"] == host(q["ca_did"])
            assert sent["fingerprint"] == key_fingerprint("wallet")
            assert sent["fingerprint"] != key_fingerprint("stranger")
            assert reply["code"] == sent["code"] and len(sent["code"]) == 6
        if name == "cert-revoke-ca":
            notice, stored = messages[0], v["stored"]
            assert notice["body"]["serial"] == stored["serial"]
            assert notice["from"] == stored["peer"]
            for keys in ({}, {kid("status"): methods[status_did][kid("status")]}):
                changed = {**methods, ca_did: keys}
                assert rejected(verify_message, notice, changed, None, stored)
            elsewhere = dict(stored, ca_did="did:web:other-ca.example")
            assert rejected(verify_message, notice, methods, None, elsewhere)
        if name in ("enrollment", "renewal", "email-code", "cert-revoke"):
            ack = messages[-1]
            serial = v["stored"]["serial"] if name == "cert-revoke" else messages[3]["body"]["serial"]
            check_ack(messages[0], ack, serial)
            for bad in (dict(ack, thid="other"), dict(ack, body={"serial": "ff"}),
                        dict(ack, to=[ack["from"]], **{"from": ack["to"][0]})):
                assert rejected(check_ack, messages[0], bad, serial)
            if name == "cert-revoke":
                assert messages[0]["body"] == {"serial": serial}
                assert attachments(messages[0])["proof"]["jws"].startswith(
                    u(j({"alg": "EdDSA", "kid": kid("wallet")})) + ".")
        if name in ("enrollment", "renewal", "email-code"):
            csr = x509.load_der_x509_csr(
                decode(attachments(messages[0])["csr"]["base64"])
            )
            assert csr.is_signature_valid
            leaf, ca = x509.load_pem_x509_certificates(
                decode(attachments(messages[3])["chain"]["base64"])
            )
            leaf.verify_directly_issued_by(ca)
            body = messages[3]["body"]
            check_issue(body, leaf)
            for change in ({"serial": "ff"}, {"not_after": "2000-01-01T00:00:00Z"},
                           {"assurance": "1.2.3"}):
                assert rejected(check_issue, dict(body, **change), leaf)
            assert (
                leaf.public_key()
                == csr.public_key()
                == public(messages[0]["body"]["key"])
            )
            assert set(attachments(messages[2])) == (
                {"proof", "prior-proof"} if name == "renewal" else {"proof"}
            )
        if name == "remote":
            for i in [1, 2, 3, 4, 5]:
                doc = attachments(messages[i])["delegation"]["json"]
                delegation.validate(doc)
                verify_di(doc, [did("wallet"), did("agent")][: 1 if i < 3 else 2])
        if name.startswith("zcap-"):
            cap = attachments(messages[1])["delegation"]["json"]
            verify_di(cap, [messages[1]["body"]["principal_key"]])
            status = messages[0]["body"]["delegation"]["status"]
            assert (
                valid("status", status)
                and authorized(status, messages[0]["body"]["requester_did"], methods)
            )
            assert cap["@context"] == cap["proof"]["@context"] == zcap_context
            assert cap["caveat"][1] == dict(
                type="CawgDelegationStatus", statusPurpose="revocation", **status
            )
            check_disclosure(cap, messages[1])
            mode = messages[1]["body"]["attribution"]
            other = {"public": "pseudonymous", "pseudonymous": "public"}[mode]
            good = cap["caveat"][2]
            for caveats in (
                [],
                [good, good],
                [dict(good, attribution=other)],
                [dict(good, evidenceType="card", evidenceDigest="A" * 43)],
                [dict(good, name="Test Person")],
            ):
                changed = dict(cap, caveat=cap["caveat"][:2] + caveats)
                assert rejected(check_disclosure, changed, messages[1]), caveats
            assert not valid(
                "status", {k: v for k, v in status.items() if k != "statusListIssuer"}
            )

            for wrong in (did("status"), service):
                assert not valid("status", dict(status, statusListIssuer=wrong))
            elsewhere = dict(status, statusListIssuer="did:web:other.example:status")
            also = {elsewhere["statusListIssuer"]: methods[status_did]}
            assert not authorized(elsewhere, service, {**methods, **also})
            assert not authorized(status, service, {**methods, status_did: {}})
            shared = {**methods[service], **methods[status_did]}
            assert not authorized(status, service, {**methods, service: shared})
            rotated = {status_did + "#key-2": public(did("agent"))}
            assert authorized(status, service, {**methods, status_did: rotated})
            grant = messages[1]
            pseudonymous = name.endswith("pseudonymous")
            elsewhere = dict(good, delegationService=service + ":other")
            changed = dict(cap, caveat=[*cap["caveat"][:2], elsewhere])
            assert rejected(check_disclosure, changed, messages[1])
            assert ("card" in attachments(grant)) == ("card" in name)
            if "card" in name:
                card = attachments(grant)["card"]["json"]
                check_card(card, messages[0], grant["body"]["signer_key"])
                # In both modes: the service learns no more than the name either
                assert fits("nameCard", card)
                about = dict(card["credentialSubject"], birth_date="1990-01-01")
                assert not fits("nameCard", dict(card, credentialSubject=about))
                assert "x5c" not in attachments(grant)
                link = messages[2]["body"]["link_url"]
                assert link.startswith("https://" + host(service) + "/")
            if pseudonymous:
                assert did("holder") not in json.dumps(cap)
                assert did("wallet") not in json.dumps(cap)
            assert ("principal-proof" in attachments(grant)) == pseudonymous
            assert (
                grant["body"]["principal_key"] != grant["body"]["signer_key"]
            ) == pseudonymous
            assert (
                grant["body"]["attribution"]
                == messages[2]["body"]["attribution"]
                == name.rsplit("-", 1)[1]
            )
        if name == "card-evidence":
            for c in v["cases"]:
                found = outcome(c["credential"], v, c.get("later"))
                assert found == c["outcome"], (c["case"], found)
        if name in ("revoke", "withdraw"):
            body = messages[1]["body"]
            assert valid("revoked", body) and body == dict(
                status="revoked", **messages[0]["body"]
            )
            assert not valid("revoked", dict(body, grant_id="x", consent_id="y"))
            assert not valid("revoked", {"status": "revoked"})
        if name == "agreement":
            d = v["privateTermsDigest"]
            consent.validate(d)
            assert d["digest"] == b(
                digest(base64.b64decode(v["salt"]) + j(v["agreement"]))
            )
            assert not consent.is_valid(dict(d, alg="sha384")) and not consent.is_valid(
                dict(d, digest="AAAA")
            )
        print("PASS", name)
    enrollment = load("enrollment")
    assert check_presentation(enrollment)
    for k in enrollment["pending"]:
        changed = deepcopy(enrollment)
        changed["pending"][k] = 0 if k == "expires_time" else "different"
        assert not check_presentation(changed), k
    hashes = {"offer_sha256": "A" * 43, "request_sha256": "A" * 43}
    for offer in ({}, hashes):
        for prefixed in (True, False):
            record = {**enrollment["pending"], **offer, "audience": audience(ca_did, prefixed)}
            assert valid("presentation", record) == (bool(offer) == prefixed)
    other = deepcopy(enrollment)
    other["nested"]["pthid"] = "other-enrollment"
    assert not check_presentation(other)
    other = deepcopy(enrollment)
    other["messages"][2] = message(
        "enrollment",
        "response",
        dict(other["messages"][2]["body"], presentation_thid="other"),
        proofs={"proof": "wallet"},
        reverse=True,
        enroll=True,
    )
    verify_message(other["messages"][2], methods, other["messages"][0])
    assert not check_presentation(other)
    print("PASS notification, presentation mismatches and negative checks")

    challenge = enrollment["messages"][1]
    unsigned = dict(challenge, attachments=[])
    assert rejected(verify_message, unsigned, methods)
    relayed = dict(challenge, to=["did:peer:2.victim"])
    assert rejected(verify_message, relayed, methods)
    other_ca = {**methods, ca_did: {kid("ca"): public(did("agent"))}}
    assert rejected(verify_message, challenge, other_ca)
    by_status = message(
        "zcap-public",
        "request",
        load("zcap-public")["messages"][0]["body"],
        proofs={"requester-proof": "status"},
    )
    assert rejected(verify_message, by_status, methods)
    print("PASS CA proof and key separation")

    for good in ("https://example.org/p/abc", did("wallet"), "mailto:a@example.org"):
        assert consent_subject.is_valid(good)
    for bad in ("http://example.org/p/abc", "https://example.org", "abc"):
        assert not consent_subject.is_valid(bad)
    entry = {
        "type": "BitstringStatusListEntry",
        "statusPurpose": "revocation",
        "statusListIndex": "7",
        "statusListCredential": "https://example.org/status/1",
        "statusListIssuer": status_did,
    }
    contexts = ["https://www.w3.org/ns/credentials/v2", "https://cawg.io/consent/v1"]
    withdrawable = {
        "@context": [*contexts, zcap_context[3]],
        "credentialStatus": entry,
    }
    assert consent_status.is_valid(withdrawable)
    assert consent_status.is_valid({"@context": contexts})
    assert not consent_status.is_valid(dict(withdrawable, **{"@context": contexts}))
    entry.pop("statusListIssuer")
    assert not consent_status.is_valid(withdrawable)
    print("PASS consent subject and status schema")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Assertions must be enabled")
    run()
