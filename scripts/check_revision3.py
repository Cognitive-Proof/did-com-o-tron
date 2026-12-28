"""Check committed vectors, independent message signatures and mutation outcomes."""

import base64
import json
from copy import deepcopy

import cbor2
from base58 import b58decode
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema import Draft202012Validator as Validator
from revision3 import (
    b,
    ca_did,
    digest,
    j,
    kid,
    message,
    out,
    root,
    service,
    statement,
    status_did,
    u,
    vectors,
    did,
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


def verify_message(m, methods):
    """`methods` maps each DID to its document's assertion keys."""
    a = attachments(m)
    ids = set(a) & {
        "proof",
        "principal-proof",
        "requester-proof",
        "prior-proof",
        "ca-proof",
    }
    kind = m["type"].rsplit("/", 1)[1]
    if "/cawg-signoff/" in m["type"] and kind == "request":
        assert "requester-proof" in ids
    if kind == "challenge":
        assert ids == {"ca-proof"}
    assert len(a) == len(m.get("attachments", []))
    for label in ids:
        data = a[label]
        assert data["json"] == statement(m, ids)
        h, empty, sig = data["jws"].split(".")
        header = json.loads(decode(h))
        assert not empty and header["alg"] == "EdDSA"
        kid = header["kid"]
        d, fragment = kid.split("#")
        if label in ("requester-proof", "ca-proof"):
            assert d == m["body"]["requester_did" if label[0] == "r" else "ca_did"]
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
subject = consent_schema["properties"]["credentialSubject"]["properties"]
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
        and p["audience"] == vp["proof"]["domain"] == q["body"]["ca_did"]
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


def check_direct(name, v):
    req, consent, sign, reply, ack = v["messages"]
    evidence = attachments(sign)
    expected = {
        "preview": set(),
        "asset": {"asset-layout", "c2pa.hash.data"},
        "all": {"asset-layout", "c2pa.hash.data", "c2pa.actions.v2"},
    }
    assert set(evidence) == expected[name.split("-")[1]]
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
    refs = identity["signer_payload"]["referenced_assertions"]
    labels = [ref["url"].split("/")[-1] for ref in refs]
    expected_labels = [a["label"] for a in req["body"]["assertions"]] + ["c2pa.hash.data"]
    assert sorted(labels) == sorted(expected_labels) and len(labels) == len(set(labels))
    for ref in refs:
        label = ref["url"].split("/")[-1]
        if label not in evidence:
            continue
        box = decode(evidence[label]["base64"])
        assert digest(box) == ref["hash"]
        offset = int.from_bytes(box[:4], "big")
        assert (
            box[4:8] == b"jumd"
            and box[25:offset] == label.encode() + b"\0"
            and box[offset + 4 : offset + 8] == b"cbor"
        )
        obj = cbor2.loads(box[offset + 8 :])
        if label == "c2pa.hash.data":
            layout = decode(evidence["asset-layout"]["base64"])
            exclusion = obj["exclusions"][0]
            start = exclusion["start"]
            bound = layout[:start] + layout[start + exclusion["length"] :]
            assert bound == original and obj["hash"] == digest(bound)
        else:
            assert obj == {"actions": [{"action": "c2pa.opened"}]}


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
    verify_message(
        fixture["plaintext"],
        {
            fixture["document"]["id"]: {
                notify["id"]: Ed25519PublicKey.from_public_bytes(
                    decode(notify["publicKeyJwk"]["x"])
                )
            }
        },
    )
    for name, expected in vectors():
        v = load(name)
        assert v == expected, name
        messages = v.get("messages", [])
        openings = {m["id"]: m for m in messages if "thid" not in m}
        for m in messages:
            if m["type"].endswith("/request"):
                assert m["pthid"] == m["id"] + "-invitation"
            verify_message(m, methods)
            opening = openings[m.get("thid", m["id"])]
            assert on_time(m, opening, trust["now"])
            assert on_time(m, opening, m["created_time"] - 60)
            assert not on_time(m, opening, m["created_time"] - 61)
            late = dict(m, expires_time=opening["expires_time"] + 1)
            assert not on_time(late, opening, trust["now"])
        if name.startswith("direct-"):
            check_direct(name, v)
        if name in ("enrollment", "renewal", "cert-revoke"):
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
        if name in ("enrollment", "renewal"):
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
            pseudonymous = name == "zcap-pseudonymous"
            assert ("principal-proof" in attachments(grant)) == pseudonymous
            assert (
                grant["body"]["principal_key"] != grant["body"]["signer_key"]
            ) == pseudonymous
            assert (
                grant["body"]["attribution"]
                == messages[2]["body"]["attribution"]
                == name[5:]
            )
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
    verify_message(other["messages"][2], methods)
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
