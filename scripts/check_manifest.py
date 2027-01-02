"""Check the enrollment manifest examples: schema, cross-member rules and evaluation.

Rules and codes: docs/protocols/cawg-cert-enrollment-manifest-1.0.md
"""

import base64
import hashlib
import json
import re
import unicodedata
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from itertools import product
from pathlib import Path

from jsonschema import Draft202012Validator as Validator

NAMES = ("individual", "journalist", "individual-licence", "journalist-licence", "professional-name")
ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "docs/protocols/manifest-examples"
EMAIL_PROTECTION = "1.3.6.1.5.5.7.3.4"
LICENCE = "mso_mdoc"
PHOTO_ID = "photo-id"
MDL = "org.iso.18013.5.1"
MDL_CLAIMS = {
    "given_name",
    "family_name",
    "birth_date",
    "expiry_date",
    "issuing_country",
    "issuing_authority",
    "portrait",
}
PHOTO_ID_RECORDED = {"issuing_authority", "document_number", "issue_date", "expiry_date", "portrait"}
# By format: where the claims are, those that can be requested, those that must be.
DOCUMENTS = {
    LICENCE: ([MDL], MDL_CLAIMS, {"expiry_date", "portrait"}),
    PHOTO_ID: ([], PHOTO_ID_RECORDED | {"given_name", "family_name", "birth_date"}, PHOTO_ID_RECORDED),
}
LINKED = ("given_name", "family_name", "birth_date")
W3C_VC = "https://www.w3.org/2018/credentials#VerifiableCredential"
PERSON = {"commonName", "givenName", "surname", "pseudonym"}
PROFESSIONAL = {"professional_name": True}
ORGANIZATION = {"organizationName", "organizationIdentifier"}
LIMITS = {
    "commonName": 64,
    "givenName": 128,
    "surname": 128,
    "pseudonym": 128,
    "title": 64,
    "organizationName": 64,
    "organizationIdentifier": 128,
}
ALLOWED = {
    "individual": PERSON,
    "sponsor": PERSON | ORGANIZATION | {"title"},
    "organization": ORGANIZATION | {"commonName"},
}
REQUIRED = {
    "individual": {"commonName"},
    "sponsor": {"commonName"} | ORGANIZATION,
    "organization": {"commonName"} | ORGANIZATION,
}


class Refused(Exception):
    pass


def no_duplicates(pairs):
    names = [k for k, _ in pairs]
    if len(names) != len(set(names)):
        raise ValueError("duplicate JSON name")
    return dict(pairs)


def read(path):
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=no_duplicates)


schema = read(ROOT / "schemas/cawg-cert-enrollment-manifest.schema.json")
Validator.check_schema(schema)
validator = Validator(schema)


def digest(manifest):
    # Equals JCS here: the member names are ASCII and the only numbers are integers.
    text = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return base64.urlsafe_b64encode(hashlib.sha256(text.encode()).digest()).decode().rstrip("=")


def instant(text):
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def queries(manifest):
    return {q["id"]: q for q in manifest["query"]["credentials"]}


def sets(manifest):
    query = manifest["query"]
    return query.get("credential_sets") or [{"options": [list(queries(manifest))]}]


def combinations(manifest):
    needed = [s["options"] for s in sets(manifest) if s.get("required", True)]
    return [set().union(*choice) for choice in product(*needed)]


def selections(manifest):
    """Every set of credentials a person could present, with or without the optional ones."""
    choices = [
        s["options"] + ([] if s.get("required", True) else [[]]) for s in sets(manifest)
    ]
    return [set().union(*choice) for choice in product(*choices)]


def documents(manifest):
    """What is presented on the CA's page: licences and government photo IDs."""
    return {i for i, q in queries(manifest).items() if q["format"] in DOCUMENTS}


def document_claim(query, name):
    return [*DOCUMENTS[query["format"]][0], name]


def paths(source):
    """The claims a credential source uses, in order."""
    return source["paths"] if "paths" in source else [source["path"]]


def remaining(manifest, accepted=None):
    """The query that goes over DIDComm once the page has accepted a document, or None."""
    query, on_page = manifest["query"], documents(manifest)
    left = []
    for s in sets(manifest):
        if accepted and any(accepted in o for o in s["options"]):
            options = [[i for i in o if i != accepted] for o in s["options"] if accepted in o]
            options = [o for o in options if not on_page & set(o)]
            if [] in options:
                continue
        else:
            options = [o for o in s["options"] if not on_page & set(o)]
        if options:
            left.append({**s, "options": options})
        elif s.get("required", True):
            raise Refused("enrollment-not-found")
    named = {i for s in left for o in s["options"] for i in o}
    if not named:
        return None
    rest = {**query, "credentials": [q for q in query["credentials"] if q["id"] in named]}
    if "credential_sets" in query:
        rest["credential_sets"] = left
    return rest


def tied(manifest, chosen):
    """One key can hold two people's credentials: names and birth dates tie them together."""
    pairs = [{k["document"], k["credential"]} for k in manifest.get("links", [])]
    groups = [{c["credential"] for c in g} for g in manifest.get("match", [])]
    for a in chosen:
        for b in chosen - {a}:
            if sum({a, b} <= g for g in groups) >= 2:
                pairs.append({a, b})
    reached = set(sorted(chosen)[:1])
    while more := {i for p in pairs if p <= chosen and p & reached for i in p} - reached:
        reached |= more
    return reached == chosen


def challenge(manifest, accepted, proofing, email):
    """The method, and the members that the response depends on."""
    found = {"method": method(manifest, accepted, proofing)}
    if accepted:
        found["page"] = [accepted]
    if email:
        assert manifest["certificate"]["email"] == "optional"
        found["sent_to"] = email
    return found


def accepts(manifest, challenge):
    """Wallet: whether the challenge is for the offer it picked, and by that offer's CA."""
    if challenge["offer"]["sha256"] != digest(manifest):
        return "offer-changed"
    return "ca-unverified" if challenge["ca_did"] != manifest["ca"] else None


def fits_preview(start, requested, previewed):
    """Whether `not_before` is in the limits."""
    return requested - timedelta(hours=1) <= start <= previewed


def method(manifest, accepted, proofing):
    rest = remaining(manifest, accepted)
    if rest is None:
        return "enrollment"
    needed = any(s.get("required", True) for s in rest.get("credential_sets", [{}]))
    return "presentation" if needed or "presentation" in proofing else "enrollment"


def host_of(did):
    return did.removeprefix("did:web:").split(":")[0].replace("%3A", ":").lower()


def problems(m):
    """The codes of every broken rule."""
    if not validator.is_valid(m):
        return {"schema"}
    found = set()

    def need(ok, code):
        if not ok:
            found.add(code)

    need(m["id"].split("/")[2].lower() == host_of(m["ca"]), "host")
    need(instant(m["valid_from"]) < instant(m["valid_until"]), "window")
    kind = m["certificate"]["type"]
    need(EMAIL_PROTECTION not in m["certificate"]["eku"], "eku")

    types = [f["type"] for f in m["fields"]]
    need(
        len(types) == len(set(types))
        and set(types) <= ALLOWED[kind]
        and REQUIRED[kind] <= {f["type"] for f in m["fields"] if not f.get("optional")}
        and not ("pseudonym" in types and {"givenName", "surname"} & set(types)),
        "field",
    )
    for f in m["fields"]:
        need(f.get("max_length", 0) <= LIMITS[f["type"]], "length")

    professional = m.get("professional_name", {})
    need(bool(professional) == ("pseudonym" in types), "professional-name")
    need(("enterprise-ra" in professional.get("methods", [])) == ("claims" in professional), "professional-name")
    if "claims" in professional:
        need(kind == "sponsor" and m["proofing"] == "credentials", "professional-name")

    if m["proofing"] == "ca-check":
        need(all("record" in s for f in m["fields"] for s in f["sources"]), "source")
        return found

    query, evidence = queries(m), m["evidence"]
    named = {i for s in sets(m) for option in s["options"] for i in option}
    if not (
        len(query) == len(m["query"]["credentials"])
        and set(query) == set(evidence)
        and named == set(query)
    ):
        return found | {"evidence"}

    def queried(credential, path):
        claims = query.get(credential, {"claims": []})["claims"]
        return next((c for c in claims if c["path"] == path), None)

    claims = [s for f in m["fields"] for s in f["sources"] if "credential" in s]
    claims += [c for group in m.get("match", []) for c in group]
    claims += professional.get("claims", [])
    need(all(queried(c["credential"], p) for c in claims for p in paths(c)), "unqueried")

    on_page = documents(m)
    identity = {i for i, e in evidence.items() if e["kind"] == "identity"}
    need(bool(identity or professional) == ("page" in m), "page")
    if "page" in m:
        need(m["page"].split("/")[2].lower() == host_of(m["ca"]), "page")
    need(bool(identity) == ("presence" in m), "presence")
    need("agent" in m.get("presence", ["agent"]), "presence")
    photos = {(i, *document_claim(query[i], "portrait")) for i in on_page}
    for i, e in evidence.items():
        need((i in identity - on_page) == ("portrait" in e), "presence")
        if "portrait" in e:
            need(queried(i, e["portrait"]), "unqueried")
            photos.add((i, *e["portrait"]))
    for f in m["fields"]:
        for s in f["sources"]:
            if "credential" in s:
                need(not photos & {(s["credential"], *p) for p in paths(s)}, "source")
                if s["credential"] in on_page:
                    need(all(p[-1] in ("given_name", "family_name") for p in paths(s)), "source")
    for i in on_page:
        prefix, allowed, required = DOCUMENTS[query[i]["format"]]
        claims = [c["path"] for c in query[i]["claims"]]
        names = {p[-1] for p in claims}
        need(
            all(p == [*prefix, p[-1]] for p in claims)
            and required <= names <= allowed
            and not {"verified_at", "max_age_days", "recheck_days"} & set(evidence[i]),
            "document",
        )
        need(evidence[i]["kind"] == "identity", "document")
        portrait = queried(i, document_claim(query[i], "portrait"))
        need(not portrait or portrait.get("intent_to_retain") is False, "presence")
    for link in m.get("links", []):
        if not (link["document"] in on_page and link["credential"] in set(query) - on_page):
            found.add("link")
            continue
        for name in LINKED:
            need(queried(link["document"], document_claim(query[link["document"]], name)), "unqueried")
            need(queried(link["credential"], link[name]), "unqueried")
    for chosen in selections(m):
        need(len(chosen & on_page) <= 1, "document")
        if chosen & on_page and chosen - on_page:
            need(
                any({k["document"], k["credential"]} <= chosen for k in m.get("links", [])),
                "link",
            )

    need(all(tied(m, chosen) for chosen in selections(m)), "same-person")

    proves_person = set()
    for i, e in evidence.items():
        is_identity, is_authorization = e["kind"] == "identity", e["kind"] == "authorization"
        if is_identity or (is_authorization and e.get("validates_person")):
            proves_person.add(i)
        need(is_authorization or "validates_person" not in e, "issuer")
        need(is_authorization == ("authorizes" in e), "authorizes")
        if "authorizes" in e:
            claim = queried(i, e["authorizes"])
            need(claim, "unqueried")
            need(claim and len(claim.get("values", [])) == 1, "authorizes")
        if "verified_at" in e:
            need(queried(i, e["verified_at"]), "unqueried")
        for issuer in e["issuers"]:
            need(is_identity == ("basis" in issuer and "source" in issuer), "issuer")
            need(is_authorization == ("organization" in issuer), "issuer")
            need((i in on_page) == ("jurisdiction" in issuer), "issuer")
            need(i not in on_page or issuer.get("basis") == "government", "issuer")
        dated = {"verified_at", "max_age_days"} & set(e)
        must = e.get("validates_person") or any(x.get("basis") == "audited" for x in e["issuers"])
        need(len(dated) == 2 or (not dated and not must), "age")

    authorizations = {i for i, e in evidence.items() if e["kind"] == "authorization"}
    if "claims" in professional:
        holders = {c["credential"] for c in professional["claims"]}
        need(holders <= authorizations, "professional-name")
        if professional["methods"] == ["enterprise-ra"]:
            need(all(holders & combo for combo in combinations(m)), "professional-name")
    for combo in combinations(m):
        need(combo & proves_person, "no-identity")
        if kind == "sponsor":
            need(len(combo & authorizations) == 1, "no-authorization")

    for f in m["fields"]:
        if professional and f["type"] in ("commonName", "pseudonym"):
            need(f["sources"] == [PROFESSIONAL] and not f.get("optional"), "professional-name")
            continue
        for s in f["sources"]:
            if f["type"] in ORGANIZATION:
                expected = {"organizationName": "name", "organizationIdentifier": "identifier"}
                need(s == {"organization": expected[f["type"]]}, "source")
            elif "credential" in s:
                need("paths" not in s or f["type"] == "commonName", "source")
                need(s["credential"] in (authorizations if f["type"] == "title" else proves_person), "source")
            else:
                need(False, "source")
        if not f.get("optional"):
            for combo in combinations(m):
                filled = any(
                    s["credential"] in combo if "credential" in s else combo & authorizations
                    for s in f["sources"]
                )
                need(filled, "unfilled")

    for d in m.get("derived", []):
        need(d["credential"] in query and d["policy"] not in m["certificate"]["policies"], "derived")
    return found


def value_at(credential, path):
    for name in path:
        if not isinstance(credential, dict) or name not in credential:
            return None
        credential = credential[name]
    return credential


def matches(query, evidence, held):
    credential = held["credential"]
    if query["format"] != held["format"]:
        return False
    if query["format"] in DOCUMENTS:
        if held.get("document_type") not in query["meta"].get("document_types", [None]):
            return False
        issuer = held["jurisdiction"]
    elif query["format"] == "dc+sd-jwt":
        if credential.get("vct") not in query["meta"]["vct_values"]:
            return False
        issuer = credential.get("iss")
    else:
        types = {W3C_VC if t == "VerifiableCredential" else t for t in credential["type"]}
        if not any(set(wanted) <= types for wanted in query["meta"]["type_values"]):
            return False
        issuer = credential["issuer"]
    if issuer not in {i.get("id", i.get("jurisdiction")) for i in evidence["issuers"]}:
        return False
    for claim in query["claims"]:
        value = value_at(credential, claim["path"])
        if value is None:
            return False
        # JSON tells true from 1. Python doesn't.
        if not any(type(v) is type(value) and v == value for v in claim.get("values", [value])):
            return False
    return True


def select(m, held):
    """Wallet: the credentials to present, by query id."""
    found = {}
    for i, query in queries(m).items():
        found[i] = next((h for h in held if matches(query, m["evidence"][i], h)), None)
    chosen = {}
    for s in sets(m):
        option = next((o for o in s["options"] if all(found[i] for i in o)), None)
        if option:
            chosen.update({i: found[i] for i in option})
        elif s.get("required", True):
            raise Refused("no-request")
    return {i: chosen[i] for i in queries(m) if i in chosen}


def normal(value, limit=None):
    if not isinstance(value, str):
        raise Refused("proofing-failed")
    value = re.sub(r"\s+", " ", unicodedata.normalize("NFC", value)).strip()
    if (
        not value
        or any(unicodedata.category(c) in ("Cc", "Cf", "Cs", "Co", "Cn") for c in value)
        or (limit and len(value) > limit)
    ):
        raise Refused("proofing-failed")
    return value


def evaluate(m, presented, now, named=None, not_before=None):
    """CA, and the wallet beforehand: what these credentials give.

    `named` is what the CA found out about a professional name. `not_before` is the preview's.
    Without it the end is an estimate.
    """

    def check(ok, code="proofing-failed"):
        if not ok:
            raise Refused(code)

    query, evidence = queries(m), m["evidence"]
    for s in sets(m):
        if s.get("required", True):
            check(any(all(i in presented for i in o) for o in s["options"]))
    check(presented and all(matches(query[i], evidence[i], h) for i, h in presented.items()))

    ends = [(not_before or now) + timedelta(days=m["certificate"]["max_days"])]
    for i, h in presented.items():
        if h["format"] != PHOTO_ID:  # A physical document has no status to look up.
            check(h["status"] != "unknown", "status-unavailable")
            check(h["status"] == "active")
        if h["format"] in DOCUMENTS:
            # A licence's signed data can expire within weeks. The document itself sets the end.
            if h["format"] == LICENCE:
                check(h.get("validUntil") and now < instant(h["validUntil"]))
            expiry = value_at(h["credential"], document_claim(query[i], "expiry_date"))
            ends.append(instant(expiry + "T00:00:00Z"))
            check(now < ends[-1])
        elif h.get("validUntil"):
            ends.append(instant(h["validUntil"]))
            check(now < ends[-1])
        else:
            check(evidence[i]["kind"] != "authorization")
        if "verified_at" in evidence[i]:
            verified = instant(value_at(h["credential"], evidence[i]["verified_at"]))
            check(timedelta(0) <= now - verified <= timedelta(days=evidence[i]["max_age_days"]))
    for i, h in presented.items():
        check(evidence[i]["kind"] != "identity" or h.get("presence") == "passed")
    others = {i for i, h in presented.items() if h["format"] not in DOCUMENTS}
    check(len({presented[i]["holder"] for i in others}) <= 1)

    def at(i, path):
        return normal(value_at(presented[i]["credential"], path))

    def claim(c):
        return " ".join(at(c["credential"], p) for p in paths(c))

    linked = False
    for link in m.get("links", []):
        document, other = link["document"], link["credential"]
        if document in presented and other in presented:
            for name in LINKED:
                ours = at(document, document_claim(query[document], name))
                check(ours.casefold() == at(other, link[name]).casefold())
            linked = True
    check(linked or not others or len(others) == len(presented))

    for group in m.get("match", []):
        check(len({claim(c) for c in group if c["credential"] in presented}) <= 1)

    if "professional_name" in m:
        check(named and named["publicly_known"] and named["method"] in m["professional_name"]["methods"])
        records = m["professional_name"].get("claims", [])
        records = [c for c in records if c["credential"] in presented]
        check(records or named["method"] != "enterprise-ra")
        check(all(claim(c) == normal(named["name"]) for c in records))

    organization = {}
    for i, h in presented.items():
        for issuer in evidence[i]["issuers"]:
            if issuer.get("id") == h["credential"].get("issuer", h["credential"].get("iss")):
                organization = issuer.get("organization", organization)

    fields, public = [], set()
    if "professional_name" in m:
        public.update((c["credential"], *c["path"]) for c in records)
    for f in m["fields"]:
        limit, values = f.get("max_length", LIMITS[f["type"]]), set()
        for s in f["sources"]:
            if s == PROFESSIONAL:
                values.add(normal(named["name"], limit))
            elif "organization" in s and organization:
                values.add(normal(organization[s["organization"]], limit))
            elif s.get("credential") in presented:
                values.add(normal(claim(s), limit))
                public.update((s["credential"], *p) for p in paths(s))
        check(len(values) == 1 or (not values and f.get("optional")))
        fields += [{"type": f["type"], "value": v} for v in values]

    policies = list(m["certificate"]["policies"])
    policies += [d["policy"] for d in m.get("derived", []) if d["credential"] in presented]
    return {
        "credentials": list(presented),
        "fields": fields,
        "policies": policies,
        "not_after": min(ends).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "private": [
            f"{i}: {'.'.join(c['path'])}"
            for i in presented
            for c in query[i]["claims"]
            if (i, *c["path"]) not in public
        ],
    }


def change(target, path, *value):
    *parents, last = path.split("/")
    for p in parents:
        target = target[int(p) if isinstance(target, list) else p]
    if isinstance(target, list):
        last = int(last)
        if value and last == len(target):
            target.append(value[0])
            return
    if value:
        target[last] = value[0]
    else:
        del target[last]


def main():
    manifests = {n: read(EXAMPLES / f"{n}.json") for n in NAMES}
    for name, m in manifests.items():
        assert not problems(m), (name, problems(m))
        print("PASS valid", name, digest(m))

    invalid = read(EXAMPLES / "invalid.json")["cases"]
    for case in invalid:
        m = deepcopy(manifests[case["base"]])
        for edit in case["changes"]:
            change(m, *edit)
        assert case["code"] in problems(m), (case["name"], problems(m))
    print("PASS invalid manifests", len(invalid))

    cases = read(EXAMPLES / "evaluate.json")
    now = instant(cases["now"])
    for case in cases["cases"]:
        m = manifests[case["manifest"]]
        try:
            result = evaluate(m, select(m, case["held"]), now, case.get("professional_name"))
        except Refused as refused:
            result = str(refused)
        assert result == case["result"], (case["name"], result)
    print("PASS evaluation", len(cases["cases"]))

    for case in cases["remaining"]:
        m = manifests[case["manifest"]]
        rest = remaining(m, case["page"])
        result = rest and {
            "credentials": [q["id"] for q in rest["credentials"]],
            "sets": rest.get("credential_sets"),
        }
        assert result == case["result"], (case["name"], result)
        assert [method(m, case["page"], [])] == case["methods"], case["name"]
    print("PASS remaining query", len(cases["remaining"]))

    # An email needs its code, whatever else is left to present.
    licence, code = manifests["individual-licence"], "pat@example.com"
    for page in ("licence", "photo-id"):
        alone = {"method": "enrollment", "page": [page]}
        assert challenge(licence, page, [], None) == alone
        assert challenge(licence, page, [], code) == {**alone, "sent_to": code}
    assert challenge(licence, None, [], code) == {"method": "presentation", "sent_to": code}
    print("PASS email with a document")

    # Two CAs the person trusts, one of them on the same host, repeat the offer of the first.
    offer = manifests["individual"]
    reference = {"id": offer["id"], "version": offer["version"], "sha256": digest(offer)}
    assert accepts(offer, {"ca_did": offer["ca"], "offer": reference}) is None
    for other in ("did:web:other-ca.example", offer["ca"] + ":other"):
        assert accepts(offer, {"ca_did": other, "offer": reference}) == "ca-unverified"
    other = dict(reference, sha256=digest(licence))
    assert accepts(offer, {"ca_did": offer["ca"], "offer": other}) == "offer-changed"
    print("PASS the offer's own CA")

    # The wallet and the CA calculate at different times, but from the same start.
    for case in cases["cases"]:
        if isinstance(case["result"], dict):
            m, named = manifests[case["manifest"]], case.get("professional_name")
            sent, later = select(m, case["held"]), now + timedelta(seconds=30)
            wallet = evaluate(m, sent, now, named, not_before=later)
            assert wallet == evaluate(m, sent, later, named, not_before=later)
            if "ends first" in case["name"] or "expires before" in case["name"]:
                assert wallet["not_after"] == case["result"]["not_after"]
    limits = (
        (now - timedelta(hours=1), True),
        (now + timedelta(seconds=30), True),
        (now - timedelta(seconds=3601), False),
        (now + timedelta(seconds=31), False),
    )
    for start, good in limits:
        assert fits_preview(start, now, now + timedelta(seconds=30)) == good
    print("PASS one start for the lifetime")

    # The offer needs a document and the page accepted none.
    m = deepcopy(manifests["individual-licence"])
    m["query"]["credential_sets"][0]["options"] = [["licence"], ["photo-id"]]
    try:
        remaining(m)
    except Refused as refused:
        assert str(refused) == "enrollment-not-found"
    else:
        raise AssertionError("went on without the document")
    print("PASS missing document")

    # A CA can't take the wallet's word for it: the same checks, on what was actually sent.
    journalist = manifests["journalist"]
    held = cases["cases"][1]["held"]
    for sent in ({"identity": held[0]}, {"identity": held[0], "newsroom": held[0]}, {}):
        try:
            evaluate(journalist, sent, now)
        except Refused as refused:
            assert str(refused) == "proofing-failed"
        else:
            raise AssertionError("accepted an incomplete presentation")
    print("PASS incomplete presentations")

    # Only the press card is left: the person decides whether anything goes over DIDComm.
    m = deepcopy(manifests["journalist-licence"])
    m["query"]["credential_sets"][0]["options"] = [["licence"]]
    assert method(m, "licence", ["enrollment"]) == "enrollment"
    assert method(m, "licence", ["enrollment", "presentation"]) == "presentation"
    print("PASS optional credentials after a document")

    # A newsroom's records can link the name, if its authorization has it.
    m = deepcopy(journalist)
    path = ["credentialSubject", "professionalName"]
    m["professional_name"] = {
        "methods": ["enterprise-ra"],
        "source": "https://ca.example/cps#professional-names",
        "claims": [{"credential": c, "path": path} for c in ("newsroom", "newsroom-verified")],
    }
    for q in m["query"]["credentials"]:
        if q["id"].startswith("newsroom"):
            q["claims"].append({"path": path})
    m["fields"] = [f for f in m["fields"] if f["type"] not in PERSON]
    m["fields"] += [{"type": t, "sources": [PROFESSIONAL]} for t in ("commonName", "pseudonym")]
    assert not problems(m), problems(m)
    one_way = deepcopy(m)
    one_way["professional_name"]["claims"].pop()
    assert problems(one_way) == {"professional-name"}
    held = deepcopy(held)
    for h in held:
        if "jobTitle" in h["credential"]["credentialSubject"]:
            h["credential"]["credentialSubject"]["professionalName"] = "Stella Sample"
    named = {"name": "Stella Sample", "publicly_known": True, "method": "enterprise-ra"}
    result = evaluate(m, select(m, held), now, named)
    assert {"type": "pseudonym", "value": "Stella Sample"} in result["fields"]
    assert "identity: credentialSubject.name" in result["private"]
    try:
        evaluate(m, select(m, held), now, {**named, "name": "Stella Other"})
    except Refused as refused:
        assert str(refused) == "proofing-failed"
    else:
        raise AssertionError("the name isn't the authorization's")
    print("PASS professional name from an authorization")


if __name__ == "__main__":
    main()
