"""One-shot, retrospective, offline re-evaluation of endpoint field types."""
from collections import Counter, defaultdict
from hashlib import file_digest, sha256
import json
import re
from urllib.parse import parse_qsl

import atrdf_endpoint as v1

P = v1.ROOT / "policy/atrdf-field-v2.json"
CFG = json.loads(P.read_bytes())
OUT = v1.ROOT / "results/atrdf-field-v2"


def value_type(v):
    if not v:
        return "empty"
    if re.fullmatch(r"[0-9]+", v):
        return "digits"
    if re.fullmatch(r"[A-Za-z]+", v):
        return "letters"
    if re.fullmatch(r"[A-Za-z0-9]+", v):
        return "alnum"
    return "other"


def pairs_shape(s):
    pairs = parse_qsl(s, keep_blank_values=True)
    if not pairs:
        return "none"
    return ",".join(sorted({value_type(v) for _, v in pairs})) + (
        ":repeat" if len({k for k, _ in pairs}) != len(pairs) else ":single")


def field_features(uri, media, body):
    q = pairs_shape(uri.partition("?")[2].partition("#")[0])
    media = media.lower().partition(";")[0].strip()
    if not body:
        b = "empty"
    elif media == "application/x-www-form-urlencoded":
        b = "form:" + pairs_shape(body)
    elif media == "application/json" or media.endswith("+json"):
        try:
            obj = json.loads(body)
        except (ValueError, RecursionError):
            b = "invalid-json"
        else:
            contents = obj.values() if isinstance(obj, dict) else obj if isinstance(obj, list) else []
            b = "json:" + type(obj).__name__ + ":" + ",".join(sorted({type(v).__name__ for v in contents}))
    else:
        b = "opaque"
    return q, b


class Base(dict):
    def get(self, feat, default=0):
        return super().get(feat[:4], default)


def confirm(discovery, confirmation, proposed):
    earlier = {r[2] for r in discovery}
    bad = v1.conflicts(discovery + confirmation)
    normal, attack, veto = defaultdict(set), defaultdict(set), set()
    discovery_attack = defaultdict(set)
    for _, _, k, ep, feat, y in discovery:
        if y and k not in bad:
            discovery_attack[ep, feat].add(k)
    for _, _, k, ep, feat, y in confirmation:
        if not y:
            veto.add((ep, feat))
        if k not in bad and k not in earlier:
            (attack[ep, feat] if y else normal[ep]).add(k)
    approved, audit = set(), []
    for ep, feat in sorted(proposed):
        cell = (ep, feat)
        counts = (len(discovery_attack[cell]), len(attack[cell]), len(normal[ep]))
        passed = (min(counts[:2]) >= v1.CFG["min_attack"] and counts[2] >= v1.CFG["min_normal"]
                  and cell not in veto)
        if passed:
            approved.add(cell)
        audit.append(dict(endpoint=ep, features=feat, discovery_attacks=counts[0],
                          new_attacks=counts[1], new_normals_on_endpoint=counts[2],
                          normal_match=cell in veto, retained=passed))
    return approved, audit


def main():
    OUT.mkdir(exist_ok=True)
    freeze = v1.ROOT / "results/srbh-chronological-v1/rules.json"
    raw = freeze.read_bytes()
    assert sha256(raw).hexdigest() == v1.prior.FROZEN
    base = Base({tuple(r["feature"]): r["block"] for r in json.loads(raw)["baseline"]})
    profiles = json.loads((v1.ROOT / "results/atrdf-endpoint-v1/time-lock.json").read_bytes())["profile"]
    for pack, profile in profiles.items():
        with (v1.ROOT / f"datasets/atrdf/dataset_{pack}_train.json").open("rb") as f:
            assert file_digest(f, "sha256").hexdigest() == profile["sha256"]
    train = v1.records(CFG["training_pack"], field_features=field_features)
    assert all(r[0][:10] == CFG["day"] for r in train)
    a = [r for r in train if r[0] < CFG["discovery_end_exclusive_utc"]]
    b = train[len(a):]
    assert a[-1][0] < b[0][0]
    proposed, details = v1.fit(a, base)
    rules, audit = confirm(a, b, proposed)
    save = v1.prior.save
    save(OUT / "discovery.json", details)
    save(OUT / "confirmation.json", audit)
    save(OUT / "locked-rules.json", sorted(rules))
    save(OUT / "freeze.json", dict(protocol_sha256=sha256(P.read_bytes()).hexdigest(),
        parent_protocol_sha256=sha256(v1.POLICY.read_bytes()).hexdigest(),
        rules_sha256=sha256((OUT / "locked-rules.json").read_bytes()).hexdigest(),
        cutoff=CFG["discovery_end_exclusive_utc"], baseline_sha256=v1.prior.FROZEN))
    seen = {r[2] for r in train}
    result = dict(discovery=len(a), confirmation=len(b), proposed=len(proposed), retained=len(rules),
                  discovery_cells=len(details), rejection_reasons=dict(Counter(
                      ",".join(d["rejected_by"]) or "proposed" for d in details)),
                  prospective_validation=False, deployed=False)
    end = train[-1][0]
    for pack, name in [(1, "retrospective-gate"), (3, "dated-shadow-3"), (4, "dated-shadow-4")]:
        rows = v1.records(pack, dated_subset=pack != 1, field_features=field_features)
        assert rows[0][0] > end and len(rows) == profiles[str(pack)]["timestamped"]
        result[name] = v1.evaluate(name, rows, seen, base, rules, out=OUT)
        seen.update(r[2] for r in rows)
        end = rows[-1][0]
    save(OUT / "summary.json", result)


if __name__ == "__main__":
    main()
