"""Paired offline evaluation of the existing structural learner on ATRDF."""
import csv
from collections import Counter, defaultdict
from datetime import timezone
from email.utils import parsedate_to_datetime
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path

import srbh_chronological as model


ROOT = Path(__file__).resolve().parent
OUT = ROOT / "results/atrdf-transfer-v1"
SOURCES = {
    1: "4490a7a9d306a25f55575b5cfbc4a6b4a7815e5ed1a797f0b2dafd4c1322acfe",
    2: "631fe0488c6e77e6e7795283de056b17b6be985925616a005881753d66aad4ab",
}
FROZEN = "e5aea3ac3f229db423bf7e5e5723077bd2f706e11722a8d5e3426d1712d75c1a"


def save(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


@lru_cache(maxsize=10000)
def utc(stamp):
    return parsedate_to_datetime(stamp).astimezone(timezone.utc).isoformat()


def load(pack):
    data = (ROOT / f"datasets/atrdf/dataset_{pack}_train.json").read_bytes()
    if sha256(data).hexdigest() != SOURCES[pack]:
        raise ValueError("ATRDF file mismatch")
    result = []
    for index, item in enumerate(json.loads(data)):
        q = item["request"]
        h = {k.lower(): v for k, v in q["headers"].items()}
        key, route, feat = model.describe(dict(request_http_request=q["url"],
            request_http_method=q["method"], request_content_type=h.get("content-type", ""),
            request_body=q["body"] or ""))
        # Header-only differences are deliberately treated as duplicate structural inputs.
        result.append((utc(h["date"]), index, key, route, feat, int(bool(q.get("Attack_Tag")))))
    return sorted(result)


def train(rows, frozen, cfg):
    labels = defaultdict(set)
    for _, _, key, _, _, truth in rows:
        labels[key].add(truth)
    # One vote per canonical request. Repeated observations do not supply additional support.
    records = {}
    for t, _, key, route, feat, truth in rows:
        if len(labels[key]) == 1:
            records.setdefault(key, (truth, t[:10], route, feat))
    return model.fit(frozen, records.items(), cfg)


def score(rows, seen, b, c, file, cfg):
    totals = {}
    keys = set()
    routes = defaultdict(set)
    with file.open("w", newline="", encoding="ascii") as stream:
        writer = csv.writer(stream)
        writer.writerow(["utc", "source_row_zero_based", "structural_request_sha256", "label",
                         "frozen", "candidate", "first_unseen_identity"])
        for t, i, key, path, feat, y in rows:
            fresh = key not in seen and key not in keys
            keys.add(key)
            x, z = b.get(feat, 0), c.get(feat, 0)
            writer.writerow([t, i, key, y, x, z, int(fresh)])
            for group in (["all", "first_unseen"] if fresh else ["all"]):
                a = totals.setdefault(group, Counter())
                routes[group].add(path)
                a["attack" if y else "normal"] += 1
                for arm, pred in [("B", x), ("C", z)]:
                    a[arm + "_" + (("TN", "FP"), ("FN", "TP"))[y][pred]] += 1
                if x != z:
                    a["improved" if z == y else "worsened"] += 1
    for group in ["all", "first_unseen"]:
        a = totals.setdefault(group, Counter())
        a["paths"] = len(routes[group])
        a["passes"] = (a["normal"] >= cfg["min_normal_gate_and_test"]
                       and a["attack"] >= cfg["min_attack_gate_and_test"] and a["paths"] >= 2
                       and a["C_FP"] <= a["B_FP"] and a["C_FN"] <= a["B_FN"]
                       and a["improved"] > a["worsened"])
    return totals


def experiment(name, feedback, gate, test, b, cfg):
    out = OUT / name
    out.mkdir(exist_ok=True)
    c = train(feedback, b, cfg)
    save(out / "rules.json", dict(B=model.policy_json(b), C=model.policy_json(c)))
    seen = {r[2] for r in feedback}
    check = score(gate, seen, b, c, out / "gate-pairs.csv", cfg)
    accepted = all(v["passes"] for v in check.values())
    save(out / "gate.json", dict(accepted=accepted, scores=check))
    seen.update(r[2] for r in gate)
    final = score(test, seen, b, c, out / "test-candidate-pairs.csv", cfg)
    feedback_keys = {r[2] for r in feedback}
    gate_keys = {r[2] for r in gate}
    improved = Counter(key for _, _, key, _, feat, y in test
                       if b.get(feat, 0) != y and c.get(feat, 0) == y)
    return dict(feedback=len(feedback), new_or_changed=sum(b.get(k, 0) != v for k, v in c.items()),
                accepted=accepted, gate=check, candidate_test=final,
                improved_identities=len(improved),
                improved_rows_seen_in_feedback=sum(v for k, v in improved.items() if k in feedback_keys),
                improved_rows_seen_in_gate=sum(v for k, v in improved.items() if k in gate_keys),
                active_at_test="C" if accepted else "B",
                success=accepted and all(v["passes"] for v in final.values()))


def main():
    OUT.mkdir(exist_ok=True)
    raw = (ROOT / "results/srbh-chronological-v1/rules.json").read_bytes()
    if sha256(raw).hexdigest() != FROZEN:
        raise ValueError("Frozen baseline mismatch")
    b = {tuple(r["feature"]): r["block"] for r in json.loads(raw)["baseline"]}
    cfg = json.loads((ROOT / "policy/srbh-chronological-v1.json").read_bytes())
    save(OUT / "protocol.json", dict(source_sha256=SOURCES, baseline_sha256=FROZEN, config=cfg,
         primary="Feedback pack 2 plus first window of pack 1. Gate and test on following windows of pack 1.",
         transfer="Split first equal-duration window of pack 2 at midpoint 02:35:28 UTC for feedback/gate. Test entire later pack 1. Training min_days=1.",
         thresholds="Zero additional FP and FN, at least one decreases; require this on both all requests and first occurrence of structurally unseen inputs. Each group needs 30 normal, 10 attacks, two paths.",
         sessions="No verified cross-run user/session isolation. Request date is the publisher's header.",
         test_on_rejection="Candidate scored only in shadow, active rules remain B. No retries or tuning."))
    early, late = load(2), load(1)
    edges = ["2022-11-21T18:21:29", "2022-11-21T18:30:42"]
    first, second, third = ([r for r in late if sum(r[0] >= e for e in edges) == i] for i in range(3))
    primary = experiment("two-day", early + first, second, third, b, cfg)
    midpoint, end = "2022-11-11T02:35:28", "2022-11-11T02:43:06"
    transfer = experiment("cross-date", [r for r in early if r[0] < midpoint],
                         [r for r in early if midpoint <= r[0] < end], late, b,
                         dict(cfg, min_days=1))
    save(OUT / "summary.json", dict(two_day=primary, cross_date=transfer))


if __name__ == "__main__":
    main()
