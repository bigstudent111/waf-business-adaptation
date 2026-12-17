"""Static endpoint-specific WAF rule experiment. No network requests."""
from collections import Counter, defaultdict
import csv
from hashlib import file_digest, sha256
import json
import re
from urllib.parse import urlsplit

import atrdf_transfer as prior


ROOT = prior.ROOT
OUT = ROOT / "results/atrdf-endpoint-v1"
POLICY = ROOT / "policy/atrdf-endpoint-v1.json"
CFG = json.loads(POLICY.read_bytes())


def objects(path):
    # The publisher uses a single JSON array, including for the large archives.
    decoder = json.JSONDecoder()
    with path.open(encoding="utf-8-sig") as f:
        buf = f.read(1 << 20).lstrip()
        if not buf.startswith("["):
            raise ValueError("Expected JSON array")
        pos = 1
        expect_item = True
        while True:
            while pos < len(buf) and buf[pos].isspace():
                pos += 1
            if pos == len(buf):
                buf = f.read(1 << 20)
                if not buf:
                    raise ValueError("Truncated JSON array")
                pos = 0
                continue
            if buf[pos] == "]":
                return
            if not expect_item:
                if buf[pos] != ",":
                    raise ValueError("Invalid JSON delimiter")
                pos += 1
                expect_item = True
                continue
            try:
                item, end = decoder.raw_decode(buf, pos)
            except json.JSONDecodeError:
                more = f.read(1 << 20)
                if not more:
                    raise
                buf = buf[pos:] + more
                pos = 0
                continue
            yield item["request"]
            pos = end
            expect_item = False


def clock(q):
    headers = {k.lower(): v for k, v in q["headers"].items()}
    return prior.utc(headers["date"])


def profile(pack):
    path = ROOT / f"datasets/atrdf/dataset_{pack}_train.json"
    with path.open("rb") as f:
        digest = file_digest(f, "sha256").hexdigest()
    if pack in prior.SOURCES and digest != prior.SOURCES[pack]:
        raise ValueError("Source mismatch")
    times = Counter()
    missing = 0
    for q in objects(path):
        try:
            times[clock(q)] += 1
        except (KeyError, ValueError, TypeError, OverflowError):
            missing += 1
    return dict(sha256=digest, start=min(times, default=""), end=max(times, default=""),
                timestamped=times.total(), invalid_dates=missing)


def records(pack, dated_subset=False, field_features=None):
    rows = []
    for i, q in enumerate(objects(ROOT / f"datasets/atrdf/dataset_{pack}_train.json")):
        try:
            stamp = clock(q)
        except (KeyError, ValueError, TypeError, OverflowError):
            if dated_subset:
                continue
            raise
        h = {k.lower(): v for k, v in q["headers"].items()}
        method, uri = q["method"].upper(), q["url"]
        key, _, feat = prior.model.describe(dict(request_http_request=uri, request_http_method=method,
            request_content_type=h.get("content-type", ""), request_body=q["body"] or ""))
        if field_features is not None:
            feat = (*feat, *field_features(uri, h.get("content-type", ""), q["body"] or ""))
        path = urlsplit(uri).path if uri.lower().startswith(("http://", "https://")) else uri.partition("?")[0]
        route = "/".join("{id}" if re.fullmatch(r"[0-9]+", s) else s for s in path.split("/"))
        # Keep unsafe or unusually long free-form path values out of reports.
        if not re.fullmatch(r"[/a-zA-Z0-9.{}_~-]{1,160}", route):
            route = "hash-" + sha256(route.encode()).hexdigest()
        rows.append((stamp, i, key, method + " " + route, feat, int(bool(q.get("Attack_Tag")))))
    return sorted(rows)


def conflicts(rows):
    normal = {k for _, _, k, _, _, y in rows if not y}
    return normal.intersection(k for _, _, k, _, _, y in rows if y)


def fit(rows, base):
    normal = defaultdict(set)
    attacks = defaultdict(set)
    veto = set()
    bad = conflicts(rows)
    for _, _, k, ep, feat, y in rows:
        cell = (ep, feat)
        if not y:
            veto.add(cell)
            if k not in bad:
                normal[ep].add(k)
        elif k not in bad and not base.get(feat, 0):
            attacks[cell].add(k)
    decisions = []
    rules = set()
    for cell, support in sorted(attacks.items()):
        ep, feat = cell
        reasons = []
        if len(support) < CFG["min_attack"]:
            reasons.append("attack_support")
        if len(normal[ep]) < CFG["min_normal"]:
            reasons.append("endpoint_normal_coverage")
        if cell in veto:
            reasons.append("observed_normal_match")
        if not reasons:
            rules.add(cell)
        decisions.append(dict(endpoint=ep, features=feat, attack_inputs=len(support),
                              normal_inputs_on_endpoint=len(normal[ep]), rejected_by=reasons))
    return rules, decisions


def metrics():
    return dict(normal=0, attack=0, B_FP=0, C_FP=0, B_FN=0, C_FN=0)


def count(m, y, b, c):
    m["attack" if y else "normal"] += 1
    for arm, val in (("B", b), ("C", c)):
        if y != val:
            m[arm + ("_FN" if y else "_FP")] += 1


def evaluate(name, rows, history, base, rules, out=None):
    out = OUT if out is None else out
    by = defaultdict(metrics)
    normals = defaultdict(set)
    active = {ep for ep, _ in rules}
    totals = {"all": metrics(), "first_unseen": metrics()}
    bad, seen = conflicts(rows), set()
    with (out / f"{name}-pairs.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["utc", "source_index", "identity_sha256", "endpoint", "label", "B", "C", "first_unseen"])
        for stamp, idx, k, ep, feat, y in rows:
            b = base.get(feat, 0)
            c = int(b or (ep, feat) in rules)
            fresh = k not in history and k not in seen and k not in bad
            seen.add(k)
            count(totals["all"], y, b, c)
            count(by[ep], y, b, c)
            if fresh:
                count(totals["first_unseen"], y, b, c)
            if not y and k not in bad:
                normals[ep].add(k)
            w.writerow([stamp, idx, k, ep, y, b, c, int(fresh)])
    failed = []
    with (out / f"{name}-endpoints.csv").open("w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["endpoint", "has_candidate", "normal_rows", "unique_normal", "attack_rows",
                    "B_FP", "C_FP", "B_FPR", "C_FPR", "B_FN", "C_FN", "FP_assessment"])
        for ep in sorted(set(by) | active):
            m = by[ep]
            status = ("absolute_fp_exceeded" if m["C_FP"] > CFG["absolute_fp_max_per_endpoint"]
                      else "insufficient_normals" if len(normals[ep]) < CFG["min_normal"] else "pass")
            if ep in active and status != "pass":
                failed.append(ep)
            rates = [m[k] / m["normal"] if m["normal"] else "" for k in ("B_FP", "C_FP")]
            w.writerow([ep, int(ep in active), m["normal"], len(normals[ep]), m["attack"],
                        m["B_FP"], m["C_FP"], *rates, m["B_FN"], m["C_FN"], status])
    passed = bool(rules) and not failed and all(
        m["normal"] >= CFG["min_normal"] and m["attack"] >= 10 and m["C_FP"] == 0 and
        m["C_FN"] < m["B_FN"] for m in totals.values())
    return dict(scores=totals, endpoint_count=len(by), affected_endpoints_failing=failed,
                conflicting_identities=len(bad), passed=passed)


def main():
    OUT.mkdir(exist_ok=True)
    frozen = (ROOT / "results/srbh-chronological-v1/rules.json").read_bytes()
    assert sha256(frozen).hexdigest() == prior.FROZEN
    base = {tuple(r["feature"]): r["block"] for r in json.loads(frozen)["baseline"]}
    profiles = {i: profile(i) for i in (1, 2, 3, 4)}
    assert not profiles[2]["invalid_dates"] and profiles[2]["start"][:10] == profiles[2]["end"][:10] == "2022-11-11"
    assert profiles[1]["start"] > profiles[2]["end"] and not profiles[1]["invalid_dates"]
    unused = sorted((i for i in (3, 4) if not profiles[i]["invalid_dates"] and
                     profiles[i]["start"] > profiles[2]["end"]), key=lambda i: profiles[i]["start"])
    later = [i for i in unused if profiles[i]["start"] > profiles[1]["end"]]
    gate = 1 if later or not unused else unused[0]
    final = next((i for i in unused if profiles[i]["start"] > profiles[gate]["end"]), None)
    prior.save(OUT / "time-lock.json", dict(profile=profiles, training=2, gate=gate, final=final,
               policy_sha256=sha256(POLICY.read_bytes()).hexdigest(), baseline_sha256=prior.FROZEN))
    train = records(2)
    rules, decisions = fit(train, base)
    prior.save(OUT / "candidates.json", decisions)
    prior.save(OUT / "endpoint-rules.json", sorted(rules))
    seen = {r[2] for r in train}
    result = {"rules": len(rules), "training": evaluate("training", train, set(), base, rules)}
    gate_rows = records(gate)
    result["gate"] = evaluate("gate", gate_rows, seen, base, rules)
    result["accepted"] = result["gate"]["passed"]
    prior.save(OUT / "gate-decision.json", dict(accepted=result["accepted"], pack=gate))
    if final:
        result["final"] = evaluate("final", records(final), seen | {r[2] for r in gate_rows}, base, rules)
    if gate != 1 and final != 1:
        result["retrospective"] = evaluate("retrospective", records(1), seen, base, rules)
    result["success"] = bool(final and result["accepted"] and result["final"]["passed"])
    # Report dated rows from an ineligible archive separately. They never decide acceptance.
    for i in (3, 4):
        meta = profiles[i]
        if meta["invalid_dates"] and meta["start"] > profiles[gate]["end"]:
            result[f"dated_subset_{i}"] = evaluate(f"dated-subset-{i}", records(i, dated_subset=True),
                seen | {r[2] for r in gate_rows}, base, rules)
    prior.save(OUT / "summary.json", result)


if __name__ == "__main__":
    main()
