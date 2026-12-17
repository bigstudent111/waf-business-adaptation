"""Fail-closed publication gates and a short paired latency screen."""
import math
import time

import baseline
import phase1


def validate_policy(policy):
    expected = baseline.read_json(baseline.ROOT / "policy" / "gate-policy.json")
    # A policy edit is reviewable, but cannot silently relax these safety invariants.
    if (policy != expected or policy.get("schema") != 1
            or policy.get("allow_unknown_outcomes") is not False
            or policy.get("required_cases") != 40
            or policy.get("require_all_normal_business") is not True
            or policy.get("approved_field_exclusions") != []
            or policy.get("max_candidates") != 1
            or policy.get("require_targeted_requests") != 32
            or policy.get("require_ftw_cases_per_group") != 6
            or policy.get("latency_min_pairs") != 30
            or policy.get("normal_p95_relative_budget") != 0.2
            or policy.get("normal_p95_absolute_budget_ms") != 5):
        raise ValueError("Unsupported publication policy; explicit code review is required.")


def evaluate(old_rows, comparison_rows, targeted, ftw, latency, syntax_ok, policy):
    validate_policy(policy)
    old = [dict(row, group="G2") for row in old_rows if row["group"] == "C1"]
    gate = phase1.regression_gate(old, comparison_rows)
    candidate = [r for r in comparison_rows if r["group"] == "C1"]
    unknown = sorted(r["id"] for r in comparison_rows
                     if r["group"] in ("G2", "C1") and r["outcome"] not in ("TP", "FN", "TN", "FP"))
    passed_ftw = all(
        ftw.get(g, {}).get("exit_code") == 0
        and ftw[g].get("run") == policy["require_ftw_cases_per_group"]
        and ftw[g].get("success_count") == policy["require_ftw_cases_per_group"]
        for g in ("G1", "G2"))
    checks = {
        "configuration_loaded": syntax_ok is True,
        "individual_case_regression": gate.get("passed") is True,
        "no_unknown_outcomes": not unknown,
        "all_normal_business": len(candidate) == 40 and all(
            r["outcome"] == "TN" and r["business_ok"]
            for r in candidate if r["label"] == "normal"),
        "scope_and_content_regression": targeted.get("passed") is True
            and targeted.get("requests") == policy["require_targeted_requests"]
            and targeted.get("passed_requests") == policy["require_targeted_requests"],
        "ftw_regression": passed_ftw,
        "normal_p95_budget": latency.get("passed") is True
            and latency.get("pairs", 0) >= policy["latency_min_pairs"],
    }
    return {"passed": all(checks.values()), "checks": checks,
            "failed_checks": [name for name, passed in checks.items() if not passed],
            "unknown_case_ids": sorted(set(unknown)), "regression": gate,
            "latency": latency,
            "scope": "Frozen development regression; no holdout or exploit-success claim."}


def latency_screen(old_port, new_port, policy):
    paths = ["/", "/api/Products/1", "/rest/products/search?q=apple"]
    rows = []
    # Compare common successful workflows; newly restored reviews are not like-for-like.
    for i in range(36):
        path = paths[i % len(paths)]
        order = (("old", old_port), ("new", new_port))
        if i % 2:
            order = tuple(reversed(order))
        for group, port in order:
            status, data, elapsed = baseline.request(
                port, "GET", path, f"adaptive-latency-{time.time_ns()}",
                host="localhost")
            valid = (status == 200 and (b"<html" in data.lower() if path == "/"
                     else baseline.decoded(data).get("status") == "success"))
            if i >= 6:
                rows.append({"pair": i - 6, "group": group, "path": path,
                             "elapsed_ms": elapsed, "business_ok": valid})
    result = summarize_latency(rows, policy)
    result["rows"] = rows
    return result


def summarize_latency(rows, policy):
    sets = {group: [r for r in rows if r["group"] == group] for group in ("old", "new")}
    ids = [{r["pair"] for r in sets[g]} for g in ("old", "new")]
    complete = (ids[0] == ids[1] and len(ids[0]) >= policy["latency_min_pairs"]
                and all(len(sets[g]) == len(ids[0]) for g in sets)
                and all(r["business_ok"] and isinstance(r["elapsed_ms"], (int, float))
                        and math.isfinite(r["elapsed_ms"]) and r["elapsed_ms"] >= 0
                        for r in rows))
    p95 = {}
    if complete:
        for group, subset in sets.items():
            values = sorted(r["elapsed_ms"] for r in subset)
            p95[group] = values[math.ceil(.95 * len(values)) - 1]
    ceiling = (p95["old"] + max(p95["old"] * policy["normal_p95_relative_budget"],
               policy["normal_p95_absolute_budget_ms"])) if complete else None
    return {"passed": bool(complete and p95["new"] <= ceiling),
            "pairs": len(ids[0]), "p95_ms": p95, "ceiling_ms": ceiling,
            "protocol": "6 warmup pairs + 30 alternating pairs across 3 common-success GET workflows",
            "limitation": "Short publication screen; formal login/review performance remains stage three."}
