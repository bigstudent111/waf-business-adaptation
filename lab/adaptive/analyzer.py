"""Derive findings from HTTP/audit evidence; never accept labels from log text."""
from collections import Counter
import urllib.parse

import baseline
import phase1
from .contracts import trusted_cases


def analyze(directory, contract_document, group="G2"):
    cases = trusted_cases(directory)
    raw = baseline.read_json(directory / "http-results.json")
    audits = baseline.read_json(directory / "audit.json")
    collection = baseline.read_json(directory / "audit-collection.json")
    if collection.get("errors") or collection.get("record_count") != len(audits):
        raise ValueError("Audit collection is incomplete.")
    if any(count != 1 for count in Counter((r["group"], r["id"]) for r in raw).values()):
        raise ValueError("Duplicate replay rows.")
    for required_group in ("G0", group):
        if {r["id"] for r in raw if r["group"] == required_group} != set(cases):
            raise ValueError("Missing development cases.")
    metadata = baseline.read_json(directory / "run.json")
    for row in raw:
        case = cases.get(row["id"])
        if not case:
            raise ValueError("Unknown replay case.")
        expected_path = case.get("path", "/rest/products/search?q=" + urllib.parse.quote(
            case.get("search", ""), safe=""))
        if (row["label"] != case["label"] or row["method"] != case["method"]
                or row["path"] != expected_path
                or row["case_id"] != metadata["run_id"] + "-" + row["group"] + "-" + row["id"]):
            raise ValueError("Replay row differs from the trusted case identity.")
    rows = baseline.correlate(raw, audits)
    contract = contract_document["contracts"][0]
    findings, deferred = [], []
    for row in rows:
        if row["group"] != group or row["outcome"] != "FP":
            continue
        case = cases[row["id"]]
        if (case["label"] != "normal" or row["label"] != "normal"
                or row["id"] not in contract["normal_cases"]
                or case.get("assertion") != "review"
                or case.get("method") != contract["method"]
                or case.get("path") != contract["raw_path"]
                or row["method"] != contract["method"]
                or row["path"] != contract["raw_path"]):
            deferred.append({"id": row["id"], "reason": "outside reviewed normal contract"})
            continue
        tx = audits[row["case_id"]]
        headers = {k.lower(): v for k, v in tx["request"].get("headers", {}).items()}
        ids = phase1.rule_ids(tx)
        transaction_id = tx.get("unique_id", tx.get("id"))
        # The known root cause is a method policy, not an inferred field exclusion.
        if (headers.get("content-type") != "application/json"
                or headers.get("x-waf-case-id") != row["case_id"]
                or headers.get("host") != "localhost"
                or not transaction_id or "911100" not in ids
                or ids - phase1.SUMMARY_IDS - {"911100"}):
            deferred.append({"id": row["id"], "reason": "ambiguous root cause or content type"})
            continue
        findings.append({
            "id": row["id"], "case_id": row["case_id"], "transaction_id": transaction_id,
            "group": group, "label_authority": "frozen-reviewed-development-corpus",
            "outcome": "confirmed_false_positive", "contract_id": contract["id"],
            "method": contract["method"], "raw_path": contract["raw_path"],
            "uri_variable": "REQUEST_URI_RAW", "content_type": "application/json",
            "cause_rule": "911100", "matched_variable": "REQUEST_METHOD",
        })
    if len({f["transaction_id"] for f in findings}) != len(findings):
        raise ValueError("One transaction cannot prove multiple independent findings.")
    return {"findings": sorted(findings, key=lambda x: x["case_id"]),
            "deferred": deferred, "source_directory": str(directory),
            "source_sha256": {name: phase1.digest(directory / name) for name in (
                "http-results.json", "audit.json", "cases.snapshot.json", "run.json",
                "audit-collection.json")}}
