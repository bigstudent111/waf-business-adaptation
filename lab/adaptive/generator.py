"""Deterministic rendering of fixed, reviewed templates."""
import hashlib
import json
import re

import baseline
import phase1
from .contracts import validate_scope

EMPTY_CONFIG = "# Adaptive lab V0: unchanged PL2 policy.\n"


def canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def content_hash(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def render(change, policy):
    validate_scope(change)
    common = {"method", "raw_path", "uri_variable", "content_type", "type"}
    if change["type"] == "method-policy":
        if set(change) != common | {"target_rule", "allowed_methods"}:
            raise ValueError("Unexpected method-policy properties.")
        if (change["target_rule"] != "911100"
                or change["allowed_methods"] != phase1.BASE_METHODS + ["PUT"]):
            raise ValueError("Unreviewed method-policy change.")
        template_name, rule_id = "method-policy.conf.tpl", "11001"
        values = {"method": "PUT", "raw_path": change["raw_path"], "rule_id": rule_id,
                  "approved_method_list": " ".join(change["allowed_methods"])}
    elif change["type"] == "field-exclusion":
        if set(change) != common | {"target_rule", "target_variable"}:
            raise ValueError("Unexpected field-exclusion properties.")
        key = {"target_rule": change["target_rule"],
               "target_variable": change["target_variable"]}
        if (key not in policy["approved_field_exclusions"]
                or not re.fullmatch(r"94[12][0-9]{3}", str(change["target_rule"]))
                or not re.fullmatch(r"ARGS:(message|author)", change["target_variable"])):
            raise ValueError("No reviewed, runtime-qualified single-field permission.")
        template_name, rule_id = "field-exclusion.conf.tpl", "11002"
        values = {"method": "PUT", "raw_path": change["raw_path"], "rule_id": rule_id,
                  **key}
    else:
        raise ValueError("Unsupported change type; broad rule removal is forbidden.")
    template = (baseline.ROOT / "templates" / template_name).read_text(encoding="utf-8")
    for key, value in values.items():
        template = template.replace("{{" + key + "}}", str(value))
    if "{{" in template or "}}" in template:
        raise ValueError("Unresolved template placeholder.")
    return template


def generate(analysis, contract, parent_text, parent_version, policy):
    if len(analysis["findings"]) > 100:
        raise ValueError("Finding input exceeds the bounded local batch.")
    findings = analysis["findings"]
    if not findings:
        return None
    c = contract["contracts"][0]
    for f in findings:
        validate_scope(f)
        if (f["id"] not in c["normal_cases"]
                or f.get("label_authority") != "frozen-reviewed-development-corpus"
                or f.get("outcome") != "confirmed_false_positive"
                or f.get("contract_id") != c["id"] or f.get("cause_rule") != "911100"
                or f.get("matched_variable") != "REQUEST_METHOD"
                or not f.get("transaction_id") or not f.get("case_id")):
            raise ValueError("Untrusted or unsupported finding.")
    change = {"type": "method-policy", "method": c["method"], "raw_path": c["raw_path"],
              "uri_variable": c["uri_variable"], "content_type": c["content_type"],
              "target_rule": "911100", "allowed_methods": phase1.BASE_METHODS + ["PUT"]}
    text = render(change, policy)
    if parent_text == text:
        return None
    if parent_text != EMPTY_CONFIG:
        raise ValueError("This generator cannot overwrite or compose unreviewed parent rules.")
    manifest = {
        "schema": 1, "contract_version": contract["version"], "contract_id": c["id"],
        "contract_sha256": content_hash(canonical(contract)),
        "parent_version": parent_version, "parent_sha256": content_hash(parent_text),
        "config_sha256": content_hash(text), "changes": [change],
        "source": analysis["source_sha256"],
        "source_case_ids": sorted({f["case_id"] for f in findings}),
        "source_transaction_ids": sorted({str(f["transaction_id"]) for f in findings}),
        "policy_sha256": content_hash(canonical(policy)),
        "images": {key: baseline.settings()[key] for key in ("CRS_IMAGE", "JUICE_IMAGE")},
        "templates_sha256": {name: phase1.digest(baseline.ROOT / "templates" / name)
                             for name in ("method-policy.conf.tpl", "field-exclusion.conf.tpl")},
    }
    manifest["version"] = "v-" + content_hash(canonical(manifest))[:20]
    return {"manifest": manifest, "config": text}


def verify_bundle(bundle, policy):
    manifest, text = bundle["manifest"], bundle["config"]
    changes = manifest.get("changes", [])
    if len(changes) != 1 or policy["max_candidates"] != 1:
        raise ValueError("Exactly one reviewed change is supported per candidate.")
    if text != render(changes[0], policy) or content_hash(text) != manifest["config_sha256"]:
        raise ValueError("Candidate bytes differ from the restricted template.")
    if manifest["policy_sha256"] != content_hash(canonical(policy)):
        raise ValueError("Gate policy changed after generation.")
    expected = dict(manifest)
    version = expected.pop("version")
    if version != "v-" + content_hash(canonical(expected))[:20]:
        raise ValueError("Candidate manifest identity mismatch.")
