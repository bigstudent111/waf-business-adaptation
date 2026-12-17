"""Validate trusted business inputs before considering a relaxation."""
import re

import baseline
import phase1


def load_contract(path):
    document = phase1.check_contract(path)
    contract = document["contracts"][0]
    if contract.get("charset") != ["absent", "utf-8"]:
        raise ValueError("Unreviewed JSON charset policy.")
    if not re.fullmatch(r"[a-z0-9-]+", document["version"]):
        raise ValueError("Invalid contract version.")
    return document


def validate_scope(scope):
    if scope.get("method") != "PUT" or scope.get("raw_path") != phase1.REVIEW_PATH:
        raise ValueError("Scope is outside the reviewed review endpoint.")
    if (scope.get("uri_variable") != "REQUEST_URI_RAW"
            or scope.get("content_type") != "application/json"):
        raise ValueError("Raw URI and the reviewed content type are required.")


def trusted_cases(directory):
    snapshot = baseline.read_json(directory / "cases.snapshot.json")
    if snapshot != baseline.load_cases():
        raise ValueError("Only the frozen, reviewed development corpus is accepted.")
    meta = baseline.read_json(directory / "run.json")
    if (meta.get("corpus_sha256") != phase1.digest(baseline.ROOT / "cases" / "stage1.json")
            or meta.get("host") != "localhost"
            or meta.get("runner_sha256") != phase1.digest(baseline.ROOT / "baseline.py")):
        raise ValueError("Corpus, runner or HTTP authority does not match trusted inputs.")
    return {case["id"]: case for case in snapshot["cases"]}
