import argparse

from datetime import datetime, timezone

import hashlib

import json

from pathlib import Path

import re

import shutil

import socket

import subprocess

import time

import uuid

import baseline

ROOT = baseline.ROOT

CRS_ROOT = "/etc/modsecurity.d/owasp-crs"

RULE_TARGET = CRS_ROOT + "/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf"

REVIEW_PATH = "/rest/products/1/reviews"

REVIEW_IDS = {"N016", "N017", "N018", "N019", "N020"}

MARKER = "11001"

SUMMARY_IDS = {"949110", "949111", "980130", "980170"}

BASE_METHODS = ["GET", "HEAD", "POST", "OPTIONS"]

def utc_now():
    return datetime.now(timezone.utc).isoformat()

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def check_contract(path):
    document = baseline.read_json(path)
    if document.get("authority") != "localhost" or len(document.get("contracts", [])) != 1:
        raise ValueError("This reference verifier accepts one localhost review contract.")
    contract = document["contracts"][0]
    change = contract.get("permitted_reference_change", {})
    if (contract.get("method") != "PUT" or contract.get("raw_path") != REVIEW_PATH
            or contract.get("uri_variable") != "REQUEST_URI_RAW"
            or contract.get("content_type") != "application/json"
            or set(contract.get("normal_cases", [])) != REVIEW_IDS
            or set(contract.get("fields", {})) != {"message", "author"}
            or change.get("baseline_allowed_methods") != BASE_METHODS
            or change.get("added_method") != "PUT"
            or change.get("target_rule") != "911100"
            or change.get("type") != "transaction-scoped-method-policy"
            or change.get("content_rule_exclusions") != []):
        raise ValueError("Contract exceeds the reviewed manual-reference scope.")
    return document

def rule_ids(transaction):
    return {str(m.get("details", {}).get("ruleId"))
            for m in transaction.get("messages", [])
            if m.get("details", {}).get("ruleId") is not None}

def regression_gate(original, candidate):
    """Compare individual cases; a new block cannot conceal a new bypass."""
    old = {r["id"]: r for r in original if r["group"] == "G2"}
    control = {r["id"]: r for r in candidate if r["group"] == "G2"}
    new = {r["id"]: r for r in candidate if r["group"] == "C1"}
    if len(old) != 40 or set(old) != set(new) or set(old) != set(control):
        return {"passed": False, "reason": "Missing or inconsistent 40-case comparison"}
    required_normal = {i for i, r in old.items() if r["label"] == "normal"}
    stable = all(old[i]["outcome"] == control[i]["outcome"]
                 and old[i]["status"] == control[i]["status"] for i in old)
    no_unknown_normal = all(new[i]["outcome"] in {"FP", "TN"} for i in required_normal)
    formerly_ok = {i for i in required_normal if old[i]["business_ok"]}
    formerly_blocked = {i for i, r in old.items() if r["outcome"] == "TP"}
    restored = sorted(i for i in required_normal
                      if old[i]["outcome"] == "FP" and new[i]["outcome"] == "TN")
    business_regressions = sorted(i for i in formerly_ok if new[i]["outcome"] != "TN")
    attack_regressions = sorted(i for i in formerly_blocked if new[i]["outcome"] != "TP")
    unexplained_attacks = sorted(i for i, r in new.items()
                                if r["label"] == "attack" and r["outcome"] not in {
                                    "TP", "FN", "http400_no_audit"})
    # The two inherited parser rejections are explicitly tracked, never scored as detections.
    parser_unknown = sorted(i for i, r in new.items()
                            if r["outcome"] == "http400_no_audit")
    new_parser_unknown = [i for i in parser_unknown
                          if old[i]["outcome"] != "http400_no_audit"]
    passed = (stable and no_unknown_normal and bool(restored) and "N016" in restored
              and not business_regressions and not attack_regressions
              and not unexplained_attacks and not new_parser_unknown)
    return {
        "passed": passed, "control_stable": stable,
        "normal_evidence_complete": no_unknown_normal,
        "restored": restored, "business_regressions": business_regressions,
        "attack_regressions": attack_regressions,
        "unexplained_attacks": unexplained_attacks,
        "parser_unknown": parser_unknown, "new_parser_unknown": new_parser_unknown,
        "protected_attack_ids": sorted(formerly_blocked),
        "remaining_normal_failures": sorted(i for i in required_normal
                                            if new[i]["outcome"] != "TN"),
        "scope": "Development regression only; not final holdout or exploit validation",
    }
