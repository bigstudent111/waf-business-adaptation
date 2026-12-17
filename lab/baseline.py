import argparse

from collections import Counter

import csv

from datetime import datetime, timezone

import hashlib

import http.client

import json

import math

from pathlib import Path

import shutil

import statistics

import subprocess

import time

import urllib.parse

import uuid

ROOT = Path(__file__).resolve().parent

GROUPS = {"G0": ("waf-off", "PORT_OFF"), "G1": ("waf-pl1", "PORT_PL1"),
          "G2": ("waf-pl2", "PORT_PL2")}

SENSITIVE_HEADERS = {"authorization", "proxy-authorization", "cookie", "set-cookie"}

def read_json(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))

def settings():
    values = {}
    for name in ("lab.env", "images.lock.env"):
        path = ROOT / name
        if path.exists():
            for line in path.read_text(encoding="utf-8-sig").splitlines():
                if "=" in line and not line.lstrip().startswith("#"):
                    key, value = line.split("=", 1)
                    values[key.strip()] = value.strip()
    ports = [int(values[key]) for _, key in GROUPS.values()]
    if any(not 1024 <= port <= 65535 for port in ports) or len(set(ports)) != 3:
        raise ValueError("Three distinct local ports between 1024 and 65535 are required.")
    return values

def load_cases():
    document = read_json(ROOT / "cases" / "stage1.json")
    cases = document["cases"]
    if len(cases) != 40 or len({case["id"] for case in cases}) != 40:
        raise ValueError("The frozen stage-one corpus must contain 40 unique cases.")
    if Counter(case["label"] for case in cases) != {"normal": 20, "attack": 20}:
        raise ValueError("Expected 20 normal and 20 attack cases.")
    for case in cases:
        path = case.get("path", "/rest/products/search?q=" + urllib.parse.quote(
            case.get("search", ""), safe=""))
        if not path.startswith("/") or "\r" in path or "\n" in path:
            raise ValueError("Invalid local request target.")
    return document

def request(port, method, path, case_id, body=None, token=None, host=None,
            content_type="application/json"):
    # http.client preserves the encoded target and does not use system proxies.
    headers = {"User-Agent": "WafCourseBaseline/1.0", "X-Waf-Case-Id": case_id,
               "Host": host or f"127.0.0.1:{port}", "Connection": "close"}
    if host is not None and host != "localhost":
        raise ValueError("The normalized lab Host must be localhost.")
    payload = None
    if body is not None:
        payload = json.dumps(body, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = content_type
    if token:
        headers["Authorization"] = "Bearer " + token
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=12)
    started = time.perf_counter()
    try:
        connection.request(method, path, body=payload, headers=headers)
        response = connection.getresponse()
        data = response.read(4 * 1024 * 1024)
        elapsed = (time.perf_counter() - started) * 1000
        return response.status, data, round(elapsed, 3)
    finally:
        connection.close()

def decoded(data):
    try:
        return json.loads(data)
    except (ValueError, UnicodeError):
        return {}

def correlate(rows, audits):
    baseline = {row["id"]: row for row in rows if row["group"] == "G0"}
    for row in rows:
        row.update(audit_found=False, rule_ids=[], waf_blocked=None, outcome="unknown")
        base = baseline.get(row["id"])
        row["baseline_valid"] = bool(base and not base["error"] and (
            base["business_ok"] if row["label"] == "normal"
            else base["status"] not in (None, 502, 503, 504)))
        if not row["baseline_valid"]:
            row["outcome"] = "invalid_g0"
            continue
        if row["error"] or row["status"] in (None, 502, 503, 504):
            row["outcome"] = "transport_or_gateway_error"
            continue
        if row["group"] == "G0":
            row["outcome"] = "baseline"
            continue
        transaction = audits.get(row["case_id"])
        if not transaction:
            row["outcome"] = "http400_no_audit" if row["status"] == 400 else "audit_missing"
            continue
        row["audit_found"] = True
        audit_request = transaction.get("request", {})
        if ("method" in row and audit_request.get("method") != row["method"]) or (
                "path" in row and audit_request.get("uri") != row["path"]):
            row["outcome"] = "audit_request_mismatch"
            continue
        row["rule_ids"] = sorted({
            str(message.get("details", {}).get("ruleId"))
            for message in transaction.get("messages", [])
            if message.get("details", {}).get("ruleId") is not None
        })
        audited_status = transaction.get("response", {}).get("http_code")
        if audited_status != row["status"]:
            row["outcome"] = "audit_status_mismatch"
            continue
        blocked = row["status"] == 403 and (
            bool({"949110", "949111"} & set(row["rule_ids"]))
            or transaction.get("is_interrupted") is True)
        if row["status"] == 403 and not blocked:
            row["outcome"] = "unattributed_403"
            continue
        row["waf_blocked"] = blocked
        if row["label"] == "attack":
            row["outcome"] = "TP" if blocked else "FN"
        elif blocked:
            row["outcome"] = "FP"
        elif row["business_ok"]:
            row["outcome"] = "TN"
        else:
            row["outcome"] = "business_failure"
    return rows
