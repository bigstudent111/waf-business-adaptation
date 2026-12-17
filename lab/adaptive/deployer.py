"""Immutable version bundles and a journaled local publication transaction."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re

import baseline
import phase1
from .generator import canonical, content_hash, EMPTY_CONFIG


def atomic_json(path, value):
    temporary = path.with_suffix(path.suffix + ".tmp")
    with temporary.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(value, ensure_ascii=False, indent=2) + "\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)


class Store:
    def __init__(self, root):
        self.root = Path(root)
        (self.root / "versions").mkdir(parents=True, exist_ok=True)

    @contextmanager
    def lock(self):
        path = self.root / "publish.lock"
        # Never break a stale lock automatically: another publisher may still own it.
        descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        try:
            os.write(descriptor, f"pid={os.getpid()}\nutc={phase1.utc_now()}\n".encode())
            os.close(descriptor)
            descriptor = None
            yield
        finally:
            if descriptor is not None:
                os.close(descriptor)
            path.unlink()

    def version_dir(self, version):
        if not re.fullmatch(r"v-[0-9a-f]{20}|v0", version):
            raise ValueError("Invalid version identifier.")
        return self.root / "versions" / version

    def put(self, bundle):
        manifest, text = bundle["manifest"], bundle["config"]
        if content_hash(text) != manifest["config_sha256"]:
            raise ValueError("Configuration hash mismatch.")
        path = self.version_dir(manifest["version"])
        if path.exists():
            if (baseline.read_json(path / "manifest.json") != manifest
                    or (path / "rules.conf").read_text(encoding="utf-8") != text):
                raise ValueError("Immutable version conflict.")
        else:
            path.mkdir()
            (path / "rules.conf").write_text(text, encoding="utf-8", newline="\n")
            atomic_json(path / "manifest.json", manifest)
        return path

    def initial(self):
        return self.put({"manifest": {"version": "v0", "config_sha256": content_hash(EMPTY_CONFIG),
                                     "changes": [], "parent_version": None},
                         "config": EMPTY_CONFIG})

    def state(self):
        path = self.root / "active.json"
        return baseline.read_json(path) if path.exists() else None

    def journal(self):
        path = self.root / "transaction.json"
        return baseline.read_json(path) if path.exists() else None

    def ready(self):
        journal = self.journal()
        if journal and journal["status"] not in ("committed", "rolled_back"):
            raise RuntimeError("Unfinished publication; recover before another cycle.")

    def set_state(self, version):
        manifest = baseline.read_json(self.version_dir(version) / "manifest.json")
        atomic_json(self.root / "active.json", {
            "version": version, "config_sha256": manifest["config_sha256"],
            "updated_utc": phase1.utc_now()})

    def bundle(self, version):
        path = self.version_dir(version)
        manifest = baseline.read_json(path / "manifest.json")
        text = (path / "rules.conf").read_text(encoding="utf-8")
        if manifest.get("version") != version or content_hash(text) != manifest["config_sha256"]:
            raise ValueError("Stored configuration changed.")
        if version == "v0":
            if text != EMPTY_CONFIG:
                raise ValueError("Initial version differs from the unchanged PL2 policy.")
        else:
            identity = dict(manifest)
            identity.pop("version")
            if version != "v-" + content_hash(canonical(identity))[:20]:
                raise ValueError("Stored manifest changed.")
        return {"manifest": manifest, "config": text}


def publish(store, runtime, version, validation, check, inject_failure=False):
    """Caller holds the store lock. Keep the stopped predecessor until commit."""
    store.ready()
    if validation.get("passed") is not True:
        raise ValueError("Publication gate rejected this candidate.")
    state = store.state()
    if not state or version == state["version"]:
        raise ValueError("A distinct candidate and an initialized G3 are required.")
    bundle = store.bundle(version)
    if (validation.get("candidate_version") != version
            or validation.get("config_sha256") != bundle["manifest"]["config_sha256"]
            or bundle["manifest"].get("parent_version") != state["version"]
            or bundle["manifest"].get("parent_sha256") != state["config_sha256"]):
        raise ValueError("Validation is not bound to this candidate and active parent.")
    runtime.assert_version(state["version"], state["config_sha256"])
    record = {"status": "prepared", "old_version": state["version"],
              "new_version": version, "started_utc": phase1.utc_now(),
              "fault_injection": bool(inject_failure), "events": []}

    def log(status):
        record["status"] = status
        record["events"].append({"status": status, "utc": phase1.utc_now()})
        atomic_json(store.root / "transaction.json", record)

    log("prepared")
    try:
        runtime.park_previous()
        log("old_parked")
        runtime.start_version(version)
        log("new_started")
        if inject_failure:
            raise RuntimeError("Controlled post-publication failure injection.")
        result = check(version)
        record["postcheck"] = result
        if result.get("passed") is not True:
            raise RuntimeError("Post-publication business check failed.")
        runtime.assert_version(version, store.bundle(version)["manifest"]["config_sha256"])
        store.set_state(version)
        log("committed")
    except Exception as error:
        record["failure"] = type(error).__name__
        log("rolling_back")
        try:
            runtime.restore_previous(state["version"])
            runtime.assert_version(state["version"], state["config_sha256"])
            result = check(state["version"])
            record["rollback_check"] = result
            if result.get("passed") is not True:
                raise RuntimeError("Rollback business verification failed.")
            store.set_state(state["version"])
            log("rolled_back")
        except Exception as recovery_error:
            record["recovery_failure"] = type(recovery_error).__name__
            log("rollback_failed")
        return record
    # Old container removal is housekeeping; do not undo a verified commit if it fails.
    try:
        runtime.discard_previous()
    except Exception as error:
        record["cleanup_pending"] = type(error).__name__
        atomic_json(store.root / "transaction.json", record)
    return record


def recover(store, runtime, check):
    record = store.journal()
    if not record or record["status"] in ("committed", "rolled_back"):
        return {"status": "nothing_to_recover"}
    old = record["old_version"]
    try:
        runtime.restore_previous(old)
        runtime.assert_version(old, store.bundle(old)["manifest"]["config_sha256"])
        result = check(old)
        record["rollback_check"] = result
        if result.get("passed") is not True:
            raise RuntimeError("Recovery checks failed.")
        store.set_state(old)
        record["status"] = "rolled_back"
    except Exception as error:
        record.update(status="rollback_failed", recovery_failure=type(error).__name__)
    record["recovered_utc"] = phase1.utc_now()
    atomic_json(store.root / "transaction.json", record)
    return record
