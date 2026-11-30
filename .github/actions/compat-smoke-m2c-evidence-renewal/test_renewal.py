"""Only the new controller bindings; OCI mechanics use existing small fixtures."""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import shutil
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml

from tests.saas.test_oci_promotion import EPOCH, REVISION, candidate, seal, write_json

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("m2c_renewal_controller", HERE / "renewal.py")
assert spec and spec.loader
renewal = importlib.util.module_from_spec(spec)
spec.loader.exec_module(renewal)
POLICY = "b" * 40


@pytest.fixture(params=["m2c", "main4cb", "main2f06", "main776", "mainfc12"])
def _fixed_release(request, monkeypatch):
    for name in (
        "PRODUCT",
        "_FIXED_TREE",
        "_FIXED_RUN",
        "ORIGIN_FILE",
        "WORKFLOW",
        "_EVIDENCE_KIND",
    ):
        monkeypatch.setattr(renewal, name, getattr(renewal, name))
    renewal.select_release(request.param)
    return request.param


@pytest.fixture
def native_origin(_fixed_release):
    value = renewal.origin()
    run = {
        "id": value["run_id"],
        "run_attempt": 1,
        "head_sha": renewal.PRODUCT,
        "head_branch": "main",
        "path": value["workflow"],
        "event": "workflow_dispatch",
        "status": "completed",
        "conclusion": "success",
        "repository": {"full_name": value["repository"]},
    }
    jobs = {
        "jobs": [
            {
                "id": job,
                "run_id": value["run_id"],
                "run_attempt": 1,
                "status": "completed",
                "conclusion": "success",
                "runner_group_name": "GitHub Actions",
                "labels": ["ubuntu-24.04"],
                "head_sha": renewal.PRODUCT,
                "name": value.get("publisher_required_job_names", {}).get(str(job), "original"),
            }
            for job in value["required_jobs"]
        ]
    }
    artifacts = {
        "artifacts": [
            {
                "id": row["id"],
                "name": row["name"],
                "size_in_bytes": row["bytes"],
                "digest": "sha256:" + row["sha256"],
                "expired": False,
                "workflow_run": {"id": value["run_id"], "head_sha": renewal.PRODUCT},
            }
            for role, row in value["artifacts"].items()
            if _fixed_release not in {"main2f06", "main776", "mainfc12", "main051"}
            or role == "signed"
        ]
    }
    native = {
        "run": run,
        "jobs": jobs,
        "artifacts": artifacts,
        "tree": {"sha": renewal.PRODUCT, "tree": {"sha": value["product_tree"]}},
    }
    if _fixed_release in {"main2f06", "main776", "mainfc12", "main051"}:
        producer = value["source_producer"]
        source_run = {**run, "id": producer["run_id"], "event": "push"}
        native["source"] = {
            "run": source_run,
            "jobs": {
                "jobs": [
                    {
                        **jobs["jobs"][0],
                        "id": int(job),
                        "name": name,
                        "run_id": producer["run_id"],
                    }
                    for job, name in producer["required_jobs"].items()
                ]
            },
            "artifacts": {
                "artifacts": [
                    {
                        **artifacts["artifacts"][0],
                        "id": value["artifacts"]["oci"]["id"],
                        "name": value["artifacts"]["oci"]["name"],
                        "size_in_bytes": value["artifacts"]["oci"]["bytes"],
                        "digest": "sha256:" + value["artifacts"]["oci"]["sha256"],
                        "workflow_run": {"id": producer["run_id"], "head_sha": renewal.PRODUCT},
                    }
                ]
            },
        }
    return native


def test_actual_fixed_origin_native_bindings(native_origin):
    renewal.verify_origin(**native_origin)


@pytest.mark.parametrize("fault", ["source", "attempt", "job", "artifact", "expired", "tree"])
def test_origin_rejects_other_material_or_borrowed_success(native_origin, fault):
    if fault == "source":
        native_origin["run"]["head_sha"] = POLICY
    elif fault == "attempt":
        native_origin["run"]["run_attempt"] = 2
    elif fault == "job":
        native_origin["jobs"]["jobs"][0]["conclusion"] = "failure"
    elif fault == "artifact":
        native_origin["artifacts"]["artifacts"][0]["digest"] = "sha256:" + "0" * 64
    elif fault == "expired":
        native_origin["artifacts"]["artifacts"][0]["expired"] = True
    else:
        native_origin["tree"]["tree"]["sha"] = POLICY
    with pytest.raises(ValueError):
        renewal.verify_origin(**native_origin)


@pytest.mark.parametrize("_fixed_release", ["main2f06", "main776", "mainfc12"], indirect=True)
@pytest.mark.parametrize(
    "fault", ["event", "source-head", "attempt", "job-head", "job-failure", "OCI-owner", "missing"]
)
def test_crossrun_origin_cannot_borrow_publisher_or_another_producer(native_origin, fault):
    source = native_origin["source"]
    if fault == "event":
        source["run"]["event"] = "workflow_dispatch"
    elif fault == "source-head":
        source["run"]["head_sha"] = POLICY
    elif fault == "attempt":
        source["run"]["run_attempt"] = 2
    elif fault == "job-head":
        source["jobs"]["jobs"][0]["head_sha"] = POLICY
    elif fault == "job-failure":
        source["jobs"]["jobs"][0]["conclusion"] = "skipped"
    elif fault == "OCI-owner":
        source["artifacts"]["artifacts"][0]["workflow_run"]["id"] = renewal.origin()["run_id"]
    else:
        native_origin["source"] = None
    with pytest.raises(ValueError):
        renewal.verify_origin(**native_origin)


@pytest.mark.parametrize("_fixed_release", ["main2f06", "main776", "mainfc12"], indirect=True)
@pytest.mark.parametrize("borrow_producer", [False, True])
def test_crossrun_image_signature_binds_original_publisher_invocation(
    _fixed_release, borrow_producer, monkeypatch, tmp_path
):
    value = renewal.origin()
    original_run = value["source_producer"]["run_id"] if borrow_producer else value["run_id"]
    claims = renewal.build_certificate_claims(
        value["repository"], renewal.PRODUCT, value["workflow"], str(original_run), "1"
    )
    for role, subject in value["images"].items():
        entries = [
            {
                "verificationResult": {
                    "signature": {"certificate": claims},
                    "statement": {
                        "predicateType": "https://slsa.dev/provenance/v1",
                        "subject": [{"digest": {"sha256": subject.removeprefix("sha256:")}}],
                    },
                }
            }
        ]
        write_json(tmp_path / f"{role}-origin-signature.json", entries)
    monkeypatch.setattr(
        sys,
        "argv",
        ["renewal", "origin-signatures", "--root", str(tmp_path), "--release", _fixed_release],
    )
    if borrow_producer:
        with pytest.raises(ValueError, match="actual original invocation"):
            renewal.main()
    else:
        renewal.main()


@pytest.fixture
def current(tmp_path, monkeypatch, _fixed_release):
    sealed = tmp_path / "sealed"
    labels, _ = candidate(sealed)
    summary = json.loads((sealed / "grype/candidate-scan-summary.json").read_text())
    checksum = "sha256:" + "d" * 64
    for row in summary["images"]:
        path = sealed / f"grype/{row['image']}-{row['platform'].split('/')[-1]}-grype.json"
        raw = json.loads(path.read_text())
        raw["descriptor"]["configuration"].update(
            {
                "fail-on-severity": "high",
                "db": {
                    "validate-age": True,
                    "validate-by-hash-on-start": True,
                    "max-allowed-built-age": 86400000000000,
                },
            }
        )
        raw["descriptor"]["db"]["status"]["from"] = (
            "https://grype.anchore.io/db?checksum=" + checksum
        )
        write_json(path, raw)
        row["report_sha256"] = renewal.digest(path)
    write_json(sealed / "grype/candidate-scan-summary.json", summary)
    manifest = seal(sealed, labels, datetime.now(UTC))
    write_json(sealed / renewal.MANIFEST_NAME, manifest)
    value = copy.deepcopy(renewal.origin())
    value.update(
        product_revision=REVISION,
        source_date_epoch=EPOCH,
        manifest_sha256=renewal.digest(sealed / renewal.MANIFEST_NAME),
        images={role: row["index_digest"] for role, row in manifest["images"].items()},
        platforms={
            f"{role}-{arch}": {
                "manifest_digest": row["facts"]["platforms"][f"linux/{arch}"]["manifest_digest"],
                "config_digest": row["facts"]["platforms"][f"linux/{arch}"]["config_digest"],
            }
            for role, row in manifest["images"].items()
            for arch in ("amd64", "arm64")
        },
    )
    if "original_main_ci" in value:
        value["original_main_ci"]["expires_at"] = (
            datetime.now(UTC) + timedelta(hours=2)
        ).isoformat()
    monkeypatch.setattr(renewal, "origin", lambda: copy.deepcopy(value))
    monkeypatch.setattr(renewal, "PRODUCT", REVISION)
    monkeypatch.setattr(
        renewal,
        "official_database_latest",
        lambda: {
            "status": "active",
            "built": summary["database_built_at"],
            "schemaVersion": "v6.1.10",
            "checksum": checksum,
        },
    )
    scans = tmp_path / "current"
    shutil.copytree(sealed / "grype", scans / "grype")
    shutil.copy2(sealed / renewal.MANIFEST_NAME, scans / renewal.MANIFEST_NAME)
    payload = renewal.qualify(
        sealed,
        scans,
        policy=POLICY,
        run="42",
        attempt="1",
        started=(datetime.now(UTC) - timedelta(seconds=10)).isoformat(),
    )
    return payload, scans


def test_fresh_current_reports_keep_original_product_and_immutable_subjects(current):
    payload, scans = current
    renewal.verify_current(payload, scans, policy=POLICY, run="42", attempt="1")
    assert payload["origin"] == renewal.origin()
    assert payload["product_source_or_OCI_rebuilt"] is False
    assert len(payload["reports"]) == 4


@pytest.mark.parametrize(
    "fault", ["equality-expiry", "controller", "attempt", "missing-report", "policy"]
)
def test_current_clock_and_scope_cannot_be_borrowed(current, fault):
    payload, scans = current
    if fault == "equality-expiry":
        payload["expires_at"] = datetime.now(UTC).isoformat()
    elif fault == "controller":
        payload["signing_policy_revision"] = "c" * 40
    elif fault == "attempt":
        payload["run_attempt"] = "2"
    elif fault == "missing-report":
        payload["reports"].pop("host-arm64")
    else:
        path = scans / "grype/host-amd64-grype.json"
        raw = json.loads(path.read_text())
        raw["descriptor"]["configuration"]["db"]["validate-age"] = False
        write_json(path, raw)
    with pytest.raises(ValueError):
        renewal.verify_current(payload, scans, policy=POLICY, run="42", attempt="1")


def test_current_evidence_signature_requires_its_actual_native_controller_and_subject(
    _fixed_release,
):
    claims = renewal.build_certificate_claims(
        renewal.origin()["repository"],
        POLICY,
        renewal.WORKFLOW,
        "42",
        "1",
    )
    subject = "e" * 64
    entry = {
        "verificationResult": {
            "signature": {"certificate": claims},
            "statement": {
                "predicateType": "https://slsa.dev/provenance/v1",
                "subject": [{"digest": {"sha256": subject}}],
                "predicate": renewal.promotion_predicate(POLICY, "42", "1"),
            },
        }
    }
    renewal.verify_signature([entry], subject, policy=POLICY, run="42", attempt="1")
    with pytest.raises(ValueError):
        renewal.verify_signature([entry], "f" * 64, policy=POLICY, run="42", attempt="1")
    with pytest.raises(ValueError):
        renewal.verify_signature([entry], subject, policy=POLICY, run="43", attempt="1")


@pytest.mark.parametrize("fault", ["Source-q", "Main-CI", "normal-environment"])
def test_profile_does_not_borrow_another_origin_or_renew_its_authority(
    _fixed_release, monkeypatch, fault
):
    value = copy.deepcopy(renewal.origin())
    if fault == "Source-q":
        value["source_qualification_sha256"] = "0" * 64
    elif fault == "Main-CI":
        value.setdefault("original_main_ci", {})["expires_at"] = "2099-01-01T00:00:00Z"
    else:
        value.setdefault("original_environment_review", {})["run"] = 1
    monkeypatch.setattr(renewal, "read_json", lambda _: value)
    with pytest.raises(ValueError):
        renewal.origin()


def test_unregistered_release_does_not_accept_an_arbitrary_origin_path():
    with pytest.raises(ValueError):
        renewal.select_release("/tmp/untrusted-origin.json")


def test_current_security_expiry_is_bounded_by_original_Main_CI(current, monkeypatch):
    payload, scans = current
    value = copy.deepcopy(renewal.origin())
    if "original_main_ci" not in value:
        # The historical M2c profile keeps its original contract unchanged.
        assert "original_main_ci" not in payload["origin"]
        return
    assert renewal.instant(payload["expires_at"]) <= renewal.instant(
        value["original_main_ci"]["expires_at"]
    )
    value["original_main_ci"]["expires_at"] = datetime.now(UTC).isoformat()
    payload["origin"] = value
    monkeypatch.setattr(renewal, "origin", lambda: copy.deepcopy(value))
    with pytest.raises(ValueError, match="cannot renew original Main CI"):
        renewal.verify_current(payload, scans, policy=POLICY, run="42", attempt="1")


def test_protected_workflow_signs_only_new_evidence_for_its_fixed_origin(_fixed_release):
    workflow = yaml.safe_load(Path(renewal.WORKFLOW).read_text())
    assert workflow["permissions"] == {"contents": "read"}
    job = workflow["jobs"]["sign-current-evidence"]
    assert job["environment"] == "production-image"
    assert job["permissions"]["packages"] == "read"
    assert job["permissions"]["id-token"] == job["permissions"]["attestations"] == "write"
    assert "github.ref == 'refs/heads/main'" in job["if"]
    assert "inputs.policy_revision == github.sha" in job["if"]
    commands = "\n".join(step.get("run", "") for step in job["steps"])
    if _fixed_release == "m2c":
        assert f"git merge-base --is-ancestor {renewal.PRODUCT} HEAD" in commands
        assert "--source-digest " + renewal.PRODUCT in commands
        assert "'.images[$role]' " + renewal.ORIGIN_FILE.as_posix() + ")" in commands
    else:
        release_input = workflow["on"]["workflow_dispatch"]["inputs"]["release"]
        assert release_input == {
            "description": "Registered immutable signed product",
            "required": True,
            "type": "choice",
            "default": "main4cb",
            "options": ["main4cb", "main2f06", "main776", "mainfc12", "main051"],
        }
        assert workflow["env"]["RELEASE"] == "${{ inputs.release || 'main4cb' }}"
        selector = commands[commands.index('case "$RELEASE" in') : commands.index("\nesac") + 6]
        selected = subprocess.run(
            ["bash", "-c", selector + '\nprintf "%s\\n%s\\n" "$product" "$origin"'],
            env={"RELEASE": _fixed_release},
            capture_output=True,
            text=True,
            check=True,
        )
        assert selected.stdout.splitlines() == [renewal.PRODUCT, renewal.ORIGIN_FILE.as_posix()]
        for invalid in ("m2c", "../unregistered"):
            rejected = subprocess.run(
                ["bash", "-c", selector], env={"RELEASE": invalid}, capture_output=True
            )
            assert rejected.returncode != 0
        assert 'git merge-base --is-ancestor "$product" HEAD' in commands
        assert '--source-digest "$product"' in commands
        assert "'.images[$role]' \"$origin\")" in commands
    assert '--image "server=$RUNNER_TEMP/origin/sealed/server-1.tar"' in commands
    assert '--image "host=$RUNNER_TEMP/origin/sealed/host-1.tar"' in commands
    signing = [
        step
        for step in job["steps"]
        if step.get("name") == "Sign only new current evidence subject"
    ]
    assert len(signing) == 1
    assert signing[0]["with"]["subject-path"] == "evidence/current-scan-evidence.json"
    independent = workflow["jobs"]["independent-current-readback"]
    assert independent["needs"] == "sign-current-evidence"
    assert all(access == "read" for access in independent["permissions"].values())
    verification = "\n".join(step.get("run", "") for step in independent["steps"])
    assert renewal.WORKFLOW in verification
    if _fixed_release != "m2c":
        assert commands.count('--release "$RELEASE"') == 4
        assert verification.count('--release "$RELEASE"') == 1


@pytest.fixture
def main051_ci_without_declared_expiry(monkeypatch):
    # Isolate the expiry contract from OCI fixtures and all native/API calls.
    for name in (
        "PRODUCT",
        "_FIXED_TREE",
        "_FIXED_RUN",
        "ORIGIN_FILE",
        "WORKFLOW",
        "_EVIDENCE_KIND",
    ):
        monkeypatch.setattr(renewal, name, getattr(renewal, name))
    renewal.select_release("main051")
    value = {
        "product_revision": renewal.PRODUCT,
        "product_tree": renewal._FIXED_TREE,
        "run_id": renewal._FIXED_RUN,
        "original_main_ci": {"independent_expiry_declared": False},
    }
    # A small synthetic canonical origin exercises only the internal expiry helper.
    # Production origin() still validates its full exact immutable schema and hash.
    pin = hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    monkeypatch.setattr(
        renewal,
        "_CROSS_RUN_ORIGIN_SHA256",
        {**renewal._CROSS_RUN_ORIGIN_SHA256, renewal._FIXED_RUN: pin},
    )
    return value


def test_main051_undeclared_ci_expiry_does_not_invent_a_timestamp(
    main051_ci_without_declared_expiry,
):
    assert renewal.original_main_ci_expiry(main051_ci_without_declared_expiry) is None


@pytest.mark.parametrize("fault", ["product", "tree", "run", "declaration", "canonical"])
def test_main051_no_ci_expiry_branch_rejects_other_evidence(
    main051_ci_without_declared_expiry, fault
):
    value = copy.deepcopy(main051_ci_without_declared_expiry)
    if fault == "product":
        value["product_revision"] = POLICY
    elif fault == "tree":
        value["product_tree"] = POLICY
    elif fault == "run":
        value["run_id"] += 1
    elif fault == "declaration":
        value["original_main_ci"]["independent_expiry_declared"] = True
    else:
        value["original_main_ci"]["unregistered_field"] = True
    with pytest.raises(ValueError):
        renewal.original_main_ci_expiry(value)


@pytest.mark.usefixtures("main051_ci_without_declared_expiry")
@pytest.mark.parametrize("release", ["main4cb", "main2f06", "main776", "mainfc12"])
def test_main051_exception_does_not_allow_old_profile_missing_expiry(
    release,
):
    renewal.select_release(release)
    value = copy.deepcopy(renewal.origin())
    del value["original_main_ci"]["expires_at"]
    value["original_main_ci"]["independent_expiry_declared"] = False
    with pytest.raises(ValueError):
        renewal.original_main_ci_expiry(value)


def test_main051_does_not_accept_null_as_an_undeclared_expiry(main051_ci_without_declared_expiry):
    value = copy.deepcopy(main051_ci_without_declared_expiry)
    value["original_main_ci"]["expires_at"] = None
    with pytest.raises(ValueError):
        renewal.original_main_ci_expiry(value)


@pytest.mark.usefixtures("main051_ci_without_declared_expiry")
def test_main051_workflow_selects_exact_registered_source():
    workflow = yaml.safe_load(Path(renewal.WORKFLOW).read_text())
    commands = "\n".join(
        step.get("run", "") for step in workflow["jobs"]["sign-current-evidence"]["steps"]
    )
    selector = commands[commands.index('case "$RELEASE" in') : commands.index("\nesac") + 6]
    selected = subprocess.run(
        ["bash", "-c", selector + '\nprintf "%s\\n%s\\n" "$product" "$origin"'],
        env={"RELEASE": "main051"},
        capture_output=True,
        text=True,
        check=True,
    )
    assert selected.stdout.splitlines() == [renewal.PRODUCT, renewal.ORIGIN_FILE.as_posix()]


@pytest.mark.parametrize("_fixed_release", ["main051"], indirect=True)
def test_main051_actual_native_origin_keeps_its_original_ci_without_new_expiry(native_origin):
    renewal.verify_origin(**native_origin)
    value = renewal.origin()
    assert value["original_main_ci"]["independent_expiry_declared"] is False
    assert "expires_at" not in value["original_main_ci"]
    assert renewal.original_main_ci_expiry(value) is None
    assert value["product_revision"] == "051abac9db176e6b89542a23108e04f7cc2df677"


@pytest.mark.parametrize("_fixed_release", ["main051"], indirect=True)
def test_main051_origin_cannot_invent_an_independent_ci_expiry(_fixed_release, monkeypatch):
    value = copy.deepcopy(renewal.origin())
    value["original_main_ci"]["expires_at"] = "2099-01-01T00:00:00Z"
    monkeypatch.setattr(renewal, "read_json", lambda _: value)
    with pytest.raises(ValueError):
        renewal.origin()
