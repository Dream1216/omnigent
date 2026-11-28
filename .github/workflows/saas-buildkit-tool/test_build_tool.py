"""Small local OCI/identity fixtures; never fetch, compile, sign or scan a tool."""

import copy
import gzip
import hashlib
import importlib.util
import io
import json
import os
import tarfile
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("tool_controller", HERE / "build_tool.py")
tool = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tool)


class ArtifactContracts(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.environment = patch.dict(
            os.environ,
            {
                "GITHUB_REPOSITORY": "owner/project",
                "GITHUB_SHA": "a" * 40,
                "GITHUB_RUN_ID": "123",
                "GITHUB_RUN_ATTEMPT": "1",
                "RETAINED_SOURCE": "",
            },
        )
        self.environment.start()
        self.addCleanup(self.environment.stop)
        self.lock = copy.deepcopy(tool.LOCK)
        self.layout = self.root / "layout"
        self.layout.mkdir()
        (self.layout / "oci-layout").write_bytes(b'{"imageLayoutVersion":"1.0.0"}')
        self.artifact = self.root / "artifact"
        self.artifact.mkdir()
        base_config = {
            "os": "linux",
            "architecture": "amd64",
            "rootfs": {"type": "layers", "diff_ids": []},
            "config": {
                "User": "1000:1000",
                "Entrypoint": ["/original-entrypoint"],
                "Env": ["UNCHANGED=value"],
                "Labels": None,
            },
        }
        descriptor = tool.put_blob(
            self.layout, tool.encoded(base_config), "application/vnd.oci.image.config.v1+json"
        )
        parent = {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": descriptor,
            "layers": [],
        }
        anchor = tool.encoded(parent)
        tool.put_blob(self.layout, anchor, parent["mediaType"])
        self.lock["base_image"] = (
            "registry.invalid/base@sha256:" + hashlib.sha256(anchor).hexdigest()
        )
        (self.artifact / "base-index.json").write_bytes(anchor)
        binary = (
            b"\x7fELF\x02\x01" + b"\x00" * 12 + b"\x3e\x00" + b"fixture-not-an-executable-tool"
        )
        (self.artifact / "buildkitd").write_bytes(binary)
        (self.artifact / "source.tar.gz").write_bytes(b"fixed-source-fixture")
        self.lock["archive_sha256"] = tool.digest(self.artifact / "source.tar.gz")
        self.lock_patch = patch.object(tool, "LOCK", self.lock)
        self.lock_patch.start()
        self.addCleanup(self.lock_patch.stop)
        manifest, image_digest = tool.assemble(
            self.layout,
            self.artifact / "base-index.json",
            self.artifact / "buildkitd",
            self.artifact / "tool.oci.tar",
            "a" * 40,
        )
        (self.artifact / "tool-manifest.json").write_bytes(manifest)
        (self.artifact / "tool.spdx.json").write_bytes(b'{"spdxVersion":"SPDX-2.3"}')
        (self.artifact / "tests.log").write_bytes(b"pure fixture")
        self.binding = {
            "schema": 1,
            "repository": "owner/project",
            "policy_revision": "a" * 40,
            "run_id": 123,
            "attempt": 1,
            "lock_sha256": tool.digest(HERE / "source.lock.json"),
            "upstream": self.lock["commit"],
            "patch_sha256": self.lock["patch_sha256"],
            "base_image": self.lock["base_image"],
            "version": self.lock["version"],
            "oci_digest": image_digest,
        }
        self.rebind()

    def rebind(self):
        self.binding["files"] = {
            name: {
                "sha256": tool.digest(self.artifact / name),
                "bytes": (self.artifact / name).stat().st_size,
            }
            for name in tool.PAYLOAD
        }
        (self.artifact / "binding.json").write_bytes(tool.encoded(self.binding))

    def repack(self, change_config=None, extra_file=False):
        index = json.loads((self.layout / "index.json").read_bytes())
        descriptor = index["manifests"][0]
        manifest = json.loads(tool.blob(self.layout, descriptor).read_bytes())
        config = json.loads(tool.blob(self.layout, manifest["config"]).read_bytes())
        if change_config:
            change_config(config)
        if extra_file:
            overlay = tool.blob(self.layout, manifest["layers"][-1])
            content = gzip.decompress(overlay.read_bytes())
            output = io.BytesIO()
            with (
                tarfile.open(fileobj=io.BytesIO(content)) as source,
                tarfile.open(fileobj=output, mode="w") as target,
            ):
                for member in source.getmembers():
                    target.addfile(member, source.extractfile(member))
                member = tarfile.TarInfo("unexpected")
                member.size = 1
                target.addfile(member, io.BytesIO(b"x"))
            config["rootfs"]["diff_ids"][-1] = (
                "sha256:" + hashlib.sha256(output.getvalue()).hexdigest()
            )
            manifest["layers"][-1] = tool.put_blob(
                self.layout,
                gzip.compress(output.getvalue(), mtime=0),
                manifest["layers"][-1]["mediaType"],
            )
        manifest["config"] = tool.put_blob(
            self.layout, tool.encoded(config), manifest["config"]["mediaType"]
        )
        updated = tool.put_blob(self.layout, tool.encoded(manifest), manifest["mediaType"])
        descriptor.update(updated)
        (self.layout / "index.json").write_bytes(tool.encoded(index))
        (self.artifact / "tool-manifest.json").write_bytes(tool.encoded(manifest))
        (self.artifact / "tool.oci.tar").unlink()
        with tarfile.open(
            self.artifact / "tool.oci.tar", "x", format=tarfile.USTAR_FORMAT
        ) as archive:
            for name in ["oci-layout", "index.json", "blobs"]:
                archive.add(self.layout / name, arcname=name)
        self.binding["oci_digest"] = updated["digest"]
        self.rebind()

    def test_one_binary_roundtrip_preserves_parent_execution_fields(self):
        _, manifest = tool.check_oci(self.artifact)
        layout = self.root / "checked-layout"
        config = json.loads(tool.blob(layout, manifest["config"]).read_bytes())
        self.assertEqual(config["config"]["User"], "1000:1000")
        self.assertEqual(config["config"]["Entrypoint"], ["/original-entrypoint"])
        self.assertEqual(config["config"]["Env"], ["UNCHANGED=value"])
        self.assertEqual(len(config["rootfs"]["diff_ids"]), 1)

    def test_binary_readback_cannot_accept_changed_bytes(self):
        (self.artifact / "buildkitd").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "payload differs"):
            tool.check_oci(self.artifact)

    def test_rehashed_config_cannot_change_default_user(self):
        self.repack(change_config=lambda config: config["config"].update(User="0:0"))
        with self.assertRaisesRegex(ValueError, "config changes"):
            tool.check_oci(self.artifact)

    def test_rehashed_overlay_cannot_add_another_file(self):
        self.repack(extra_file=True)
        with self.assertRaisesRegex(ValueError, "extra objects"):
            tool.check_oci(self.artifact)

    def test_native_role_rejects_other_runner_and_duplicate_job(self):
        workflow = {
            "path": tool.WORKFLOW,
            "event": "workflow_dispatch",
            "head_branch": "main",
            "head_sha": "a" * 40,
            "run_attempt": 1,
        }
        job = {
            "name": tool.BUILD_JOB,
            "runner_group_name": "GitHub Actions",
            "labels": ["ubuntu-24.04"],
            "steps": [{"name": tool.BUILD_UPLOAD}],
        }
        tool.producer_job(workflow, {"total_count": 1, "jobs": [job]}, False)
        other = copy.deepcopy(job)
        other["runner_group_name"] = "custom"
        with self.assertRaisesRegex(ValueError, "hosted-runner"):
            tool.producer_job(workflow, {"total_count": 1, "jobs": [other]}, False)
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            tool.producer_job(workflow, {"total_count": 2, "jobs": [job, job]}, False)

    def test_verified_signature_still_requires_exact_subject_and_materials(self):
        document = self.artifact / "buildkitd"
        statement = {
            "predicateType": tool.SLSA,
            "predicate": {"expected": True},
            "subject": [{"name": "buildkitd", "digest": {"sha256": "0" * 64}}],
        }
        reply = tool.encoded([{"verificationResult": {"statement": statement}}])
        with patch.object(tool, "run", return_value=reply) as command:
            with self.assertRaisesRegex(ValueError, "subject/materials"):
                tool.verify_statement(
                    document,
                    self.root / "unused-bundle",
                    tool.SLSA,
                    {"expected": True},
                    {"buildkitd"},
                    self.root / "verification.json",
                )
            self.assertIn("--deny-self-hosted-runners", command.call_args.args[0])
            self.assertIn("--source-digest", command.call_args.args[0])
            self.assertIn("--signer-digest", command.call_args.args[0])

    def test_zero_context_patch_reaches_reviewed_source_postimages(self):
        # Exact official preimage; no Go compiler or full source tree is needed.
        original = (
            'package specconv\n\nimport (\n\t"strings"\n\n\t'
            'specs "github.com/opencontainers/runtime'
            '-spec/specs-go"\n)\n\n// ToRootless convert'
            's spec to be compatible with "rootless" '
            "runc.\n// * Remove /sys mount\n// * Remove"
            " cgroups\n//\n// See docs/rootless.md for "
            "the supported runc revision.\nfunc ToRoot"
            "less(spec *specs.Spec) error {\n\t// Remov"
            "e /sys mount because we can't mount /sys"
            " when the daemon netns\n\t// is not unshar"
            "ed from the host.\n\t//\n\t// Instead, we co"
            "uld bind-mount /sys from the host, howev"
            "er, `rbind, ro`\n\t// does not make /sys/f"
            "s/cgroup read-only (and we can't bind-mo"
            "unt /sys\n\t// without rbind)\n\t//\n\t// PR f"
            "or making /sys/fs/cgroup read-only is pr"
            "oposed, but it is very\n\t// complicated: "
            "https://github.com/opencontainers/runc/p"
            "ull/1869\n\t//\n\t// For buildkit usecase, w"
            "e suppose we don't need to provide /sys "
            "to\n\t// containers and remove /sys mount "
            "as a workaround.\n\tvar mounts []specs.Mou"
            "nt\n\tfor _, mount := range spec.Mounts {\n"
            "\t\tif strings.HasPrefix(mount.Destination"
            ', "/sys") {\n\t\t\tcontinue\n\t\t}\n\t\tmounts = a'
            "ppend(mounts, mount)\n\t}\n\tspec.Mounts = m"
            "ounts\n\n\t// Remove cgroups so as to avoid"
            " `container_linux.go:337: starting conta"
            'iner process caused "process_linux.go:28'
            "0: applying cgroup configuration for pro"
            'cess caused \\"mkdir /sys/fs/cgroup/cpuse'
            't/buildkit: permission denied\\""`\n\tspec.'
            "Linux.Resources = nil\n\tspec.Linux.Cgroup"
            'sPath = ""\n\treturn nil\n}\n'
        )
        preimage = self.root / "tiny-source"
        file = preimage / "util/rootless/specconv/specconv_linux.go"
        file.parent.mkdir(parents=True)
        file.write_text(original)
        self.assertEqual(
            tool.digest(file),
            tool.LOCK["source_files"]["util/rootless/specconv/specconv_linux.go"],
        )
        patch = (HERE / "single-id-devpts.patch").read_text()
        self.assertEqual(patch, "\n".join(line.rstrip() for line in patch.splitlines()) + "\n")
        tool.apply_source_patch(preimage)
        for name, expected in tool.LOCK["patched_files"].items():
            self.assertEqual(tool.digest(preimage / name), expected)

    def test_pinned_action_spdx_23_predicate_fixture(self):
        # actions/attest@1e69f48 src/sbom.ts generateSPDXPredicate returns type/params.
        document = {
            "spdxVersion": "SPDX-2.3",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "tool-fixture",
        }
        action_predicate = {
            "type": "https://spdx.dev/Document/v2.3",
            "params": document,
        }
        manifest = self.artifact / "tool-manifest.json"
        statement = {
            "predicateType": action_predicate["type"],
            "predicate": action_predicate["params"],
            "subject": [
                {
                    "name": "registry.invalid/buildkit-tool",
                    "digest": {"sha256": tool.digest(manifest)},
                }
            ],
        }
        reply = tool.encoded([{"verificationResult": {"statement": statement}}])
        with patch.object(tool, "run", return_value=reply) as command:
            tool.verify_statement(
                manifest,
                self.root / "unused-bundle",
                tool.SPDX,
                document,
                {"registry.invalid/buildkit-tool"},
                self.root / "SPDX.verification.json",
            )
            arguments = command.call_args.args[0]
            self.assertEqual(
                arguments[arguments.index("--predicate-type") + 1],
                action_predicate["type"],
            )
            with self.assertRaisesRegex(ValueError, "subject/materials"):
                tool.verify_statement(
                    manifest,
                    self.root / "unused-bundle",
                    "https://spdx.dev/Document",
                    document,
                    {"registry.invalid/buildkit-tool"},
                    self.root / "SPDX-unversioned.verification.json",
                )
        (self.artifact / "tool.spdx.json").write_bytes(tool.encoded(document))
        self.rebind()
        tool.check_payload(self.artifact)
        document["spdxVersion"] = "SPDX-2.2"
        (self.artifact / "tool.spdx.json").write_bytes(tool.encoded(document))
        self.rebind()
        with self.assertRaisesRegex(ValueError, "exactly SPDX-2.3"):
            tool.check_payload(self.artifact)

    def test_retained_source_and_signer_are_separate_and_coordinates_exact(self):
        original = copy.deepcopy(tool.RETAINED_SOURCE)
        with patch.dict(os.environ, {"RETAINED_SOURCE": json.dumps(original)}):
            self.assertEqual(tool.source_context(), original)
            self.assertEqual(tool.source_context(signed=True)["revision"], "a" * 40)
            self.assertEqual(tool.source_context(signed=True)["run_id"], 123)
            for field in original:
                wrong = copy.deepcopy(original)
                wrong[field] = 2 if isinstance(wrong[field], int) else "changed"
                with (
                    patch.dict(os.environ, {"RETAINED_SOURCE": json.dumps(wrong)}),
                    self.assertRaisesRegex(ValueError, "coordinates differ"),
                ):
                    tool.source_context()

    def test_retained_payload_keeps_original_binding_and_custom_claim(self):
        self.binding.update(
            policy_revision=tool.RETAINED_SOURCE["revision"], run_id=tool.RETAINED_SOURCE["run_id"]
        )
        self.rebind()
        with patch.dict(os.environ, {"RETAINED_SOURCE": json.dumps(tool.RETAINED_SOURCE)}):
            tool.check_payload(self.artifact)
            claim = tool.provenance(self.binding, {"revision": self.binding["policy_revision"]})
            self.assertEqual(claim["attestation_controller"]["revision"], "a" * 40)
            self.assertEqual(
                claim["original_native_builder"]["revision"], tool.RETAINED_SOURCE["revision"]
            )
            self.assertFalse(claim["compiler_executed_by_signer"])
            self.assertFalse(claim["original_overall_workflow_success_claimed"])
            self.assertNotIn("buildDefinition", claim)
            self.assertNotEqual(tool.TOOL_SOURCE, tool.SLSA)
            self.binding["policy_revision"] = "a" * 40
            self.rebind()
            with self.assertRaisesRegex(ValueError, "controller identity"):
                tool.check_payload(self.artifact)

    def test_retained_ci_diff_refuses_noncontroller_or_material_changes(self):
        def result(command, **_options):
            if command[1] == "merge-base":
                return b""
            if command[1] == "diff":
                return ("M\t" + tool.WORKFLOW + "\n").encode()
            return (HERE / command[2].split("/")[-1]).read_bytes()

        with (
            patch.dict(os.environ, {"RETAINED_SOURCE": json.dumps(tool.RETAINED_SOURCE)}),
            patch.object(tool, "run", side_effect=result),
        ):
            tool.check_retained_controller()
            for change in [
                b"M\tomnigent/server.py\n",
                b"A\t" + tool.WORKFLOW.encode() + b"\n",
                b"M\t.github/workflows/saas-buildkit-tool/source.lock.json\n",
            ]:
                with (
                    patch.object(tool, "run", side_effect=[b"", change]),
                    self.assertRaisesRegex(ValueError, "CI-only"),
                ):
                    tool.check_retained_controller()
            with (
                patch.object(
                    tool,
                    "run",
                    side_effect=[b"", ("M\t" + tool.WORKFLOW + "\n").encode(), b"changed"],
                ),
                self.assertRaisesRegex(ValueError, "material differs"),
            ):
                tool.check_retained_controller()

    def test_retained_failed_overall_run_preserves_exact_original_job(self):
        source = tool.RETAINED_SOURCE
        workflow = {
            "id": source["run_id"],
            "path": tool.WORKFLOW,
            "event": "workflow_dispatch",
            "head_branch": "main",
            "head_sha": source["revision"],
            "run_attempt": 1,
            "status": "completed",
            "conclusion": "failure",
        }
        job = {
            "id": source["job_id"],
            "name": tool.BUILD_JOB,
            "runner_group_name": "GitHub Actions",
            "labels": ["ubuntu-24.04"],
            "steps": [{"name": tool.BUILD_UPLOAD}],
        }
        with patch.dict(os.environ, {"RETAINED_SOURCE": json.dumps(source)}):
            tool.producer_job(workflow, {"total_count": 1, "jobs": [job]}, False)
            for field in ["id", "head_sha", "run_attempt", "conclusion"]:
                bad = copy.deepcopy(workflow)
                bad[field] = "changed"
                with self.assertRaises(ValueError):
                    tool.producer_job(bad, {"total_count": 1, "jobs": [job]}, False)
            bad = copy.deepcopy(job)
            bad["id"] += 1
            with self.assertRaises(ValueError):
                tool.producer_job(workflow, {"total_count": 1, "jobs": [bad]}, False)

    def test_scan_adapter_creates_installer_directory_without_running_scanner(self):
        from saas.scripts import scan_oci_candidates

        output = self.root / "scan-evidence"
        output.mkdir()
        status = {
            "valid": True,
            "built": datetime.now(UTC).isoformat(),
            "schemaVersion": "v6.1.10",
        }
        manifest = json.loads((self.artifact / "tool-manifest.json").read_bytes())
        report = {
            "descriptor": {"db": {"status": status}},
            "matches": [],
            "ignoredMatches": [],
            "source": {
                "target": {
                    "manifestDigest": self.binding["oci_digest"],
                    "imageID": manifest["config"]["digest"],
                    "os": "linux",
                    "architecture": "amd64",
                }
            },
        }

        def installed(directory):
            self.assertTrue(directory.is_dir())
            return directory / "unused-scanner"

        def mocked_scan(command, **_options):
            Path(command[command.index("--file") + 1]).write_bytes(tool.encoded(report))
            return SimpleNamespace(returncode=0)

        with (
            patch.object(scan_oci_candidates, "install_grype", side_effect=installed),
            patch.object(tool, "run", return_value=tool.encoded(status)),
            patch.object(tool.subprocess, "run", side_effect=mocked_scan),
        ):
            tool.scan(self.artifact, output, self.binding)
        self.assertTrue((output / "SCAN-PASS.PUBLIC.json").is_file())


if __name__ == "__main__":
    unittest.main()
