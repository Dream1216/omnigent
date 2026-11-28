"""Small local OCI/identity fixtures; never fetch, compile, sign or scan a tool."""

import copy
import gzip
import hashlib
import importlib.util
import io
import json
import os
import struct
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


def elf_fixture(module, version):
    def varstr(value):
        data = value.encode()
        length, prefix = len(data), bytearray()
        while length >= 128:
            prefix.append((length & 127) | 128)
            length >>= 7
        return bytes(prefix) + bytes([length]) + data

    header = bytearray(120)
    header[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<H", header, 18, 62)
    struct.pack_into("<Q", header, 32, 64)
    struct.pack_into("<HH", header, 54, 56, 1)
    struct.pack_into("<I", header, 64, 1)
    info = b"\xff Go buildinf:" + bytes([8, 2]) + b"\x00" * 16
    return bytes(header) + info + varstr(version) + varstr("x" * 16 + module + "y" * 16)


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
        for name in tool.TOOLS:
            module = "path\tgithub.com/moby/buildkit/cmd/" + name + "\n"
            module += "build\tCGO_ENABLED=0\n"
            module += "dep\tgithub.com/moby/go-archive\tv0.3.0\t\n"
            if name == "buildkit-runc":
                module = (
                    "mod\tgithub.com/opencontainers/runc\t"
                    + self.lock["runc"]["module_version"]
                    + "\t\n"
                    + "build\tvcs.revision="
                    + self.lock["runc"]["source_revision"]
                    + "\n"
                )
            (self.artifact / name).write_bytes(elf_fixture(module, "go" + self.lock["go_version"]))
        self.lock["runc"].update(
            sha256=tool.digest(self.artifact / "buildkit-runc"),
            bytes=(self.artifact / "buildkit-runc").stat().st_size,
            go_version="go" + self.lock["go_version"],
            module_info_sha256=hashlib.sha256(module.encode()).hexdigest(),
        )
        (self.artifact / "source.tar.gz").write_bytes(b"fixed-source-fixture")
        self.lock["archive_sha256"] = tool.digest(self.artifact / "source.tar.gz")
        self.lock_patch = patch.object(tool, "LOCK", self.lock)
        self.lock_patch.start()
        self.addCleanup(self.lock_patch.stop)
        # This fixture isolates the OCI overlay contract from the real supplier proof.
        source_mock = patch.object(tool, "carrier_source", return_value={"fixture": True})
        contents_mock = patch.object(tool, "carrier_contents", return_value=None)
        source_mock.start()
        contents_mock.start()
        self.addCleanup(source_mock.stop)
        self.addCleanup(contents_mock.stop)
        manifest, image_digest = tool.assemble(
            self.layout,
            self.artifact / "base-index.json",
            self.artifact / "buildkitd",
            self.artifact / "tool.oci.tar",
            "a" * 40,
        )
        (self.artifact / "tool-manifest.json").write_bytes(manifest)
        spdx = {
            "spdxVersion": "SPDX-2.3",
            "packages": [
                {"name": name, "versionInfo": version}
                for name, version in self.lock["carrier"]["packages"].items()
            ],
        }
        syft = {
            "artifacts": [
                {"name": name, "version": version, "type": "apk"}
                for name, version in self.lock["carrier"]["packages"].items()
            ]
        }
        syft["artifacts"] += [
            {
                "name": "stdlib",
                "version": "go" + self.lock["go_version"],
                "locations": [{"path": "/usr/bin/" + name}],
            }
            for name in tool.TOOLS
        ]
        spdx = tool.add_supplier_static_components(spdx)
        (self.artifact / "tool.spdx.json").write_bytes(tool.encoded(spdx))
        (self.artifact / "tool.syft.json").write_bytes(tool.encoded(syft))
        (self.artifact / "components.json").write_bytes(
            tool.encoded(tool.component_inventory(self.artifact))
        )
        (self.artifact / "carrier-source.json").write_bytes(tool.encoded({"fixture": True}))
        (self.artifact / "tests.log").write_bytes(b"pure fixture")
        self.binding = {
            "schema": 2,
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

    def test_source_tree_uses_full_relative_path_order_and_rejects_changed_bytes(self):
        source = self.root / "source"
        (source / "a").mkdir(parents=True)
        (source / "a.go").write_bytes(b"flat")
        (source / "a/b.go").write_bytes(b"nested")
        expected = [
            {"path": name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
            for name, data in [("a.go", b"flat"), ("a/b.go", b"nested")]
        ]
        self.lock["source_tree"] = {
            "symlinks": [],
            "pre_regular_files": 2,
            "pre_content_canonical_sha256": hashlib.sha256(tool.encoded(expected)).hexdigest(),
        }
        tool.source_tree(source, "pre")
        (source / "a.go").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "source tree differs"):
            tool.source_tree(source, "pre")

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

    def test_three_binary_roundtrip_preserves_parent_execution_fields(self):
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

    def test_zero_context_devpts_port_reaches_exact_postimages(self):
        original = (
            'package specconv\n\nimport (\n\t"string'
            's"\n\n\tspecs "github.com/opencontaine'
            'rs/runtime-spec/specs-go"\n)\n\n// ToR'
            "ootless converts spec to be compati"
            'ble with "rootless" runc.\n// * Remo'
            "ve /sys mount\n// * Remove cgroups\n/"
            "/\n// It returns the destinations of"
            " the mounts it removed. A rootful r"
            "untime creates these\n// directories"
            " in the rootfs while setting the mo"
            "unts up, so the caller needs to cre"
            "ate\n// them as well for the mount p"
            "oints left behind not to depend on "
            "the rootless mode.\n//\n// See docs/r"
            "ootless.md for the supported runc r"
            "evision.\nfunc ToRootless(spec *spec"
            "s.Spec) ([]string, error) {\n\t// Rem"
            "ove /sys mount because we can't mou"
            "nt /sys when the daemon netns\n\t// i"
            "s not unshared from the host.\n\t//\n\t"
            "// Instead, we could bind-mount /sy"
            "s from the host, however, `rbind, r"
            "o`\n\t// does not make /sys/fs/cgroup"
            " read-only (and we can't bind-mount"
            " /sys\n\t// without rbind)\n\t//\n\t// PR"
            " for making /sys/fs/cgroup read-onl"
            "y is proposed, but it is very\n\t// c"
            "omplicated: https://github.com/open"
            "containers/runc/pull/1869\n\t//\n\t// F"
            "or buildkit usecase, we suppose we "
            "don't need to provide /sys to\n\t// c"
            "ontainers and remove /sys mount as "
            "a workaround.\n\tvar mounts []specs.M"
            "ount\n\tvar removed []string\n\tfor _, "
            "mount := range spec.Mounts {\n\t\tif s"
            "trings.HasPrefix(mount.Destination,"
            ' "/sys") {\n\t\t\tremoved = append(remo'
            "ved, mount.Destination)\n\t\t\tcontinue"
            "\n\t\t}\n\t\tmounts = append(mounts, moun"
            "t)\n\t}\n\tspec.Mounts = mounts\n\n\t// Re"
            "move cgroups so as to avoid `contai"
            "ner_linux.go:337: starting containe"
            'r process caused "process_linux.go:'
            "280: applying cgroup configuration "
            'for process caused \\"mkdir /sys/fs/'
            "cgroup/cpuset/buildkit: permission "
            'denied\\""`\n\tspec.Linux.Resources = '
            'nil\n\tspec.Linux.CgroupsPath = ""\n\tr'
            "eturn removed, nil\n}\n"
        )
        source = self.root / "tiny-source"
        target = source / "util/rootless/specconv/specconv_linux.go"
        target.parent.mkdir(parents=True)
        target.write_text(original)
        self.assertEqual(
            tool.digest(target),
            tool.LOCK["source_files"]["util/rootless/specconv/specconv_linux.go"],
        )
        text = (HERE / "single-id-devpts.patch").read_text()
        self.assertEqual(text, "\n".join(line.rstrip() for line in text.splitlines()) + "\n")
        sections = ["--- a/" + part for part in text.split("--- a/")[1:]]
        selected = "".join(part for part in sections if part.startswith("--- a/util/rootless/"))
        fixed = self.root / "devpts.patch"
        fixed.write_text(selected)
        tool.apply_source_patch(source, fixed)
        for name in ["specconv_linux.go", "specconv_linux_test.go"]:
            path = "util/rootless/specconv/" + name
            self.assertEqual(tool.digest(source / path), tool.LOCK["patched_files"][path])

    def test_pinned_action_spdx_23_predicate_fixture(self):
        # actions/attest@1e69f48 src/sbom.ts generateSPDXPredicate returns type/params.
        document = {
            "spdxVersion": "SPDX-2.3",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "tool-fixture",
            "packages": json.loads((self.artifact / "tool.spdx.json").read_bytes())["packages"],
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

    def test_each_actual_binary_requires_own_readback(self):
        for name in ["buildctl", "buildkit-runc"]:
            path = self.artifact / name
            original = path.read_bytes()
            path.write_bytes(original + b"changed")
            with self.assertRaisesRegex(ValueError, "payload differs"):
                tool.check_payload(self.artifact)
            path.write_bytes(original)

    def test_zero_findings_cannot_hide_missing_busybox_or_binary_stdlib(self):
        path = self.artifact / "tool.syft.json"
        original = path.read_bytes()
        for missing in ["busybox-static", "buildkit-runc"]:
            data = json.loads(original)
            data["artifacts"] = [
                row
                for row in data["artifacts"]
                if not (
                    row["name"] == missing
                    or any(
                        location["path"].endswith("/" + missing)
                        for location in row.get("locations", [])
                    )
                )
            ]
            path.write_bytes(tool.encoded(data))
            with self.assertRaisesRegex(ValueError, "omitted"):
                tool.check_inventory(self.artifact)
        path.write_bytes(original)

    def test_old_raw_and_old_compilers_are_refused_without_operations(self):
        with (
            patch.dict(os.environ, {"RETAINED_SOURCE": "original-failed-material"}),
            self.assertRaisesRegex(ValueError, "security NoGo"),
        ):
            tool.source_context()
        binary = self.artifact / "buildctl"
        data = binary.read_bytes().replace(b"go1.26.11", b"go1.26.03")
        binary.write_bytes(data)
        with self.assertRaisesRegex(ValueError, "compiler"):
            tool.component_inventory(self.artifact)

    def test_static_elf_rejects_shared_interpreter(self):
        path = self.artifact / "buildctl"
        data = bytearray(path.read_bytes())
        struct.pack_into("<I", data, 64, 3)
        path.write_bytes(data)
        with self.assertRaisesRegex(ValueError, "interpreter"):
            tool.binary_info(path)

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
