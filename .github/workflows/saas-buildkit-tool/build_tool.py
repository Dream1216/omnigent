"""Build and verify one patched tool, independently of product image release."""

from __future__ import annotations

import argparse
import copy
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import urllib.request
import zipfile
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(REPO))
WORKFLOW = ".github/workflows/saas-buildkit-tool.yml"
BUILD_JOB, SIGN_JOB = "Build tool only", "Sign tool only"
BUILD_UPLOAD, SIGN_UPLOAD = "Upload raw tool", "Upload signed tool"
RAW_NAME, SIGNED_NAME = "buildkit-tool-raw", "buildkit-tool-signed"
SLSA, SPDX = "https://slsa.dev/provenance/v1", "https://spdx.dev/Document/v2.3"
TOOL_SOURCE = "https://github.com/Dream1216/omnigent/tool-static-source/v1"
# Historical retained source was scanned and rejected. New material requires a new producer.
TOOLS = ("buildkitd", "buildctl", "buildkit-runc")
PAYLOAD = {
    *TOOLS,
    "tool.oci.tar",
    "tool.syft.json",
    "components.json",
    "carrier-source.json",
    "tool.spdx.json",
    "base-index.json",
    "tool-manifest.json",
    "tests.log",
    "source.tar.gz",
}
LOCK = json.loads((HERE / "source.lock.json").read_bytes())


def require(condition, message):
    if not condition:
        raise ValueError(message)


def run(command, **options):
    return subprocess.run(command, check=True, capture_output=True, **options).stdout


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def save(path, value):
    with path.open("xb") as stream:
        stream.write(encoded(value) + b"\n")


def download(url, path, size, expected):
    count = 0
    request = urllib.request.Request(url)
    if url.startswith("https://api.github.com/") and (token := os.environ.get("GH_TOKEN")):
        request.add_unredirected_header("Authorization", "Bearer " + token)
    with urllib.request.urlopen(request, timeout=60) as response, path.open("xb") as output:
        while block := response.read(1024 * 1024):
            count += len(block)
            require(count <= size, "official archive exceeds fixed size")
            output.write(block)
    require(count == size and digest(path) == expected, "official archive bytes differ")


def blob(layout, descriptor):
    from saas.scripts.compare_oci_rebuilds import _verify_blob

    value = descriptor["digest"]
    require(re.fullmatch(r"sha256:[a-f0-9]{64}", value), "unsupported OCI digest")
    path = _verify_blob(layout, value)
    require(
        type(descriptor["size"]) is int and path.stat().st_size == descriptor["size"],
        "OCI size mismatch",
    )
    return path


def put_blob(layout, data, media_type):
    value = hashlib.sha256(data).hexdigest()
    path = layout / "blobs/sha256" / value
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        require(path.read_bytes() == data, "blob collision")
    else:
        path.write_bytes(data)
    return {"mediaType": media_type, "digest": "sha256:" + value, "size": len(data)}


def base_descriptor(anchor, raw_size):
    if "manifests" not in anchor:
        return {"digest": LOCK["base_image"].split("@")[1], "size": raw_size}
    matches = [
        row
        for row in anchor["manifests"]
        if row.get("platform", {}).get("os") == "linux"
        and row.get("platform", {}).get("architecture") == "amd64"
        and not row.get("platform", {}).get("variant")
    ]
    require(len(matches) == 1, "base amd64 descriptor is ambiguous")
    return matches[0]


def tool_config(base, diff_id, revision):
    config = copy.deepcopy(base)
    config["rootfs"]["diff_ids"].append(diff_id)
    if config.get("history") is None:
        config["history"] = []
    config["history"].append(
        {
            "created": datetime.fromtimestamp(LOCK["source_epoch"], UTC).isoformat(),
            "created_by": "COPY exact static buildkitd buildctl buildkit-runc",
        }
    )
    if config["config"].get("Labels") is None:
        config["config"]["Labels"] = {}
    labels = config["config"]["Labels"]
    labels.update(
        {
            "org.opencontainers.image.version": LOCK["version"],
            "org.opencontainers.image.revision": LOCK["commit"] + "+patch." + LOCK["patch_sha256"],
            "org.opencontainers.image.source": "https://github.com/"
            + os.environ["GITHUB_REPOSITORY"],
            "io.buildkit.tool.controller-revision": revision,
        }
    )
    return config


def assemble(layout, anchor_path, binary, output, revision):
    anchor = json.loads(anchor_path.read_bytes())
    require(
        digest(anchor_path) == LOCK["base_image"].split("@sha256:")[1], "base index anchor differs"
    )
    base = json.loads(
        blob(layout, base_descriptor(anchor, anchor_path.stat().st_size)).read_bytes()
    )
    config = json.loads(blob(layout, base["config"]).read_bytes())
    require(config["os"] == "linux" and config["architecture"] == "amd64", "wrong base platform")
    for layer in base["layers"]:
        blob(layout, layer)
    carrier_contents(layout, base, base_descriptor(anchor, anchor_path.stat().st_size))
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name in TOOLS:
            content = binary.with_name(name).read_bytes()
            require(
                content[:6] == b"\x7fELF\x02\x01" and content[18:20] == b"\x3e\x00",
                "tool is not Linux amd64 ELF",
            )
            entry = tarfile.TarInfo("usr/bin/" + name)
            entry.size, entry.mode, entry.uid, entry.gid, entry.mtime = (
                len(content),
                0o755,
                0,
                0,
                LOCK["source_epoch"],
            )
            archive.addfile(entry, io.BytesIO(content))
    uncompressed = buffer.getvalue()
    layer_type = (
        "application/vnd.oci.image.layer.v1.tar+gzip"
        if base["mediaType"].startswith("application/vnd.oci.")
        else "application/vnd.docker.image.rootfs.diff.tar.gzip"
    )
    layer = put_blob(layout, gzip.compress(uncompressed, mtime=0), layer_type)
    updated = tool_config(config, "sha256:" + hashlib.sha256(uncompressed).hexdigest(), revision)
    manifest = copy.deepcopy(base)
    manifest["config"] = put_blob(layout, encoded(updated), base["config"]["mediaType"])
    manifest["layers"].append(layer)
    descriptor = put_blob(layout, encoded(manifest), base["mediaType"])
    descriptor["platform"] = {"os": "linux", "architecture": "amd64"}
    descriptor["annotations"] = {
        "org.opencontainers.image.ref.name": "registry.invalid/buildkit-tool:"
        + LOCK["patch_sha256"][:12]
    }
    (layout / "index.json").write_bytes(encoded({"schemaVersion": 2, "manifests": [descriptor]}))
    with tarfile.open(output, "x", format=tarfile.USTAR_FORMAT) as archive:
        for name in ["oci-layout", "index.json", "blobs"]:
            archive.add(layout / name, arcname=name)
    return blob(layout, descriptor).read_bytes(), descriptor["digest"]


def safe_extract_tar(archive, destination):
    with tarfile.open(archive) as bundle:
        names = [x.name for x in bundle.getmembers()]
        require(len(names) == len(set(names)), "duplicate tar path")
        bundle.extractall(destination, filter="data")


def apply_source_patch(source, patch=None):
    patch = patch or HERE / "single-id-devpts.patch"
    run(
        [
            "git",
            "-C",
            str(source),
            "apply",
            "--unidiff-zero",
            "--check",
            str(patch),
        ]
    )
    run(["git", "-C", str(source), "apply", "--unidiff-zero", str(patch)])


def source_tree(source, stage):
    files, links = [], []
    for file in sorted(source.rglob("*"), key=lambda path: path.relative_to(source).as_posix()):
        name = file.relative_to(source).as_posix()
        if file.is_symlink():
            links.append({"path": name, "link": os.readlink(file), "mode": 0o777})
        elif file.is_file():
            files.append({"path": name, "bytes": file.stat().st_size, "sha256": digest(file)})
        else:
            require(file.is_dir(), "source contains a special object")
    tree = LOCK["source_tree"]
    require(
        links == tree["symlinks"]
        and len(files) == tree[stage + "_regular_files"]
        and hashlib.sha256(encoded(files)).hexdigest()
        == tree[stage + "_content_canonical_sha256"],
        "full original/patched source tree differs",
    )


def binary_info(path):
    data = path.read_bytes()
    require(
        len(data) >= 64
        and data[:6] == b"\x7fELF\x02\x01"
        and struct.unpack_from("<H", data, 18)[0] == 62,
        "not Linux amd64 ELF64",
    )
    offset = struct.unpack_from("<Q", data, 32)[0]
    size, count = struct.unpack_from("<HH", data, 54)
    require(
        size == 56 and 0 < count <= 256 and offset + size * count <= len(data),
        "invalid ELF program headers",
    )
    needed = []
    for index in range(count):
        kind, _flags, file_offset, _vaddr, _paddr, length, _memory, _align = struct.unpack_from(
            "<IIQQQQQQ", data, offset + size * index
        )
        require(kind != 3, "dynamic ELF interpreter is forbidden")
        if kind == 2:
            require(
                length % 16 == 0 and file_offset + length <= len(data), "invalid ELF dynamic table"
            )
            needed += [
                value
                for tag, value in struct.iter_unpack(
                    "<QQ", data[file_offset : file_offset + length]
                )
                if tag == 1
            ]
    require(not needed, "ELF shared dependencies are forbidden")
    at = data.find(b"\xff Go buildinf:")
    require(
        at >= 0 and at + 32 <= len(data) and data[at + 14] == 8 and data[at + 15] == 2,
        "modern little-endian inline Go buildinfo required",
    )
    at += 32

    def text():
        nonlocal at
        length, shift = 0, 0
        while True:
            require(at < len(data) and shift < 64, "invalid Go buildinfo length")
            byte = data[at]
            at += 1
            length |= (byte & 127) << shift
            shift += 7
            if byte < 128:
                break
        require(length <= 8 * 1024**2 and at + length <= len(data), "unbounded Go buildinfo")
        value = data[at : at + length]
        at += length
        return value

    version, module = text().decode(), text()
    require(len(module) > 32, "missing Go module record")
    return {
        "sha256": digest(path),
        "bytes": len(data),
        "static_linux_amd64": True,
        "go_version": version,
        "module_info": module[16:-16].decode(),
    }


def component_inventory(directory):
    values = {name: binary_info(directory / name) for name in TOOLS}
    for name in ("buildkitd", "buildctl"):
        row = values[name]
        require(row["go_version"] == "go" + LOCK["go_version"], "unsafe/different compiler")
        require(
            "path\tgithub.com/moby/buildkit/cmd/" + name + "\n" in row["module_info"],
            "compiled command differs",
        )
        require("build\tCGO_ENABLED=0\n" in row["module_info"], "tool is not CGO-disabled")
    require(
        "dep\tgithub.com/moby/go-archive\tv0.3.0\t" in values["buildkitd"]["module_info"],
        "fixed archive dependency is missing",
    )
    runc = values["buildkit-runc"]
    fixed = LOCK["runc"]
    require(
        runc["sha256"] == fixed["sha256"]
        and runc["bytes"] == fixed["bytes"]
        and runc["go_version"] == fixed["go_version"]
        and "mod\tgithub.com/opencontainers/runc\t" + fixed["module_version"] + "\t"
        in runc["module_info"]
        and "vcs.revision=" + fixed["source_revision"] in runc["module_info"]
        and hashlib.sha256(runc["module_info"].encode()).hexdigest()
        == fixed["module_info_sha256"],
        "official runc source/compiler/bytes differ",
    )
    return values


def carrier_source():
    envelopes = {}
    for name, expected in LOCK["carrier"]["upstream_envelopes_sha256"].items():
        require(digest(HERE / name) == expected, "upstream carrier envelope changed")
        envelope = json.loads((HERE / name).read_bytes())
        import base64

        statement = json.loads(base64.b64decode(envelope["payload"], validate=True))
        require(
            statement["subject"]
            == [
                {
                    "name": "cgr.dev/chainguard/busybox-static",
                    "digest": {"sha256": LOCK["carrier"]["amd64_manifest_digest"][7:]},
                }
            ],
            "carrier upstream subject differs",
        )
        envelopes[name] = envelope
    return {
        "base_image": LOCK["base_image"],
        "carrier_lock": LOCK["carrier"],
        "upstream_original_envelopes": envelopes,
        "upstream_signatures_crypto_verified": False,
        "official_registry_digest_and_our_material_attestation_bound": True,
    }


def carrier_contents(layout, parent, parent_descriptor):
    require(
        parent_descriptor["digest"] == LOCK["carrier"]["amd64_manifest_digest"],
        "carrier platform digest differs",
    )
    selected = {}
    for descriptor in parent["layers"]:
        path = blob(layout, descriptor)
        with tarfile.open(path, "r:gz") as archive:
            for entry in archive:
                name = entry.name.removeprefix("./")
                if name in {"usr/bin/busybox", LOCK["carrier"]["apk_db_path"]}:
                    require(
                        entry.isfile() and entry.size < 4 * 1024**2,
                        "carrier object is not regular/bounded",
                    )
                    selected[name] = archive.extractfile(entry).read()
    require(
        set(selected) == {"usr/bin/busybox", LOCK["carrier"]["apk_db_path"]},
        "carrier APK/binary identity absent",
    )
    require(
        hashlib.sha256(selected["usr/bin/busybox"]).hexdigest()
        == LOCK["carrier"]["busybox"]["sha256"],
        "carrier BusyBox bytes differ",
    )
    require(
        hashlib.sha256(selected[LOCK["carrier"]["apk_db_path"]]).hexdigest()
        == LOCK["carrier"]["apk_db_sha256"],
        "carrier APK database differs",
    )


def add_supplier_static_components(document):
    for name, version, reference in [
        ("libseccomp", "2.6.1", "pkg:generic/libseccomp@2.6.1"),
        ("libpathrs", "0.2.6", "pkg:cargo/pathrs@0.2.6"),
    ]:
        identifier = "SPDXRef-SupplierStatic-" + name
        source = next(
            row
            for row in LOCK["runc"]["native_static_libraries"]
            if row["name"].startswith(name + "-")
        )
        document["packages"].append(
            {
                "SPDXID": identifier,
                "name": name,
                "versionInfo": version,
                "downloadLocation": source["browser_download_url"],
                "filesAnalyzed": False,
                "checksums": [{"algorithm": "SHA256", "checksumValue": source["digest"][7:]}],
                "sourceInfo": "Official runc static linkage; checksum is source archive. "
                + LOCK["runc"]["source_url"],
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": reference,
                    }
                ],
            }
        )
    return document


def check_inventory(directory):
    syft = json.loads((directory / "tool.syft.json").read_bytes())
    spdx = json.loads((directory / "tool.spdx.json").read_bytes())
    require(spdx.get("spdxVersion") == "SPDX-2.3", "complete SPDX-2.3 required")
    for name, version in LOCK["carrier"]["packages"].items():
        require(
            any(
                row["name"] == name and row["version"] == version and row["type"] == "apk"
                for row in syft["artifacts"]
            ),
            "actual final-image SBOM omitted carrier package: " + name,
        )
        require(
            any(
                row.get("name") == name and row.get("versionInfo") == version
                for row in spdx["packages"]
            ),
            "SPDX omitted carrier package: " + name,
        )
    for name, version in [("libseccomp", "2.6.1"), ("libpathrs", "0.2.6")]:
        require(
            any(
                row.get("name") == name
                and row.get("versionInfo") == version
                and row.get("SPDXID") == "SPDXRef-SupplierStatic-" + name
                for row in spdx["packages"]
            ),
            "SPDX omitted supplier static library: " + name,
        )
    for name in TOOLS:
        expected = (
            LOCK["runc"]["go_version"] if name == "buildkit-runc" else "go" + LOCK["go_version"]
        )
        require(
            any(
                row["name"] == "stdlib"
                and row["version"].removeprefix("go") == expected.removeprefix("go")
                and any(
                    location.get("path", location.get("accessPath", "")) == "/usr/bin/" + name
                    for location in row.get("locations", [])
                )
                for row in syft["artifacts"]
            ),
            "SBOM omitted binary Go stdlib: " + name,
        )


def build(directory):
    directory.mkdir(parents=True, exist_ok=False)
    require(digest(HERE / "single-id-devpts.patch") == LOCK["patch_sha256"], "patch changed")
    require(
        run(["go", "version"]).decode().strip()
        == "go version go" + LOCK["go_version"] + " linux/amd64",
        "unexpected Go toolchain",
    )
    artifact = directory / "artifact"
    artifact.mkdir()
    source_tar = artifact / "source.tar.gz"
    download(
        "https://api.github.com/repos/moby/buildkit/tarball/" + LOCK["commit"],
        source_tar,
        LOCK["archive_bytes"],
        LOCK["archive_sha256"],
    )
    source_root = directory / "source"
    source_root.mkdir()
    safe_extract_tar(source_tar, source_root)
    roots = list(source_root.iterdir())
    require(
        len(roots) == 1 and roots[0].name == LOCK["source_root"], "source archive root differs"
    )
    source = roots[0]
    source_tree(source, "pre")
    for name, expected in LOCK["source_files"].items():
        require(digest(source / name) == expected, "original source differs: " + name)
    apply_source_patch(source)
    for name, expected in LOCK["patched_files"].items():
        require(digest(source / name) == expected, "patched source differs: " + name)
    source_tree(source, "post")
    environment = dict(
        os.environ, GOTOOLCHAIN="local", GOPROXY="off", GOSUMDB="off", CGO_ENABLED="0"
    )
    tests = subprocess.run(
        ["go", "test", "-mod=vendor", "-count=1", "-v", "./util/rootless/specconv"],
        cwd=source,
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    (artifact / "tests.log").write_bytes(tests.stdout)
    require(tests.returncode == 0, "Linux source tests failed")
    revision = os.environ["GITHUB_SHA"]
    require(re.fullmatch(r"[a-f0-9]{40}", revision), "invalid controller revision")
    flags = (
        "-X github.com/moby/buildkit/version.Version="
        + LOCK["version"]
        + " -X github.com/moby/buildkit/version.Revision="
        + LOCK["commit"]
        + "+patch."
        + LOCK["patch_sha256"]
    )
    for name in ("buildkitd", "buildctl"):
        run(
            [
                "go",
                "build",
                "-mod=vendor",
                "-trimpath",
                "-buildvcs=false",
                "-tags",
                "osusergo netgo static_build seccomp",
                "-ldflags",
                flags,
                "-o",
                str(artifact / name),
                "./cmd/" + name,
            ],
            cwd=source,
            env=environment,
        )
        version = run([str(artifact / name), "--version"]).decode()
        require(
            LOCK["version"] in version and LOCK["commit"] in version,
            "modified tool identity differs",
        )
    material = LOCK["runc"]
    download(
        material["source_url"], artifact / "buildkit-runc", material["bytes"], material["sha256"]
    )
    components = component_inventory(artifact)
    save(artifact / "components.json", components)
    save(artifact / "carrier-source.json", carrier_source())
    anchor = run(["crane", "manifest", LOCK["base_image"]])
    expected = LOCK["base_image"].split("@sha256:")[1]
    if hashlib.sha256(anchor).hexdigest() != expected and anchor.endswith(b"\n"):
        anchor = anchor[:-1]
    require(hashlib.sha256(anchor).hexdigest() == expected, "immutable base manifest differs")
    (artifact / "base-index.json").write_bytes(anchor)
    layout = directory / "layout"
    run(
        [
            "crane",
            "pull",
            "--format=oci",
            "--platform=linux/amd64",
            LOCK["base_image"],
            str(layout),
        ]
    )
    manifest, image_digest = assemble(
        layout,
        artifact / "base-index.json",
        artifact / "buildkitd",
        artifact / "tool.oci.tar",
        revision,
    )
    (artifact / "tool-manifest.json").write_bytes(manifest)
    syft_root = directory / "syft"
    syft_root.mkdir()
    archive = syft_root / "syft.tar.gz"
    # This is the same exact official Syft version/hash used by product CI.
    run(
        [
            "gh",
            "release",
            "download",
            "v" + LOCK["syft"]["version"],
            "--repo",
            "anchore/syft",
            "--pattern",
            "syft_" + LOCK["syft"]["version"] + "_linux_amd64.tar.gz",
            "--output",
            str(archive),
        ]
    )
    require(digest(archive) == LOCK["syft"]["sha256"], "Syft archive differs")
    with tarfile.open(archive) as bundle:
        member = bundle.getmember("syft")
        require(member.isfile() and 0 < member.size <= 256 * 1024**2, "invalid Syft binary")
        with (syft_root / "syft").open("xb") as output:
            shutil.copyfileobj(bundle.extractfile(member), output)
    (syft_root / "syft").chmod(0o755)
    run(
        [
            str(syft_root / "syft"),
            "oci-archive:" + str(artifact / "tool.oci.tar"),
            "-o",
            "spdx-json=" + str(artifact / "tool.spdx.json"),
            "-o",
            "syft-json=" + str(artifact / "tool.syft.json"),
        ]
    )
    document = json.loads((artifact / "tool.spdx.json").read_bytes())
    (artifact / "tool.spdx.json").write_bytes(encoded(add_supplier_static_components(document)))
    check_inventory(artifact)
    save(
        artifact / "binding.json",
        {
            "schema": 2,
            "policy_revision": revision,
            "repository": os.environ["GITHUB_REPOSITORY"],
            "run_id": int(os.environ["GITHUB_RUN_ID"]),
            "attempt": int(os.environ["GITHUB_RUN_ATTEMPT"]),
            "lock_sha256": digest(HERE / "source.lock.json"),
            "upstream": LOCK["commit"],
            "patch_sha256": LOCK["patch_sha256"],
            "base_image": LOCK["base_image"],
            "version": LOCK["version"],
            "oci_digest": image_digest,
            "files": {
                name: {
                    "sha256": digest(artifact / name),
                    "bytes": (artifact / name).stat().st_size,
                }
                for name in sorted(PAYLOAD)
            },
        },
    )
    with Path(os.environ["GITHUB_OUTPUT"]).open("a") as output:
        output.write("oci_digest=" + image_digest + "\n")


def source_context(signed=False):
    del signed
    require(not os.environ.get("RETAINED_SOURCE", ""), "old retained raw is security NoGo")
    return {
        "revision": os.environ["GITHUB_SHA"],
        "run_id": int(os.environ["GITHUB_RUN_ID"]),
        "attempt": int(os.environ["GITHUB_RUN_ATTEMPT"]),
    }


def check_retained_controller():
    source_context()


def check_payload(directory):
    binding = json.loads((directory / "binding.json").read_bytes())
    require(
        binding["schema"] == 2 and binding["lock_sha256"] == digest(HERE / "source.lock.json"),
        "tool lock binding differs",
    )
    require(
        binding["repository"] == os.environ["GITHUB_REPOSITORY"]
        and binding["policy_revision"] == source_context()["revision"],
        "tool controller identity differs",
    )
    require(
        binding["run_id"] == source_context()["run_id"]
        and binding["attempt"] == source_context()["attempt"],
        "tool producer attempt differs",
    )
    require(
        binding["upstream"] == LOCK["commit"]
        and binding["patch_sha256"] == LOCK["patch_sha256"]
        and binding["base_image"] == LOCK["base_image"]
        and binding["version"] == LOCK["version"],
        "tool materials differ",
    )
    require(set(binding["files"]) == PAYLOAD, "tool payload inventory differs")
    for name, row in binding["files"].items():
        path = directory / name
        require(
            path.is_file()
            and not path.is_symlink()
            and path.stat().st_size == row["bytes"]
            and digest(path) == row["sha256"],
            "tool payload differs: " + name,
        )
    require(
        digest(directory / "source.tar.gz") == LOCK["archive_sha256"],
        "original source archive differs",
    )
    require(
        json.loads((directory / "tool.spdx.json").read_bytes()).get("spdxVersion") == "SPDX-2.3",
        "tool SBOM must be exactly SPDX-2.3 for the pinned signing action",
    )
    require(
        json.loads((directory / "components.json").read_bytes()) == component_inventory(directory),
        "independent ELF/Go material readback differs",
    )
    require(
        json.loads((directory / "carrier-source.json").read_bytes()) == carrier_source(),
        "carrier source evidence differs",
    )
    check_inventory(directory)
    return binding


def check_oci(directory):
    binding = check_payload(directory)
    root = directory.parent / "checked-layout"
    root.mkdir(exist_ok=False)
    with tarfile.open(directory / "tool.oci.tar") as archive:
        names = set()
        for entry in archive.getmembers():
            path = PurePosixPath(entry.name)
            require(
                not path.is_absolute()
                and ".." not in path.parts
                and "\\" not in entry.name
                and entry.name not in names,
                "unsafe/duplicate OCI member",
            )
            names.add(entry.name)
            require(
                entry.isdir() or (entry.isfile() and not entry.pax_headers),
                "OCI member is not a plain file/directory",
            )
            require(
                entry.name in {"index.json", "oci-layout", "blobs", "blobs/sha256"}
                or re.fullmatch(r"blobs/sha256/[a-f0-9]{64}", entry.name),
                "unexpected OCI path",
            )
        archive.extractall(root, filter="data")
    require(
        json.loads((root / "oci-layout").read_bytes()) == {"imageLayoutVersion": "1.0.0"},
        "unsupported OCI layout version",
    )
    index = json.loads((root / "index.json").read_bytes())
    require(
        index["schemaVersion"] == 2 and len(index["manifests"]) == 1,
        "tool OCI has multiple images",
    )
    descriptor = index["manifests"][0]
    require(
        set(descriptor) == {"mediaType", "digest", "size", "platform", "annotations"}
        and descriptor["annotations"]
        == {
            "org.opencontainers.image.ref.name": "registry.invalid/buildkit-tool:"
            + LOCK["patch_sha256"][:12]
        },
        "tool OCI name/descriptor changed",
    )
    require(
        descriptor["platform"] == {"os": "linux", "architecture": "amd64"}
        and descriptor["digest"] == binding["oci_digest"],
        "wrong tool OCI platform/subject",
    )
    manifest_path = blob(root, descriptor)
    require(
        manifest_path.read_bytes() == (directory / "tool-manifest.json").read_bytes(),
        "explicit OCI signing subject differs",
    )
    manifest = json.loads(manifest_path.read_bytes())
    config = json.loads(blob(root, manifest["config"]).read_bytes())
    anchor_path = directory / "base-index.json"
    require(
        digest(anchor_path) == LOCK["base_image"].split("@sha256:")[1],
        "immutable base anchor differs",
    )
    parent_descriptor = base_descriptor(
        json.loads(anchor_path.read_bytes()), anchor_path.stat().st_size
    )
    parent = json.loads(blob(root, parent_descriptor).read_bytes())
    parent_config = json.loads(blob(root, parent["config"]).read_bytes())
    require(
        descriptor["mediaType"] == manifest["mediaType"]
        and manifest["config"]["mediaType"] == parent["config"]["mediaType"],
        "tool OCI media types changed",
    )
    require(
        config["os"] == "linux" and config["architecture"] == "amd64", "wrong actual tool platform"
    )
    require(
        {k: v for k, v in manifest.items() if k not in {"config", "layers"}}
        == {k: v for k, v in parent.items() if k not in {"config", "layers"}},
        "base manifest fields changed",
    )
    require(
        manifest["layers"][:-1] == parent["layers"]
        and len(manifest["layers"]) == len(parent["layers"]) + 1,
        "base filesystem layers changed",
    )
    overlay = blob(root, manifest["layers"][-1])
    require(overlay.stat().st_size <= 256 * 1024**2, "tool overlay too large")
    with gzip.open(overlay, "rb") as stream:
        content = stream.read(256 * 1024**2 + 1)
    require(len(content) <= 256 * 1024**2, "tool overlay expands beyond bound")
    with tarfile.open(fileobj=io.BytesIO(content)) as archive:
        entries = archive.getmembers()
        require(
            [entry.name for entry in entries] == ["usr/bin/" + name for name in TOOLS],
            "tool overlay contains extra objects or lacks one of three tools",
        )
        for name, entry in zip(TOOLS, entries, strict=True):
            require(
                entry.isfile()
                and not entry.pax_headers
                and entry.mode == 0o755
                and entry.uid == entry.gid == 0
                and entry.mtime == LOCK["source_epoch"],
                "tool overlay changes path/type/protections",
            )
            require(
                archive.extractfile(entry).read() == (directory / name).read_bytes(),
                "OCI binary differs from signed material binding: " + name,
            )
    diff_id = "sha256:" + hashlib.sha256(content).hexdigest()
    expected = tool_config(parent_config, diff_id, binding["policy_revision"])
    require(
        config == expected, "tool config changes more than declared layer/history/source labels"
    )
    allowed = {
        row["digest"][7:]
        for row in parent["layers"]
        + [
            parent_descriptor,
            parent["config"],
            descriptor,
            manifest["config"],
            manifest["layers"][-1],
        ]
    }
    require(
        {x.name for x in (root / "blobs/sha256").iterdir()} == allowed,
        "unreferenced or missing OCI blobs",
    )
    carrier_contents(root, parent, parent_descriptor)
    return binding, manifest


def producer_job(workflow_run, jobs, signed):
    context = source_context(signed)
    attempt = context["attempt"]
    require(jobs["total_count"] <= 100, "job API page is incomplete")
    job_name, upload_name = (SIGN_JOB, SIGN_UPLOAD) if signed else (BUILD_JOB, BUILD_UPLOAD)
    matches = [row for row in jobs["jobs"] if row["name"] == job_name]
    require(len(matches) == 1, "original producer job is ambiguous")
    job = matches[0]
    require(
        workflow_run["path"] == WORKFLOW
        and workflow_run["event"] == "workflow_dispatch"
        and workflow_run["head_branch"] == "main"
        and workflow_run["head_sha"] == context["revision"]
        and workflow_run["run_attempt"] == attempt
        and job.get("runner_group_name") == "GitHub Actions"
        and "ubuntu-24.04" in job.get("labels", [])
        and "self-hosted" not in job.get("labels", []),
        "producer workflow/hosted-runner differs",
    )
    uploads = [row for row in job["steps"] if row["name"] == upload_name]
    require(len(uploads) == 1, "original upload step is ambiguous")
    return job, uploads[0]


def receive(directory, artifact_id, expected_digest, signed):
    from saas.scripts.legacy_artifact_download import download_artifact_bytes
    from saas.scripts.legacy_pytest_results import verify_job_artifact_identity

    directory.mkdir(parents=True, exist_ok=False)
    repository = os.environ["GITHUB_REPOSITORY"]
    context = source_context(signed)
    run_id, attempt = context["run_id"], context["attempt"]

    def api(path):
        return json.loads(run(["gh", "api", "repos/" + repository + "/" + path]))

    workflow_run = api(f"actions/runs/{run_id}/attempts/{attempt}")
    jobs = api(f"actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100")
    job, upload = producer_job(workflow_run, jobs, signed)
    metadata = api("actions/artifacts/" + str(artifact_id))
    save(
        directory / "NATIVE-METADATA.PUBLIC.json",
        {
            "run": {
                key: workflow_run.get(key)
                for key in [
                    "id",
                    "head_sha",
                    "head_branch",
                    "run_attempt",
                    "path",
                    "event",
                    "status",
                    "conclusion",
                ]
            },
            "job_id": job["id"],
            "upload_step": upload,
            "artifact": {
                key: metadata.get(key)
                for key in [
                    "id",
                    "name",
                    "digest",
                    "size_in_bytes",
                    "workflow_run",
                    "expired",
                    "created_at",
                ]
            },
        },
    )
    expected_digest = "sha256:" + expected_digest.removeprefix("sha256:")
    require(
        re.fullmatch(r"sha256:[a-f0-9]{64}", expected_digest)
        and metadata["digest"] == expected_digest
        and metadata["workflow_run"]["id"] == run_id
        and metadata["workflow_run"]["head_sha"] == context["revision"]
        and metadata["name"] == (SIGNED_NAME if signed else RAW_NAME)
        and metadata["expired"] is False
        and type(metadata["size_in_bytes"]) is int
        and 0 < metadata["size_in_bytes"] <= 1024**3,
        "artifact differs from original native upload",
    )
    archive = directory / "original.zip"
    download_artifact_bytes(
        artifact_id,
        archive,
        expected_size=metadata["size_in_bytes"],
        expected_sha256=metadata["digest"].removeprefix("sha256:"),
        diagnostic_path=directory / "DOWNLOAD.PUBLIC.json",
    )
    verify_job_artifact_identity(
        metadata,
        workflow_run,
        job,
        revision=context["revision"],
        artifact_name=SIGNED_NAME if signed else RAW_NAME,
        upload_step=upload,
        archive=archive,
    )
    extracted = directory / "artifact"
    extracted.mkdir()
    extra = (
        {
            "provenance.json",
            "raw-build-identity.json",
            "bundles/files.json",
            "bundles/oci.json",
            "bundles/spdx.json",
        }
        if signed
        else set()
    )
    with zipfile.ZipFile(archive) as bundle:
        require(len(bundle.infolist()) <= 64, "native artifact has excessive entries")
        members = [item for item in bundle.infolist() if not item.is_dir()]
        require(
            {x.filename for x in members} == PAYLOAD | {"binding.json"} | extra
            and len(members) == len(PAYLOAD) + 1 + len(extra),
            "native tool artifact member inventory differs",
        )
        require(
            sum(x.file_size for x in members) <= 1024**3, "native artifact expands beyond bound"
        )
        for item in members:
            require(
                (item.external_attr >> 16) & 0o170000 in {0, 0o100000}
                and item.file_size <= 512 * 1024**2,
                "native artifact file is not bounded regular",
            )
            path = extracted / item.filename
            path.parent.mkdir(parents=True, exist_ok=True)
            with bundle.open(item) as source, path.open("xb") as output:
                shutil.copyfileobj(source, output, length=65536)
    identity = {
        "repository": repository,
        "revision": context["revision"],
        "workflow": WORKFLOW,
        "run_id": run_id,
        "attempt": attempt,
        "job_id": job["id"],
        "job_name": job["name"],
        "runner_group_name": job["runner_group_name"],
        "upload_step": upload,
        "artifact_id": artifact_id,
        "artifact_sha256": metadata["digest"],
        "artifact_bytes": metadata["size_in_bytes"],
    }
    save(directory / "NATIVE-IDENTITY.PUBLIC.json", identity)
    check_oci(extracted)
    return extracted, identity


def provenance(binding, identity):
    """Custom source claim; never label the signer as the original compiler."""
    return {
        "schema": "tool-static-source/v1",
        "material_lock": LOCK,
        "signed_payload_binding": binding,
        "original_native_builder": identity,
        "attestation_controller": source_context(signed=True) | {"workflow": WORKFLOW},
        "compiler_executed_by_signer": False,
        "original_overall_workflow_success_claimed": False,
    }


def prepare_sign(directory, artifact_id, expected_digest):
    artifact, identity = receive(directory, artifact_id, expected_digest, False)
    binding = check_payload(artifact)
    save(artifact / "raw-build-identity.json", identity)
    save(artifact / "provenance.json", provenance(binding, identity))
    with Path(os.environ["GITHUB_OUTPUT"]).open("a") as output:
        output.write("oci_digest=" + binding["oci_digest"] + "\n")


def verify_statement(path, bundle, predicate_type, expected_predicate, names, output):
    command = [
        "gh",
        "attestation",
        "verify",
        str(path),
        "--repo",
        os.environ["GITHUB_REPOSITORY"],
        "--bundle",
        str(bundle),
        "--signer-workflow",
        os.environ["GITHUB_REPOSITORY"] + "/" + WORKFLOW,
        "--source-ref",
        "refs/heads/main",
        "--source-digest",
        os.environ["GITHUB_SHA"],
        "--signer-digest",
        os.environ["GITHUB_SHA"],
        "--deny-self-hosted-runners",
        "--predicate-type",
        predicate_type,
        "--format",
        "json",
    ]
    result = run(command)
    output.write_bytes(result)
    statements = [row["verificationResult"]["statement"] for row in json.loads(result)]
    expected_digest = digest(path)
    require(
        any(
            row["predicateType"] == predicate_type
            and row["predicate"] == expected_predicate
            and any(
                subject["digest"] == {"sha256": expected_digest} and subject["name"] in names
                for subject in row["subject"]
            )
            for row in statements
        ),
        "verified attestation subject/materials differ",
    )


def scan(artifact, output, binding):
    from saas.scripts.scan_oci_candidates import install_grype, parse_database_status, scan_report

    scanner_directory = output.parent / "scan-work" / "scanner"
    scanner_directory.parent.mkdir(exist_ok=False)
    scanner_directory.mkdir(exist_ok=False)
    scanner = install_grype(scanner_directory)
    config = output / "grype.yaml"
    config.write_text(
        "ignore: []\nvex-documents: []\ndb:\n  cache-dir: "
        + str(scanner_directory.parent / "grype-db")
        + "\n  auto-update: true\n  validate-age: true\n  max-allowed-built-age: 24h\n"
    )
    run([str(scanner), "-c", str(config), "db", "update"])
    status = json.loads(run([str(scanner), "-c", str(config), "db", "status", "-o", "json"]))
    parse_database_status(status, now=datetime.now(UTC))
    report = output / "tool-grype.json"
    process = subprocess.run(
        [
            str(scanner),
            "-c",
            str(config),
            "oci-archive:" + str(artifact / "tool.oci.tar"),
            "--platform",
            "linux/amd64",
            "--fail-on",
            "high",
            "-o",
            "json",
            "--file",
            str(report),
        ],
        check=False,
    )
    require(process.returncode in {0, 2} and report.is_file(), "complete tool scan failed")
    raw = json.loads(report.read_bytes())
    parse_database_status(raw["descriptor"]["db"]["status"], now=datetime.now(UTC))
    require(
        raw["descriptor"]["db"]["status"]["built"] == status["built"],
        "database changed during scan",
    )
    target = raw["source"]["target"]
    manifest = json.loads((artifact / "tool-manifest.json").read_bytes())
    require(
        target["manifestDigest"] == binding["oci_digest"]
        and target["imageID"] == manifest["config"]["digest"]
        and target["os"] == "linux"
        and target["architecture"] == "amd64",
        "scanner subject differs",
    )
    parsed = scan_report(raw)
    require(
        process.returncode == 0 and not any(parsed["counts"].values()),
        "tool has High/Critical findings",
    )
    save(
        output / "SCAN-PASS.PUBLIC.json",
        {
            "pass": True,
            "subject": binding["oci_digest"],
            "raw_report_sha256": digest(report),
            "database_built": status["built"],
            "maximum_age_hours": 24,
            "counts": parsed["counts"],
            "temporary_db_exception": False,
        },
    )


def verify(directory, raw_id, raw_digest, signed_id, signed_digest):
    directory.mkdir(parents=True, exist_ok=False)
    raw, raw_identity = receive(directory / "raw", raw_id, raw_digest, False)
    signed, signed_identity = receive(directory / "signed", signed_id, signed_digest, True)
    for name in PAYLOAD | {"binding.json"}:
        require(
            digest(raw / name) == digest(signed / name),
            "signed bytes differ from original native producer",
        )
    require(
        json.loads((signed / "raw-build-identity.json").read_bytes()) == raw_identity,
        "signed producer identity differs",
    )
    binding = check_payload(signed)
    expected = provenance(binding, raw_identity)
    require(
        json.loads((signed / "provenance.json").read_bytes()) == expected,
        "signed provenance differs",
    )
    evidence = directory / "evidence"
    evidence.mkdir()
    for name in ["buildkitd", "tool.oci.tar", "binding.json"]:
        verify_statement(
            signed / name,
            signed / "bundles/files.json",
            TOOL_SOURCE,
            expected,
            {name},
            evidence / (name + ".verification.json"),
        )
    verify_statement(
        signed / "tool-manifest.json",
        signed / "bundles/oci.json",
        TOOL_SOURCE,
        expected,
        {"registry.invalid/buildkit-tool"},
        evidence / "OCI.verification.json",
    )
    verify_statement(
        signed / "tool-manifest.json",
        signed / "bundles/spdx.json",
        SPDX,
        json.loads((signed / "tool.spdx.json").read_bytes()),
        {"registry.invalid/buildkit-tool"},
        evidence / "SPDX.verification.json",
    )
    scan(signed, evidence, binding)
    save(
        evidence / "RESULT.PUBLIC.json",
        {
            "pass": True,
            "tool_candidate_only": True,
            "oci_digest": binding["oci_digest"],
            "binary_sha256": digest(signed / "buildkitd"),
            "component_sha256": {name: digest(signed / name) for name in TOOLS},
            "carrier_busybox_sha256": LOCK["carrier"]["busybox"]["sha256"],
            "complete_execution_image": True,
            "raw_native_identity": raw_identity,
            "signer_native_identity": signed_identity,
            "source_predicate_type": TOOL_SOURCE,
            "source_predicate": expected,
            "full_scan_once": True,
            "native_RUN_or_cancellation_or_production_qualified": False,
        },
    )


def static():
    source_context()
    require(
        LOCK["schema"] == 2
        and LOCK["external_component_scope"]["devpts_files"] == 2
        and LOCK["external_component_scope"]["devpts_net_added_lines"] == 185,
        "tool devpts scope differs",
    )
    require(digest(HERE / "single-id-devpts.patch") == LOCK["patch_sha256"], "fixed patch differs")
    require(
        LOCK["version"] == "v0.35.1+singleid-vendor." + LOCK["patch_sha256"][:12],
        "tool masquerades as official tag",
    )
    require(
        LOCK["base_image"] == "cgr.dev/chainguard/busybox-static@sha256:"
        "6aa4ecdae43ad90eb1f9908aa6d1c76004fa37b67226b26f55b40c89169e60b1",
        "fixed maintained carrier differs",
    )
    carrier_source()
    official = json.loads((HERE / "go-release.json").read_bytes())
    require(
        digest(HERE / "go-release.json") == LOCK["go_official"]["raw_json_sha256"]
        and official["version"] == "go" + LOCK["go_version"]
        and official["stable"] is True
        and len(official["files"]) == 1
        and official["files"][0]["sha256"] == LOCK["go_official"]["sha256"]
        and official["files"][0]["size"] == LOCK["go_official"]["bytes"],
        "official supported Go JSON/archive binding differs",
    )
    print("fixed source/vendor/static carrier PASS; no build/scan/target operation")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["static", "build", "prepare-sign", "verify"])
    parser.add_argument("--directory", type=Path)
    for name in ["raw-id", "signed-id"]:
        parser.add_argument("--" + name, type=lambda value: int(value) if value else None)
    for name in ["raw-digest", "signed-digest"]:
        parser.add_argument("--" + name)
    args = parser.parse_args()
    if args.action == "static":
        static()
        return
    require(
        os.environ["GITHUB_EVENT_NAME"] == "workflow_dispatch"
        and os.environ["GITHUB_REF"] == "refs/heads/main"
        and os.environ["POLICY_REVISION"] == os.environ["GITHUB_SHA"]
        and os.environ["GITHUB_RUN_ATTEMPT"] == "1",
        "not a single normal protected-main exact-source dispatch; no automatic rerun",
    )
    require(
        args.directory is not None and not args.directory.exists(),
        "operation exists: preserve and read original evidence, never replay",
    )
    check_retained_controller()
    if args.action == "build":
        build(args.directory)
    elif args.action == "prepare-sign":
        prepare_sign(args.directory, args.raw_id, args.raw_digest)
    else:
        verify(args.directory, args.raw_id, args.raw_digest, args.signed_id, args.signed_digest)


if __name__ == "__main__":
    main()
