"""Preserve Omni namespace flags in the fixed CLI's single bubblewrap launch."""

from __future__ import annotations

import os
import sys
from itertools import pairwise
from pathlib import Path


def _system_alias_args(options: list[str]) -> list[str]:
    """Restore original system aliases into their already authorized canonical views."""
    pairs = list(pairwise(options))
    mounts = list(zip(options, options[1:], options[2:], strict=False))
    if ("--tmpfs", "/") not in pairs or any(
        option in {"--bind", "--ro-bind"} and source == target == "/"
        for option, source, target in mounts
    ):
        return []
    readonly = [
        Path(target)
        for option, source, target in mounts
        if option == "--ro-bind" and source == target and Path(target).is_absolute()
    ]
    result: list[str] = []
    for name, targets in (
        ("/bin", {"/usr/bin"}),
        ("/sbin", {"/usr/bin", "/usr/sbin"}),
        ("/lib", {"/usr/lib"}),
        ("/lib64", {"/usr/lib", "/usr/lib64"}),
        ("/lib32", {"/usr/lib32"}),
    ):
        alias = Path(name)
        if (
            any(Path(value).is_relative_to(alias) for value in options if value.startswith("/"))
            or not alias.is_symlink()
        ):
            continue
        if alias.lstat().st_uid != 0:
            raise ValueError("Untrusted system alias")
        target = alias.resolve(strict=True)
        if str(target) not in targets:
            raise ValueError("Unsupported system alias target")
        if any(target.is_relative_to(root) for root in readonly):
            # A symlink shares the canonical view, including its later deny masks.
            # A second bind mount would instead bypass those masks.
            result.extend(["--symlink", os.readlink(alias), name])
    return result


def required_bwrap_argv(binary: Path, arguments: list[str]) -> list[str]:
    """Keep the native mount construction and add original UTS/IPC separation."""
    if arguments in (["--help"], ["--version"]):
        return [str(binary), *arguments]
    required = {
        "--unshare-user",
        "--unshare-pid",
        "--unshare-net",
        "--new-session",
        "--die-with-parent",
    }
    if "--" not in arguments:
        raise ValueError("Missing native bubblewrap command boundary")
    boundary = arguments.index("--")
    options = arguments[:boundary]
    if "--share-net" in options or "--share-user" in options:
        raise ValueError("Native executor attempted to share a required namespace")
    missing = sorted(required.difference(options))
    aliases = _system_alias_args(options)
    return [
        str(binary),
        "--unshare-uts",
        "--unshare-ipc",
        *missing,
        *options,
        *aliases,
        *arguments[boundary:],
    ]


def main(binary: str) -> None:
    path = Path(binary)
    argv = required_bwrap_argv(path, sys.argv[1:])
    os.execv(path, argv)
