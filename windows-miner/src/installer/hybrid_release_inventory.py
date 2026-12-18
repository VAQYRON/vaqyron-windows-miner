
"""Strict release inventory contract for the Hybrid Windows miner."""

import hashlib
import ntpath
import re


class ReleaseInventoryError(RuntimeError):
    pass


_HEADER = (
    "VAQYRON HYBRID-04 operational payload inventory",
    "Status: separate unsigned TESTNET operational staging payload.",
    "",
    "SHA256  staged-relative-path",
)

_ROOTS = {
    "core-bin", "miner-bin", "python",
    "miner-python", "licenses", "gui",
}


def parse_release_inventory(payload, *, expected_sha256):
    if (
        type(payload) is not bytes
        or not 0 < len(payload) <= 1024 * 1024
        or type(expected_sha256) is not str
        or re.fullmatch(r"[0-9a-f]{64}", expected_sha256) is None
        or hashlib.sha256(payload).hexdigest() != expected_sha256
    ):
        raise ReleaseInventoryError("Inventory digest mismatch")

    try:
        lines = payload.decode("ascii").splitlines()
    except UnicodeError as exc:
        raise ReleaseInventoryError("Invalid inventory encoding") from exc

    if tuple(lines[:4]) != _HEADER:
        raise ReleaseInventoryError("Invalid inventory header")

    files = {}
    seen = set()

    for line in lines[4:]:
        match = re.fullmatch(
            r"([0-9a-f]{64})  VAQYRON/(.+)", line
        )
        if match is None:
            raise ReleaseInventoryError("Invalid inventory record")

        digest, relative = match.groups()
        parts = relative.split("/")

        if (
            len(relative) > 240
            or len(parts) < 2
            or parts[0] not in _ROOTS
            or any(
                part in ("", ".", "..")
                or re.fullmatch(r"[A-Za-z0-9._-]{1,128}", part) is None
                or ntpath.isreserved(part)
                or part.casefold() == "__pycache__"
                for part in parts
            )
            or relative.casefold().endswith((".pyc", ".pyo"))
            or relative.casefold() in seen
        ):
            raise ReleaseInventoryError("Unsafe inventory path")

        seen.add(relative.casefold())
        files[relative] = digest

    if not files:
        raise ReleaseInventoryError("Empty release inventory")

    for relative in seen:
        parts = relative.split("/")
        for index in range(1, len(parts)):
            if "/".join(parts[:index]) in seen:
                raise ReleaseInventoryError("File-directory collision")

    return files


def build_runtime_manifest(
    inventory_payload,
    *,
    expected_inventory_sha256,
    configuration,
):
    import json

    from config.hybrid_runtime import HybridRuntimeConfiguration
    from config.network_profiles import require_activation_allowed
    from miner.windows_hybrid_verification import _parse_runtime_manifest

    if type(configuration) is not HybridRuntimeConfiguration:
        raise ReleaseInventoryError("Invalid runtime configuration")

    require_activation_allowed(configuration.network.name)

    files = parse_release_inventory(
        inventory_payload,
        expected_sha256=expected_inventory_sha256,
    )

    document = {
        "schema_version": 1,
        "installation_id": configuration.installation_id,
        "network": configuration.network.name,
        "genesis": configuration.network.genesis_hash,
        "files": files,
    }

    payload = json.dumps(
        document,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")

    if _parse_runtime_manifest(payload, configuration) != files:
        raise ReleaseInventoryError("Runtime manifest conversion failed")

    return payload


def verify_release_file_contents(
    root,
    inventory_payload,
    *,
    expected_inventory_sha256,
):
    """Verify release file contents and native file identities."""

    from pathlib import Path
    from miner.windows_hybrid_verification import (
        Win32HybridVerificationApi,
        NativePathSnapshot,
        _MAX_VERIFIED_PAYLOAD_BYTES,
    )

    root = Path(root)

    if not root.is_absolute():
        raise ReleaseInventoryError("Absolute payload root required")

    files = parse_release_inventory(
        inventory_payload,
        expected_sha256=expected_inventory_sha256,
    )

    api = Win32HybridVerificationApi()
    identities = set()

    for relative, expected in sorted(files.items()):

        path = root / relative

        snapshot = api.inspect_path(
            str(path),
            read_content=True,
            max_bytes=_MAX_VERIFIED_PAYLOAD_BYTES,
        )

        if (
            type(snapshot) is not NativePathSnapshot
            or snapshot.is_directory is not False
            or snapshot.is_reparse is not False
            or snapshot.delete_pending is not False
            or snapshot.hard_link_count != 1
            or snapshot.sha256 != expected
            or type(snapshot.content) is not bytes
            or len(snapshot.content) != snapshot.size
            or hashlib.sha256(snapshot.content).hexdigest() != expected
            or snapshot.identity in identities
        ):
            raise ReleaseInventoryError(
                "Native payload verification failed: " + relative
            )

        identities.add(snapshot.identity)

    return len(identities)


def verify_exact_release_tree(
    root,
    inventory_payload,
    *,
    expected_inventory_sha256,
):
    """Reject unexpected payload entries before native content checks."""

    import os
    import stat
    from pathlib import Path

    root = Path(root)

    if not root.is_absolute():
        raise ReleaseInventoryError("Absolute payload root required")

    files = parse_release_inventory(
        inventory_payload,
        expected_sha256=expected_inventory_sha256,
    )

    expected_files = set(files)
    expected_dirs = set()
    owned_roots = {
        relative.split("/", 1)[0].casefold()
        for relative in expected_files
    }

    for relative in expected_files:
        parts = relative.split("/")
        for index in range(1, len(parts)):
            expected_dirs.add("/".join(parts[:index]))

    actual_files = set()
    actual_dirs = set()

    def inspect_entry(path):
        info = path.lstat()

        if (
            getattr(info, "st_file_attributes", 0)
            & stat.FILE_ATTRIBUTE_REPARSE_POINT
            or stat.S_ISLNK(info.st_mode)
        ):
            raise ReleaseInventoryError(
                "Reparse point rejected: " + str(path)
            )

        return info

    if not stat.S_ISDIR(inspect_entry(root).st_mode):
        raise ReleaseInventoryError("Invalid payload root")

    pending = [root]

    while pending:
        directory = pending.pop()

        with os.scandir(directory) as entries:
            for entry in entries:
                path = Path(entry.path)
                relative = path.relative_to(root).as_posix()
                if (
                    directory == root
                    and relative.split("/", 1)[0].casefold()
                    not in owned_roots
                ):
                    continue
                info = inspect_entry(path)

                if stat.S_ISDIR(info.st_mode):
                    if relative not in expected_dirs:
                        raise ReleaseInventoryError(
                            "Unexpected directory: " + relative
                        )

                    actual_dirs.add(relative)
                    pending.append(path)

                elif stat.S_ISREG(info.st_mode):
                    if relative not in expected_files:
                        raise ReleaseInventoryError(
                            "Unexpected file: " + relative
                        )

                    actual_files.add(relative)

                else:
                    raise ReleaseInventoryError(
                        "Unsupported payload entry: " + relative
                    )

    if actual_files != expected_files:
        raise ReleaseInventoryError("Missing payload files")

    if actual_dirs != expected_dirs:
        raise ReleaseInventoryError("Missing payload directories")

    return len(actual_files)
