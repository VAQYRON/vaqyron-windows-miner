from __future__ import annotations

import hashlib
import re
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from provisioning.installation_profiles import resolve_installation_profile


WINDOWS_RESERVED = frozenset({
    "CON","PRN","AUX","NUL",
    *(f"COM{n}" for n in range(1,10)),
    *(f"LPT{n}" for n in range(1,10)),
})

MINER_MODULES = (
    "__init__.py","__main__.py","backend_status.py","block_assembler.py","block_wire.py",
    "gui_app.py","gui_entry.py","native_gui_app.py",
    "candidate_verifier.py","canonical_job_builder.py","core_shutdown_identity.py",
    "foundation.py","gateway_protocol.py","independent_native_image.py",
    "independent_native_loader.py","independent_readiness_rpc.py",
    "independent_runtime.py","independent_shutdown_rpc.py","live_testnet_rpc.py",
    "mining_controller.py","mining_event_log.py","native_worker_bridge.py",
    "rpc_client.py","testnet_peer_policy.py","windows_launcher.py",
    "windows_miner.py","windows_native_image.py","windows_process_command_line.py","windows_rpc_identity.py",
    "windows_runtime_providers.py","yespower_bridge.py",
)

PYTHON_PATH_CONFIG = "python/python314._pth"
PYTHON_PATH_CONFIG_SHA256 = "E1CF9CAA320207B14A429EE8DC727653ED515C63C4ADE359A1A5C12702FEB85E"

BINARY_PINS = {
    "binaries/core/bitcoind.exe":"784DF8491E3952C1CF22DA53B51F12235E3C8155FF6DDE7138EDF219DC77D06D",
    "binaries/core/event_core.dll":"FE8CC290B53763F674E88D88EEBFDC928F580B082885C29633E2FA715BEC0C68",
    "binaries/core/event_extra.dll":"BA0BFADA4A89E29F3B044426E8C1511D84FF52DC9BAAA72393F11C3AC7FCBBDD",
    "binaries/core/sqlite3.dll":"B57C65AC6748FD0082D4D7C99F81822C29DB3D322CAEA477728F9043CB19B26F",
    "binaries/core/msvcp140.dll":"0F885B509A685D2BBFA652FED26B5FB31D88FBDAB0A978C641D1C7B8AA460AA9",
    "binaries/core/msvcp140_atomic_wait.dll":"640B2AEFCED484D0368EEA5BDD06ADDD0658A3A70A49256E560D6923B404A479",
    "binaries/core/vcruntime140.dll":"D5E4D9A3E835FA679450145D6A7D94E36573A509317111904D9B3712C30D9066",
    "binaries/core/vcruntime140_1.dll":"1F2D41C4AA5DB0BC33EBF7B66D72943A817D7CE6CBE880502A9403823633093F",
    "binaries/native/vaqyron_mining_worker.dll":"A2F3BE5624AE64D040D8553F44E47D817B1C20E7E7EB006881B0416E75329B7C",
    "binaries/native/vaqyron_yespower_bridge.dll":"73A06601F8D80CF0E95FB76EAEBAB37E4DD0A7BD65C67A3EA530EB161C1D6202",
    "python/python-3.14.7-embed-amd64.zip":"D297E5FF019966817AD8502465176139F2D3D840FA4ED84B13BED399A6AB1F15",
}

LICENSE_PINS = {
    "licenses/COPYING":"30554214B164B16F736CEB2ADBCD36F1A440FEF5DAB8AD14914976A05F6C4506",
    "licenses/THIRD_PARTY_NOTICES.txt":"255C5E3EEEDC028E926AAC4F2E10256F89CA82E9976E00C8E642BBAAE85B2E88",
    "licenses/PYTHON-LICENSE.txt":"935CF13E19F8C31B497D20B05D73623431A226B230C3599BC30FA3348979BC68",
}

CANONICAL_PLAN_OPERATION_COUNTS = (
    ("directory", 17),
    ("copy", 46),
    ("extract", 36),
)
CANONICAL_PLAN_OPERATION_COUNT = sum(
    count for _, count in CANONICAL_PLAN_OPERATION_COUNTS
)
PRODUCTION_PLAN_OPERATION_COUNTS = (
    ("directory", 17),
    ("copy", 74),
    ("extract", 36),
)
PRODUCTION_PLAN_OPERATION_COUNT = sum(
    count for _, count in PRODUCTION_PLAN_OPERATION_COUNTS
)
PRODUCTION_PAYLOAD_FILE_COUNT = sum(
    count
    for operation, count in PRODUCTION_PLAN_OPERATION_COUNTS
    if operation in ("copy", "extract")
)
NATIVE_ADDITIONAL_RESOURCE_OPERATIONS = (
    ("installation-state/protected-passwords", "directory"),
    ("testnet-data/core-rpc.credentials", "credential"),
    ("testnet-data/miner-rpc.credentials", "credential"),
    ("protected-config/rpc-authentication.conf", "credential"),
)
NATIVE_RESOURCE_COUNT = (
    PRODUCTION_PLAN_OPERATION_COUNT
    + len(NATIVE_ADDITIONAL_RESOURCE_OPERATIONS)
)


class InstallationPlanError(RuntimeError):
    pass


@dataclass(frozen=True)
class PlanOperation:
    operation: str
    source: str
    destination: str
    sha256: str


@dataclass(frozen=True)
class InstallationPlan:
    runtime_root: str
    rpc_port: int
    operations: tuple[PlanOperation, ...]
    manifest_sha256: str
    payload_manifest: str
    payload_root: str
    source_inventory: tuple[tuple[str, str], ...]
    validated: bool

    def __post_init__(self):
        if not self.validated:
            raise InstallationPlanError("unvalidated installation plan")
        if not self.operations:
            raise InstallationPlanError("empty installation plan")
        destinations = set()
        for item in self.operations:
            normalized = item.destination.casefold().replace("\\", "/").strip("/")
            if normalized in destinations:
                raise InstallationPlanError("duplicate normalized destination")
            destinations.add(normalized)


def _safe_windows_member(name: str) -> str:
    if not name or "\x00" in name:
        raise InstallationPlanError("invalid archive member")
    if name.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", name):
        raise InstallationPlanError("absolute or drive-relative archive member")
    normalized = name.replace("\\", "/")
    pure = PurePosixPath(normalized)
    if pure.is_absolute() or ".." in pure.parts or "." in pure.parts:
        raise InstallationPlanError("unsafe archive member")
    if ":" in normalized:
        raise InstallationPlanError("alternate data stream or drive archive member")
    windows = PureWindowsPath(normalized)
    for part in windows.parts:
        stem = part.rstrip(" .").split(".", 1)[0].upper()
        if stem in WINDOWS_RESERVED or part.endswith((" ", ".")):
            raise InstallationPlanError("reserved Windows archive path")
    return "/".join(pure.parts)


def build_installation_plan(
    *,
    runtime_root: str,
    rpc_port: int,
    payload_root: str,
    manifest_path: str,
    adapter: object,
    profile_id: str | None = None,
) -> InstallationPlan:
    if profile_id is not None:
        try:
            profile = resolve_installation_profile(profile_id)
        except ValueError as exc:
            raise InstallationPlanError(
                "unsupported installation profile"
            ) from exc
        if (
            runtime_root != profile.runtime_root
            or rpc_port != profile.rpc_port
        ):
            raise InstallationPlanError(
                "installation plan does not match selected profile"
            )
    required_methods = (
        "is_reparse_point","hard_link_count","is_fixed_local_volume","volume_is_ntfs"
    )
    for method in required_methods:
        if not callable(getattr(adapter, method, None)):
            raise InstallationPlanError(f"missing safety adapter method: {method}")

    root = PureWindowsPath(runtime_root)
    if not root.is_absolute() or root.drive == "":
        raise InstallationPlanError("unsafe runtime root")
    payload = Path(payload_root)
    manifest = Path(manifest_path)
    if not payload.is_dir() or not manifest.is_file():
        raise InstallationPlanError("payload or manifest missing")

    manifest_sha = hashlib.sha256(manifest.read_bytes()).hexdigest().upper()
    entries: dict[str, str] = {}
    for line in manifest.read_text(encoding="ascii").splitlines():
        parts = line.split("  ", 1)
        if len(parts) != 2:
            raise InstallationPlanError("malformed manifest")
        digest, rel = parts
        if not re.fullmatch(r"[0-9A-Fa-f]{64}", digest):
            raise InstallationPlanError("invalid manifest digest")
        if "\\" in rel or ":" in rel or rel.startswith("/"):
            raise InstallationPlanError("unsafe manifest path")
        posix = PurePosixPath(rel)
        if posix.is_absolute() or ".." in posix.parts or "." in posix.parts:
            raise InstallationPlanError("unsafe manifest path")
        normalized = posix.as_posix().casefold()
        if normalized in entries:
            raise InstallationPlanError("duplicate normalized manifest path")
        source = payload.joinpath(*posix.parts)
        if not source.is_file():
            raise InstallationPlanError(f"missing payload file: {rel}")
        if adapter.is_reparse_point(str(source)):
            raise InstallationPlanError(f"source reparse point: {rel}")
        if adapter.hard_link_count(str(source)) != 1:
            raise InstallationPlanError(f"hard-linked source: {rel}")
        actual = hashlib.sha256(source.read_bytes()).hexdigest().upper()
        if actual != digest.upper():
            raise InstallationPlanError(f"payload hash mismatch: {rel}")
        entries[posix.as_posix()] = digest.upper()

    for rel, expected in BINARY_PINS.items():
        if entries.get(rel, "").upper() != expected.upper():
            raise InstallationPlanError(f"missing or incorrect binary pin: {rel}")
    for rel, expected in LICENSE_PINS.items():
        if entries.get(rel, "").upper() != expected.upper():
            raise InstallationPlanError(f"missing or incorrect licensing pin: {rel}")
    if entries.get(PYTHON_PATH_CONFIG, "").upper() != PYTHON_PATH_CONFIG_SHA256:
        raise InstallationPlanError("missing or incorrect embedded Python path configuration")

    operations: list[PlanOperation] = []
    for directory in (
        "core-bin","miner-bin","miner-python","miner-python/src","miner-python/src/miner",
        "python-runtime","testnet-data","protected-config","installation-state",
        "logs","licenses","evidence","miner-python/src/config","miner-python/src/core",
        "miner-python/src/supervisor","miner-python/src/wallet",
        "miner-python/src/provisioning",
    ):
        operations.append(PlanOperation("directory", "", directory, ""))
    for rel in BINARY_PINS:
        if rel.startswith("binaries/core/"):
            destination = "core-bin/" + rel.rsplit("/", 1)[1]
        elif rel.startswith("binaries/native/"):
            destination = "miner-bin/" + rel.rsplit("/", 1)[1]
        else:
            continue
        operations.append(PlanOperation("copy", str(payload / PurePosixPath(rel)), destination, entries[rel]))

    for name in MINER_MODULES:
        rel = f"src/miner/{name}"
        if entries.get(rel, "") == "":
            raise InstallationPlanError(f"missing fixed production miner module: {rel}")
        operations.append(PlanOperation("copy", str(payload / rel), f"miner-python/src/miner/{name}", entries[rel]))

    support = (
        ("src/config/public_miner_config.py","miner-python/src/config/public_miner_config.py"),
        ("src/core/core_lifecycle_contract.py","miner-python/src/core/core_lifecycle_contract.py"),
        ("src/core/core_owner_broker_entry.py","miner-python/src/core/core_owner_broker_entry.py"),
        ("src/core/windows_core_owner_broker.py","miner-python/src/core/windows_core_owner_broker.py"),
        ("src/core/windows_core_lifecycle.py","miner-python/src/core/windows_core_lifecycle.py"),
        ("src/core/windows_core_identity.py","miner-python/src/core/windows_core_identity.py"),
        ("src/core/windows_named_pipe.py","miner-python/src/core/windows_named_pipe.py"),
        ("src/core/windows_core_process_controller.py","miner-python/src/core/windows_core_process_controller.py"),
        ("src/core/windows_broker_host.py","miner-python/src/core/windows_broker_host.py"),
        ("src/core/windows_service_host.py","miner-python/src/core/windows_service_host.py"),
        ("src/supervisor/continuous_supervisor.py","miner-python/src/supervisor/continuous_supervisor.py"),
        ("src/wallet/wallet_contract.py","miner-python/src/wallet/wallet_contract.py"),
        ("src/wallet/windows_wallet_lifecycle.py","miner-python/src/wallet/windows_wallet_lifecycle.py"),
        ("src/wallet/windows_wallet_rpc.py","miner-python/src/wallet/windows_wallet_rpc.py"),
        ("src/provisioning/account_provisioning.py","miner-python/src/provisioning/account_provisioning.py"),
        ("src/provisioning/acl_policy.py","miner-python/src/provisioning/acl_policy.py"),
        ("src/provisioning/installation_planner.py","miner-python/src/provisioning/installation_planner.py"),
        ("src/provisioning/native_payload_installer.py","miner-python/src/provisioning/native_payload_installer.py"),
        ("src/provisioning/native_trial_activation.py","miner-python/src/provisioning/native_trial_activation.py"),
        ("src/provisioning/rpc_credentials.py","miner-python/src/provisioning/rpc_credentials.py"),
        ("src/provisioning/core_owner_credentials.py","miner-python/src/provisioning/core_owner_credentials.py"),
        ("src/provisioning/installation_profiles.py","miner-python/src/provisioning/installation_profiles.py"),
    )
    for rel, destination in support:
        if entries.get(rel, "") == "":
            raise InstallationPlanError(f"missing supporting runtime module: {rel}")
        operations.append(PlanOperation("copy", str(payload / rel), destination, entries[rel]))

    optional_hybrid_support = (
        ("src/core/hybrid_core_factory.py","miner-python/src/core/hybrid_core_factory.py"),
        ("src/core/hybrid_service_components.py","miner-python/src/core/hybrid_service_components.py"),
        ("src/core/hybrid_service_broker.py","miner-python/src/core/hybrid_service_broker.py"),
        ("src/core/hybrid_service_host.py","miner-python/src/core/hybrid_service_host.py"),
        ("src/core/hybrid_production_lifecycle.py","miner-python/src/core/hybrid_production_lifecycle.py"),
        ("src/wallet/hybrid_wallet_rpc_transport.py","miner-python/src/wallet/hybrid_wallet_rpc_transport.py"),
        ("src/wallet/hybrid_wallet_backup_policy.py","miner-python/src/wallet/hybrid_wallet_backup_policy.py"),
    )
    for rel, destination in optional_hybrid_support:
        expected = entries.get(rel, "")
        if expected:
            operations.append(
                PlanOperation(
                    "copy",
                    str(payload / rel),
                    destination,
                    expected,
                )
            )

    for rel, expected in LICENSE_PINS.items():
        operations.append(PlanOperation(
            "copy", str(payload / PurePosixPath(rel)), "licenses/" + rel.rsplit("/", 1)[1], expected
        ))

    archive_rel = "python/python-3.14.7-embed-amd64.zip"
    archive = payload / archive_rel
    try:
        with zipfile.ZipFile(archive, "r") as zf:
            bad = zf.testzip()
            if bad is not None:
                raise InstallationPlanError(f"archive integrity failure: {bad}")
            seen = set()
            total = 0
            license_hash = None
            for member in zf.infolist():
                mode = (member.external_attr >> 16) & 0o170000
                if mode not in (0, 0o100000):
                    raise InstallationPlanError("unsupported archive entry type")
                safe = _safe_windows_member(member.filename)
                casefold = safe.casefold()
                if casefold in seen:
                    raise InstallationPlanError("duplicate case-insensitive archive member")
                seen.add(casefold)
                total += member.file_size
                if total > 512 * 1024 * 1024:
                    raise InstallationPlanError("archive extraction size exceeded")
                content = zf.read(member)
                digest = hashlib.sha256(content).hexdigest().upper()
                if member.filename == "LICENSE.txt":
                    license_hash = digest
                if member.filename != "python314._pth":
                    operations.append(PlanOperation(
                        "extract", archive_rel, f"python-runtime/{safe}", digest
                    ))
            if license_hash != LICENSE_PINS["licenses/PYTHON-LICENSE.txt"]:
                raise InstallationPlanError("Python archive license mismatch")
    except zipfile.BadZipFile as exc:
        raise InstallationPlanError("invalid Python archive") from exc

    operations.append(PlanOperation(
        "copy",
        str(payload / PurePosixPath(PYTHON_PATH_CONFIG)),
        "python-runtime/python314._pth",
        PYTHON_PATH_CONFIG_SHA256,
    ))

    inventory = tuple(sorted((rel, digest) for rel, digest in entries.items()))
    return InstallationPlan(
        runtime_root,
        rpc_port,
        tuple(operations),
        manifest_sha,
        str(manifest),
        str(payload),
        inventory,
        True,
    )
