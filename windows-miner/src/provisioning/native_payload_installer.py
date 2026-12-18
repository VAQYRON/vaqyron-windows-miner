from __future__ import annotations

import hashlib
import re
import zipfile
from pathlib import Path, PurePosixPath, PureWindowsPath

from provisioning.installation_planner import (
    InstallationPlan,
    BINARY_PINS,
    CANONICAL_PLAN_OPERATION_COUNTS,
    PRODUCTION_PLAN_OPERATION_COUNTS,
    NATIVE_ADDITIONAL_RESOURCE_OPERATIONS,
    build_installation_plan,
)
from provisioning.acl_policy import _WindowsNativeApi
from provisioning.native_trial_activation import (
    INSTALLER_PARENT_ROOT,
    TRIAL_RUNTIME_ROOT,
    native_gate_enabled,
    require_default_disabled_native_gates,
)


class NativePayloadInstallerError(RuntimeError):
    def __init__(self, message, *, failure_diagnostic=None):
        super().__init__(message)
        self.failure_diagnostic = failure_diagnostic


def _require_trial_journal_path(journal, expected_parent: str) -> None:
    from provisioning.installation_profiles import (
        installation_profile_for_parent,
    )
    profile = installation_profile_for_parent(expected_parent)
    if profile is not None and (
        str(PureWindowsPath(str(journal.path))).casefold()
        == profile.journal_path.casefold()
    ):
        return
    if profile is None or profile.profile_id != "PUBLIC-TRIAL":
        raise NativePayloadInstallerError(
            "isolated installation journal path is not canonical"
        )
    from provisioning.recovery_handoff import (
        RecoveryHandoffError,
        validate_attempt7_journal_path,
    )

    try:
        valid = validate_attempt7_journal_path(journal, expected_parent)
    except RecoveryHandoffError as exc:
        raise NativePayloadInstallerError(
            "verified recovery handoff journal required"
        ) from exc
    if not valid:
        raise NativePayloadInstallerError(
            "canonical or independently handed-off journal required"
        )


def _bind_trial_journal_parent(
    journal,
    *,
    api,
    parent_handle,
    parent_identity,
    parent_descriptor,
    expected_path,
) -> None:
    journal.bind_native_parent(
        api=api,
        handle=parent_handle,
        expected_identity=parent_identity,
        expected_descriptor=parent_descriptor,
        expected_path=expected_path,
        attempt7_handoff_proof=getattr(
            journal,
            "_attempt7_handoff_proof",
            None,
        ),
    )


class InstalledRuntimeDescriptorError(NativePayloadInstallerError):
    def __init__(self, message, *, retryable=False):
        super().__init__(message)
        self.retryable = retryable


_NATIVE_PAYLOAD_INSTALL_ENABLED = False
_MAX_FILE_BYTES = 512 * 1024 * 1024
_INSTALLED_RUNTIME_DESCRIPTOR_NAME = "installed-runtime.json"
_MAX_RUNTIME_DESCRIPTOR_BYTES = 16 * 1024


def validate_destination(destination):
    if type(destination) is not str:
        raise NativePayloadInstallerError("invalid destination")

    parts = destination.split("/")

    if not parts or any(
        not re.fullmatch(
            r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,179}", part
        )
        or part.endswith(".")
        or part.split(".")[0].upper() in {
            "CON", "PRN", "AUX", "NUL",
            *(f"COM{n}" for n in range(1, 10)),
            *(f"LPT{n}" for n in range(1, 10)),
        }
        for part in parts
    ):
        raise NativePayloadInstallerError("unsafe destination")

    return tuple(parts)


def validate_native_plan(plan, adapter):
    if type(plan) is not InstallationPlan:
        raise NativePayloadInstallerError("canonical plan required")

    canonical = build_installation_plan(
        runtime_root=plan.runtime_root,
        rpc_port=plan.rpc_port,
        payload_root=plan.payload_root,
        manifest_path=plan.payload_manifest,
        adapter=adapter,
    )

    if canonical != plan:
        raise NativePayloadInstallerError("modified plan rejected")

    directories = set()
    destinations = set()
    counts = {"directory": 0, "copy": 0, "extract": 0}

    for op in plan.operations:
        parts = validate_destination(op.destination)
        key = tuple(part.casefold() for part in parts)

        if key in destinations:
            raise NativePayloadInstallerError("duplicate destination")

        destinations.add(key)

        if op.operation not in counts:
            raise NativePayloadInstallerError("unknown operation")

        counts[op.operation] += 1

        if len(key) > 1 and key[:-1] not in directories:
            raise NativePayloadInstallerError("parent not planned")

        if op.operation == "directory":
            directories.add(key)

            if op.source or op.sha256:
                raise NativePayloadInstallerError("invalid directory operation")
        else:
            if not re.fullmatch(r"[0-9a-fA-F]{64}", op.sha256):
                raise NativePayloadInstallerError("invalid payload digest")

    if counts != dict(PRODUCTION_PLAN_OPERATION_COUNTS):
        raise NativePayloadInstallerError("unexpected operation inventory")

    return counts


def read_verified_operation(plan, operation):
    if operation not in plan.operations:
        raise NativePayloadInstallerError("unplanned operation")

    validate_destination(operation.destination)

    if operation.operation == "copy":
        path = Path(operation.source)

        with path.open("rb") as stream:
            data = stream.read(_MAX_FILE_BYTES + 1)

    elif operation.operation == "extract":
        parts = validate_destination(operation.destination)

        if len(parts) < 2 or parts[0] != "python-runtime":
            raise NativePayloadInstallerError("invalid extraction target")

        archive_name = "python/python-3.14.7-embed-amd64.zip"

        if operation.source != archive_name:
            raise NativePayloadInstallerError("unexpected archive")

        archive = Path(plan.payload_root) / archive_name

        with archive.open("rb") as stream:
            archive_digest = hashlib.file_digest(
                stream, "sha256"
            ).hexdigest().upper()

            if archive_digest != BINARY_PINS[archive_name].upper():
                raise NativePayloadInstallerError("archive digest mismatch")

            stream.seek(0)

            with zipfile.ZipFile(stream) as zf:
                member = "/".join(parts[1:])
                info = zf.getinfo(member)

                if info.file_size > _MAX_FILE_BYTES:
                    raise NativePayloadInstallerError("archive member too large")

                with zf.open(info) as entry:
                    data = entry.read(_MAX_FILE_BYTES + 1)

    else:
        raise NativePayloadInstallerError("not a payload operation")

    if len(data) > _MAX_FILE_BYTES:
        raise NativePayloadInstallerError("payload size exceeded")

    actual = hashlib.sha256(data).hexdigest().upper()

    if actual != operation.sha256.upper():
        raise NativePayloadInstallerError("payload digest mismatch")

    return data


class NativePayloadInstaller:
    def __init__(self, api):
        if type(api) is not _WindowsNativeApi:
            raise NativePayloadInstallerError("native API required")

        self._api = api

    def install_operation(
        self,
        plan,
        operation,
        *,
        parent_handle,
        parent_identity,
        parent_descriptor,
        descriptor,
        transaction,
    ):
        if not native_gate_enabled(
            "native_payload_install",
            _NATIVE_PAYLOAD_INSTALL_ENABLED,
        ):
            raise NativePayloadInstallerError(
                "native payload installation disabled"
            )

        if operation not in plan.operations:
            raise NativePayloadInstallerError("unplanned operation")

        parts = validate_destination(operation.destination)

        if operation.operation == "directory":
            return self._api._create_protected_child_directory(
                parent_handle,
                parent_identity,
                parent_descriptor,
                descriptor,
                relative_name=parts[-1],
            )

        data = read_verified_operation(plan, operation)

        handle, identity = self._api.create_protected_payload_file(
            parent_handle,
            parent_identity,
            parent_descriptor,
            parts[-1],
            descriptor,
        )

        try:
            transaction.record_created(
                operation.destination,
                identity,
            )

            written = self._api.write_verified_payload(
                handle,
                identity,
                descriptor,
                data,
                operation.sha256,
            )

            if written != len(data):
                raise NativePayloadInstallerError("short payload write")

            parent = self._api.identity(parent_handle)

            if (
                parent.get("object_id") != parent_identity
                or parent.get("is_directory") is not True
                or parent.get("is_disk") is not True
                or parent.get("is_reparse") is not False
                or parent.get("delete_pending") is not False
                or self._api.descriptor(parent_handle) != parent_descriptor
            ):
                raise NativePayloadInstallerError("parent identity changed")

            return {
                "identity": identity,
                "destination": operation.destination,
                "bytes": written,
                "sha256": operation.sha256.upper(),
            }

        finally:
            self._api.close_handle(handle)


def build_native_execution_sequence(plan, adapter):
    counts = validate_native_plan(plan, adapter)

    sequence = []
    known_directories = {(): "runtime-root"}

    for index, operation in enumerate(plan.operations):
        parts = validate_destination(
            operation.destination
        )

        parent = parts[:-1]

        if parent not in known_directories:
            raise NativePayloadInstallerError(
                "unbound operation parent"
            )

        sequence.append({
            "index": index,
            "operation": operation,
            "destination": operation.destination,
            "parent": "/".join(parent),
            "relative_name": parts[-1],
            "parent_resource": known_directories[parent],
        })

        if operation.operation == "directory":
            known_directories[parts] = operation.destination

    if len(sequence) != len(plan.operations):
        raise NativePayloadInstallerError(
            "unexpected execution sequence length"
        )

    return tuple(sequence)


def verify_native_directory_binding(
    api,
    handle,
    expected_identity,
    expected_descriptor,
):
    snapshot = api.identity(handle)

    if (
        snapshot.get("object_id") != expected_identity
        or snapshot.get("is_directory") is not True
        or snapshot.get("is_disk") is not True
        or snapshot.get("is_reparse") is not False
        or snapshot.get("delete_pending") is not False
        or api.descriptor(handle) != expected_descriptor
    ):
        raise NativePayloadInstallerError(
            "native directory binding rejected"
        )

    return True


def verify_core_owner_service_executable(
    *,
    api,
    plan,
    descriptors,
):
    executable_destination = "python-runtime/python.exe"
    operations = [
        operation
        for operation in plan.operations
        if operation.destination.casefold()
        == executable_destination.casefold()
        and operation.operation == "extract"
    ]
    descriptor = descriptors.get(executable_destination)
    if len(operations) != 1 or descriptor is None:
        raise NativePayloadInstallerError(
            "pinned CoreOwner service executable is absent from the plan"
        )
    expected_path = str(
        PureWindowsPath(plan.runtime_root).joinpath(
            *executable_destination.split("/")
        )
    )
    handle = api.open_handle(
        expected_path,
        api.GENERIC_READ
        | api.READ_CONTROL
        | api.FILE_READ_ATTRIBUTES,
        share_mode=api.FILE_SHARE_READ,
    )
    if handle is None:
        raise NativePayloadInstallerError(
            "CoreOwner service executable could not be opened"
        )
    try:
        api.verify_exact_handle_path(handle, expected_path)
        identity = api.identity(handle)
        if (
            identity.get("is_disk") is not True
            or identity.get("is_directory") is not False
            or identity.get("is_reparse") is not False
            or identity.get("delete_pending") is not False
            or identity.get("hard_link_count") != 1
            or not identity.get("object_id")
            or api.descriptor(handle) != descriptor
            or hashlib.sha256(api.read_file(handle)).hexdigest().upper()
            != operations[0].sha256.upper()
        ):
            raise NativePayloadInstallerError(
                "CoreOwner service executable identity, ACL, or hash mismatch"
            )
        observed_identity = api.identity(handle)
        if (
            observed_identity != identity
            or api.descriptor(handle) != descriptor
        ):
            raise NativePayloadInstallerError(
                "CoreOwner service executable changed during verification"
            )
        return expected_path
    finally:
        api.close_handle(handle)


def resolve_native_parent(api, bindings, entry):
    parent_key = entry["parent"]

    if parent_key not in bindings:
        raise NativePayloadInstallerError(
            "parent directory not registered"
        )

    handle, identity, descriptor = bindings[parent_key]

    verify_native_directory_binding(
        api,
        handle,
        identity,
        descriptor,
    )

    return handle, identity, descriptor


def register_native_directory(
    api,
    bindings,
    destination,
    handle,
    identity,
    descriptor,
):
    if destination:
        validate_destination(destination)

    if destination in bindings:
        raise NativePayloadInstallerError(
            "duplicate directory registration"
        )

    if any(
        existing[1] == identity
        for existing in bindings.values()
    ):
        raise NativePayloadInstallerError(
            "directory identity collision"
        )

    verify_native_directory_binding(
        api,
        handle,
        identity,
        descriptor,
    )

    bindings[destination] = (
        handle,
        identity,
        descriptor,
    )


def _verify_recovery_directory_inventory(
    *,
    api,
    plan,
    transaction,
    descriptors,
    root_identity,
    retained_handles=None,
):
    current = transaction.load()
    payload = current["native_payload_transaction"]
    records = payload["records"]
    password_records = current["native_password_records"]
    staging = api.restricted_staging_descriptor()
    directories = {"": tuple(root_identity)}
    children = {"": set()}

    for destination, record in records.items():
        parent, _, name = destination.rpartition("/")
        if record["status"] in ("created", "verified"):
            children.setdefault(parent, set()).add(name.casefold())
        elif record["status"] == "intent":
            path = str(
                PureWindowsPath(plan.runtime_root).joinpath(
                    *destination.split("/")
                )
            )
            if not _native_path_is_absent(api, path):
                raise NativePayloadInstallerError(
                    "unidentified recovery resource exists"
                )

        if (
            record["operation"] == "directory"
            and record["status"] in ("created", "verified")
        ):
            directories[destination] = tuple(record["identity"])
            children.setdefault(destination, set())

    children.setdefault("installation-state/protected-passwords", set())
    for key, record in password_records.items():
        if record["status"] != "committed":
            raise NativePayloadInstallerError(
                "protected password recovery inventory is incomplete"
            )
        children["installation-state/protected-passwords"].add(
            (key + ".json").casefold()
        )

    if retained_handles is None:
        retained_handles = {}
    if (
        type(retained_handles) is not dict
        or any(
            type(destination) is not str
            or destination not in directories
            or handle is None
            for destination, handle in retained_handles.items()
        )
    ):
        raise NativePayloadInstallerError(
            "recovery directory handle bindings are invalid"
        )

    for destination, identity in directories.items():
        path = (
            plan.runtime_root
            if not destination
            else str(
                PureWindowsPath(plan.runtime_root).joinpath(
                    *destination.split("/")
                )
            )
        )
        descriptor = (
            staging
            if destination in (
                "",
                "installation-state",
                "installation-state/protected-passwords",
            )
            else descriptors.get(destination)
        )
        if descriptor is None:
            raise NativePayloadInstallerError(
                "recovery directory ACL policy is unavailable"
            )
        handle = retained_handles.get(destination)
        owns_handle = handle is None
        if owns_handle:
            handle = api.open_handle(
                path,
                api.GENERIC_READ
                | api.READ_CONTROL
                | api.FILE_READ_ATTRIBUTES,
                share_mode=api.FILE_SHARE_READ,
            )
        try:
            api.verify_exact_handle_path(handle, path)
            before = api.identity(handle)
            if (
                before.get("object_id") != identity
                or before.get("is_disk") is not True
                or before.get("is_directory") is not True
                or before.get("is_reparse") is not False
                or before.get("delete_pending") is not False
                or before.get("hard_link_count") != 1
                or api.descriptor(handle) != descriptor
            ):
                raise NativePayloadInstallerError(
                    "recovery directory identity or ACL changed"
                )
            enumerate_names = getattr(
                api,
                "enumerate_directory_names",
                None,
            )
            if not callable(enumerate_names):
                raise NativePayloadInstallerError(
                    "handle-bound recovery enumeration is unavailable"
                )
            names = enumerate_names(handle)
            names_after = enumerate_names(handle)
            if (
                type(names) not in (list, tuple)
                or type(names_after) not in (list, tuple)
                or any(
                    type(name) is not str
                    or not name
                    or name in (".", "..")
                    or "\\" in name
                    or "/" in name
                    or "\x00" in name
                    for name in names
                )
                or len({name.casefold() for name in names}) != len(names)
                or {name.casefold() for name in names}
                    != children.get(destination, set())
                or {name.casefold() for name in names_after}
                    != {name.casefold() for name in names}
                or api.identity(handle) != before
            ):
                raise NativePayloadInstallerError(
                    "unexpected recovery directory contents"
                )
            api.verify_exact_handle_path(handle, path)
        except BaseException as exc:
            if owns_handle:
                try:
                    api.close_handle(handle)
                except Exception as cleanup_exc:
                    raise exc from cleanup_exc
            raise
        else:
            if owns_handle:
                api.close_handle(handle)


def _resume_existing_payload_operation(
    *,
    api,
    transaction,
    plan,
    operation,
    record,
    descriptor,
    previous_operation=None,
):
    destination = operation.destination
    path = str(
        PureWindowsPath(plan.runtime_root).joinpath(
            *destination.split("/")
        )
    )
    handle = api.open_handle(
        path,
        api.GENERIC_READ
        | api.READ_CONTROL
        | api.FILE_READ_ATTRIBUTES,
        share_mode=api.FILE_SHARE_READ,
    )
    retained = False
    try:
        api.verify_exact_handle_path(handle, path)
        observed = api.identity(handle)
        is_directory = operation.operation == "directory"
        identity = tuple(record["identity"])
        record_binding = (
            record["operation"],
            record["sha256"].upper(),
        )
        accepted_bindings = {
            (operation.operation, operation.sha256.upper()),
        }
        if previous_operation is not None:
            accepted_bindings.add(
                (previous_operation[0], previous_operation[1].upper())
            )
        if (
            record_binding not in accepted_bindings
            or observed.get("object_id") != identity
            or observed.get("is_disk") is not True
            or observed.get("is_directory") is not is_directory
            or observed.get("is_reparse") is not False
            or observed.get("delete_pending") is not False
            or observed.get("hard_link_count") != 1
            or api.descriptor(handle) != descriptor
        ):
            raise NativePayloadInstallerError(
                "recovery payload identity or ACL changed"
            )

        if is_directory:
            if record["sha256"] != "" or (
                record["status"] == "verified"
                and record["bytes"] != 0
            ):
                raise NativePayloadInstallerError(
                    "recovery directory transaction evidence is invalid"
                )
            if record["status"] == "created":
                transaction.record_verified(
                    destination,
                    identity,
                    "",
                    0,
                )
            retained = True
            return handle, identity

        size = api.file_size(handle)
        if (
            (
                record["status"] == "verified"
                and record["bytes"] != size
            )
            or api.verify_payload_digest(
                handle,
                identity,
                descriptor,
                size,
                record["sha256"],
            ) is not True
        ):
            raise NativePayloadInstallerError(
                "recovery payload content does not match the corrected plan"
            )
        if record["status"] == "created":
            transaction.record_verified(
                destination,
                identity,
                operation.sha256,
                size,
            )
        return None, identity
    finally:
        if not retained:
            api.close_handle(handle)


def build_native_descriptor_map(
    plan,
    adapter,
    core_sid,
    miner_sid,
):
    from dataclasses import replace
    from copy import deepcopy
    from pathlib import PureWindowsPath
    from provisioning.acl_policy import (
        build_resource_acl,
        resource_path_map,
        validate_resource_acl_policy,
        OfflineAclAdapter,
        _native_acl_entries,
    )

    validate_native_plan(plan, adapter)

    policy = build_resource_acl(core_sid, miner_sid)

    validate_resource_acl_policy(
        policy, plan.runtime_root
    )

    paths = resource_path_map(plan.runtime_root)
    runtime = PureWindowsPath(plan.runtime_root)

    resources = {}

    for resource in policy:
        path = PureWindowsPath(paths[resource.resource])

        try:
            relative = path.relative_to(runtime)
        except ValueError:
            raise NativePayloadInstallerError(
                "resource outside runtime"
            ) from None

        key = relative.as_posix()

        if key == ".":
            key = ""

        if key.casefold() in resources:
            raise NativePayloadInstallerError(
                "duplicate resource mapping"
            )

        resources[key.casefold()] = resource

    def native_descriptor(resource):
        descriptor = OfflineAclAdapter._descriptor_for(resource)
        _native_acl_entries(descriptor)

        if not descriptor["aces"]:
            raise NativePayloadInstallerError("empty DACL")

        return deepcopy(descriptor)

    if "" not in resources:
        raise NativePayloadInstallerError("missing root policy")

    descriptors = {
        "": native_descriptor(resources[""])
    }

    inherited_resources = {
        "miner-bin",
        "miner-python",
        "python-runtime",
        "licenses",
    }

    for operation in plan.operations:
        destination = operation.destination
        parts = validate_destination(destination)

        resource = resources.get(destination.casefold())

        expected_type = (
            "directory"
            if operation.operation == "directory"
            else "file"
        )

        if resource is None:
            parent_name = parts[0]

            if (
                len(parts) < 2
                or parent_name not in inherited_resources
            ):
                raise NativePayloadInstallerError(
                    "unmapped resource: " + destination
                )

            parent = resources.get(parent_name.casefold())

            if parent is None:
                raise NativePayloadInstallerError(
                    "missing parent resource policy"
                )

            rules = tuple(
                replace(
                    rule,
                    inherit=(
                        "none"
                        if expected_type == "file"
                        else rule.inherit
                    ),
                )
                for rule in parent.rules
                if rule.inherit == "container_object"
                or (
                    expected_type == "file"
                    and rule.inherit == "object"
                )
                or (
                    expected_type == "directory"
                    and rule.inherit == "container"
                )
            )

            resource = replace(
                parent,
                resource_type=expected_type,
                rules=rules,
                path=str(runtime.joinpath(*parts)),
            )

        if resource.resource_type != expected_type:
            raise NativePayloadInstallerError(
                "resource type mismatch"
            )

        descriptors[destination] = native_descriptor(
            resource
        )

    if set(descriptors) != {
        "",
        *(op.destination for op in plan.operations),
    }:
        raise NativePayloadInstallerError(
            "incomplete descriptor mapping"
        )

    if len(descriptors) != len(plan.operations) + 1:
        raise NativePayloadInstallerError(
            "unexpected descriptor count"
        )

    return descriptors


_NATIVE_SEQUENCE_EXECUTION_ENABLED = False

_CORE_OWNER_HOST_LAUNCH_SOURCE_ENABLED = False
_CORE_OWNER_SERVICE_REGISTRATION_ENABLED = False


def core_owner_service_configuration_path(
    installation_id: str,
    *,
    runtime_root: str | None = None,
) -> str:
    from provisioning.installation_profiles import (
        installation_profile_for_runtime,
    )

    runtime_root = TRIAL_RUNTIME_ROOT if runtime_root is None else runtime_root
    if (
        not isinstance(installation_id, str)
        or not re.fullmatch(r"independent-[0-9a-f]{32}", installation_id)
        or installation_profile_for_runtime(runtime_root) is None
    ):
        raise NativePayloadInstallerError(
            "CoreOwner installation identity is invalid"
        )
    return str(
        PureWindowsPath(runtime_root)
        / "protected-config"
        / f"core-owner-{installation_id}.json"
    )


def build_core_owner_service_configuration_document(configuration) -> dict:
    from miner.windows_runtime_providers import IndependentMinerConfiguration
    from miner.independent_runtime import (
        INSTALLER_RUNTIME_PROFILE,
        HP_TRIAL_02_RUNTIME_PROFILE,
        IndependentActivation,
        IndependentRuntimeConfig,
    )
    from miner.testnet_peer_policy import ApprovedTestnetPeerConfig
    from provisioning.installation_profiles import (
        HP_TRIAL_02_PROFILE,
        PUBLIC_TRIAL_PROFILE,
        installation_profile_for_runtime,
    )

    profile = (
        installation_profile_for_runtime(configuration.runtime.runtime_root)
        if type(configuration) is IndependentMinerConfiguration
        and type(configuration.runtime) is IndependentRuntimeConfig
        else None
    )
    expected_runtime_profile = (
        HP_TRIAL_02_RUNTIME_PROFILE
        if profile == HP_TRIAL_02_PROFILE
        else INSTALLER_RUNTIME_PROFILE
    )

    if (
        type(configuration) is not IndependentMinerConfiguration
        or type(configuration.runtime) is not IndependentRuntimeConfig
        or type(configuration.activation) is not IndependentActivation
        or type(configuration.peers) is not ApprovedTestnetPeerConfig
        or type(configuration.automatic_wallet_preparation) is not bool
        or (
            configuration.automatic_wallet_preparation
            and configuration.activation.payout_address
        )
        or profile not in (PUBLIC_TRIAL_PROFILE, HP_TRIAL_02_PROFILE)
        or configuration.runtime.runtime_profile != expected_runtime_profile
        or configuration.activation.runtime != configuration.runtime
        or configuration.peers.network != "vaqyron-testnet"
        or configuration.peers.p2p_port != configuration.runtime.p2p_port
    ):
        raise NativePayloadInstallerError(
            "independent CoreOwner service configuration is required"
        )
    runtime = configuration.runtime
    peers = []
    for endpoint in configuration.peers.endpoints:
        host = (
            f"[{endpoint.address}]"
            if ":" in endpoint.address
            else endpoint.address
        )
        peers.append(f"{host}:{endpoint.port}")
    document = {
        "schema_version": 1,
        "network": "vaqyron-testnet",
        "rpc_host": "127.0.0.1",
        "rpc_port": runtime.rpc_port,
        "runtime_root": runtime.runtime_root,
        "core_owner_sid": runtime.core_owner_sid,
        "miner_reader_sid": runtime.miner_reader_sid,
        "wallet_name": runtime.wallet_name,
        "payout_address": configuration.activation.payout_address,
        "peers": peers,
        "max_attempts": configuration.activation.max_total_attempts,
        "max_runtime_seconds": configuration.activation.max_runtime_seconds,
    }
    if configuration.automatic_wallet_preparation:
        document["automatic_wallet_preparation"] = True
    if profile == HP_TRIAL_02_PROFILE:
        document["profile_id"] = profile.profile_id
        document["p2p_port"] = profile.p2p_port
    return document


def bind_core_owner_configuration_to_accounts(
    configuration,
    *,
    core_owner_sid,
    miner_reader_sid,
    account_adapter,
):
    from dataclasses import replace

    from config.public_miner_config import PublicMinerInstallationSettings
    from miner.windows_runtime_providers import IndependentMinerConfiguration

    if type(configuration) is PublicMinerInstallationSettings:
        from miner.windows_runtime_providers import WindowsRuntimeProviders

        return WindowsRuntimeProviders.build_installer_configuration(
            configuration,
            core_owner_sid=core_owner_sid,
            miner_reader_sid=miner_reader_sid,
            account_adapter=account_adapter,
        )
    if (
        type(configuration) is not IndependentMinerConfiguration
        or not isinstance(core_owner_sid, str)
        or not isinstance(miner_reader_sid, str)
        or core_owner_sid == miner_reader_sid
    ):
        raise NativePayloadInstallerError(
            "verified CoreOwner and MinerReader account identities are required"
        )
    try:
        runtime = replace(
            configuration.runtime,
            core_owner_sid=core_owner_sid,
            miner_reader_sid=miner_reader_sid,
        )
        activation = replace(configuration.activation, runtime=runtime)
        bound = replace(
            configuration,
            runtime=runtime,
            activation=activation,
        )
    except (TypeError, ValueError):
        raise NativePayloadInstallerError(
            "verified account identities cannot be bound to TESTNET configuration"
        ) from None
    build_core_owner_service_configuration_document(bound)
    return bound


def coordinate_post_commit_service_startup(
    *,
    journal,
    service_contract,
    service_startup_boundary=None,
    authorized=False,
) -> dict:
    from provisioning.install_state import InstallationStatus

    if service_startup_boundary is None:
        return {"status": "disabled", "production_activation": "DISABLED"}
    if authorized is not True:
        raise NativePayloadInstallerError(
            "separate service startup authorization is required"
        )
    state = journal.load()
    transaction = state.get("core_owner_service_transaction")
    if (
        state.get("status") != InstallationStatus.INSTALLED.value
        or not transaction
        or transaction.get("phase") != "committed"
        or transaction.get("configuration", {}).get("status") != "verified"
        or transaction.get("service", {}).get("status") != "verified"
        or state.get(
            "installed_runtime_descriptor_transaction", {}
        ).get("status") != "verified"
    ):
        raise NativePayloadInstallerError(
            "service startup requires a verified durable install and public descriptor"
        )
    if any(
        not callable(getattr(service_startup_boundary, name, None))
        for name in ("start", "wait_until_ready")
    ):
        raise NativePayloadInstallerError(
            "post-commit service startup boundary is incomplete"
        )
    startup_events = [
        event for event in transaction.get("events", [])
        if event.get("stage") in (
            "startup-intent",
            "startup-failed",
            "startup-ready",
        )
    ]
    latest_intent = next(
        (
            event for event in reversed(startup_events)
            if event["stage"] == "startup-intent"
        ),
        None,
    )
    latest_result = next(
        (
            event for event in reversed(startup_events)
            if event["stage"] in ("startup-failed", "startup-ready")
        ),
        None,
    )
    pending_attempt = (
        latest_intent["evidence"]["attempt"]
        if latest_intent is not None
        and (
            latest_result is None
            or latest_result["evidence"]["attempt"]
                < latest_intent["evidence"]["attempt"]
        )
        else None
    )
    attempt = (
        pending_attempt
        if pending_attempt is not None
        else max(
            (
                event["evidence"]["attempt"]
                for event in startup_events
                if event["stage"] == "startup-intent"
            ),
            default=0,
        ) + 1
    )
    recorder = getattr(
        journal,
        "record_core_owner_service_startup",
        None,
    )
    if callable(recorder) and pending_attempt is None:
        recorder("startup-intent", attempt=attempt)

    def persist_failure(error_code):
        if not callable(recorder):
            return True
        try:
            recorder(
                "startup-failed",
                attempt=attempt,
                error_code=error_code,
            )
        except Exception:
            return False
        return True

    try:
        if service_startup_boundary.start(service_contract) is not True:
            persisted = persist_failure("service-start-not-confirmed")
            return {
                "status": "failed",
                "error": (
                    "service-start-not-confirmed"
                    if persisted
                    else "startup-result-not-persisted"
                ),
                "retryable": persisted,
            }
        if service_startup_boundary.wait_until_ready(
            service_contract
        ) is not True:
            persisted = persist_failure(
                "service-readiness-not-confirmed"
            )
            return {
                "status": "failed",
                "error": (
                    "service-readiness-not-confirmed"
                    if persisted
                    else "startup-result-not-persisted"
                ),
                "retryable": persisted,
            }
    except Exception as exc:
        error_code = type(exc).__name__
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,63}", error_code):
            error_code = "service-start-error"
        persisted = persist_failure(error_code)
        return {
            "status": "failed",
            "error": (
                error_code if persisted else "startup-result-not-persisted"
            ),
            "retryable": persisted,
        }
    if callable(recorder):
        try:
            recorder("startup-ready", attempt=attempt)
        except Exception:
            return {
                "status": "failed",
                "error": "startup-result-not-persisted",
                "retryable": True,
            }
    return {
        "status": "ready",
        "readiness_verified": True,
        "retryable": False,
    }


class _CoreOwnerHostServiceStartupBoundary:
    def __init__(self, launcher):
        from core.core_owner_broker_entry import CoreOwnerHostLauncher

        if type(launcher) is not CoreOwnerHostLauncher:
            raise NativePayloadInstallerError(
                "authenticated CoreOwner host launcher is unavailable"
            )
        self._launcher = launcher
        self._contract = launcher._contract
        self._started = False

    def _require_contract(self, contract):
        if contract != self._contract:
            raise NativePayloadInstallerError(
                "service startup contract does not match the installed runtime"
            )

    def start(self, contract):
        self._require_contract(contract)
        self._started = self._launcher.start() is True
        return self._started

    def wait_until_ready(self, contract):
        self._require_contract(contract)
        return self._started and self._launcher.ready is True


def build_authorized_windows_service_startup_boundary(
    configuration,
    *,
    native_service_boundary=None,
    native_pipe_boundary=None,
    native_identity=None,
):
    from miner.windows_runtime_providers import (
        IndependentMinerConfiguration,
        WindowsRuntimeProviders,
    )
    from miner.independent_runtime import INSTALLER_RUNTIME_PROFILE

    if (
        type(configuration) is not IndependentMinerConfiguration
        or configuration.runtime.runtime_profile
        != INSTALLER_RUNTIME_PROFILE
    ):
        raise NativePayloadInstallerError(
            "installed CoreOwner TESTNET configuration is required"
        )

    class NoWalletRpcTransport:
        def call(self, *args, **kwargs):
            raise NativePayloadInstallerError(
                "wallet RPC is unavailable during service startup"
            )

    dependencies = WindowsRuntimeProviders().managed_lifecycle_dependencies(
        configuration,
        None,
        wallet_rpc_transport=NoWalletRpcTransport(),
        native_pipe_boundary=native_pipe_boundary,
        native_identity=native_identity,
        native_service_boundary=native_service_boundary,
        production_activation_enabled=True,
        execution_role="miner-reader",
    )
    return _CoreOwnerHostServiceStartupBoundary(
        dependencies.host_launcher
    )


def build_core_owner_configuration_descriptor(core_owner_sid):
    from provisioning.acl_policy import (
        ADMINISTRATORS_SID,
        SYSTEM_SID,
        AclRule,
        OfflineAclAdapter,
        ResourceAcl,
        _native_acl_entries,
    )

    resource = ResourceAcl(
        "core-owner-service-configuration",
        SYSTEM_SID,
        (
            AclRule(SYSTEM_SID, ("FULL_CONTROL",), "none"),
            AclRule(ADMINISTRATORS_SID, ("FULL_CONTROL",), "none"),
            AclRule(core_owner_sid, ("FILE_READ",), "none"),
        ),
    )
    descriptor = OfflineAclAdapter._descriptor_for(resource)
    _native_acl_entries(descriptor)
    if not descriptor["aces"]:
        raise NativePayloadInstallerError(
            "CoreOwner configuration security policy is empty"
        )
    return descriptor


def _native_path_is_absent(api, path):
    checker = getattr(api, "path_is_absent", None)
    if callable(checker):
        return checker(path) is True
    try:
        handle = api.open_handle(
            path,
            api.FILE_READ_ATTRIBUTES,
            share_mode=api.FILE_SHARE_NONE,
        )
    except Exception as exc:
        return getattr(exc, "winerror", None) in (2, 3)
    try:
        return False
    finally:
        api.close_handle(handle)


def _verified_runtime_descriptor_identity(
    api,
    handle,
    *,
    path,
    expected_descriptor,
    expected_identity=None,
):
    api.verify_exact_handle_path(handle, path)
    observed = api.identity(handle)
    object_id = observed.get("object_id")
    if (
        observed.get("is_disk") is not True
        or observed.get("is_directory") is not False
        or observed.get("is_reparse") is not False
        or observed.get("delete_pending") is not False
        or observed.get("hard_link_count") != 1
        or type(object_id) not in (tuple, list)
        or len(object_id) != 2
        or type(object_id[0]) is not int
        or type(object_id[1]) is not str
        or (
            expected_identity is not None
            and tuple(object_id) != tuple(expected_identity)
        )
        or api.descriptor(handle) != expected_descriptor
    ):
        raise InstalledRuntimeDescriptorError(
            "installed runtime descriptor file identity or ACL is invalid"
        )
    return tuple(object_id)


def publish_installed_runtime_descriptor(
    *,
    api,
    journal,
    configuration,
    account_adapter,
):
    import json

    from pathlib import PureWindowsPath

    from miner.windows_runtime_providers import (
        IndependentMinerConfiguration,
        build_installed_runtime_descriptor_document,
    )
    from provisioning.acl_policy import (
        OfflineAclAdapter,
        build_installed_runtime_descriptor_acl,
        build_resource_acl,
    )
    from provisioning.install_state import (
        InstallationStateError,
        InstallationStatus,
        InstallationStateStore,
    )
    from provisioning.installation_profiles import (
        installation_profile_for_runtime,
    )

    if type(journal) is not InstallationStateStore:
        raise InstalledRuntimeDescriptorError(
            "canonical installation journal is required"
        )
    if type(configuration) is not IndependentMinerConfiguration:
        raise InstalledRuntimeDescriptorError(
            "verified independent runtime configuration is required"
        )
    if type(api) is _WindowsNativeApi and not native_gate_enabled(
        "native_installer_orchestration",
        _NATIVE_INSTALLER_ORCHESTRATION_ENABLED,
    ):
        raise InstalledRuntimeDescriptorError(
            "native runtime descriptor publication is disabled"
        )
    resolver = getattr(account_adapter, "resolve_sid", None)
    profile = installation_profile_for_runtime(
        configuration.runtime.runtime_root
    )
    if (
        profile is None
        or (
            journal.installation_profile() is not None
            and journal.installation_profile() != profile
        )
        or not callable(resolver)
        or resolver(profile.core_owner_account)
            != configuration.runtime.core_owner_sid
        or resolver(profile.miner_reader_account)
            != configuration.runtime.miner_reader_sid
    ):
        raise InstalledRuntimeDescriptorError(
            "verified runtime account identities are required"
        )
    state = journal.load()
    payload_transaction = state["native_payload_transaction"]
    service_transaction = state["core_owner_service_transaction"]
    if (
        state["status"] != InstallationStatus.INSTALLED.value
        or payload_transaction.get("phase") != "committed"
        or not service_transaction
        or service_transaction["phase"] != "committed"
        or service_transaction["recovery_required"]
        or configuration.runtime.runtime_root != profile.runtime_root
    ):
        raise InstalledRuntimeDescriptorError(
            "runtime descriptor requires a verified durable installation commit"
        )
    document = build_installed_runtime_descriptor_document(configuration)
    payload = json.dumps(
        document,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")
    if not 1 <= len(payload) <= _MAX_RUNTIME_DESCRIPTOR_BYTES:
        raise InstalledRuntimeDescriptorError(
            "installed runtime descriptor exceeds its size limit"
        )
    digest = hashlib.sha256(payload).hexdigest().upper()
    path = str(
        PureWindowsPath(profile.runtime_root)
        / _INSTALLED_RUNTIME_DESCRIPTOR_NAME
    )
    descriptor_transaction = state[
        "installed_runtime_descriptor_transaction"
    ]
    if descriptor_transaction and (
        descriptor_transaction["path"] != path
        or descriptor_transaction["sha256"] != digest
    ):
        raise InstalledRuntimeDescriptorError(
            "installed runtime descriptor conflicts with persisted intent"
        )
    if not descriptor_transaction:
        journal.record_installed_runtime_descriptor(
            "intent",
            path=path,
            sha256=digest,
        )
        descriptor_transaction = journal.load()[
            "installed_runtime_descriptor_transaction"
        ]

    core_sid = configuration.runtime.core_owner_sid
    miner_sid = configuration.runtime.miner_reader_sid
    root_resource = next(
        item
        for item in build_resource_acl(core_sid, miner_sid)
        if item.resource == "runtime-root"
    )
    root_descriptor = OfflineAclAdapter._descriptor_for(root_resource)
    file_descriptor = build_installed_runtime_descriptor_acl(
        core_sid,
        miner_sid,
    )
    root_identity = tuple(payload_transaction["root_identity"])
    root_handle = None
    descriptor_handle = None
    try:
        root_handle = api.open_handle(
            profile.runtime_root,
            api.GENERIC_READ
            | api.GENERIC_WRITE
            | api.READ_CONTROL
            | api.FILE_READ_ATTRIBUTES,
            share_mode=api.FILE_SHARE_READ_WRITE,
        )
        api.verify_exact_handle_path(root_handle, profile.runtime_root)
        observed_root = api.identity(root_handle)
        if (
            tuple(observed_root.get("object_id", ())) != root_identity
            or observed_root.get("is_disk") is not True
            or observed_root.get("is_directory") is not True
            or observed_root.get("is_reparse") is not False
            or observed_root.get("delete_pending") is not False
            or api.descriptor(root_handle) != root_descriptor
        ):
            raise InstalledRuntimeDescriptorError(
                "committed runtime root identity or ACL changed"
            )

        exists = not _native_path_is_absent(api, path)
        status = descriptor_transaction["status"]
        if not exists:
            if status == "rolled-back":
                journal.record_installed_runtime_descriptor(
                    "intent",
                    path=path,
                    sha256=digest,
                )
                descriptor_transaction = journal.load()[
                    "installed_runtime_descriptor_transaction"
                ]
                status = "intent"
            if status != "intent":
                raise InstalledRuntimeDescriptorError(
                    "journaled runtime descriptor is missing"
                )
            descriptor_handle, identity = api.create_protected_payload_file(
                root_handle,
                root_identity,
                root_descriptor,
                _INSTALLED_RUNTIME_DESCRIPTOR_NAME,
                file_descriptor,
            )
            identity = _verified_runtime_descriptor_identity(
                api,
                descriptor_handle,
                path=path,
                expected_descriptor=file_descriptor,
            )
            journal.record_installed_runtime_descriptor(
                "created",
                path=path,
                sha256=digest,
                identity=identity,
            )
            descriptor_transaction = journal.load()[
                "installed_runtime_descriptor_transaction"
            ]
            status = "created"
        else:
            access = (
                api.GENERIC_READ
                | api.GENERIC_WRITE
                | api.READ_CONTROL
                | api.FILE_READ_ATTRIBUTES
            )
            descriptor_handle = api.open_handle(
                path,
                access,
                share_mode=api.FILE_SHARE_NONE,
            )
            expected_identity = (
                descriptor_transaction["identity"]
                if status in ("created", "verified")
                else None
            )
            identity = _verified_runtime_descriptor_identity(
                api,
                descriptor_handle,
                path=path,
                expected_descriptor=file_descriptor,
                expected_identity=expected_identity,
            )
            if status == "intent":
                raise InstalledRuntimeDescriptorError(
                    "unrecorded runtime descriptor identity is ambiguous"
                )

        if status != "verified":
            size = api.file_size(descriptor_handle)
            if size == 0:
                api.write_verified_payload(
                    descriptor_handle,
                    identity,
                    file_descriptor,
                    payload,
                    digest,
                )
            elif size != len(payload):
                existing = api.read_file(descriptor_handle)
                if (
                    size >= len(payload)
                    or len(existing) != size
                    or not payload.startswith(existing)
                ):
                    raise InstalledRuntimeDescriptorError(
                        "partially written runtime descriptor requires recovery"
                    )
                api.append_verified_payload(
                    descriptor_handle,
                    identity,
                    file_descriptor,
                    payload,
                    digest,
                )
            api.verify_payload_digest(
                descriptor_handle,
                identity,
                file_descriptor,
                len(payload),
                digest,
            )
            if api.read_file(descriptor_handle) != payload:
                raise InstalledRuntimeDescriptorError(
                    "installed runtime descriptor content readback mismatch"
                )
            journal.record_installed_runtime_descriptor(
                "verified",
                path=path,
                sha256=digest,
                identity=identity,
            )
        else:
            api.verify_payload_digest(
                descriptor_handle,
                identity,
                file_descriptor,
                len(payload),
                digest,
            )
            if api.read_file(descriptor_handle) != payload:
                raise InstalledRuntimeDescriptorError(
                    "verified runtime descriptor content changed"
                )
        return {
            "status": "verified",
            "path": path,
            "sha256": digest,
            "identity": identity,
        }
    except (InstallationStateError, OSError) as exc:
        raise InstalledRuntimeDescriptorError(
            "installed runtime descriptor transaction requires recovery"
        ) from exc
    finally:
        if descriptor_handle is not None:
            api.close_handle(descriptor_handle)
        if root_handle is not None:
            api.close_handle(root_handle)


def reconcile_committed_installation(
    *,
    api,
    journal,
    account_adapter,
    route,
    plan,
    adapter,
    service_registration_boundary=None,
    service_logon_rights_boundary=None,
    service_startup_boundary=None,
    service_startup_authorized=False,
):
    from provisioning.install_state import (
        InstallationStateStore,
        InstallationStatus,
    )
    from provisioning.installation_routing import (
        revalidate_installation_route,
    )
    from provisioning.native_trial_activation import (
        AuthenticatedInstallationRoute,
        native_trial_is_active,
    )
    from provisioning.installation_profiles import (
        resolve_installation_profile,
    )

    if (
        type(journal) is not InstallationStateStore
        or type(route) is not AuthenticatedInstallationRoute
        or route.kind != "committed"
        or type(service_startup_authorized) is not bool
        or native_trial_is_active() is not True
    ):
        raise NativePayloadInstallerError(
            "authenticated committed-installation recovery is required"
        )
    if type(api) is _WindowsNativeApi and not native_gate_enabled(
        "native_installer_orchestration",
        _NATIVE_INSTALLER_ORCHESTRATION_ENABLED,
    ):
        raise NativePayloadInstallerError(
            "committed-installation reconciliation is disabled"
        )
    if (
        service_startup_boundary is not None
        and not service_startup_authorized
    ):
        raise NativePayloadInstallerError(
            "injected service startup requires separate authorization"
        )
    profile = resolve_installation_profile(route.profile_id)
    if service_registration_boundary is None:
        service_registration_boundary = (
            Win32CoreOwnerServiceRegistrationBoundary(
                account_name=profile.core_owner_account
            )
        )
    if service_logon_rights_boundary is None:
        from provisioning.service_logon_rights import (
            Win32ServiceLogonRightsBoundary,
        )

        service_logon_rights_boundary = Win32ServiceLogonRightsBoundary(
            account_name=profile.core_owner_account
        )

    with journal.exclusive_lock():
        revalidate_installation_route(
            api=api,
            account_adapter=account_adapter,
            journal=journal,
            parent_identity=route.parent_identity,
            runtime_root=route.runtime_root,
            route=route,
            plan=plan,
            adapter=adapter,
        )
        state = journal.load()
        if (
            state["status"] != InstallationStatus.INSTALLED.value
            or state["native_payload_transaction"].get("phase")
                != "committed"
        ):
            raise NativePayloadInstallerError(
                "durable installation commit could not be revalidated"
            )
        service_transaction = state["core_owner_service_transaction"]
        configuration = _reconstruct_committed_core_owner_configuration(
            api=api,
            state=state,
            service_transaction=service_transaction,
        )
        service_contract = _verify_committed_service_evidence(
            journal=journal,
            service_transaction=service_transaction,
            configuration=configuration,
            service_registration_boundary=service_registration_boundary,
            service_logon_rights_boundary=service_logon_rights_boundary,
        )
        descriptor = publish_installed_runtime_descriptor(
            api=api,
            journal=journal,
            configuration=configuration,
            account_adapter=account_adapter,
        )
        if service_startup_authorized and service_startup_boundary is None:
            service_startup_boundary = (
                build_authorized_windows_service_startup_boundary(
                    configuration
                )
            )
        service_startup = coordinate_post_commit_service_startup(
            journal=journal,
            service_contract=service_contract,
            service_startup_boundary=service_startup_boundary,
            authorized=service_startup_authorized,
        )
        return {
            "installed": True,
            "recovery_reconciled": True,
            "installation_state": "committed",
            "installed_runtime_descriptor": descriptor,
            "service_startup": service_startup,
            "production_ready": False,
        }


def rollback_installed_runtime_descriptor(
    *,
    api,
    journal,
    account_adapter,
    authorized=False,
):
    from pathlib import PureWindowsPath

    from provisioning.acl_policy import (
        build_installed_runtime_descriptor_acl,
    )
    from provisioning.install_state import (
        InstallationStateStore,
        InstallationStatus,
    )
    from provisioning.native_trial_activation import native_trial_is_active
    from provisioning.installation_profiles import (
        installation_profile_for_runtime,
    )

    if authorized is not True or not native_trial_is_active():
        raise InstalledRuntimeDescriptorError(
            "runtime descriptor rollback requires active explicit authorization"
        )
    if type(journal) is not InstallationStateStore:
        raise InstalledRuntimeDescriptorError(
            "canonical installation journal is required"
        )
    if type(api) is _WindowsNativeApi and not native_gate_enabled(
        "native_installer_orchestration",
        _NATIVE_INSTALLER_ORCHESTRATION_ENABLED,
    ):
        raise InstalledRuntimeDescriptorError(
            "native runtime descriptor rollback is disabled"
        )
    state = journal.load()
    transaction = state["installed_runtime_descriptor_transaction"]
    service_transaction = state["core_owner_service_transaction"]
    confirmed = {
        item["name"]: item["sid"]
        for item in state["accounts"]["confirmed"]
    }
    core_sid = service_transaction.get("core_owner_sid")
    runtime_root = state["native_payload_transaction"].get(
        "runtime_root",
        TRIAL_RUNTIME_ROOT,
    )
    profile = installation_profile_for_runtime(runtime_root)
    if profile is None:
        raise InstalledRuntimeDescriptorError(
            "runtime descriptor profile is invalid"
        )
    miner_sid = confirmed.get(profile.miner_reader_account)
    resolver = getattr(account_adapter, "resolve_sid", None)
    if (
        state["status"] != InstallationStatus.INSTALLED.value
        or state["native_payload_transaction"].get("phase") != "committed"
        or not service_transaction
        or service_transaction["phase"] != "committed"
        or not transaction
        or transaction["status"] not in ("created", "verified")
        or transaction["path"]
            != str(
                PureWindowsPath(profile.runtime_root)
                / _INSTALLED_RUNTIME_DESCRIPTOR_NAME
            )
        or not callable(resolver)
        or resolver(profile.core_owner_account) != core_sid
        or resolver(profile.miner_reader_account) != miner_sid
        or len(confirmed) != 2
        or set(confirmed) != {
            *profile.account_names,
        }
        or confirmed.get(profile.core_owner_account) != core_sid
        or core_sid == miner_sid
    ):
        raise InstalledRuntimeDescriptorError(
            "runtime descriptor rollback evidence is incomplete or changed"
        )
    descriptor = build_installed_runtime_descriptor_acl(
        core_sid,
        miner_sid,
    )
    if api.delete_if_identity(
        transaction["path"],
        transaction["identity"],
        expected_descriptor=descriptor,
    ) is not True:
        raise InstalledRuntimeDescriptorError(
            "runtime descriptor rollback identity could not be verified"
        )
    if not _native_path_is_absent(api, transaction["path"]):
        raise InstalledRuntimeDescriptorError(
            "runtime descriptor remained after rollback"
        )
    return journal.record_installed_runtime_descriptor(
        "rolled-back",
        path=transaction["path"],
        sha256=transaction["sha256"],
        identity=transaction["identity"],
    )


def build_core_owner_host_launch_contract(
    *,
    installation_id: str,
    core_owner_sid: str,
    miner_reader_sid: str,
    rpc_port: int,
    executable_path: str | None = None,
    config_path: str | None = None,
    service_account: str = "VAQYRON-CoreOwner",
    profile_id: str = "PUBLIC-TRIAL",
    protected_path_verifier=None,
) -> dict:
    """Source-only installer launch contract; registration and activation remain disabled."""
    if _CORE_OWNER_HOST_LAUNCH_SOURCE_ENABLED is not False:
        raise NativePayloadInstallerError(
            "CoreOwner host registration source gate is not approved"
        )
    from core.core_owner_broker_entry import CoreOwnerHostLaunchContract
    contract = CoreOwnerHostLaunchContract(
        installation_id=installation_id,
        core_owner_sid=core_owner_sid,
        miner_reader_sid=miner_reader_sid,
        rpc_port=rpc_port,
        executable_path=executable_path,
        config_path=config_path,
        service_account=service_account,
        profile_id=profile_id,
    )
    if executable_path is not None or config_path is not None:
        if (
            executable_path is None
            or config_path is None
            or not callable(protected_path_verifier)
            or protected_path_verifier(executable_path) is not True
            or protected_path_verifier(config_path) is not True
        ):
            raise NativePayloadInstallerError(
                "protected CoreOwner service paths are not verified"
            )
    return {
        "module": "core.core_owner_broker_entry",
        "function": "main",
        "launch_mechanism": "preinstalled-windows-service",
        "service_name": contract.service_name,
        "launcher_class": "CoreOwnerHostLauncher",
        "entry_arguments": (
            "--service-mode",
            "--config-file",
            "<protected-runtime-config>",
        ),
        "executable_path": executable_path,
        "config_path": config_path,
        "service_account": contract.service_account,
        "service_command_line": (
            contract.service_command_line
            if executable_path is not None
            else None
        ),
        "installation_id": contract.installation_id,
        "core_owner_sid": contract.core_owner_sid,
        "miner_reader_sid": contract.miner_reader_sid,
        "rpc_port": contract.rpc_port,
        "registration": "DISABLED",
        "production_activation": "DISABLED",
    }


def build_core_owner_service_registration_contract(
    *,
    installation_id: str,
    core_owner_sid: str,
    miner_reader_sid: str,
    rpc_port: int,
    executable_path: str,
    config_path: str,
    protected_path_verifier,
    service_account: str = "VAQYRON-CoreOwner",
    profile_id: str = "PUBLIC-TRIAL",
):
    if not callable(protected_path_verifier):
        raise NativePayloadInstallerError(
            "protected path verification is required"
        )
    if (
        protected_path_verifier(executable_path) is not True
        or protected_path_verifier(config_path) is not True
    ):
        raise NativePayloadInstallerError(
            "CoreOwner executable and configuration paths must be protected"
        )
    from core.core_owner_broker_entry import CoreOwnerHostLaunchContract

    return CoreOwnerHostLaunchContract(
        installation_id=installation_id,
        core_owner_sid=core_owner_sid,
        miner_reader_sid=miner_reader_sid,
        rpc_port=rpc_port,
        executable_path=executable_path,
        config_path=config_path,
        service_account=service_account,
        profile_id=profile_id,
    )


def build_core_owner_service_provisioning_contract(
    configuration,
    *,
    executable_path: str,
    protected_path_verifier,
) -> dict:
    from miner.windows_runtime_providers import _independent_installation_id
    from provisioning.installation_profiles import (
        installation_profile_for_runtime,
    )

    profile = installation_profile_for_runtime(
        configuration.runtime.runtime_root
    )
    if profile is None:
        raise NativePayloadInstallerError(
            "service configuration has no approved profile"
        )
    document = build_core_owner_service_configuration_document(configuration)
    runtime = configuration.runtime
    installation_id = _independent_installation_id(runtime)
    config_path = core_owner_service_configuration_path(
        installation_id,
        runtime_root=runtime.runtime_root,
    )
    service_contract = build_core_owner_service_registration_contract(
        installation_id=installation_id,
        core_owner_sid=runtime.core_owner_sid,
        miner_reader_sid=runtime.miner_reader_sid,
        rpc_port=runtime.rpc_port,
        executable_path=executable_path,
        config_path=config_path,
        protected_path_verifier=protected_path_verifier,
        service_account=profile.core_owner_account,
        profile_id=profile.profile_id,
    )
    return {
        "service_contract": service_contract,
        "configuration_path": config_path,
        "configuration_document": document,
        "registration": "DISABLED",
        "production_activation": "DISABLED",
    }


class CoreOwnerServiceInstallationTransaction:
    def __init__(
        self,
        *,
        api,
        journal,
        configuration,
        service_executable,
        protected_config_handle,
        protected_config_identity,
        protected_config_descriptor,
        service_boundary,
        rights_boundary,
        password_provider,
    ):
        import json

        from core.core_owner_broker_entry import CoreOwnerHostLaunchContract
        from miner.windows_runtime_providers import (
            _independent_installation_id,
        )
        from provisioning.acl_policy import _native_acl_entries
        from provisioning.service_logon_rights import (
            ServiceLogonRightsTransaction,
        )
        from provisioning.installation_profiles import (
            installation_profile_for_runtime,
        )

        self.api = api
        self.journal = journal
        self.configuration = configuration
        self.service_executable = service_executable
        self.protected_config_handle = protected_config_handle
        self.protected_config_identity = protected_config_identity
        self.protected_config_descriptor = protected_config_descriptor
        self.service_boundary = service_boundary
        self.rights_boundary = rights_boundary
        self.password_provider = password_provider
        self.profile = installation_profile_for_runtime(
            configuration.runtime.runtime_root
        )
        if self.profile is None:
            raise NativePayloadInstallerError(
                "CoreOwner transaction has no approved installation profile"
            )
        self.installation_id = _independent_installation_id(
            configuration.runtime
        )
        self.configuration_path = core_owner_service_configuration_path(
            self.installation_id,
            runtime_root=configuration.runtime.runtime_root,
        )
        expected_executable = str(
            PureWindowsPath(configuration.runtime.runtime_root)
            / "python-runtime"
            / "python.exe"
        )
        if service_executable != expected_executable:
            raise NativePayloadInstallerError(
                "CoreOwner service executable path is not canonical"
            )
        self.configuration_document = (
            build_core_owner_service_configuration_document(configuration)
        )
        self.configuration_payload = json.dumps(
            self.configuration_document,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
        self.configuration_sha256 = hashlib.sha256(
            self.configuration_payload
        ).hexdigest().upper()
        self.configuration_descriptor = (
            build_core_owner_configuration_descriptor(
                configuration.runtime.core_owner_sid
            )
        )
        _native_acl_entries(self.protected_config_descriptor)
        self.contract = CoreOwnerHostLaunchContract(
            installation_id=self.installation_id,
            core_owner_sid=configuration.runtime.core_owner_sid,
            miner_reader_sid=configuration.runtime.miner_reader_sid,
            rpc_port=configuration.runtime.rpc_port,
            executable_path=service_executable,
            config_path=self.configuration_path,
            service_account=self.profile.core_owner_account,
            profile_id=self.profile.profile_id,
        )
        self.command_sha256 = hashlib.sha256(
            self.contract.service_command_line.encode("utf-8")
        ).hexdigest().upper()
        self.rights = ServiceLogonRightsTransaction(
            rights_boundary,
            journal=journal,
            installation_id=self.installation_id,
            account_name=self.profile.core_owner_account,
        )
        self.configuration_identity = None
        self.configuration_create_attempted = False
        self.configuration_preexisting = False
        self.configuration_verified = False
        self.service_create_attempted = False
        self.service_handle = None
        self.prepared = False
        self.finalized = False
        self._persisted_recovery = False

        for boundary, methods in (
            (
                service_boundary,
                (
                    "service_exists",
                    "create_service",
                    "verify_service",
                    "rollback_service",
                    "commit_service",
                ),
            ),
            (
                rights_boundary,
                (
                    "resolve_local_account_sid",
                    "enumerate_effective_rights",
                    "add_right",
                    "remove_right",
                ),
            ),
        ):
            if any(not callable(getattr(boundary, name, None)) for name in methods):
                raise NativePayloadInstallerError(
                    "CoreOwner transaction boundary is incomplete"
                )
        if not callable(password_provider):
            raise NativePayloadInstallerError(
                "CoreOwner service credential provider is incomplete"
            )
        self.journal._core_owner_service_transaction_owner = self

    @classmethod
    def from_persisted_journal(
        cls,
        *,
        api,
        journal,
        service_boundary,
        rights_boundary,
        account_adapter,
    ):
        from types import SimpleNamespace
        from provisioning.install_state import InstallationStatus
        from provisioning.service_logon_rights import (
            ServiceLogonRightsTransaction,
        )
        from provisioning.installation_profiles import (
            installation_profile_for_runtime,
        )

        current = journal.load()
        transaction = current["core_owner_service_transaction"]
        if (
            not transaction
            or current["status"]
                != InstallationStatus.RECOVERY_REQUIRED.value
            or transaction["phase"] in ("committed", "rolled-back")
        ):
            raise NativePayloadInstallerError(
                "persisted CoreOwner rollback is not authorized"
            )
        installation_id = transaction["installation_id"]
        core_owner_sid = transaction["core_owner_sid"]
        runtime_root = str(
            PureWindowsPath(transaction["configuration"]["path"])
            .parent.parent
        )
        profile = installation_profile_for_runtime(runtime_root)
        if profile is None:
            raise NativePayloadInstallerError(
                "persisted service profile is invalid"
            )
        expected_configuration_path = core_owner_service_configuration_path(
            installation_id,
            runtime_root=profile.runtime_root,
        )
        expected_service_name = "VAQYRON-CoreOwner-" + installation_id
        confirmed = {
            entry["name"]: entry["sid"]
            for entry in current["accounts"]["confirmed"]
        }
        miner_reader_sid = confirmed.get(profile.miner_reader_account)
        if (
            transaction["configuration"]["path"]
                != expected_configuration_path
            or transaction["service_name"] != expected_service_name
            or confirmed.get(profile.core_owner_account) != core_owner_sid
            or not miner_reader_sid
            or miner_reader_sid == core_owner_sid
            or account_adapter.resolve_sid(profile.core_owner_account)
                != core_owner_sid
            or account_adapter.resolve_sid(profile.miner_reader_account)
                != miner_reader_sid
            or rights_boundary.resolve_local_account_sid(
                profile.core_owner_account
            ) != core_owner_sid
        ):
            raise NativePayloadInstallerError(
                "persisted CoreOwner recovery identity does not match"
            )
        service = transaction["service"]
        service_attempted = any(
            event["stage"] in (
                "service-intent",
                "service-created",
                "service-verified",
            )
            for event in transaction["events"]
        )
        if service_attempted:
            if (
                service["account"]
                    != ".\\" + profile.core_owner_account
                or service["account_sid"] != core_owner_sid
                or not re.fullmatch(
                    r"[0-9A-F]{64}", service["command_sha256"]
                )
            ):
                raise NativePayloadInstallerError(
                    "persisted CoreOwner service ownership is incomplete"
                )
        elif service["status"] not in (
            "not-started",
            "rollback-verified",
        ):
            raise NativePayloadInstallerError(
                "persisted CoreOwner service ownership is ambiguous"
            )
        rights = ServiceLogonRightsTransaction.from_persisted_journal(
            rights_boundary,
            journal,
            installation_id=installation_id,
            expected_sid=core_owner_sid,
            account_name=profile.core_owner_account,
        )
        owner = cls.__new__(cls)
        owner.api = api
        owner.journal = journal
        owner.configuration = None
        owner.service_executable = ""
        owner.protected_config_handle = None
        owner.protected_config_identity = None
        owner.protected_config_descriptor = None
        owner.service_boundary = service_boundary
        owner.rights_boundary = rights_boundary
        owner.password_provider = None
        owner.profile = profile
        owner.installation_id = installation_id
        owner.configuration_path = expected_configuration_path
        owner.configuration_document = None
        owner.configuration_payload = None
        owner.configuration_sha256 = transaction["configuration"]["sha256"]
        owner.configuration_descriptor = (
            build_core_owner_configuration_descriptor(core_owner_sid)
        )
        owner.contract = SimpleNamespace(
            service_name=expected_service_name,
            qualified_service_account=".\\" + profile.core_owner_account,
            core_owner_sid=core_owner_sid,
        )
        owner.command_sha256 = service["command_sha256"]
        owner.miner_reader_sid = miner_reader_sid
        owner.rights = rights
        identity = transaction["configuration"]["identity"]
        owner.configuration_identity = (
            tuple(identity) if identity is not None else None
        )
        owner.configuration_create_attempted = True
        owner.configuration_preexisting = False
        owner.configuration_verified = (
            transaction["configuration"]["status"] == "verified"
        )
        owner.service_create_attempted = service_attempted
        owner.service_handle = None
        owner.prepared = False
        owner.finalized = False
        owner._persisted_recovery = True
        journal._core_owner_service_transaction_owner = owner
        return owner

    def _record_registration(self, stage):
        return self.journal.record_core_owner_service_registration(
            stage,
            service_name=self.contract.service_name,
            account=self.contract.qualified_service_account,
            account_sid=self.contract.core_owner_sid,
            command_sha256=self.command_sha256,
        )

    def prepare(self):
        if self.prepared:
            raise NativePayloadInstallerError(
                "CoreOwner service transaction is already prepared"
            )
        if self.service_boundary.service_exists(
            self.contract.service_name
        ) is not False:
            raise NativePayloadInstallerError(
                "existing or conflicting CoreOwner service was not modified"
            )
        self.journal.begin_core_owner_service_transaction(
            installation_id=self.installation_id,
            core_owner_sid=self.contract.core_owner_sid,
            service_name=self.contract.service_name,
            configuration_path=self.configuration_path,
        )
        expected_parent_path = str(
            PureWindowsPath(self.configuration_path).parent
        )
        self.api.verify_exact_handle_path(
            self.protected_config_handle,
            expected_parent_path,
        )
        parent_identity = self.api.identity(
            self.protected_config_handle
        )
        if (
            parent_identity.get("object_id")
            != self.protected_config_identity
            or parent_identity.get("is_directory") is not True
            or parent_identity.get("is_disk") is not True
            or parent_identity.get("is_reparse") is not False
            or parent_identity.get("delete_pending") is not False
            or self.api.descriptor(self.protected_config_handle)
            != self.protected_config_descriptor
        ):
            raise NativePayloadInstallerError(
                "CoreOwner configuration parent verification failed"
            )
        self.configuration_create_attempted = True
        filename = PureWindowsPath(self.configuration_path).name
        try:
            file_handle, identity = self.api.create_protected_payload_file(
                self.protected_config_handle,
                self.protected_config_identity,
                self.protected_config_descriptor,
                filename,
                self.configuration_descriptor,
            )
        except FileExistsError:
            self.configuration_preexisting = True
            raise NativePayloadInstallerError(
                "pre-existing CoreOwner configuration was not modified"
            ) from None
        if file_handle is None:
            raise NativePayloadInstallerError(
                "CoreOwner configuration creation returned no handle"
            )
        self.configuration_identity = identity
        try:
            self.journal.record_core_owner_service_configuration(
                "configuration-created",
                path=self.configuration_path,
                identity=identity,
            )
            self.api.verify_exact_handle_path(
                file_handle,
                self.configuration_path,
            )
            self.api.write_verified_payload(
                file_handle,
                identity,
                self.configuration_descriptor,
                self.configuration_payload,
                self.configuration_sha256,
            )
            self.api.verify_payload_digest(
                file_handle,
                identity,
                self.configuration_descriptor,
                len(self.configuration_payload),
                self.configuration_sha256,
            )
            if (
                self.api.identity(file_handle).get("object_id") != identity
                or self.api.descriptor(file_handle)
                != self.configuration_descriptor
            ):
                raise NativePayloadInstallerError(
                    "CoreOwner configuration identity or ACL changed"
                )
        finally:
            self.api.close_handle(file_handle)
        self.journal.record_core_owner_service_configuration(
            "configuration-verified",
            path=self.configuration_path,
            sha256=self.configuration_sha256,
            identity=identity,
        )
        self.configuration_verified = True

        for account, sid in (
            (self.profile.core_owner_account, self.contract.core_owner_sid),
            (self.profile.miner_reader_account, self.contract.miner_reader_sid),
        ):
            if self.rights_boundary.resolve_local_account_sid(
                account
            ) != sid:
                raise NativePayloadInstallerError(
                    "installer account SID changed before service registration"
                )
        self.rights.provision(self.contract.core_owner_sid)
        self._record_registration("service-intent")
        password = self.password_provider()
        try:
            if (
                type(password) is not bytearray
                or not password
                or b"\x00" in password
            ):
                raise NativePayloadInstallerError(
                    "protected CoreOwner service credential is invalid"
                )
            self.service_create_attempted = True
            self.service_handle = self.service_boundary.create_service(
                self.contract,
                password,
            )
            if self.service_handle is None:
                raise NativePayloadInstallerError(
                    "CoreOwner service creation returned no handle"
                )
        finally:
            if type(password) is bytearray:
                for index in range(len(password)):
                    password[index] = 0
        self._record_registration("service-created")
        if (
            self.service_boundary.verify_service(
                self.service_handle,
                self.contract,
            )
            is not True
            or self.rights_boundary.resolve_local_account_sid(
                self.profile.core_owner_account
            )
            != self.contract.core_owner_sid
        ):
            raise NativePayloadInstallerError(
                "CoreOwner service identity or security verification failed"
            )
        self._record_registration("service-verified")
        self.prepared = True
        return self

    def prepare_commit(self):
        if not self.prepared or self.finalized:
            raise NativePayloadInstallerError(
                "CoreOwner service transaction is not prepared"
            )
        self.rights.prepare_commit()

    def rollback(self):
        if self.finalized:
            raise NativePayloadInstallerError(
                "committed CoreOwner service cannot be rolled back"
            )
        transaction = self.journal.load()[
            "core_owner_service_transaction"
        ]
        if not transaction:
            self.journal._core_owner_service_transaction_owner = None
            return True
        if transaction["phase"] == "rolled-back":
            self.finalized = True
            self.journal._core_owner_service_transaction_owner = None
            return True
        if transaction["phase"] == "committed":
            raise NativePayloadInstallerError(
                "committed CoreOwner service cannot be rolled back"
            )

        if self.service_handle is not None:
            self._record_registration("rollback-service-intent")
            try:
                removed = self.service_boundary.rollback_service(
                    self.service_handle,
                    self.contract,
                )
            except Exception:
                removed = False
            if removed is not True:
                self._record_registration("rollback-service-uncertain")
                self.journal.require_recovery(
                    "CoreOwner service rollback was not confirmed"
                )
                return False
            self.service_handle = None
            self._record_registration("rollback-service-verified")
        elif self.service_create_attempted and self._persisted_recovery:
            self._record_registration("rollback-service-intent")
            try:
                removed = self.service_boundary.remove_service_by_evidence(
                    service_name=self.contract.service_name,
                    account=self.contract.qualified_service_account,
                    account_sid=self.contract.core_owner_sid,
                    command_sha256=self.command_sha256,
                    miner_reader_sid=self.miner_reader_sid,
                )
            except Exception:
                removed = False
            if removed is not True:
                self._record_registration("rollback-service-uncertain")
                self.journal.require_recovery(
                    "CoreOwner service rollback was not confirmed"
                )
                return False
            self._record_registration("rollback-service-verified")
        elif self.service_create_attempted:
            self._record_registration("rollback-service-uncertain")
            self.journal.require_recovery(
                "CoreOwner service creation outcome is uncertain"
            )
            return False
        else:
            try:
                absent = (
                    self.service_boundary.service_exists(
                        self.contract.service_name
                    ) is False
                )
            except Exception:
                absent = False
            if not absent:
                self.journal.require_recovery(
                    "unowned CoreOwner service blocks rollback"
                )
                return False
            self._record_registration("rollback-service-verified")

        if not self.rights.rollback():
            self.journal.require_recovery(
                "CoreOwner service-logon permission rollback was not confirmed"
            )
            return False

        if self.configuration_identity is not None:
            self.journal.record_core_owner_service_configuration(
                "rollback-configuration-intent",
                path=self.configuration_path,
                sha256=self.configuration_sha256
                if self.configuration_verified
                else "",
                identity=self.configuration_identity,
            )
            try:
                absent = _native_path_is_absent(
                    self.api,
                    self.configuration_path,
                )
                removed = absent or self.api.delete_if_identity(
                    self.configuration_path,
                    self.configuration_identity,
                    expected_sha256=(
                        self.configuration_sha256
                        if self.configuration_verified
                        else None
                    ),
                    expected_descriptor=self.configuration_descriptor,
                )
            except Exception:
                removed = False
            if removed is not True:
                self.journal.record_core_owner_service_configuration(
                    "rollback-configuration-uncertain",
                    path=self.configuration_path,
                    identity=self.configuration_identity,
                )
                self.journal.require_recovery(
                    "CoreOwner configuration rollback was not confirmed"
                )
                return False
            self.journal.record_core_owner_service_configuration(
                "rollback-configuration-verified",
                path=self.configuration_path,
                identity=self.configuration_identity,
            )
            self.configuration_identity = None
        elif self.configuration_preexisting:
            self.journal.record_core_owner_service_configuration(
                "rollback-configuration-verified",
                path=self.configuration_path,
            )
        elif not self.configuration_create_attempted:
            self.journal.record_core_owner_service_configuration(
                "rollback-configuration-verified",
                path=self.configuration_path,
            )
        elif _native_path_is_absent(
            self.api,
            self.configuration_path,
        ):
            self.journal.record_core_owner_service_configuration(
                "rollback-configuration-verified",
                path=self.configuration_path,
            )
        else:
            self.journal.record_core_owner_service_configuration(
                "rollback-configuration-uncertain",
                path=self.configuration_path,
            )
            self.journal.require_recovery(
                "CoreOwner configuration creation outcome is uncertain"
            )
            return False

        self.journal.complete_core_owner_service_rollback()
        self.finalized = True
        self.journal._core_owner_service_transaction_owner = None
        return True

    def finalize_commit(self):
        if (
            not self.prepared
            or self.finalized
            or self.journal.load()["core_owner_service_transaction"][
                "phase"
            ] != "committed"
        ):
            raise NativePayloadInstallerError(
                "outer installation commit is not confirmed"
            )
        if self.service_boundary.commit_service(
            self.service_handle
        ) is not True:
            raise NativePayloadInstallerError(
                "CoreOwner service handle release was not confirmed"
            )
        self.service_handle = None
        self.rights.finalize_commit()
        self.finalized = True
        self.journal._core_owner_service_transaction_owner = None


def _read_persisted_core_owner_configuration(api, transaction):
    configuration = transaction["configuration"]
    identity = configuration["identity"]
    digest = configuration["sha256"]
    if (
        identity is None
        or not re.fullmatch(r"[0-9A-F]{64}", digest or "")
    ):
        return None
    descriptor = build_core_owner_configuration_descriptor(
        transaction["core_owner_sid"]
    )
    handle = api.open_handle(
        configuration["path"],
        api.GENERIC_READ | api.READ_CONTROL | api.FILE_READ_ATTRIBUTES,
        share_mode=api.FILE_SHARE_NONE,
    )
    try:
        api.verify_exact_handle_path(handle, configuration["path"])
        observed = api.identity(handle)
        if (
            tuple(observed.get("object_id", ())) != tuple(identity)
            or observed.get("is_disk") is not True
            or observed.get("is_directory") is not False
            or observed.get("is_reparse") is not False
            or observed.get("delete_pending") is not False
            or observed.get("hard_link_count") != 1
            or api.descriptor(handle) != descriptor
        ):
            return None
        payload = api.read_file(handle)
        if (
            type(payload) is bytes
            and 1 <= len(payload) <= _MAX_RUNTIME_DESCRIPTOR_BYTES
            and hashlib.sha256(payload).hexdigest().upper() == digest
        ):
            return payload
        return None
    finally:
        api.close_handle(handle)


def _verify_persisted_core_owner_configuration(api, transaction):
    return (
        _read_persisted_core_owner_configuration(api, transaction)
        is not None
    )


def _reconstruct_committed_core_owner_configuration(
    *,
    api,
    state,
    service_transaction,
):
    import json

    from miner.windows_runtime_providers import (
        WindowsRuntimeProviders,
        _reject_duplicate_keys,
    )
    from provisioning.installation_profiles import (
        installation_profile_for_runtime,
    )

    configuration_path = service_transaction["configuration"]["path"]
    runtime_root = str(PureWindowsPath(configuration_path).parent.parent)
    profile = installation_profile_for_runtime(runtime_root)
    if profile is None:
        raise NativePayloadInstallerError(
            "committed configuration runtime profile is invalid"
        )

    raw = _read_persisted_core_owner_configuration(
        api,
        service_transaction,
    )
    if raw is None:
        raise NativePayloadInstallerError(
            "committed CoreOwner configuration evidence is invalid"
        )
    try:
        document = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
        )
    except (
        UnicodeDecodeError,
        json.JSONDecodeError,
        ValueError,
        RecursionError,
    ) as exc:
        raise NativePayloadInstallerError(
            "committed CoreOwner configuration JSON is invalid"
        ) from exc
    configuration = WindowsRuntimeProviders._parse_independent_configuration(
        document,
        config_path=service_transaction["configuration"]["path"],
        allow_protected_runtime_root=profile.runtime_root,
    )
    canonical_document = build_core_owner_service_configuration_document(
        configuration
    )
    canonical_payload = json.dumps(
        canonical_document,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")
    confirmed = {
        entry["name"]: entry["sid"]
        for entry in state["accounts"]["confirmed"]
    }
    from miner.windows_runtime_providers import (
        _independent_installation_id,
    )

    if (
        document != canonical_document
        or raw != canonical_payload
        or configuration.runtime.runtime_root != profile.runtime_root
        or configuration.runtime.core_owner_sid
            != confirmed.get(profile.core_owner_account)
        or configuration.runtime.miner_reader_sid
            != confirmed.get(profile.miner_reader_account)
        or _independent_installation_id(configuration.runtime)
            != service_transaction["installation_id"]
        or service_transaction["configuration"]["path"]
            != core_owner_service_configuration_path(
                service_transaction["installation_id"],
                runtime_root=profile.runtime_root,
            )
    ):
        raise NativePayloadInstallerError(
            "committed configuration does not match authenticated installation evidence"
        )
    return configuration


def _verify_committed_service_evidence(
    *,
    journal,
    service_transaction,
    configuration,
    service_registration_boundary,
    service_logon_rights_boundary,
):
    from core.core_owner_broker_entry import CoreOwnerHostLaunchContract
    from provisioning.service_logon_rights import (
        ServiceLogonRightsTransaction,
    )

    from miner.windows_runtime_providers import (
        _independent_installation_id,
    )

    core_sid = configuration.runtime.core_owner_sid
    miner_sid = configuration.runtime.miner_reader_sid
    from provisioning.installation_profiles import installation_profile_for_runtime
    profile = installation_profile_for_runtime(
        configuration.runtime.runtime_root
    )
    if profile is None:
        raise NativePayloadInstallerError(
            "committed service profile is invalid"
        )
    installation_id = _independent_installation_id(configuration.runtime)
    configuration_path = core_owner_service_configuration_path(
        installation_id,
        runtime_root=configuration.runtime.runtime_root,
    )
    executable_path = str(
        PureWindowsPath(configuration.runtime.runtime_root)
        / "python-runtime"
        / "python.exe"
    )
    contract = CoreOwnerHostLaunchContract(
        installation_id=installation_id,
        core_owner_sid=core_sid,
        miner_reader_sid=miner_sid,
        rpc_port=configuration.runtime.rpc_port,
        executable_path=executable_path,
        config_path=configuration_path,
        service_account=profile.core_owner_account,
        profile_id=profile.profile_id,
    )
    expected_command_sha256 = hashlib.sha256(
        contract.service_command_line.encode("utf-8")
    ).hexdigest().upper()
    service = service_transaction["service"]
    if (
        service_transaction["phase"] != "committed"
        or service_transaction["recovery_required"]
        or service_transaction["installation_id"] != installation_id
        or service_transaction["core_owner_sid"] != core_sid
        or service_transaction["service_name"] != contract.service_name
        or service_transaction["configuration"]["status"] != "verified"
        or service_transaction["configuration"]["path"]
            != configuration_path
        or service["status"] != "verified"
        or service["account"] != ".\\" + profile.core_owner_account
        or service["account_sid"] != core_sid
        or service["command_sha256"] != expected_command_sha256
        or service_transaction["permission"]["status"] not in (
            "verified",
            "preexisting-verified",
        )
        or service_transaction["permission"]["right"]
            != "SeServiceLogonRight"
    ):
        raise NativePayloadInstallerError(
            "committed CoreOwner service journal evidence is inconsistent"
        )
    verifier = getattr(
        service_registration_boundary,
        "verify_service_evidence",
        None,
    )
    if (
        not callable(verifier)
        or verifier(
            service_name=contract.service_name,
            account=service["account"],
            account_sid=core_sid,
            command_sha256=expected_command_sha256,
            miner_reader_sid=miner_sid,
        ) is not True
    ):
        raise NativePayloadInstallerError(
            "committed CoreOwner service registration could not be verified"
        )
    rights = ServiceLogonRightsTransaction.from_persisted_journal(
        service_logon_rights_boundary,
        journal,
        installation_id=installation_id,
        expected_sid=core_sid,
        account_name=profile.core_owner_account,
    )
    if rights.verify_persisted_grant() is not True:
        raise NativePayloadInstallerError(
            "committed CoreOwner service-logon right could not be verified"
        )
    return contract
def _recover_core_owner_service_transaction(
    *,
    api,
    journal,
    service_boundary,
    rights_boundary,
    account_adapter,
):
    from provisioning.install_state import InstallationStatus
    from provisioning.installation_profiles import (
        installation_profile_for_runtime,
    )
    from provisioning.service_logon_rights import (
        ServiceLogonRightsTransaction,
    )

    current = journal.load()
    transaction = current["core_owner_service_transaction"]
    if (
        not transaction
        or current["status"] not in (
            InstallationStatus.INSTALLING.value,
            InstallationStatus.RECOVERY_REQUIRED.value,
        )
    ):
        return None
    if transaction["phase"] == "rolled-back":
        return "already-rolled-back"
    profile = journal.installation_profile()
    if profile is None:
        runtime_root = current["native_payload_transaction"].get(
            "runtime_root"
        )
        profile = installation_profile_for_runtime(runtime_root)
    if profile is None:
        return "uncertain"

    if transaction["phase"] == "committed":
        try:
            if not transaction["recovery_required"]:
                return "uncertain"
            confirmed = {
                item["name"]: item["sid"]
                for item in current["accounts"]["confirmed"]
            }
            core_sid = transaction["core_owner_sid"]
            miner_sid = confirmed.get(profile.miner_reader_account)
            service = transaction["service"]
            if (
                confirmed.get(profile.core_owner_account) != core_sid
                or not miner_sid
                or miner_sid == core_sid
                or account_adapter.resolve_sid(profile.core_owner_account)
                    != core_sid
                or account_adapter.resolve_sid(profile.miner_reader_account)
                    != miner_sid
                or rights_boundary.resolve_local_account_sid(
                    profile.core_owner_account
                ) != core_sid
                or transaction["service_name"]
                    != "VAQYRON-CoreOwner-" + transaction["installation_id"]
                or transaction["configuration"]["path"]
                    != core_owner_service_configuration_path(
                        transaction["installation_id"],
                        runtime_root=profile.runtime_root,
                    )
                or service["status"] != "verified"
                or service["account"] != ".\\" + profile.core_owner_account
                or service["account_sid"] != core_sid
                or not re.fullmatch(
                    r"[0-9A-F]{64}", service["command_sha256"]
                )
                or transaction["configuration"]["status"] != "verified"
                or not _verify_persisted_core_owner_configuration(
                    api, transaction
                )
            ):
                return "uncertain"
            rights = ServiceLogonRightsTransaction.from_persisted_journal(
                rights_boundary,
                journal,
                installation_id=transaction["installation_id"],
                expected_sid=core_sid,
                account_name=profile.core_owner_account,
            )
            if (
                rights.verify_persisted_grant() is not True
                or service_boundary.verify_service_evidence(
                    service_name=transaction["service_name"],
                    account=service["account"],
                    account_sid=service["account_sid"],
                    command_sha256=service["command_sha256"],
                    miner_reader_sid=miner_sid,
                ) is not True
            ):
                return "uncertain"
            journal.confirm_native_commit_recovery(current)
            return "committed"
        except Exception:
            try:
                journal.require_recovery(
                    "durable CoreOwner commit could not be reconciled"
                )
            except Exception:
                pass
            return "uncertain"

    try:
        if current["status"] != InstallationStatus.RECOVERY_REQUIRED.value:
            current = journal.require_recovery(
                "incomplete CoreOwner transaction found during restart"
            )
        owner = CoreOwnerServiceInstallationTransaction.from_persisted_journal(
            api=api,
            journal=journal,
            service_boundary=service_boundary,
            rights_boundary=rights_boundary,
            account_adapter=account_adapter,
        )
        if owner.rollback() is True:
            return "rolled-back"
    except Exception:
        pass
    try:
        journal.require_recovery(
            "automatic CoreOwner rollback remains unconfirmed"
        )
    except Exception:
        pass
    return "uncertain"


class Win32CoreOwnerServiceRegistrationBoundary:
    """Dormant native registration adapter; the production gate is permanently closed."""

    def __init__(
        self,
        *,
        library_factory=None,
        account_name="VAQYRON-CoreOwner",
    ):
        from provisioning.installation_profiles import (
            PUBLIC_TRIAL_PROFILE,
            HP_TRIAL_02_PROFILE,
        )
        if account_name not in (
            PUBLIC_TRIAL_PROFILE.core_owner_account,
            HP_TRIAL_02_PROFILE.core_owner_account,
        ):
            raise NativePayloadInstallerError(
                "unsupported CoreOwner service account"
            )
        self._library_factory = library_factory
        self._account_name = account_name
        self._handles = set()
        self._handle_contracts = {}
        self._security_errors = {}
        self._deleted_handles = set()

    def _require_disabled_gate(self):
        if _CORE_OWNER_SERVICE_REGISTRATION_ENABLED is not True:
            raise NativePayloadInstallerError(
                "CoreOwner service registration is disabled"
            )

    def _library(self, name="advapi32"):
        import ctypes

        factory = self._library_factory or getattr(ctypes, "WinDLL", None)
        if not callable(factory):
            raise NativePayloadInstallerError(
                "Win32 service registration APIs are unavailable"
            )
        return factory(name, use_last_error=True)

    @staticmethod
    def _service_sddl(contract):
        if (
            not isinstance(contract.miner_reader_sid, str)
            or re.fullmatch(
                r"S-\d-\d+(?:-\d+)+",
                contract.miner_reader_sid,
                re.IGNORECASE,
            )
            is None
        ):
            raise NativePayloadInstallerError(
                "MinerReader service identity is invalid"
            )
        return (
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)"
            f"(A;;CCLCRPWP;;;{contract.miner_reader_sid})"
        )

    def _read_service_sddl(self, handle):
        import ctypes
        import ctypes.wintypes as wintypes

        advapi32 = self._library()
        advapi32.QueryServiceObjectSecurity.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi32.QueryServiceObjectSecurity.restype = wintypes.BOOL
        needed = wintypes.DWORD()
        advapi32.QueryServiceObjectSecurity(
            handle,
            0x00000004,
            None,
            0,
            ctypes.byref(needed),
        )
        if needed.value <= 0:
            return None
        descriptor = ctypes.create_string_buffer(needed.value)
        if not advapi32.QueryServiceObjectSecurity(
            handle,
            0x00000004,
            descriptor,
            needed.value,
            ctypes.byref(needed),
        ):
            return None
        result = wintypes.LPWSTR()
        result_length = wintypes.DWORD()
        advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.LPWSTR),
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype = (
            wintypes.BOOL
        )
        if not advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor,
            1,
            0x00000004,
            ctypes.byref(result),
            ctypes.byref(result_length),
        ):
            return None
        try:
            return result.value
        finally:
            kernel32 = self._library("kernel32")
            kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
            kernel32.LocalFree.restype = wintypes.HLOCAL
            kernel32.LocalFree(result)

    def _set_and_verify_service_dacl(self, handle, contract):
        import ctypes
        import ctypes.wintypes as wintypes

        advapi32 = self._library()
        security_sddl = self._service_sddl(contract)
        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = (
            wintypes.BOOL
        )
        descriptor = ctypes.c_void_p()
        if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            security_sddl,
            1,
            ctypes.byref(descriptor),
            None,
        ):
            return False
        try:
            advapi32.SetServiceObjectSecurity.argtypes = [
                wintypes.HANDLE,
                wintypes.DWORD,
                ctypes.c_void_p,
            ]
            advapi32.SetServiceObjectSecurity.restype = wintypes.BOOL
            if not advapi32.SetServiceObjectSecurity(
                handle,
                0x00000004,
                descriptor,
            ):
                return False
        finally:
            kernel32 = self._library("kernel32")
            kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
            kernel32.LocalFree.restype = wintypes.HLOCAL
            kernel32.LocalFree(descriptor)
        observed = self._read_service_sddl(handle)
        return (
            isinstance(observed, str)
            and observed.casefold() == security_sddl.casefold()
        )

    def _open_manager(self, advapi32, desired_access=0x0001):
        import ctypes.wintypes as wintypes

        advapi32.OpenSCManagerW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.LPCWSTR,
            wintypes.DWORD,
        ]
        advapi32.OpenSCManagerW.restype = wintypes.HANDLE
        manager = advapi32.OpenSCManagerW(
            None,
            None,
            desired_access,
        )
        if not manager:
            raise NativePayloadInstallerError(
                "service registration manager is unavailable"
            )
        return manager

    def service_exists(self, service_name):
        self._require_disabled_gate()
        import ctypes
        import ctypes.wintypes as wintypes

        advapi32 = self._library()
        manager = self._open_manager(advapi32)
        advapi32.OpenServiceW.argtypes = [
            wintypes.HANDLE,
            wintypes.LPCWSTR,
            wintypes.DWORD,
        ]
        advapi32.OpenServiceW.restype = wintypes.HANDLE
        advapi32.CloseServiceHandle.argtypes = [wintypes.HANDLE]
        advapi32.CloseServiceHandle.restype = wintypes.BOOL
        try:
            service = advapi32.OpenServiceW(manager, service_name, 0x0001)
            if service:
                advapi32.CloseServiceHandle(service)
                return True
            if ctypes.get_last_error() == 1060:
                return False
            raise NativePayloadInstallerError(
                "existing service state could not be verified"
            )
        finally:
            advapi32.CloseServiceHandle(manager)

    def create_service(self, contract, password_bytes):
        self._require_disabled_gate()
        import ctypes
        import ctypes.wintypes as wintypes

        if (
            type(password_bytes) is not bytearray
            or not password_bytes
            or b"\x00" in password_bytes
        ):
            raise NativePayloadInstallerError(
                "protected CoreOwner service credential is invalid"
            )
        advapi32 = self._library()
        manager = self._open_manager(
            advapi32,
            desired_access=0x0001 | 0x0002,
        )
        advapi32.CreateServiceW.argtypes = [
            wintypes.HANDLE,
            wintypes.LPCWSTR,
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.LPCWSTR,
            wintypes.LPCWSTR,
            ctypes.POINTER(wintypes.DWORD),
            wintypes.LPCWSTR,
            wintypes.LPCWSTR,
            wintypes.LPCWSTR,
        ]
        advapi32.CreateServiceW.restype = wintypes.HANDLE
        advapi32.CloseServiceHandle.argtypes = [wintypes.HANDLE]
        advapi32.CloseServiceHandle.restype = wintypes.BOOL
        password_buffer = None
        try:
            password = password_bytes.decode("utf-8", errors="strict")
            password_buffer = ctypes.create_unicode_buffer(password)
            handle = advapi32.CreateServiceW(
                manager,
                contract.service_name,
                contract.service_name,
                (
                    0x0001
                    | 0x0010
                    | 0x10000
                    | 0x00020000
                    | 0x00040000
                ),
                0x00000010,
                0x00000003,
                0x00000001,
                contract.service_command_line,
                None,
                None,
                None,
                contract.qualified_service_account,
                ctypes.cast(password_buffer, wintypes.LPCWSTR),
            )
            if not handle:
                raise NativePayloadInstallerError(
                    "CoreOwner host service registration failed"
                )
            self._handles.add(handle)
            self._handle_contracts[handle] = contract
            try:
                if not self._set_and_verify_service_dacl(handle, contract):
                    self._security_errors[handle] = (
                        "CoreOwner service access policy verification failed"
                    )
            except Exception:
                self._security_errors[handle] = (
                    "service access policy could not be verified"
                )
            return handle
        finally:
            if password_buffer is not None:
                ctypes.memset(
                    ctypes.addressof(password_buffer),
                    0,
                    ctypes.sizeof(password_buffer),
                )
            advapi32.CloseServiceHandle(manager)

    def verify_service(self, handle, contract):
        self._require_disabled_gate()
        import ctypes
        import ctypes.wintypes as wintypes

        if handle not in self._handles:
            return False
        if handle in self._security_errors:
            return False
        advapi32 = self._library()
        advapi32.QueryServiceConfigW.argtypes = [
            wintypes.HANDLE,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi32.QueryServiceConfigW.restype = wintypes.BOOL
        needed = wintypes.DWORD()
        advapi32.QueryServiceConfigW(handle, None, 0, ctypes.byref(needed))
        if needed.value <= 0:
            return False
        buffer = ctypes.create_string_buffer(needed.value)
        if not advapi32.QueryServiceConfigW(
            handle,
            buffer,
            needed.value,
            ctypes.byref(needed),
        ):
            return False
        class QUERY_SERVICE_CONFIGW(ctypes.Structure):
            _fields_ = [
                ("dwServiceType", wintypes.DWORD),
                ("dwStartType", wintypes.DWORD),
                ("dwErrorControl", wintypes.DWORD),
                ("lpBinaryPathName", wintypes.LPWSTR),
                ("lpLoadOrderGroup", wintypes.LPWSTR),
                ("dwTagId", wintypes.DWORD),
                ("lpDependencies", wintypes.LPWSTR),
                ("lpServiceStartName", wintypes.LPWSTR),
                ("lpDisplayName", wintypes.LPWSTR),
            ]
        config = ctypes.cast(
            buffer,
            ctypes.POINTER(QUERY_SERVICE_CONFIGW),
        ).contents
        configuration_matches = (
            config.dwServiceType == 0x00000010
            and config.dwStartType == 0x00000003
            and config.dwErrorControl == 0x00000001
            and config.lpBinaryPathName.casefold()
            == contract.service_command_line.casefold()
            and config.lpServiceStartName.casefold()
            == contract.qualified_service_account.casefold()
        )
        return (
            configuration_matches
            and self._handle_contracts.get(handle) == contract
            and self._set_and_verify_service_dacl(handle, contract)
        )

    def _service_evidence_matches(
        self,
        handle,
        *,
        account,
        command_sha256,
        miner_reader_sid,
    ):
        import ctypes
        import ctypes.wintypes as wintypes

        advapi32 = self._library()
        advapi32.QueryServiceConfigW.argtypes = [
            wintypes.HANDLE,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi32.QueryServiceConfigW.restype = wintypes.BOOL
        needed = wintypes.DWORD()
        advapi32.QueryServiceConfigW(
            handle, None, 0, ctypes.byref(needed)
        )
        if needed.value <= 0:
            return False
        buffer = ctypes.create_string_buffer(needed.value)
        if not advapi32.QueryServiceConfigW(
            handle,
            buffer,
            needed.value,
            ctypes.byref(needed),
        ):
            return False

        class QUERY_SERVICE_CONFIGW(ctypes.Structure):
            _fields_ = [
                ("dwServiceType", wintypes.DWORD),
                ("dwStartType", wintypes.DWORD),
                ("dwErrorControl", wintypes.DWORD),
                ("lpBinaryPathName", wintypes.LPWSTR),
                ("lpLoadOrderGroup", wintypes.LPWSTR),
                ("dwTagId", wintypes.DWORD),
                ("lpDependencies", wintypes.LPWSTR),
                ("lpServiceStartName", wintypes.LPWSTR),
                ("lpDisplayName", wintypes.LPWSTR),
            ]

        config = ctypes.cast(
            buffer,
            ctypes.POINTER(QUERY_SERVICE_CONFIGW),
        ).contents
        command = config.lpBinaryPathName
        service_account = config.lpServiceStartName
        if (
            command is None
            or service_account is None
            or config.dwServiceType != 0x00000010
            or config.dwStartType != 0x00000003
            or config.dwErrorControl != 0x00000001
            or service_account.casefold() != account.casefold()
            or hashlib.sha256(command.encode("utf-8")).hexdigest().upper()
                != command_sha256
        ):
            return False

        class SERVICE_STATUS(ctypes.Structure):
            _fields_ = [
                ("dwServiceType", wintypes.DWORD),
                ("dwCurrentState", wintypes.DWORD),
                ("dwControlsAccepted", wintypes.DWORD),
                ("dwWin32ExitCode", wintypes.DWORD),
                ("dwServiceSpecificExitCode", wintypes.DWORD),
                ("dwCheckPoint", wintypes.DWORD),
                ("dwWaitHint", wintypes.DWORD),
            ]

        advapi32.QueryServiceStatus.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(SERVICE_STATUS),
        ]
        advapi32.QueryServiceStatus.restype = wintypes.BOOL
        status = SERVICE_STATUS()
        if (
            not advapi32.QueryServiceStatus(handle, ctypes.byref(status))
            or status.dwCurrentState != 0x00000001
        ):
            return False
        expected_sddl = (
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)"
            f"(A;;CCLCRPWP;;;{miner_reader_sid})"
        )
        observed_sddl = self._read_service_sddl(handle)
        return (
            isinstance(observed_sddl, str)
            and observed_sddl.casefold() == expected_sddl.casefold()
        )

    def verify_service_evidence(
        self,
        *,
        service_name,
        account,
        account_sid,
        command_sha256,
        miner_reader_sid,
    ):
        self._require_disabled_gate()
        import ctypes
        import ctypes.wintypes as wintypes

        if (
            not isinstance(service_name, str)
            or not re.fullmatch(
                r"VAQYRON-CoreOwner-[A-Za-z0-9_-]{1,96}",
                service_name,
            )
            or account != ".\\" + self._account_name
            or not re.fullmatch(
                r"S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+",
                account_sid or "",
            )
            or not re.fullmatch(r"[0-9A-F]{64}", command_sha256 or "")
            or not re.fullmatch(
                r"S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+",
                miner_reader_sid or "",
            )
            or account_sid == miner_reader_sid
        ):
            return False
        advapi32 = self._library()
        manager = self._open_manager(advapi32)
        advapi32.OpenServiceW.argtypes = [
            wintypes.HANDLE,
            wintypes.LPCWSTR,
            wintypes.DWORD,
        ]
        advapi32.OpenServiceW.restype = wintypes.HANDLE
        advapi32.CloseServiceHandle.argtypes = [wintypes.HANDLE]
        advapi32.CloseServiceHandle.restype = wintypes.BOOL
        service = advapi32.OpenServiceW(
            manager,
            service_name,
            0x0001 | 0x0004 | 0x00020000,
        )
        if not service:
            advapi32.CloseServiceHandle(manager)
            return False
        try:
            return self._service_evidence_matches(
                service,
                account=account,
                command_sha256=command_sha256,
                miner_reader_sid=miner_reader_sid,
            )
        finally:
            advapi32.CloseServiceHandle(service)
            advapi32.CloseServiceHandle(manager)

    def remove_service_by_evidence(
        self,
        *,
        service_name,
        account,
        account_sid,
        command_sha256,
        miner_reader_sid,
    ):
        self._require_disabled_gate()
        import ctypes
        import ctypes.wintypes as wintypes

        if not self.verify_service_evidence(
            service_name=service_name,
            account=account,
            account_sid=account_sid,
            command_sha256=command_sha256,
            miner_reader_sid=miner_reader_sid,
        ):
            try:
                return self.service_exists(service_name) is False
            except Exception:
                return False
        advapi32 = self._library()
        manager = self._open_manager(advapi32)
        advapi32.OpenServiceW.argtypes = [
            wintypes.HANDLE,
            wintypes.LPCWSTR,
            wintypes.DWORD,
        ]
        advapi32.OpenServiceW.restype = wintypes.HANDLE
        advapi32.DeleteService.argtypes = [wintypes.HANDLE]
        advapi32.DeleteService.restype = wintypes.BOOL
        advapi32.CloseServiceHandle.argtypes = [wintypes.HANDLE]
        advapi32.CloseServiceHandle.restype = wintypes.BOOL
        service = advapi32.OpenServiceW(
            manager,
            service_name,
            0x0001 | 0x0004 | 0x00010000 | 0x00020000,
        )
        if not service:
            advapi32.CloseServiceHandle(manager)
            return False
        try:
            if not self._service_evidence_matches(
                service,
                account=account,
                command_sha256=command_sha256,
                miner_reader_sid=miner_reader_sid,
            ):
                return False
            if not advapi32.DeleteService(service):
                return False
        finally:
            closed = bool(advapi32.CloseServiceHandle(service))
            advapi32.CloseServiceHandle(manager)
        return closed and self.service_exists(service_name) is False

    def rollback_service(self, handle, contract):
        self._require_disabled_gate()
        import ctypes
        import ctypes.wintypes as wintypes

        if (
            handle not in self._handles
            or self._handle_contracts.get(handle) != contract
        ):
            return False
        advapi32 = self._library()
        advapi32.DeleteService.argtypes = [wintypes.HANDLE]
        advapi32.DeleteService.restype = wintypes.BOOL
        advapi32.CloseServiceHandle.argtypes = [wintypes.HANDLE]
        advapi32.CloseServiceHandle.restype = wintypes.BOOL
        if handle not in self._deleted_handles:
            if not advapi32.DeleteService(handle):
                return False
            self._deleted_handles.add(handle)
        closed = bool(advapi32.CloseServiceHandle(handle))
        if closed:
            self._handles.discard(handle)
            self._handle_contracts.pop(handle, None)
            self._security_errors.pop(handle, None)
            self._deleted_handles.discard(handle)
        return closed

    def commit_service(self, handle):
        self._require_disabled_gate()
        import ctypes.wintypes as wintypes

        if handle not in self._handles:
            return False
        advapi32 = self._library()
        advapi32.CloseServiceHandle.argtypes = [wintypes.HANDLE]
        advapi32.CloseServiceHandle.restype = wintypes.BOOL
        closed = bool(advapi32.CloseServiceHandle(handle))
        if closed:
            self._handles.discard(handle)
            self._handle_contracts.pop(handle, None)
            self._security_errors.pop(handle, None)
            self._deleted_handles.discard(handle)
        return closed


def register_core_owner_service_transactionally(
    contract,
    native_boundary,
    password_provider,
    *,
    expected_core_owner_sid=None,
    account_sid_resolver=None,
    before_commit=None,
):
    from core.core_owner_broker_entry import CoreOwnerHostLaunchContract

    if (
        type(contract) is not CoreOwnerHostLaunchContract
        or contract.executable_path is None
        or contract.config_path is None
        or not callable(password_provider)
        or (
            expected_core_owner_sid is not None
            and (
                not isinstance(expected_core_owner_sid, str)
                or not callable(account_sid_resolver)
            )
        )
        or (
            before_commit is not None
            and not callable(before_commit)
        )
    ):
        raise NativePayloadInstallerError(
            "CoreOwner service registration contract is incomplete"
        )
    for method in (
        "service_exists",
        "create_service",
        "verify_service",
        "rollback_service",
        "commit_service",
    ):
        if not callable(getattr(native_boundary, method, None)):
            raise NativePayloadInstallerError(
                "CoreOwner service registration boundary is incomplete"
            )
    if native_boundary.service_exists(contract.service_name) is not False:
        raise NativePayloadInstallerError(
            "existing or conflicting CoreOwner service was not modified"
        )

    password = password_provider()
    if type(password) is not bytearray:
        raise NativePayloadInstallerError(
            "protected CoreOwner service credential is invalid"
        )
    try:
        if not password or b"\x00" in password:
            raise NativePayloadInstallerError(
                "protected CoreOwner service credential is invalid"
            )
        handle = None
        try:
            handle = native_boundary.create_service(contract, password)
            if handle is None:
                raise NativePayloadInstallerError(
                    "CoreOwner service creation returned no handle"
                )
            if native_boundary.verify_service(handle, contract) is not True:
                raise NativePayloadInstallerError(
                    "CoreOwner service configuration verification failed"
                )
            if expected_core_owner_sid is not None:
                try:
                    actual_sid = account_sid_resolver(
                        contract.service_account
                    )
                except Exception as exc:
                    raise NativePayloadInstallerError(
                        "registered CoreOwner account SID could not be verified"
                    ) from exc
                if actual_sid != expected_core_owner_sid:
                    raise NativePayloadInstallerError(
                        "registered CoreOwner account SID mismatch"
                    )
            if before_commit is not None:
                before_commit()
            if native_boundary.commit_service(handle) is not True:
                raise NativePayloadInstallerError(
                    "CoreOwner service registration commit failed"
                )
            return {
                "service_name": contract.service_name,
                "registration": "VERIFIED",
                "production_activation": "DISABLED",
            }
        except Exception as exc:
            if handle is not None:
                recovery = {
                    "service_name": contract.service_name,
                    "stage": "rollback",
                    "rollback_confirmed": False,
                    "manual_recovery_required": True,
                    "credentials_persisted": False,
                }
                try:
                    rolled_back = native_boundary.rollback_service(
                        handle,
                        contract,
                    )
                except Exception as rollback_exc:
                    raise NativePayloadInstallerError(
                        "CoreOwner registration failed and rollback raised an error",
                        failure_diagnostic=recovery,
                    ) from rollback_exc
                if rolled_back is not True:
                    raise NativePayloadInstallerError(
                        "CoreOwner registration failed and rollback was not confirmed",
                        failure_diagnostic=recovery,
                    ) from exc
            raise
    finally:
        for index in range(len(password)):
            password[index] = 0



def register_core_owner_service_with_logon_right(
    contract,
    native_boundary,
    password_provider,
    rights_boundary,
):
    from core.core_owner_broker_entry import CoreOwnerHostLaunchContract
    from provisioning.service_logon_rights import (
        ServiceLogonRightsTransaction,
    )

    if (
        type(contract) is not CoreOwnerHostLaunchContract
        or contract.service_account not in (
            "VAQYRON-CoreOwner",
            "VAQ-T02-CoreOwner",
        )
        or contract.executable_path is None
        or contract.config_path is None
        or not callable(password_provider)
    ):
        raise NativePayloadInstallerError(
            "Invalid service provisioning contract"
        )

    if native_boundary.service_exists(
        contract.service_name
    ) is not False:
        raise NativePayloadInstallerError(
            "Existing service was not modified"
        )

    rights = ServiceLogonRightsTransaction(
        rights_boundary,
        account_name=contract.service_account,
    )
    grant = rights.provision(contract.core_owner_sid)

    try:
        result = register_core_owner_service_transactionally(
            contract,
            native_boundary,
            password_provider,
            expected_core_owner_sid=contract.core_owner_sid,
            account_sid_resolver=rights_boundary.resolve_local_account_sid,
            before_commit=rights.prepare_commit,
        )
    except Exception as exc:
        diagnostic = getattr(exc, "failure_diagnostic", None)

        if diagnostic and diagnostic.get("manual_recovery_required"):
            raise NativePayloadInstallerError(
                "Service rollback unconfirmed; permission retained",
                failure_diagnostic={
                    "service_name": contract.service_name,
                    "core_owner_sid": grant.sid,
                    "right_added": grant.added_by_installation,
                    "manual_recovery_required": True,
                },
            ) from exc

        if not rights.rollback():
            raise NativePayloadInstallerError(
                "Service permission rollback unconfirmed",
                failure_diagnostic={
                    "service_name": contract.service_name,
                    "core_owner_sid": grant.sid,
                    "right_added": grant.added_by_installation,
                    "manual_recovery_required": True,
                },
            ) from exc
        raise

    result["service_logon_right"] = "VERIFIED"
    result["service_logon_right_added"] = grant.added_by_installation
    rights.finalize_commit()
    return result


def register_core_owner_service(
    contract,
    native_boundary,
    password_provider,
):
    if _CORE_OWNER_SERVICE_REGISTRATION_ENABLED is not True:
        raise NativePayloadInstallerError(
            "CoreOwner service registration is disabled"
        )
    return register_core_owner_service_transactionally(
        contract,
        native_boundary,
        password_provider,
    )


def execute_native_payload_sequence(
    *,
    api,
    plan,
    adapter,
    profile,
    core_sid,
    miner_sid,
    root_handle,
    root_identity,
    transaction,
    prepared_state_handle=None,
    recovery_authorized=False,
    recovery_directory_handles=None,
    previous_operations=None,
):
    if not native_gate_enabled(
        "native_sequence_execution",
        _NATIVE_SEQUENCE_EXECUTION_ENABLED,
    ):
        raise NativePayloadInstallerError(
            "native sequence execution disabled"
        )

    if type(api) is not _WindowsNativeApi:
        raise NativePayloadInstallerError(
            "native API required"
        )
    if type(recovery_authorized) is not bool:
        raise NativePayloadInstallerError(
            "payload recovery authorization is invalid"
        )
    if recovery_authorized:
        expected_recovery_handles = {
            "": root_handle,
            "installation-state": prepared_state_handle,
        }
        if (
            type(recovery_directory_handles) is not dict
            or prepared_state_handle is None
            or set(recovery_directory_handles) != {
                "",
                "installation-state",
                "installation-state/protected-passwords",
            }
            or any(
                recovery_directory_handles.get(destination) != handle
                for destination, handle in expected_recovery_handles.items()
            )
            or recovery_directory_handles[
                "installation-state/protected-passwords"
            ] is None
        ):
            raise NativePayloadInstallerError(
                "authenticated recovery directory handles are required"
            )
        if type(previous_operations) is not dict:
            raise NativePayloadInstallerError(
                "authenticated previous payload plan is required"
            )
    elif recovery_directory_handles is not None or previous_operations is not None:
        raise NativePayloadInstallerError(
            "recovery evidence requires recovery authorization"
        )

    for method in (
        "begin_payload",
        "record_intent",
        "record_created",
        "record_verified",
        "complete_payload",
        "require_recovery",
    ):
        if not callable(getattr(transaction, method, None)):
            raise NativePayloadInstallerError(
                "transaction interface incomplete"
            )

    sequence = build_native_execution_sequence(
        plan, adapter
    )

    from provisioning.installation_profiles import (
        InstallationProfile,
        installation_profile_for_runtime,
    )
    from provisioning.install_state import (
        InstallationStateStore,
        _HP_TRIAL_02_LEGACY_MANIFESTS,
    )
    from provisioning.payload_migration import RUNTIME_DESTINATION

    if (
        type(profile) is not InstallationProfile
        or installation_profile_for_runtime(plan.runtime_root) is not profile
        or (
            recovery_authorized
            and profile.profile_id != "HP-TRIAL-02"
        )
    ):
        raise NativePayloadInstallerError(
            "validated installation profile does not match native plan"
        )

    descriptors = build_native_descriptor_map(
        plan, adapter, core_sid, miner_sid
    )

    bindings = {}
    retained = []
    created = []
    identities = {root_identity}

    staging_descriptor = api.restricted_staging_descriptor()

    register_native_directory(
        api,
        bindings,
        "",
        root_handle,
        root_identity,
        staging_descriptor,
    )

    installer = NativePayloadInstaller(api)

    try:
        if prepared_state_handle is None:
            transaction.begin_payload(
                plan.runtime_root,
                plan.manifest_sha256,
                root_identity,
            )
        else:
            current = transaction.load()
            active = current["native_payload_transaction"]
            records = active.get("records", {})

            expected_early = {
                "installation-state",
                "installation-state/protected-passwords",
            }

            common_mismatch = (
                current["status"] != "installing"
                or active.get("phase") != "installing"
                or active.get("runtime_root") != plan.runtime_root
                or active.get("manifest_sha256")
                    != plan.manifest_sha256.upper()
                or tuple(active.get("root_identity", ()))
                    != root_identity
                or not expected_early.issubset(records)
                or any(
                    records[name]["status"] != "verified"
                    or records[name]["operation"] != "directory"
                    for name in expected_early
                )
            )
            planned_destinations = {
                operation.destination
                for operation in plan.operations
            }
            planned_operations = {
                operation.destination: (
                    operation.operation,
                    operation.sha256.upper(),
                )
                for operation in plan.operations
            }
            normalized_previous = {}
            if recovery_authorized:
                for destination, binding in previous_operations.items():
                    if (
                        type(destination) is not str
                        or type(binding) not in (tuple, list)
                        or len(binding) != 2
                        or type(binding[0]) is not str
                        or type(binding[1]) is not str
                        or destination in normalized_previous
                        or destination not in planned_operations
                    ):
                        raise NativePayloadInstallerError(
                            "authenticated previous payload plan is invalid"
                        )
                    normalized_previous[destination] = (
                        binding[0],
                        binding[1].upper(),
                    )
                if set(normalized_previous) != set(planned_operations):
                    raise NativePayloadInstallerError(
                        "authenticated previous payload inventory differs"
                    )
            if recovery_authorized:
                validated_active = (
                    InstallationStateStore
                    ._validate_native_payload_transaction(active)
                )
                transition = validated_active.get(
                    "manifest_transition",
                    {},
                )
                authorization = active.get(
                    "recovery_authorization", {}
                )
                authorization_sha256 = authorization.get(
                    "authorization_sha256"
                )
                if (
                    common_mismatch
                    or profile.profile_id != "HP-TRIAL-02"
                    or current["core_owner_service_transaction"]
                    or set(records)
                        - (planned_destinations | expected_early)
                    or transition.get("profile_id") != "HP-TRIAL-02"
                    or transition.get("to_sha256")
                        != plan.manifest_sha256.upper()
                    or transition.get("manifest_name")
                        != Path(plan.payload_manifest).name
                    or transition.get("source_journal_sha256")
                        != authorization.get("journal_sha256")
                    or transition.get("authorization_sha256")
                        != authorization_sha256
                    or type(authorization_sha256) is not str
                    or not re.fullmatch(
                        r"[0-9A-F]{64}",
                        authorization_sha256,
                    )
                    or authorization.get("profile_id")
                        != "HP-TRIAL-02"
                    or authorization.get("manifest_sha256")
                        != plan.manifest_sha256.upper()
                    or any(
                        item["status"] not in (
                            "intent",
                            "created",
                            "verified",
                        )
                        for destination, item in records.items()
                        if destination not in expected_early
                    )
                    or any(
                        destination not in planned_operations
                        or (
                            item["operation"],
                            item["sha256"].upper(),
                        ) not in (
                            {
                                planned_operations[destination],
                                normalized_previous[destination],
                            }
                            if destination in normalized_previous
                            else {planned_operations[destination]}
                        )
                        for destination, item in records.items()
                        if destination not in expected_early
                    )
                    or any(
                        destination == RUNTIME_DESTINATION
                        and item["sha256"].upper()
                            != planned_operations[destination][1]
                        for destination, item in records.items()
                        if destination not in expected_early
                    )
                ):
                    raise NativePayloadInstallerError(
                        "HP-TRIAL-02 recovery transaction mismatch"
                    )
            elif (
                common_mismatch
                or set(records) != expected_early
            ):
                raise NativePayloadInstallerError(
                    "early runtime transaction mismatch"
                )

            inventory = (
                transaction.get_native_password_recovery_inventory()
            )

            expected_accounts = {
                (profile.core_owner_account, core_sid),
                (profile.miner_reader_account, miner_sid),
            }

            if (
                inventory["recovery_required"]
                or inventory["incomplete"]
                or len(inventory["committed"]) != 2
                or {
                    (item["name"], item["sid"])
                    for item in inventory["committed"].values()
                } != expected_accounts
            ):
                raise NativePayloadInstallerError(
                    "protected account passwords incomplete"
                )

            state_record = records["installation-state"]
            state_identity = tuple(state_record["identity"])

            password_identity = tuple(
                records[
                    "installation-state/protected-passwords"
                ]["identity"]
            )

            if any(
                tuple(item["directory_identity"])
                != password_identity
                for item in inventory["committed"].values()
            ):
                raise NativePayloadInstallerError(
                    "password directory binding mismatch"
                )

            if descriptors["installation-state"] != staging_descriptor:
                raise NativePayloadInstallerError(
                    "early state directory ACL mismatch"
                )

            register_native_directory(
                api,
                bindings,
                "installation-state",
                prepared_state_handle,
                state_identity,
                staging_descriptor,
            )

            identities.update({
                state_identity,
                password_identity,
            })

            if len(identities) != 3:
                raise NativePayloadInstallerError(
                    "early directory identity collision"
                )

            created.append("installation-state")
            state_identity = tuple(state_record["identity"])
            if recovery_authorized:
                _verify_recovery_directory_inventory(
                    api=api,
                    plan=plan,
                    transaction=transaction,
                    descriptors=descriptors,
                    root_identity=root_identity,
                    retained_handles=recovery_directory_handles,
                )

        for entry in sequence:
            operation = entry["operation"]
            destination = operation.destination
            descriptor = descriptors[destination]

            if (
                prepared_state_handle is not None
                and destination == "installation-state"
            ):
                if operation.operation != "directory":
                    raise NativePayloadInstallerError(
                        "invalid prepared directory operation"
                    )

                verify_native_directory_binding(
                    api,
                    prepared_state_handle,
                    state_identity,
                    descriptor,
                )

                continue

            handle, identity, parent_descriptor = (
                resolve_native_parent(
                    api, bindings, entry
                )
            )

            existing_record = (
                records.get(destination)
                if recovery_authorized
                else None
            )
            if existing_record is not None:
                if tuple(existing_record["parent_identity"]) != identity:
                    raise NativePayloadInstallerError(
                        "recovery payload parent identity changed"
                    )
                if existing_record["status"] in ("created", "verified"):
                    child_handle, child_identity = (
                        _resume_existing_payload_operation(
                            api=api,
                            transaction=transaction,
                            plan=plan,
                            operation=operation,
                            record=existing_record,
                            descriptor=descriptor,
                            previous_operation=normalized_previous.get(
                                destination
                            ),
                        )
                    )
                    if child_identity in identities:
                        api.close_handle(child_handle)
                        raise NativePayloadInstallerError(
                            "filesystem identity collision"
                        )
                    identities.add(child_identity)
                    if operation.operation == "directory":
                        retained.append(child_handle)
                        register_native_directory(
                            api,
                            bindings,
                            destination,
                            child_handle,
                            child_identity,
                            descriptor,
                        )
                    created.append(destination)
                    continue
                if existing_record["status"] != "intent":
                    raise NativePayloadInstallerError(
                        "recovery payload transaction state is invalid"
                    )
                expected_path = str(
                    PureWindowsPath(plan.runtime_root).joinpath(
                        *destination.split("/")
                    )
                )
                if not _native_path_is_absent(api, expected_path):
                    raise NativePayloadInstallerError(
                        "unidentified recovery payload exists"
                    )
            else:
                transaction.record_intent(
                    destination,
                    operation.operation,
                    identity,
                    operation.sha256,
                )

            result = installer.install_operation(
                plan,
                operation,
                parent_handle=handle,
                parent_identity=identity,
                parent_descriptor=parent_descriptor,
                descriptor=descriptor,
                transaction=transaction,
            )

            if operation.operation == "directory":
                child_handle, child_identity = result

                retained.append(child_handle)

                if child_identity in identities:
                    raise NativePayloadInstallerError(
                        "filesystem identity collision"
                    )

                transaction.record_created(
                    destination,
                    child_identity,
                )

                register_native_directory(
                    api,
                    bindings,
                    destination,
                    child_handle,
                    child_identity,
                    descriptor,
                )

                created.append(destination)
                identities.add(child_identity)

                transaction.record_verified(
                    destination,
                    child_identity,
                    "",
                    0,
                )

            else:
                child_identity = result["identity"]

                if child_identity in identities:
                    raise NativePayloadInstallerError(
                        "filesystem identity collision"
                    )

                if result["sha256"] != operation.sha256.upper():
                    raise NativePayloadInstallerError(
                        "payload verification mismatch"
                    )

                created.append(destination)
                identities.add(child_identity)

                transaction.record_verified(
                    destination,
                    child_identity,
                    result["sha256"],
                    result["bytes"],
                )

        if len(created) != len(plan.operations):
            raise NativePayloadInstallerError(
                "incomplete payload installation"
            )

        planned_directories = {
            entry["destination"]
            for entry in sequence
            if entry["operation"].operation == "directory"
        }
        expected_bindings = {"", *planned_directories}

        if set(bindings) != expected_bindings:
            raise NativePayloadInstallerError(
                "incomplete directory bindings"
            )

        for handle, identity, descriptor in bindings.values():
            verify_native_directory_binding(
                api, handle, identity, descriptor
            )

        while retained:
            handle = retained[-1]
            api.close_handle(handle)
            retained.pop()

        transaction.complete_payload(
            tuple(created)
        )
        if recovery_authorized:
            _verify_recovery_directory_inventory(
                api=api,
                plan=plan,
                transaction=transaction,
                descriptors=descriptors,
                root_identity=root_identity,
                retained_handles=recovery_directory_handles,
            )

        return {
            "directories": len(planned_directories),
            "payload_files": sum(
                entry["operation"].operation in ("copy", "extract")
                for entry in sequence
            ),
            "operations": len(sequence),
            "payload_complete": True,
            "root_acl_finalized": False,
            "production_ready": False,
        }

    except BaseException:
        try:
            transaction.require_recovery(
                "native payload execution incomplete"
            )
        except Exception:
            pass

        raise

    finally:
        while retained:
            handle = retained.pop()

            try:
                api.close_handle(handle)
            except Exception:
                try:
                    transaction.require_recovery(
                        "native handle cleanup uncertain"
                    )
                except Exception:
                    pass


_NATIVE_ROOT_TRANSACTION_ENABLED = False


def _create_native_runtime_and_install_payload_locked(
    *,
    api,
    plan,
    adapter,
    core_sid,
    miner_sid,
    parent_handle,
    parent_identity,
    parent_descriptor,
    transaction,
):
    from pathlib import PureWindowsPath
    from provisioning.install_state import (
        InstallationStateStore,
        InstallationStatus,
    )

    if not native_gate_enabled(
        "native_root_transaction",
        _NATIVE_ROOT_TRANSACTION_ENABLED,
    ):
        raise NativePayloadInstallerError(
            "native root transaction disabled"
        )

    if type(api) is not _WindowsNativeApi:
        raise NativePayloadInstallerError(
            "native API required"
        )

    if type(transaction) is not InstallationStateStore:
        raise NativePayloadInstallerError(
            "canonical state store required"
        )

    runtime = PureWindowsPath(plan.runtime_root)
    from provisioning.installation_profiles import (
        installation_profile_for_runtime,
    )
    profile = installation_profile_for_runtime(str(runtime))

    if (
        not runtime.is_absolute()
        or profile is None
        or str(runtime) != profile.runtime_root
        or str(runtime.parent) != profile.installer_parent
        or not re.fullmatch(r"[A-Za-z]:", runtime.drive)
        or str(runtime) != plan.runtime_root
    ):
        raise NativePayloadInstallerError(
            "unsupported trial runtime location"
        )

    if not PureWindowsPath(str(transaction.path)).is_absolute():
        raise NativePayloadInstallerError(
            "canonical external installation journal required"
        )
    _require_trial_journal_path(transaction, str(runtime.parent))

    validate_native_plan(plan, adapter)

    build_native_execution_sequence(plan, adapter)

    build_native_descriptor_map(
        plan, adapter, core_sid, miner_sid
    )

    if parent_descriptor != api.restricted_staging_descriptor():
        raise NativePayloadInstallerError(
            "canonical protected installer parent required"
        )

    api.verify_exact_handle_path(
        parent_handle,
        str(runtime.parent),
    )

    verify_native_directory_binding(
        api,
        parent_handle,
        parent_identity,
        parent_descriptor,
    )

    _require_fresh_trial_journal(transaction)

    staging_descriptor = api.restricted_staging_descriptor()

    root_handle = None

    transaction.save(
        InstallationStatus.INSTALLING
    )

    try:
        root_handle, root_identity = (
            api.create_protected_runtime_root(
                parent_handle,
                parent_identity,
                parent_descriptor,
                staging_descriptor,
                expected_parent_path=str(runtime.parent),
            )
        )

        verify_native_directory_binding(
            api,
            root_handle,
            root_identity,
            staging_descriptor,
        )

        result = execute_native_payload_sequence(
            api=api,
            plan=plan,
            adapter=adapter,
            profile=profile,
            core_sid=core_sid,
            miner_sid=miner_sid,
            root_handle=root_handle,
            root_identity=root_identity,
            transaction=transaction,
        )

        verify_native_directory_binding(
            api,
            root_handle,
            root_identity,
            staging_descriptor,
        )

        api.close_handle(root_handle)
        root_handle = None

        return {
            **result,
            "runtime_root": str(runtime),
            "root_identity": root_identity,
            "root_acl_finalized": False,
            "production_ready": False,
        }

    except BaseException:
        try:
            transaction.require_recovery(
                "native runtime installation incomplete"
            )
        except Exception:
            pass

        raise

    finally:
        if root_handle is not None:
            try:
                api.close_handle(root_handle)
            except Exception:
                try:
                    transaction.require_recovery(
                        "runtime root handle cleanup uncertain"
                    )
                except Exception:
                    pass


def create_native_runtime_and_install_payload(
    *,
    api,
    plan,
    adapter,
    core_sid,
    miner_sid,
    parent_handle,
    parent_identity,
    parent_descriptor,
    transaction,
):
    from pathlib import PureWindowsPath

    from provisioning.install_state import InstallationStateStore

    if not native_gate_enabled(
        "native_root_transaction",
        _NATIVE_ROOT_TRANSACTION_ENABLED,
    ):
        raise NativePayloadInstallerError(
            "native root transaction disabled"
        )
    if (
        type(api) is not _WindowsNativeApi
        or type(transaction) is not InstallationStateStore
        or type(plan) is not InstallationPlan
    ):
        raise NativePayloadInstallerError(
            "canonical native components required"
        )
    runtime = PureWindowsPath(plan.runtime_root)
    from provisioning.installation_profiles import (
        installation_profile_for_runtime,
    )
    profile = installation_profile_for_runtime(str(runtime))
    if (
        not runtime.is_absolute()
        or profile is None
        or str(runtime) != profile.runtime_root
        or str(runtime.parent) != profile.installer_parent
        or not re.fullmatch(r"[A-Za-z]:", runtime.drive)
        or str(runtime) != plan.runtime_root
        or parent_descriptor != api.restricted_staging_descriptor()
    ):
        raise NativePayloadInstallerError(
            "canonical installer runtime and journal bindings required"
        )

    _require_trial_journal_path(transaction, str(runtime.parent))
    _bind_trial_journal_parent(
        transaction,
        api=api,
        parent_handle=parent_handle,
        parent_identity=parent_identity,
        parent_descriptor=parent_descriptor,
        expected_path=str(runtime.parent),
    )
    with transaction.exclusive_lock():
        return _create_native_runtime_and_install_payload_locked(
            api=api,
            plan=plan,
            adapter=adapter,
            core_sid=core_sid,
            miner_sid=miner_sid,
            parent_handle=parent_handle,
            parent_identity=parent_identity,
            parent_descriptor=parent_descriptor,
            transaction=transaction,
        )



_NATIVE_PASSWORD_DIRECTORY_INTEGRATION_ENABLED = False


def create_and_bind_native_password_directory(
    *,
    api,
    plan,
    root_handle,
    root_identity,
    installation_state_handle,
    installation_state_identity,
    installation_state_descriptor,
    password_store,
    journal,
):
    from pathlib import PureWindowsPath
    from copy import deepcopy
    from provisioning.password_storage import (
        WindowsDpapiPasswordStorage,
    )
    from provisioning.install_state import (
        InstallationStateStore,
        InstallationStatus,
    )

    if not native_gate_enabled(
        "native_password_directory_integration",
        _NATIVE_PASSWORD_DIRECTORY_INTEGRATION_ENABLED,
    ):
        raise NativePayloadInstallerError(
            "native password directory integration disabled"
        )

    if type(api) is not _WindowsNativeApi:
        raise NativePayloadInstallerError(
            "canonical native API required"
        )

    if type(password_store) is not WindowsDpapiPasswordStorage:
        raise NativePayloadInstallerError(
            "canonical DPAPI storage required"
        )

    if type(journal) is not InstallationStateStore:
        raise NativePayloadInstallerError(
            "canonical installation journal required"
        )

    if not native_gate_enabled(
        "dpapi_persistence",
        password_store.native_persistence_enabled,
    ):
        raise NativePayloadInstallerError(
            "native password persistence disabled"
        )

    runtime = PureWindowsPath(plan.runtime_root)

    expected_path = (
        runtime / "installation-state" / "protected-passwords"
    )

    if PureWindowsPath(str(password_store.storage_root)) != expected_path:
        raise NativePayloadInstallerError(
            "protected password directory path mismatch"
        )

    current = journal.load()

    transaction = current["native_payload_transaction"]

    if (
        current["status"] != InstallationStatus.INSTALLING.value
        or transaction.get("phase") != "installing"
        or transaction.get("runtime_root") != str(runtime)
        or tuple(transaction.get("root_identity", ())) != root_identity
        or transaction.get("manifest_sha256")
            != plan.manifest_sha256.upper()
    ):
        raise NativePayloadInstallerError(
            "verified payload transaction required"
        )

    state_record = transaction["records"].get("installation-state")

    if (
        state_record is None
        or state_record["operation"] != "directory"
        or state_record["status"] != "verified"
        or tuple(state_record["identity"])
            != installation_state_identity
    ):
        raise NativePayloadInstallerError(
            "installation state directory journal mismatch"
        )

    staging_descriptor = api.restricted_staging_descriptor()

    if (
        installation_state_descriptor != staging_descriptor
        or current["native_password_records"]
        or current["protected_refs"]
        or any(current["accounts"].values())
    ):
        raise NativePayloadInstallerError(
            "early password directory prerequisites not satisfied"
        )

    if set(transaction["records"]) != {"installation-state"}:
        raise NativePayloadInstallerError(
            "unexpected early installation inventory"
        )

    verify_native_directory_binding(
        api,
        root_handle,
        root_identity,
        staging_descriptor,
    )

    verify_native_directory_binding(
        api,
        installation_state_handle,
        installation_state_identity,
        installation_state_descriptor,
    )

    directory_descriptor = deepcopy(staging_descriptor)
    record_descriptor = deepcopy(staging_descriptor)

    for ace in record_descriptor["aces"]:
        ace["inherit"] = "none"

    handle = None

    try:
        destination = "installation-state/protected-passwords"

        journal.record_additional_intent(
            destination,
            "directory",
            installation_state_identity,
            "",
        )

        handle, identity = api.create_protected_password_directory(
            installation_state_handle,
            installation_state_identity,
            installation_state_descriptor,
            directory_descriptor,
        )

        verify_native_directory_binding(
            api,
            handle,
            identity,
            directory_descriptor,
        )

        journal.record_additional_created(
            destination,
            identity,
        )

        password_store.bind_native_directory(
            api,
            identity,
            directory_descriptor,
            record_descriptor,
            journal,
        )

        password_store._verify_bound_native_directory()

        verify_native_directory_binding(
            api,
            installation_state_handle,
            installation_state_identity,
            installation_state_descriptor,
        )

        verify_native_directory_binding(
            api,
            root_handle,
            root_identity,
            staging_descriptor,
        )

        api.close_handle(handle)
        handle = None

        journal.record_additional_verified(
            destination,
            identity,
            "",
            0,
        )

        return {
            "directory_identity": identity,
            "directory_bound": True,
            "production_ready": False,
        }

    except BaseException:
        try:
            password_store.close_native_directory()
        except Exception:
            pass

        try:
            journal.require_recovery(
                "native password directory integration incomplete"
            )
        except Exception:
            pass

        raise

    finally:
        if handle is not None:
            try:
                api.close_handle(handle)
            except Exception:
                try:
                    journal.require_recovery(
                        "password directory handle cleanup uncertain"
                    )
                except Exception:
                    pass



_NATIVE_ROOT_ACL_FINALIZATION_ENABLED = False


def finalize_native_root_acl(
    *,
    api,
    plan,
    adapter,
    core_sid,
    miner_sid,
    root_handle,
    root_identity,
    journal,
    previous_operations=None,
):
    from pathlib import PureWindowsPath
    from provisioning.acl_policy import (
        OfflineAclAdapter,
        build_resource_acl,
        validate_resource_acl_policy,
    )
    from provisioning.install_state import (
        InstallationStateStore,
        InstallationStatus,
    )

    if not native_gate_enabled(
        "native_root_acl_finalization",
        _NATIVE_ROOT_ACL_FINALIZATION_ENABLED,
    ):
        raise NativePayloadInstallerError(
            "native root ACL finalization disabled"
        )

    if type(api) is not _WindowsNativeApi:
        raise NativePayloadInstallerError(
            "canonical native API required"
        )

    if type(journal) is not InstallationStateStore:
        raise NativePayloadInstallerError(
            "canonical installation journal required"
        )

    validate_native_plan(plan, adapter)

    runtime = PureWindowsPath(plan.runtime_root)

    current = journal.load()
    transaction = current["native_payload_transaction"]

    if (
        current["status"] != InstallationStatus.INSTALLING.value
        or transaction.get("phase") != "commit-pending"
        or transaction.get("runtime_root") != str(runtime)
        or transaction.get("manifest_sha256")
            != plan.manifest_sha256.upper()
        or tuple(transaction.get("root_identity", ()))
            != root_identity
    ):
        raise NativePayloadInstallerError(
            "verified installation transaction required"
        )

    records = transaction["records"]

    extra_resources = {
        name for name, _ in NATIVE_ADDITIONAL_RESOURCE_OPERATIONS
    }

    expected_destinations = {
        operation.destination
        for operation in plan.operations
    } | extra_resources

    if (
        set(records) != expected_destinations
        or any(
            record["status"] != "verified"
            for record in records.values()
        )
    ):
        raise NativePayloadInstallerError(
            "complete verified resource inventory required"
        )

    for operation in plan.operations:
        record = records[operation.destination]
        accepted = {
            (operation.operation, operation.sha256.upper()),
        }
        if previous_operations is not None:
            previous = previous_operations.get(operation.destination)
            if previous is not None:
                accepted.add((previous[0], previous[1].upper()))

        if (
            (record["operation"], record["sha256"].upper())
                not in accepted
        ):
            raise NativePayloadInstallerError(
                "canonical payload journal mismatch"
            )

    expected_accounts = {
        (profile.core_owner_account, core_sid),
        (profile.miner_reader_account, miner_sid),
    }

    confirmed = current["accounts"]["confirmed"]

    if (
        len(confirmed) != 2
        or {
            (item["name"], item["sid"])
            for item in confirmed
        } != expected_accounts
        or current["accounts"]["uncertain"]
        or current["accounts"]["rollback"]
    ):
        raise NativePayloadInstallerError(
            "confirmed account inventory required"
        )

    inventory = (
        journal.get_native_password_recovery_inventory()
    )

    if (
        inventory["recovery_required"]
        or inventory["incomplete"]
        or len(inventory["committed"]) != 2
        or {
            (item["name"], item["sid"])
            for item in inventory["committed"].values()
        } != expected_accounts
    ):
        raise NativePayloadInstallerError(
            "committed protected passwords required"
        )

    password_directory = tuple(
        records[
            "installation-state/protected-passwords"
        ]["identity"]
    )

    for item in inventory["committed"].values():
        if tuple(item["directory_identity"]) != password_directory:
            raise NativePayloadInstallerError(
                "protected password directory identity mismatch"
            )

    refs = current["protected_refs"]

    expected_refs = {
        (item["name"], item["sid"], reference_id, status)
        for reference_id, item in inventory["committed"].items()
        for status in ("intent", "confirmed")
    }

    actual_refs = {
        (
            item["name"],
            item["sid"],
            item["reference"],
            item["status"],
        )
        for item in refs
    }

    if len(refs) != 4 or actual_refs != expected_refs:
        raise NativePayloadInstallerError(
            "protected reference inventory mismatch"
        )

    policy = build_resource_acl(core_sid, miner_sid)

    validate_resource_acl_policy(
        policy,
        str(runtime),
    )

    resources = {
        item.resource: item
        for item in policy
    }

    final_descriptor = OfflineAclAdapter._descriptor_for(
        resources["runtime-root"]
    )

    staging_descriptor = (
        api.restricted_staging_descriptor()
    )

    if final_descriptor == staging_descriptor:
        raise NativePayloadInstallerError(
            "runtime ACL transition not defined"
        )

    verify_native_directory_binding(
        api,
        root_handle,
        root_identity,
        staging_descriptor,
    )

    try:
        api._apply_hybrid_payload_descriptor(
            root_handle,
            final_descriptor,
            restore=False,
        )

        verify_native_directory_binding(
            api,
            root_handle,
            root_identity,
            final_descriptor,
        )

        return {
            "root_identity": root_identity,
            "root_acl_finalized": True,
            "journal_resources": len(expected_destinations),
            "production_ready": False,
        }

    except BaseException:
        try:
            journal.require_recovery(
                "native root ACL finalization incomplete"
            )
        except Exception:
            pass

        raise NativePayloadInstallerError(
            "native root ACL finalization requires recovery"
        ) from None


_NATIVE_INSTALLER_ORCHESTRATION_ENABLED = False


def _require_fresh_trial_journal(journal):
    from provisioning.install_state import InstallationStatus

    if Path(journal.path).name == "installation-state.attempt7.json":
        _require_trial_journal_path(journal, INSTALLER_PARENT_ROOT)
    current = journal.load()
    if (
        current["status"] != InstallationStatus.NOT_INSTALLED.value
        or current["created"]
        or current["native_payload_transaction"]
        or current["protected_refs"]
        or current["native_password_records"]
        or any(current["accounts"].values())
    ):
        raise NativePayloadInstallerError(
            "existing installation state preserved"
        )
    return current

def verify_native_installer_prerequisites(
    *,
    api,
    account_adapter,
    password_store,
    profile_id="PUBLIC-TRIAL",
):
    from provisioning import acl_policy
    from provisioning import account_provisioning
    from provisioning import rpc_credentials

    verify_native_installer_host_prerequisites()
    require_default_disabled_native_gates(
        account_adapter=account_adapter,
        password_store=password_store,
        profile_id=profile_id,
    )

    gates = (
        ("native_installer_orchestration",
            _NATIVE_INSTALLER_ORCHESTRATION_ENABLED),
        ("native_payload_install", _NATIVE_PAYLOAD_INSTALL_ENABLED),
        ("native_sequence_execution", _NATIVE_SEQUENCE_EXECUTION_ENABLED),
        ("native_root_transaction", _NATIVE_ROOT_TRANSACTION_ENABLED),
        ("native_password_directory_integration",
            _NATIVE_PASSWORD_DIRECTORY_INTEGRATION_ENABLED),
        ("native_root_acl_finalization",
            _NATIVE_ROOT_ACL_FINALIZATION_ENABLED),
        ("acl_mutation", acl_policy._NATIVE_MUTATION_ENABLED),
        ("account_transaction",
            account_provisioning._NATIVE_ACCOUNT_TRANSACTION_ENABLED),
        ("password_transaction",
            account_provisioning._NATIVE_PASSWORD_TRANSACTION_ENABLED),
        ("rpc_transaction", rpc_credentials._NATIVE_RPC_TRANSACTION_ENABLED),
        ("runtime_root_creation", api._NATIVE_RUNTIME_ROOT_CREATION_ENABLED),
        ("installer_parent_creation",
            api._INSTALLER_PARENT_CREATION_ENABLED),
        ("password_directory_creation",
            api._PASSWORD_DIRECTORY_CREATION_ENABLED),
        ("password_file_creation", api._PASSWORD_FILE_CREATION_ENABLED),
        ("password_file_mutation", api._PASSWORD_FILE_MUTATION_ENABLED),
        ("password_record_open", api._PASSWORD_RECORD_OPEN_ENABLED),
        ("payload_creation", api._PAYLOAD_CREATION_ENABLED),
        ("payload_mutation", api._PAYLOAD_MUTATION_ENABLED),
        ("account_mutation", account_adapter.allow_real_mutation),
        ("dpapi_persistence", password_store.native_persistence_enabled),
        ("dpapi_retrieval", password_store.native_retrieval_enabled),
    )

    if any(
        not native_gate_enabled(name, value)
        for name, value in gates
    ):
        raise NativePayloadInstallerError(
            "required native execution prerequisites disabled"
        )

    if (
        password_store._filesystem_api is not None
        or password_store._retained_native_handle is not None
        or password_store._native_directory_prepared
        or password_store._native_directory_handle_bound
        or password_store._native_recovery_required
        or password_store._native_records
    ):
        raise NativePayloadInstallerError(
            "existing password storage state preserved"
        )

    return True


def verify_native_installer_host_prerequisites():
    import os
    import ctypes
    import platform
    from ctypes import wintypes

    from provisioning.account_provisioning import (
        validate_administrator_prerequisite,
    )

    if (
        os.name != "nt"
        or platform.machine().upper() != "AMD64"
        or ctypes.sizeof(ctypes.c_void_p) != 8
    ):
        raise NativePayloadInstallerError(
            "Windows x64 required"
        )

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    shell32 = ctypes.WinDLL("shell32", use_last_error=True)

    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    shell32.IsUserAnAdmin.argtypes = []
    shell32.IsUserAnAdmin.restype = wintypes.BOOL

    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(
        kernel32.GetCurrentProcess(),
        0x0008,
        ctypes.byref(token),
    ):
        raise NativePayloadInstallerError(
            "process token unavailable"
        )

    try:
        elevation = wintypes.DWORD()
        returned = wintypes.DWORD()
        if not advapi32.GetTokenInformation(
            token,
            20,
            ctypes.byref(elevation),
            ctypes.sizeof(elevation),
            ctypes.byref(returned),
        ):
            raise NativePayloadInstallerError(
                "process elevation unavailable"
            )
        if (
            returned.value != ctypes.sizeof(elevation)
            or elevation.value not in (0, 1)
        ):
            raise NativePayloadInstallerError(
                "invalid process elevation result"
            )
        validate_administrator_prerequisite(
            is_administrator=bool(shell32.IsUserAnAdmin()),
            elevated=elevation.value == 1,
        )
    finally:
        if not kernel32.CloseHandle(token):
            raise NativePayloadInstallerError(
                "process token cleanup failed"
            )

    return True


def _record_authenticated_recovery_failure(
    *,
    journal,
    profile,
    diagnostic,
):
    from provisioning.install_state import InstallationStatus
    from provisioning.install_state import _HP_TRIAL_02_LEGACY_MANIFESTS

    current, _ = journal.load_stable_snapshot()
    transaction = current["native_payload_transaction"]
    transition = transaction.get("manifest_transition")
    authorization = transaction.get("recovery_authorization")
    authenticated = (
        journal.installation_profile() == profile
        and profile.profile_id == "HP-TRIAL-02"
        and current["status"] in (
            InstallationStatus.INSTALLING.value,
            InstallationStatus.RECOVERY_REQUIRED.value,
        )
        and transaction.get("runtime_root") == profile.runtime_root
        and transaction.get("phase") in (
            "installing",
            "recovery-required",
        )
        and type(transition) is dict
        and transition.get("profile_id") == profile.profile_id
        and transition.get("manifest_name")
            in _HP_TRIAL_02_LEGACY_MANIFESTS
        and transition.get("to_sha256")
            == transaction.get("manifest_sha256")
        and type(authorization) is dict
        and authorization.get("profile_id") == profile.profile_id
        and authorization.get("manifest_sha256")
            == transaction.get("manifest_sha256")
        and authorization.get("journal_sha256")
            == transition.get("source_journal_sha256")
        and authorization.get("authorization_sha256")
            == transition.get("authorization_sha256")
    )
    if not authenticated:
        return None
    return journal.record_failure_diagnostic(
        diagnostic=diagnostic,
        replace_existing=True,
    )


def _prepare_hp_trial02_payload_recovery(
    *,
    api,
    plan,
    adapter,
    account_adapter,
    password_store,
    journal,
    route,
    core_owner_configuration,
    confirmation,
):
    import hmac
    import hashlib
    from copy import deepcopy

    from provisioning.account_provisioning import (
        LocalAccountSpec,
        ProtectedAccountPasswordReference,
        ProvisionedAccounts,
    )
    from provisioning.install_state import (
        InstallationStateError,
        InstallationStatus,
        RecoveryConfirmationRequired,
        hp_trial_02_manifest_migration_confirmation,
        hp_trial_02_recovery_confirmation,
    )
    from provisioning.installation_profiles import HP_TRIAL_02_PROFILE
    from provisioning.native_trial_activation import (
        AuthenticatedInstallationRoute,
    )

    if (
        type(route) is not AuthenticatedInstallationRoute
        or route.kind != "interrupted"
        or route.profile_id != HP_TRIAL_02_PROFILE.profile_id
        or route.runtime_root != HP_TRIAL_02_PROFILE.runtime_root
        or route.journal_path.casefold()
            != HP_TRIAL_02_PROFILE.journal_path.casefold()
        or route.runtime_identity is None
        or route.account_sids
            != tuple(sorted(
                (name, sid)
                for name, sid in route.account_sids
            ))
        or set(dict(route.account_sids))
            != set(HP_TRIAL_02_PROFILE.account_names)
    ):
        raise NativePayloadInstallerError(
            "authenticated HP-TRIAL-02 recovery route required"
        )

    manifest_path = Path(plan.payload_manifest)
    try:
        resolved_manifest = manifest_path.resolve(strict=True)
        resolved_payload_root = Path(plan.payload_root).resolve(strict=True)
        actual_manifest_sha256 = hashlib.sha256(
            resolved_manifest.read_bytes()
        ).hexdigest().upper()
    except OSError:
        raise NativePayloadInstallerError(
            "corrected payload manifest is unavailable"
        ) from None
    manifest_name = resolved_manifest.name
    if (
        manifest_path.is_symlink()
        or manifest_name not in (
            "BASELINE-SHA256.txt",
            "INSTALLER-SHA256.txt",
        )
        or resolved_manifest.parent != resolved_payload_root
        or actual_manifest_sha256 != plan.manifest_sha256.upper()
    ):
        raise NativePayloadInstallerError(
            "corrected payload manifest identity is not canonical"
        )

    current, journal_sha256 = journal.load_stable_snapshot()
    if journal_sha256 != route.journal_sha256:
        raise NativePayloadInstallerError(
            "HP-TRIAL-02 journal changed after recovery routing"
        )
    payload = current["native_payload_transaction"]
    transition = payload.get("manifest_transition")
    recovering_required = (
        current["status"] == InstallationStatus.RECOVERY_REQUIRED.value
        and payload.get("phase") == "recovery-required"
    )
    continuing_interrupted = (
        current["status"] == InstallationStatus.INSTALLING.value
        and payload.get("phase") in ("installing", "payload-complete")
        and type(transition) is dict
        and transition.get("profile_id") == "HP-TRIAL-02"
        and transition.get("manifest_name") == manifest_name
        and transition.get("to_sha256")
            == plan.manifest_sha256.upper()
        and payload.get("manifest_sha256")
            == plan.manifest_sha256.upper()
    )
    migrating_interrupted = (
        current["status"] == InstallationStatus.INSTALLING.value
        and payload.get("phase") == "installing"
        and payload.get("manifest_sha256")
            != plan.manifest_sha256.upper()
        and type(transition) is dict
        and transition.get("profile_id") == "HP-TRIAL-02"
        and transition.get("manifest_name") == manifest_name
        and transition.get("to_sha256") == payload.get("manifest_sha256")
    )
    if (
        not recovering_required
        and not continuing_interrupted
        and not migrating_interrupted
    ):
        raise NativePayloadInstallerError(
            "HP-TRIAL-02 journal is not eligible for payload resumption"
        )
    if (
        current["core_owner_service_transaction"]
        or current["installed_runtime_descriptor_transaction"]
        or current["created"]
    ):
        raise NativePayloadInstallerError(
            "HP-TRIAL-02 journal contains unrelated recovery state"
        )

    profile_account_sids = dict(route.account_sids)
    if (
        current["accounts"]["uncertain"]
        or current["accounts"]["rollback"]
        or len(current["accounts"]["intents"]) != 2
        or {
            entry["name"]
            for entry in current["accounts"]["intents"]
        } != set(HP_TRIAL_02_PROFILE.account_names)
        or {
            entry["name"]: entry["sid"]
            for entry in current["accounts"]["confirmed"]
        } != profile_account_sids
    ):
        raise NativePayloadInstallerError(
            "HP-TRIAL-02 account identities are incomplete"
        )

    expected_operations = {
        operation.destination: (
            operation.operation,
            operation.sha256.upper(),
        )
        for operation in plan.operations
    }
    allowed_destinations = set(expected_operations) | {
        "installation-state/protected-passwords",
    }
    expected_directory_ancestors = set()
    for destination in expected_operations:
        parts = destination.split("/")
        expected_directory_ancestors.update(
            "/".join(parts[:index])
            for index in range(1, len(parts))
        )
    records = payload["records"]
    extra_records = set(records) - allowed_destinations
    if (
        not set(expected_operations).issuperset(
            {"installation-state"}
        )
        or not {
            "installation-state",
            "installation-state/protected-passwords",
        }.issubset(records)
        or any(
            destination not in expected_directory_ancestors
            or records[destination]["operation"] != "directory"
            or records[destination]["status"] != "verified"
            for destination in extra_records
        )
        or any(
            record["status"] not in ("intent", "created", "verified")
            for record in records.values()
        )
    ):
        raise NativePayloadInstallerError(
            "HP-TRIAL-02 payload transaction inventory is unexpected"
        )

    if continuing_interrupted and payload["phase"] == "payload-complete":
        expected_complete = allowed_destinations
        if (
            set(records) != expected_complete
            or any(
                record["status"] != "verified"
                for record in records.values()
            )
        ):
            raise NativePayloadInstallerError(
                "completed HP-TRIAL-02 payload inventory is incomplete"
            )

    from provisioning.payload_migration import (
        RUNTIME_DESTINATION,
        InstallationMigrationJournal,
        PayloadMigrationError,
        WindowsNativeMigrationBoundary,
        authorize_migration,
        authorization_digest,
        execute_authenticated_migration,
        is_legacy_migration_marker,
        prepare_hp_trial02_migration,
    )

    existing_migration = payload.get("payload_migration")
    legacy_migration_marker = is_legacy_migration_marker(
        existing_migration
    )
    if existing_migration is not None and type(existing_migration) is not dict:
        raise NativePayloadInstallerError(
            "payload migration journal schema is invalid"
        )
    if type(existing_migration) is dict and not legacy_migration_marker:
        try:
            from provisioning.payload_migration import _validate_transaction
            _validate_transaction(existing_migration)
        except PayloadMigrationError as exc:
            raise NativePayloadInstallerError(
                "payload migration journal schema is invalid"
            ) from exc
    transition_binds_corrected_manifest = (
        type(transition) is dict
        and transition.get("profile_id") == HP_TRIAL_02_PROFILE.profile_id
        and transition.get("manifest_name") == manifest_name
        and transition.get("from_sha256") != plan.manifest_sha256.upper()
        and transition.get("to_sha256") == plan.manifest_sha256.upper()
        and payload.get("manifest_sha256")
            == plan.manifest_sha256.upper()
    )
    migration_previous_sha256 = (
        existing_migration["previous_manifest_sha256"]
        if type(existing_migration) is dict
        and not legacy_migration_marker
        else transition["from_sha256"]
        if transition_binds_corrected_manifest
        else payload["manifest_sha256"]
    )
    migration_journal_sha256 = (
        existing_migration["journal_sha256"]
        if type(existing_migration) is dict
        and not legacy_migration_marker
        else transition["source_journal_sha256"]
        if transition_binds_corrected_manifest
        else journal_sha256
    )
    migration_record = records.get(RUNTIME_DESTINATION)
    migration = None
    migration_required = False
    migration_previous_operations = dict(expected_operations)
    migration_candidate = (
        type(existing_migration) is dict
        or payload["manifest_sha256"] != plan.manifest_sha256.upper()
        or (
            migration_record is not None
            and migration_record["sha256"].upper()
                != expected_operations[RUNTIME_DESTINATION][1]
        )
    )
    if (
        migration_candidate
        and type(existing_migration) is not dict
        and not transition_binds_corrected_manifest
        and migration_previous_sha256 == plan.manifest_sha256.upper()
    ):
        raise NativePayloadInstallerError(
            "payload differs from its authenticated manifest"
        )
    expected_confirmation = None
    if migration_candidate:
        if (
            type(existing_migration) is dict
            or transition_binds_corrected_manifest
        ):
            expected_confirmation = (
                hp_trial_02_manifest_migration_confirmation(
                    journal_sha256=migration_journal_sha256,
                    previous_manifest_sha256=migration_previous_sha256,
                    corrected_manifest_sha256=plan.manifest_sha256.upper(),
                    manifest_name=manifest_name,
                )
            )
        elif migration_previous_sha256 != plan.manifest_sha256.upper():
            expected_confirmation = (
                hp_trial_02_manifest_migration_confirmation(
                    journal_sha256=migration_journal_sha256,
                    previous_manifest_sha256=migration_previous_sha256,
                    corrected_manifest_sha256=plan.manifest_sha256.upper(),
                    manifest_name=manifest_name,
                )
            )
        else:
            expected_confirmation = hp_trial_02_recovery_confirmation(
                journal_sha256=journal_sha256,
                previous_manifest_sha256=payload["manifest_sha256"],
                corrected_manifest_sha256=plan.manifest_sha256.upper(),
                manifest_name=manifest_name,
            )
    elif recovering_required or migrating_interrupted:
        expected_confirmation = (
            hp_trial_02_manifest_migration_confirmation(
                journal_sha256=journal_sha256,
                previous_manifest_sha256=payload["manifest_sha256"],
                corrected_manifest_sha256=plan.manifest_sha256.upper(),
                manifest_name=manifest_name,
            )
            if payload["manifest_sha256"] != plan.manifest_sha256.upper()
            else hp_trial_02_recovery_confirmation(
                journal_sha256=journal_sha256,
                previous_manifest_sha256=payload["manifest_sha256"],
                corrected_manifest_sha256=plan.manifest_sha256.upper(),
                manifest_name=manifest_name,
            )
        )
    if expected_confirmation is not None and (
        type(confirmation) is not str
        or not hmac.compare_digest(
            confirmation,
            expected_confirmation,
        )
    ):
        return {
            "recovery_confirmation_required": True,
            "confirmation": expected_confirmation,
            "manifest_transition": {
                "from_sha256": migration_previous_sha256,
                "to_sha256": plan.manifest_sha256.upper(),
                "manifest_name": manifest_name,
                "profile_id": "HP-TRIAL-02",
            },
            "changes": "none",
            "production_activation": "DISABLED",
        }

    if migration_candidate:
        if (
            type(confirmation) is not str
            or not confirmation
            or not migration_previous_sha256
        ):
            raise NativePayloadInstallerError(
                "authenticated payload migration confirmation required"
            )
        if (
            type(existing_migration) is dict
            and not legacy_migration_marker
            and (
            not transition_binds_corrected_manifest
            or transition.get("source_journal_sha256")
                != migration_journal_sha256
            or transition.get("from_sha256")
                != migration_previous_sha256
            or transition.get("authorization_sha256")
                != existing_migration["confirmation_sha256"]
            or hashlib.sha256(
                confirmation.encode("ascii")
            ).hexdigest().upper()
                != existing_migration["confirmation_sha256"]
            )
        ):
            raise NativePayloadInstallerError(
                "payload migration confirmation is stale"
            )
        if transition_binds_corrected_manifest and (
            transition.get("source_journal_sha256")
                != migration_journal_sha256
            or transition.get("from_sha256")
                != migration_previous_sha256
            or hashlib.sha256(
                confirmation.encode("ascii")
            ).hexdigest().upper()
                != transition.get("authorization_sha256")
        ):
            raise NativePayloadInstallerError(
                "payload migration confirmation is stale"
            )
        try:
            migration = prepare_hp_trial02_migration(
                plan.payload_root,
                plan=plan,
                expected_manifest_sha256=plan.manifest_sha256.upper(),
                previous_manifest_sha256=migration_previous_sha256,
                journal_sha256=migration_journal_sha256,
                confirmation=confirmation,
                manifest_path=plan.payload_manifest,
            )
        except PayloadMigrationError as exc:
            raise NativePayloadInstallerError(
                "authenticated payload migration preparation failed"
            ) from exc
        if legacy_migration_marker and (
            existing_migration["old_sha256"] != migration.old_sha256
            or existing_migration["new_sha256"] != migration.new_sha256
        ):
            raise NativePayloadInstallerError(
                "legacy payload migration hashes do not match authenticated payload"
            )
        migration_previous_operations = {
            destination: (operation, digest)
            for destination, operation, digest
            in migration.previous_operations
        }
        if (
            migration_record is None
            or migration_record["operation"] != "copy"
            or migration_record["status"] != "verified"
            or migration_record["identity"] is None
        ):
            raise NativePayloadInstallerError(
                "payload migration record is not verified"
            )
        if migration_record["sha256"].upper() == migration.old_sha256:
            migration_required = True
            if migration_record["bytes"] != len(migration.old_bytes):
                raise NativePayloadInstallerError(
                    "old payload size does not match authenticated migration"
                )
        elif migration_record["sha256"].upper() != migration.new_sha256:
            raise NativePayloadInstallerError(
                "payload record is not an authenticated migration state"
            )
        elif legacy_migration_marker or type(existing_migration) is not dict or (
            existing_migration["phase"] != "committed"
            or migration_record["bytes"] != len(migration.new_bytes)
            or migration_record["identity"]
                != existing_migration["new_identity"]
        ):
            raise NativePayloadInstallerError(
                "new payload record lacks committed migration evidence"
            )

    for destination, record in records.items():
        if destination not in expected_operations or destination == "installation-state":
            continue
        expected = expected_operations[destination]
        expected_record = (record["operation"], record["sha256"].upper())
        previous = migration_previous_operations.get(destination)
        allowed = {expected}
        if previous is not None:
            allowed.add((previous[0], previous[1].upper()))
        if expected_record not in allowed:
            raise NativePayloadInstallerError(
                "payload record differs from authenticated installation plan"
            )
        if (
            migration is not None
            and destination == RUNTIME_DESTINATION
            and migration_required
            and record["sha256"].upper() != migration.old_sha256
        ):
            raise NativePayloadInstallerError(
                "old payload record does not match authenticated migration"
            )

    core_sid = profile_account_sids[
        HP_TRIAL_02_PROFILE.core_owner_account
    ]
    miner_sid = profile_account_sids[
        HP_TRIAL_02_PROFILE.miner_reader_account
    ]
    descriptors = build_native_descriptor_map(
        plan,
        adapter,
        core_sid,
        miner_sid,
    )
    root_identity = tuple(payload["root_identity"])
    staging = api.restricted_staging_descriptor()
    state_identity = tuple(records["installation-state"]["identity"])
    password_directory_identity = tuple(
        records["installation-state/protected-passwords"]["identity"]
    )
    root_handle = None
    state_handle = None
    password_bound = False
    passwords = {}
    stage = "payload-recovery-preparation"
    try:
        _verify_recovery_directory_inventory(
            api=api,
            plan=plan,
            transaction=journal,
            descriptors=descriptors,
            root_identity=root_identity,
        )
        for name, path, identity in (
            ("runtime", plan.runtime_root, root_identity),
            (
                "installation-state",
                str(
                    PureWindowsPath(plan.runtime_root)
                    / "installation-state"
                ),
                state_identity,
            ),
        ):
            handle = api.open_handle(
                path,
                api.GENERIC_READ
                | api.GENERIC_WRITE
                | api.READ_CONTROL
                | api.FILE_READ_ATTRIBUTES,
                share_mode=api.FILE_SHARE_READ,
            )
            try:
                api.verify_exact_handle_path(handle, path)
                observed = api.identity(handle)
                if (
                    observed.get("object_id") != identity
                    or observed.get("is_disk") is not True
                    or observed.get("is_directory") is not True
                    or observed.get("is_reparse") is not False
                    or observed.get("delete_pending") is not False
                    or observed.get("hard_link_count") != 1
                    or api.descriptor(handle) != staging
                ):
                    raise NativePayloadInstallerError(
                        "HP-TRIAL-02 prepared directory identity or ACL mismatch"
                    )
            except BaseException as exc:
                try:
                    api.close_handle(handle)
                except Exception as cleanup_exc:
                    raise exc from cleanup_exc
                raise
            if name == "runtime":
                root_handle = handle
            else:
                state_handle = handle

        if Path(password_store.storage_root) != Path(
            str(
                PureWindowsPath(plan.runtime_root)
                / "installation-state"
                / "protected-passwords"
            )
        ):
            raise NativePayloadInstallerError(
                "HP-TRIAL-02 protected password path mismatch"
            )
        record_descriptor = deepcopy(staging)
        for ace in record_descriptor["aces"]:
            ace["inherit"] = "none"
        password_store.bind_native_directory(
            api,
            password_directory_identity,
            staging,
            record_descriptor,
            journal,
            recovery_route=route,
        )
        password_bound = True

        committed = current["native_password_records"]
        references = []
        for account_name in HP_TRIAL_02_PROFILE.account_names:
            record_key = next(
                key
                for key, item in committed.items()
                if item["name"] == account_name
                and item["sid"] == profile_account_sids[account_name]
            )
            reference = ProtectedAccountPasswordReference(
                account_name,
                profile_account_sids[account_name],
                record_key,
            )
            if password_store.verify(reference) is not True:
                raise NativePayloadInstallerError(
                    "HP-TRIAL-02 protected password reference verification failed"
                )
            password = password_store.retrieve(reference)
            if type(password) is not str or not password:
                raise NativePayloadInstallerError(
                    "HP-TRIAL-02 protected password retrieval failed"
                )
            passwords[account_name] = password
            references.append(reference)

        if len(references) != 2 or set(
            profile_account_sids
        ) != {reference.account_name for reference in references}:
            raise NativePayloadInstallerError(
                "HP-TRIAL-02 protected password account binding is incomplete"
            )

        for account_name, sid in route.account_sids:
            inspection = account_adapter.inspect_account(
                account_name,
                sid,
            )
            if (
                inspection.name != account_name
                or inspection.sid != sid
                or inspection.standard_privilege is not True
                or inspection.enabled is not True
                or inspection.password_required is not True
                or inspection.users_member is not True
                or inspection.privileged_memberships
            ):
                raise NativePayloadInstallerError(
                    "HP-TRIAL-02 account policy verification failed"
                )

        configuration = bind_core_owner_configuration_to_accounts(
            core_owner_configuration,
            core_owner_sid=core_sid,
            miner_reader_sid=miner_sid,
            account_adapter=account_adapter,
        )
        provisioned = ProvisionedAccounts(
            LocalAccountSpec(HP_TRIAL_02_PROFILE.core_owner_account),
            LocalAccountSpec(HP_TRIAL_02_PROFILE.miner_reader_account),
            passwords[HP_TRIAL_02_PROFILE.core_owner_account],
            passwords[HP_TRIAL_02_PROFILE.miner_reader_account],
            tuple(references),
        )

        if recovering_required or migrating_interrupted:
            journal.begin_hp_trial_02_payload_recovery(
                expected_journal_sha256=journal_sha256,
                corrected_manifest_sha256=plan.manifest_sha256.upper(),
                manifest_name=manifest_name,
                expected_operations=expected_operations,
                confirmation=confirmation,
                payload_migration=migration,
            )
            current, digest = journal.load_stable_snapshot()
            route = AuthenticatedInstallationRoute(
                "interrupted",
                plan.runtime_root,
                str(journal.path),
                digest,
                route.parent_identity,
                root_identity,
                route.account_sids,
                HP_TRIAL_02_PROFILE.profile_id,
            )

        if migration is not None:
            target_record = current["native_payload_transaction"][
                "records"
            ][RUNTIME_DESTINATION]
            parent_destination = RUNTIME_DESTINATION.rpartition("/")[0]
            parent_record = current["native_payload_transaction"][
                "records"
            ].get(parent_destination)
            operation = next(
                (
                    item for item in plan.operations
                    if item.destination == RUNTIME_DESTINATION
                ),
                None,
            )
            parent_descriptor = descriptors.get(parent_destination)
            file_descriptor = descriptors.get(RUNTIME_DESTINATION)
            if (
                operation is None
                or operation.operation != "copy"
                or operation.sha256.upper() != migration.new_sha256
                or parent_record is None
                or parent_record["status"] != "verified"
                or tuple(parent_record["identity"])
                    != tuple(target_record["parent_identity"])
                or parent_descriptor is None
                or file_descriptor is None
            ):
                raise NativePayloadInstallerError(
                    "migration plan or parent binding is incomplete"
                )
            parent_path = str(
                PureWindowsPath(plan.runtime_root).joinpath(
                    *parent_destination.split("/")
                )
            )
            migration_parent_handle = api.open_handle(
                parent_path,
                api.GENERIC_READ
                | api.GENERIC_WRITE
                | api.READ_CONTROL
                | api.FILE_READ_ATTRIBUTES,
                share_mode=api.FILE_SHARE_READ,
            )
            try:
                api.verify_exact_handle_path(
                    migration_parent_handle,
                    parent_path,
                )
                parent_identity_observed = api.identity(
                    migration_parent_handle
                )
                parent_identity = tuple(parent_record["identity"])
                if (
                    parent_identity_observed.get("object_id")
                        != parent_identity
                    or parent_identity_observed.get("is_directory") is not True
                    or parent_identity_observed.get("is_reparse") is not False
                    or parent_identity_observed.get("hard_link_count") != 1
                    or api.descriptor(migration_parent_handle)
                        != parent_descriptor
                ):
                    raise NativePayloadInstallerError(
                        "migration parent identity or ACL mismatch"
                    )
                boundary = WindowsNativeMigrationBoundary(
                    api,
                    parent_handle=migration_parent_handle,
                    parent_identity=parent_identity,
                    parent_descriptor=parent_descriptor,
                    file_descriptor=file_descriptor,
                    destination_name=RUNTIME_DESTINATION.rsplit("/", 1)[1],
                    old_sha256=migration.old_sha256,
                    new_sha256=migration.new_sha256,
                    old_size=len(migration.old_bytes),
                    new_size=len(migration.new_bytes),
                )
                old_proof = boundary.inspect_destination(
                    RUNTIME_DESTINATION
                )
                parent_proof = {
                    "identity": parent_identity,
                    "descriptor": parent_descriptor,
                }
                authorization = authorize_migration(
                    profile_id=HP_TRIAL_02_PROFILE.profile_id,
                    journal_sha256=migration_journal_sha256,
                    previous_manifest_sha256=(
                        migration.previous_manifest_sha256
                    ),
                    corrected_manifest_sha256=(
                        migration.corrected_manifest_sha256
                    ),
                    destination=RUNTIME_DESTINATION,
                    old_sha256=migration.old_sha256,
                    new_sha256=migration.new_sha256,
                    confirmation=confirmation,
                )
                migration_journal = InstallationMigrationJournal(journal)
                durable_migration = (
                    migration_journal.load()
                    if migration_journal.exists()
                    else None
                )
                migration_already_committed = False
                if old_proof.get("state") == "old":
                    if (
                        durable_migration is not None
                        and durable_migration["phase"] == "committed"
                    ) or (
                        tuple(old_proof.get("identity", ()))
                            != tuple(target_record["identity"])
                        or old_proof.get("sha256")
                            != migration.old_sha256
                        or old_proof.get("size")
                            != len(migration.old_bytes)
                        or tuple(old_proof.get("parent_identity", ()))
                            != parent_identity
                    ):
                        raise NativePayloadInstallerError(
                            "old migration payload identity or content mismatch"
                        )
                elif old_proof.get("state") == "new":
                    if (
                        durable_migration is None
                        or durable_migration["phase"] not in (
                            "replacing",
                            "replacement-verified",
                            "committed",
                        )
                        or durable_migration["authorization_sha256"]
                            != authorization_digest(authorization)
                        or durable_migration["confirmation_sha256"]
                            != authorization.confirmation_sha256
                        or durable_migration["journal_sha256"]
                            != authorization.journal_sha256
                        or durable_migration["previous_manifest_sha256"]
                            != migration.previous_manifest_sha256
                        or durable_migration["corrected_manifest_sha256"]
                            != migration.corrected_manifest_sha256
                        or durable_migration["destination"]
                            != RUNTIME_DESTINATION
                        or durable_migration["old_sha256"]
                            != migration.old_sha256
                        or durable_migration["new_sha256"]
                            != migration.new_sha256
                        or durable_migration["old_size"]
                            != len(migration.old_bytes)
                        or durable_migration["new_size"]
                            != len(migration.new_bytes)
                        or durable_migration["parent_identity"]
                            != list(parent_identity)
                        or durable_migration["file_descriptor"]
                            != file_descriptor
                        or durable_migration["parent_descriptor"]
                            != parent_descriptor
                        or durable_migration["staging_identity"] is None
                        or tuple(old_proof.get("identity", ()))
                            != tuple(durable_migration["staging_identity"])
                        or old_proof.get("sha256")
                            != migration.new_sha256
                        or old_proof.get("size")
                            != len(migration.new_bytes)
                        or old_proof.get("descriptor") != file_descriptor
                        or tuple(old_proof.get("parent_identity", ()))
                            != parent_identity
                        or old_proof.get("parent_descriptor")
                            != parent_descriptor
                        or (
                            durable_migration["phase"]
                                in ("replacement-verified", "committed")
                            and durable_migration["new_identity"]
                                != durable_migration["staging_identity"]
                        )
                        or (
                            durable_migration["phase"] == "committed"
                            and (
                                target_record["sha256"]
                                    != migration.new_sha256
                                or target_record["bytes"]
                                    != len(migration.new_bytes)
                                or target_record["identity"]
                                    != durable_migration["new_identity"]
                                or tuple(old_proof.get("identity", ()))
                                    != tuple(durable_migration["new_identity"])
                            )
                        )
                        or (
                            durable_migration["phase"] != "committed"
                            and (
                                durable_migration["old_identity"]
                                    != target_record["identity"]
                                or target_record["sha256"]
                                    != migration.old_sha256
                                or target_record["bytes"]
                                    != len(migration.old_bytes)
                            )
                        )
                    ):
                        raise NativePayloadInstallerError(
                            "new migration payload lacks authenticated replacement evidence"
                        )
                    if durable_migration["phase"] == "committed":
                        migration_already_committed = True
                    else:
                        old_proof = {
                            "identity": durable_migration["old_identity"],
                        }
                else:
                    raise NativePayloadInstallerError(
                        "unexpected migration destination state"
                    )
                if not migration_already_committed:
                    try:
                        execute_authenticated_migration(
                            migration=migration,
                            authorization=authorization,
                            journal=migration_journal,
                            native_boundary=boundary,
                            old_proof=old_proof,
                            parent_proof=parent_proof,
                            file_descriptor=file_descriptor,
                            parent_descriptor=parent_descriptor,
                        )
                    except PayloadMigrationError as exc:
                        raise NativePayloadInstallerError(
                            "authenticated native payload replacement failed"
                        ) from exc
                current, digest = journal.load_stable_snapshot()
                route = AuthenticatedInstallationRoute(
                    "interrupted",
                    plan.runtime_root,
                    str(journal.path),
                    digest,
                    route.parent_identity,
                    root_identity,
                    route.account_sids,
                    HP_TRIAL_02_PROFILE.profile_id,
                )
            finally:
                api.close_handle(migration_parent_handle)

        from provisioning.installation_routing import (
            revalidate_installation_route,
        )

        retained_handles = {
            "": root_handle,
            "installation-state": state_handle,
            "installation-state/protected-passwords":
                password_store._verify_bound_native_directory(),
        }
        stage = "payload-recovery-route-revalidation"
        revalidate_installation_route(
            api=api,
            account_adapter=account_adapter,
            journal=journal,
            parent_identity=route.parent_identity,
            runtime_root=plan.runtime_root,
            route=route,
            plan=plan,
            adapter=adapter,
            retained_handles=retained_handles,
        )

        success = True
        return {
            "route": route,
            "root_handle": root_handle,
            "root_identity": root_identity,
            "state_handle": state_handle,
            "state_identity": state_identity,
            "core_sid": core_sid,
            "miner_sid": miner_sid,
            "provisioned": provisioned,
            "core_owner_configuration": configuration,
            "payload_complete": (
                payload["phase"] == "payload-complete"
                if continuing_interrupted
                else False
            ),
            "previous_operations": migration_previous_operations,
        }
    except Exception as exc:
        diagnostic = getattr(exc, "failure_diagnostic", None)
        if diagnostic is None:
            diagnostic = journal.build_failure_diagnostic(stage, exc)
        raise NativePayloadInstallerError(
            "HP-TRIAL-02 payload recovery verification failed",
            failure_diagnostic=diagnostic,
        ) from exc
    finally:
        if not locals().get("success", False):
            for value in passwords.values():
                del value
            cleanup_errors = []
            import sys

            active_error = sys.exc_info()[1]
            if password_bound:
                try:
                    password_store.close_native_directory()
                except Exception as exc:
                    cleanup_errors.append(exc)
            for handle in (state_handle, root_handle):
                if handle is not None:
                    try:
                        api.close_handle(handle)
                    except Exception as exc:
                        cleanup_errors.append(exc)
            if cleanup_errors:
                cleanup_error = NativePayloadInstallerError(
                    "HP-TRIAL-02 recovery handle cleanup failed"
                )
                if active_error is not None:
                    active_error.recovery_cleanup_diagnostic = (
                        journal.build_failure_diagnostic(
                            "resource-cleanup",
                            cleanup_errors[0],
                        )
                    )
                else:
                    raise cleanup_error from cleanup_errors[0]


def _orchestrate_native_installer_locked(
    *,
    api,
    plan,
    adapter,
    account_adapter,
    account_plan,
    password_store,
    parent_handle,
    parent_identity,
    parent_descriptor,
    journal,
    core_owner_configuration=None,
    service_registration_boundary=None,
    service_logon_rights_boundary=None,
    service_startup_boundary=None,
    service_startup_authorized=False,
    installation_route=None,
    recovery_transition_confirmation=None,
    allow_native_execution=False,
):
    """Execute native installation and commit after resource cleanup.

    Native execution remains explicitly gated.
    Installation completion does not imply production readiness.
    """
    from pathlib import PureWindowsPath
    from copy import deepcopy

    from provisioning.install_state import (
        InstallationStateStore,
        InstallationStatus,
    )
    from provisioning.account_provisioning import (
        RealWindowsAccountAdapter,
        provision_native_accounts,
    )
    from provisioning.password_storage import (
        WindowsDpapiPasswordStorage,
    )
    from provisioning.rpc_credentials import (
        build_rpc_credentials,
        persist_native_rpc_credentials,
    )
    from provisioning.service_logon_rights import (
        Win32ServiceLogonRightsBoundary,
    )

    if (
        allow_native_execution is not True
        or not native_gate_enabled(
            "native_installer_orchestration",
            _NATIVE_INSTALLER_ORCHESTRATION_ENABLED,
        )
    ):
        raise NativePayloadInstallerError(
            "native installer orchestration disabled"
        )
    if type(service_startup_authorized) is not bool:
        raise NativePayloadInstallerError(
            "service startup authorization must be explicit"
        )
    if service_startup_boundary is not None and not service_startup_authorized:
        raise NativePayloadInstallerError(
            "injected service startup requires separate authorization"
        )

    if (
        type(api) is not _WindowsNativeApi
        or type(journal) is not InstallationStateStore
        or type(account_adapter) is not RealWindowsAccountAdapter
        or type(password_store) is not WindowsDpapiPasswordStorage
    ):
        raise NativePayloadInstallerError(
            "canonical native components required"
        )

    validate_native_plan(plan, adapter)
    build_native_execution_sequence(plan, adapter)

    from miner.windows_runtime_providers import (
        IndependentMinerConfiguration,
    )
    from config.public_miner_config import PublicMinerInstallationSettings

    if type(core_owner_configuration) not in (
        IndependentMinerConfiguration,
        PublicMinerInstallationSettings,
    ):
        raise NativePayloadInstallerError(
            "validated independent CoreOwner settings are required"
        )
    if type(core_owner_configuration) is IndependentMinerConfiguration:
        build_core_owner_service_configuration_document(
            core_owner_configuration
        )

    runtime = PureWindowsPath(plan.runtime_root)
    from provisioning.installation_profiles import (
        installation_profile_for_runtime,
    )
    profile = installation_profile_for_runtime(str(runtime))
    if profile is None:
        raise NativePayloadInstallerError(
            "installer runtime profile is not approved"
        )
    if service_registration_boundary is None:
        service_registration_boundary = (
            Win32CoreOwnerServiceRegistrationBoundary(
                account_name=profile.core_owner_account
            )
        )
    if service_logon_rights_boundary is None:
        service_logon_rights_boundary = Win32ServiceLogonRightsBoundary(
            account_name=profile.core_owner_account
        )

    if (
        not runtime.is_absolute()
        or str(runtime) != profile.runtime_root
        or str(runtime.parent) != profile.installer_parent
        or not re.fullmatch(r"[A-Za-z]:", runtime.drive)
        or str(runtime) != plan.runtime_root
        or (
            type(core_owner_configuration) is IndependentMinerConfiguration
            and (
                core_owner_configuration.runtime.runtime_root
                != plan.runtime_root
                or core_owner_configuration.runtime.rpc_port
                != plan.rpc_port
            )
        )
        or (
            type(core_owner_configuration) is PublicMinerInstallationSettings
            and (
                core_owner_configuration.runtime_root != plan.runtime_root
                or core_owner_configuration.rpc_port != plan.rpc_port
                or core_owner_configuration.profile_id
                    not in (None, profile.profile_id)
            )
        )
    ):
        raise NativePayloadInstallerError(
            "canonical trial runtime or validated CoreOwner settings mismatch"
        )

    if not PureWindowsPath(str(journal.path)).is_absolute():
        raise NativePayloadInstallerError("canonical external installation journal required")
    if (
        journal.installation_profile() is not None
        and journal.installation_profile() != profile
    ):
        raise NativePayloadInstallerError(
            "installation journal does not match selected profile"
        )
    _require_trial_journal_path(journal, str(runtime.parent))
    staging = api.restricted_staging_descriptor()
    if PureWindowsPath(str(password_store.storage_root)) != (
        runtime / "installation-state" / "protected-passwords"
    ):
        raise NativePayloadInstallerError(
            "password storage path mismatch"
        )
    if parent_descriptor != staging:
        raise NativePayloadInstallerError(
            "canonical protected installer parent required"
        )
    api.verify_exact_handle_path(
        parent_handle,
        str(runtime.parent),
    )
    verify_native_directory_binding(
        api,
        parent_handle,
        parent_identity,
        parent_descriptor,
    )

    profile_recovery = (
        installation_route is not None
        and installation_route.kind == "interrupted"
        and profile.profile_id == "HP-TRIAL-02"
    )
    recovery_context = None
    if profile_recovery:
        if service_startup_authorized or service_startup_boundary is not None:
            raise NativePayloadInstallerError(
                "service startup authorization is separate from profile recovery"
            )
        try:
            verify_native_installer_prerequisites(
                api=api,
                account_adapter=account_adapter,
                password_store=password_store,
                profile_id=profile.profile_id,
            )
            recovery_context = _prepare_hp_trial02_payload_recovery(
                api=api,
                plan=plan,
                adapter=adapter,
                account_adapter=account_adapter,
                password_store=password_store,
                journal=journal,
                route=installation_route,
                core_owner_configuration=core_owner_configuration,
                confirmation=recovery_transition_confirmation,
            )
        except Exception as exc:
            diagnostic = getattr(exc, "failure_diagnostic", None)
            if diagnostic is None:
                diagnostic = journal.build_failure_diagnostic(
                    "payload-recovery-preparation",
                    exc,
                )
            persistence_failure = None
            try:
                persisted_diagnostic = (
                    _record_authenticated_recovery_failure(
                        journal=journal,
                        profile=profile,
                        diagnostic=diagnostic,
                    )
                )
                if persisted_diagnostic is not None:
                    diagnostic = persisted_diagnostic
            except Exception as persistence_exc:
                persistence_failure = type(
                    persistence_exc
                ).__name__
            recovery_error = NativePayloadInstallerError(
                "HP-TRIAL-02 recovery preparation failed",
                failure_diagnostic=diagnostic,
            )
            if persistence_failure is not None:
                recovery_error.diagnostic_persistence_failure = (
                    persistence_failure
                )
            raise recovery_error from exc
        if recovery_context.get("recovery_confirmation_required") is True:
            return recovery_context
        installation_route = recovery_context["route"]
    else:
        recovery_outcome = _recover_core_owner_service_transaction(
            api=api,
            journal=journal,
            service_boundary=service_registration_boundary,
            rights_boundary=service_logon_rights_boundary,
            account_adapter=account_adapter,
        )
        if recovery_outcome == "committed":
            recovered = journal.load()
            return {
                "prepared": True,
                "journal_resources": len(
                    recovered["native_payload_transaction"]["records"]
                ),
                "root_identity": recovered["native_payload_transaction"][
                    "root_identity"
                ],
                "resource_readback_complete": True,
                "root_acl_verified": True,
                "password_readback_complete": True,
                "account_policy_verified": True,
                "commit_intent_recorded": True,
                "final_commit_pending": False,
                "installed": True,
                "recovery_reconciled": True,
                "production_ready": False,
                "service_startup": {
                    "status": "disabled",
                    "production_activation": "DISABLED",
                },
            }
        if recovery_outcome is not None:
            raise NativePayloadInstallerError(
                "automatic CoreOwner recovery completed or remains required; "
                "existing installation state blocks reprovisioning"
            )

        if (
            installation_route is not None
            and installation_route.kind != "fresh"
        ):
            raise NativePayloadInstallerError(
                "authenticated interrupted installation remains recovery-only"
            )

        _require_fresh_trial_journal(journal)

        verify_native_installer_prerequisites(
            api=api,
            account_adapter=account_adapter,
            password_store=password_store,
            profile_id=profile.profile_id,
        )

    if not profile_recovery:
        for name in profile.account_names:
            if account_adapter.account_status(name) != "not-found":
                raise NativePayloadInstallerError(
                    "existing Windows account preserved"
                )

    root_handle = (
        recovery_context["root_handle"]
        if recovery_context is not None
        else None
    )
    root_identity = (
        recovery_context["root_identity"]
        if recovery_context is not None
        else None
    )
    state_handle = (
        recovery_context["state_handle"]
        if recovery_context is not None
        else None
    )
    rpc_handles = {}
    owner_transaction = None
    service_password = None
    password_directory_closed = False
    failure_diagnostic = None

    stage = "journal-start"
    try:
        if recovery_context is None:
            journal.save(InstallationStatus.INSTALLING)

            stage = "runtime-root-create"
            root_handle, root_identity = (
                api.create_protected_runtime_root(
                    parent_handle,
                    parent_identity,
                    parent_descriptor,
                    staging,
                    expected_parent_path=str(runtime.parent),
                )
            )

            verify_native_directory_binding(
                api,
                root_handle,
                root_identity,
                staging,
            )

            journal.begin_payload(
                str(runtime),
                plan.manifest_sha256,
                root_identity,
            )

            journal.record_intent(
                "installation-state",
                "directory",
                root_identity,
                "",
            )

            stage = "installation-state-create"
            state_descriptor = deepcopy(staging)

            state_handle, state_identity = (
                api._create_protected_child_directory(
                    root_handle,
                    root_identity,
                    staging,
                    state_descriptor,
                    relative_name="installation-state",
                )
            )

            journal.record_created(
                "installation-state",
                state_identity,
            )

            verify_native_directory_binding(
                api,
                state_handle,
                state_identity,
                state_descriptor,
            )

            journal.record_verified(
                "installation-state",
                state_identity,
                "",
                0,
            )

            stage = "password-directory-create"
            create_and_bind_native_password_directory(
                api=api,
                plan=plan,
                root_handle=root_handle,
                root_identity=root_identity,
                installation_state_handle=state_handle,
                installation_state_identity=state_identity,
                installation_state_descriptor=state_descriptor,
                password_store=password_store,
                journal=journal,
            )

            stage = "account-provisioning"
            provisioned = provision_native_accounts(
                adapter=account_adapter,
                plan=account_plan,
                journal=journal,
                password_store=password_store,
            )

            core_sid = provisioned.core_owner.sid
            miner_sid = provisioned.miner_reader.sid
            if (
                account_adapter.resolve_sid(profile.core_owner_account)
                != core_sid
                or account_adapter.resolve_sid(profile.miner_reader_account)
                != miner_sid
            ):
                raise NativePayloadInstallerError(
                    "provisioned account SIDs changed before service setup"
                )
            core_owner_configuration = bind_core_owner_configuration_to_accounts(
                core_owner_configuration,
                core_owner_sid=core_sid,
                miner_reader_sid=miner_sid,
                account_adapter=account_adapter,
            )
            service_password = bytearray(
                provisioned.core_password.encode("utf-8")
            )
        else:
            core_sid = recovery_context["core_sid"]
            miner_sid = recovery_context["miner_sid"]
            provisioned = recovery_context["provisioned"]
            core_owner_configuration = recovery_context[
                "core_owner_configuration"
            ]
            service_password = bytearray(
                provisioned.core_password.encode("utf-8")
            )

        if (
            recovery_context is None
            or not recovery_context["payload_complete"]
        ):
            stage = "payload-installation"
            execute_native_payload_sequence(
                api=api,
                plan=plan,
                adapter=adapter,
                profile=profile,
                core_sid=core_sid,
                miner_sid=miner_sid,
                root_handle=root_handle,
                root_identity=root_identity,
                transaction=journal,
                prepared_state_handle=state_handle,
                recovery_authorized=profile_recovery,
                recovery_directory_handles=(
                    {
                        "": root_handle,
                        "installation-state": state_handle,
                        "installation-state/protected-passwords":
                            password_store._verify_bound_native_directory(),
                    }
                    if profile_recovery
                    else None
                ),
                previous_operations=(
                    recovery_context["previous_operations"]
                    if profile_recovery
                    else None
                ),
            )
        elif recovery_context is not None:
            root_identity = recovery_context["root_identity"]

        descriptors = build_native_descriptor_map(
            plan,
            adapter,
            core_sid,
            miner_sid,
        )

        current = journal.load()
        records = current["native_payload_transaction"]["records"]

        for name in ("testnet-data", "protected-config"):
            rpc_handles[name] = api.retain_verified_directory(
                str(runtime / name),
                tuple(records[name]["identity"]),
                descriptors[name],
            )

        credentials = build_rpc_credentials()

        stage = "rpc-credential-persistence"
        persist_native_rpc_credentials(
            api=api,
            plan=plan,
            credentials=credentials,
            core_sid=core_sid,
            miner_sid=miner_sid,
            root_handle=root_handle,
            root_identity=root_identity,
            parent_handles=rpc_handles,
            journal=journal,
        )

        del credentials

        import hmac

        stage = "password-verification"
        for reference in provisioned.password_refs:
            if password_store.verify(reference) is not True:
                raise NativePayloadInstallerError(
                    "final protected password verification failed"
                )

            if reference.account_name == provisioned.core_owner.name:
                expected_password = provisioned.core_password
                expected_sid = core_sid
            elif reference.account_name == provisioned.miner_reader.name:
                expected_password = provisioned.miner_password
                expected_sid = miner_sid
            else:
                raise NativePayloadInstallerError(
                    "unexpected protected password reference"
                )

            if reference.account_sid != expected_sid:
                raise NativePayloadInstallerError(
                    "protected password SID mismatch"
                )

            retrieved = password_store.retrieve(reference)

            if (
                not isinstance(retrieved, str)
                or not hmac.compare_digest(
                    retrieved, expected_password
                )
            ):
                raise NativePayloadInstallerError(
                    "final protected password readback failed"
                )

            del retrieved
            del expected_password

        if (
            len(provisioned.password_refs) != 2
            or len({
                ref.account_name
                for ref in provisioned.password_refs
            }) != 2
        ):
            raise NativePayloadInstallerError(
                "protected password inventory mismatch"
            )

        stage = "account-policy-verification"
        for name, sid in (
            (provisioned.core_owner.name, core_sid),
            (provisioned.miner_reader.name, miner_sid),
        ):
            inspection = account_adapter.inspect_account(name, sid)

            if (
                inspection.name != name
                or inspection.sid != sid
                or inspection.standard_privilege is not True
                or inspection.enabled is not True
                or inspection.password_required is not True
                or inspection.users_member is not True
                or inspection.privileged_memberships
            ):
                raise NativePayloadInstallerError(
                    "final account policy verification failed"
                )

        del provisioned

        current = journal.load()
        transaction = current["native_payload_transaction"]
        records = transaction["records"]

        expected_destinations = {
            operation.destination
            for operation in plan.operations
        } | {
            name for name, _ in NATIVE_ADDITIONAL_RESOURCE_OPERATIONS
        }

        if (
            current["status"] != InstallationStatus.INSTALLING.value
            or transaction["phase"] != "payload-complete"
            or set(records) != expected_destinations
            or any(
                item["status"] != "verified"
                for item in records.values()
            )
        ):
            raise NativePayloadInstallerError(
                "prepared native inventory incomplete"
            )

        password_store._verify_bound_native_directory()

        verify_native_directory_binding(
            api,
            root_handle,
            root_identity,
            staging,
        )

        for name in tuple(rpc_handles):
            if name != "protected-config":
                api.close_handle(rpc_handles[name])
                del rpc_handles[name]

        password_store.close_native_directory()
        password_directory_closed = True

        api.close_handle(state_handle)
        state_handle = None

        stage = "final-resource-verification"
        readback = verify_native_final_resources(
            api=api,
            plan=plan,
            adapter=adapter,
            core_sid=core_sid,
            miner_sid=miner_sid,
            root_handle=root_handle,
            root_identity=root_identity,
            journal=journal,
            previous_operations=(
                recovery_context["previous_operations"]
                if profile_recovery
                else None
            ),
        )

        if (
            readback["resources_verified"]
                != len(expected_destinations)
            or readback["unique_resource_identities"]
                != len(expected_destinations)
            or readback["resource_readback_complete"] is not True
        ):
            raise NativePayloadInstallerError(
                "final resource readback incomplete"
            )

        service_executable = verify_core_owner_service_executable(
            api=api,
            plan=plan,
            descriptors=descriptors,
        )
        stage = "core-owner-service-preparation"
        protected_config_handle = rpc_handles.get("protected-config")
        if protected_config_handle is None:
            raise NativePayloadInstallerError(
                "verified protected configuration directory is unavailable"
            )
        protected_config_identity = list(
            records["protected-config"]["identity"]
        )
        verify_native_directory_binding(
            api,
            protected_config_handle,
            protected_config_identity,
            descriptors["protected-config"],
        )
        owner_transaction = CoreOwnerServiceInstallationTransaction(
            api=api,
            journal=journal,
            configuration=core_owner_configuration,
            service_executable=service_executable,
            protected_config_handle=protected_config_handle,
            protected_config_identity=protected_config_identity,
            protected_config_descriptor=descriptors["protected-config"],
            service_boundary=service_registration_boundary,
            rights_boundary=service_logon_rights_boundary,
            password_provider=lambda: service_password,
        )
        owner_transaction.prepare()
        owner_transaction.prepare_commit()
        if service_startup_authorized and service_startup_boundary is None:
            service_startup_boundary = (
                build_authorized_windows_service_startup_boundary(
                    core_owner_configuration
                )
            )

        for name in tuple(rpc_handles):
            api.close_handle(rpc_handles[name])
            del rpc_handles[name]

        stage = "native-commit"
        commit_intent = journal.begin_native_commit()

        if (
            commit_intent["status"]
            != InstallationStatus.INSTALLING.value
            or commit_intent["native_payload_transaction"]["phase"]
            != "commit-pending"
            or journal.load() != commit_intent
        ):
            raise NativePayloadInstallerError(
                "native commit intent readback failed"
            )

        stage = "root-acl-finalization"
        finalize_native_root_acl(
            api=api,
            plan=plan,
            adapter=adapter,
            core_sid=core_sid,
            miner_sid=miner_sid,
            root_handle=root_handle,
            root_identity=root_identity,
            journal=journal,
            previous_operations=(
                recovery_context["previous_operations"]
                if profile_recovery
                else None
            ),
        )

        verify_native_directory_binding(
            api,
            root_handle,
            root_identity,
            descriptors[""],
        )

        api.close_handle(root_handle)
        root_handle = None


    except BaseException as exc:
        rollback_failure = None
        if owner_transaction is not None:
            try:
                journal_state = journal.load()
                service_state = journal_state[
                    "core_owner_service_transaction"
                ]
                if (
                    service_state
                    and service_state["phase"] not in (
                        "committed",
                        "rolled-back",
                        "recovery-required",
                    )
                    and journal_state["status"]
                    != InstallationStatus.INSTALLED.value
                ):
                    if owner_transaction.rollback() is not True:
                        rollback_failure = NativePayloadInstallerError(
                            "CoreOwner transaction rollback is incomplete"
                        )
            except Exception as rollback_exc:
                rollback_failure = rollback_exc

        failure_diagnostic = getattr(
            exc, "failure_diagnostic", None
        )
        if rollback_failure is not None:
            failure_diagnostic = journal.build_failure_diagnostic(
                stage,
                rollback_failure,
            )
        if failure_diagnostic is None:
            failure_diagnostic = journal.build_failure_diagnostic(
                stage, exc
            )
        diagnostic_persistence_failure = None
        try:
            failure_diagnostic = journal.record_failure_diagnostic(
                diagnostic=failure_diagnostic
            )
        except Exception as persistence_exc:
            diagnostic_persistence_failure = type(
                persistence_exc
            ).__name__

        recovery_state_persistence_failure = None
        try:
            journal.require_recovery(
                "native installation preparation incomplete"
            )
        except Exception as persistence_exc:
            recovery_state_persistence_failure = type(
                persistence_exc
            ).__name__

        recovery_error = NativePayloadInstallerError(
            "native installation recovery required",
            failure_diagnostic=failure_diagnostic,
        )
        if diagnostic_persistence_failure is not None:
            recovery_error.diagnostic_persistence_failure = (
                diagnostic_persistence_failure
            )
        if recovery_state_persistence_failure is not None:
            recovery_error.recovery_state_persistence_failure = (
                recovery_state_persistence_failure
            )
        raise recovery_error from exc

    finally:
        import sys

        cleanup_errors = []
        active_error = sys.exc_info()[1]
        for handle in rpc_handles.values():
            try:
                api.close_handle(handle)
            except Exception as exc:
                cleanup_errors.append(exc)
        rpc_handles.clear()

        if not password_directory_closed:
            try:
                password_store.close_native_directory()
                password_directory_closed = True
            except Exception as exc:
                cleanup_errors.append(exc)

        for variable in ("state_handle", "root_handle"):
            handle = locals()[variable]
            if handle is not None:
                try:
                    api.close_handle(handle)
                except Exception as exc:
                    cleanup_errors.append(exc)
                else:
                    if variable == "state_handle":
                        state_handle = None
                    else:
                        root_handle = None

        if service_password is not None:
            for index in range(len(service_password)):
                service_password[index] = 0
            service_password = None

        if cleanup_errors:
            cleanup_diagnostic = journal.build_failure_diagnostic(
                "resource-cleanup",
                cleanup_errors[0],
            )
            cleanup_persistence_failure = None
            try:
                journal.record_failure_diagnostic(
                    diagnostic=cleanup_diagnostic
                )
            except Exception as persistence_exc:
                cleanup_persistence_failure = type(
                    persistence_exc
                ).__name__
            recovery_persistence_failure = None
            try:
                journal.require_recovery(
                    "native installation handle cleanup uncertain"
                )
            except Exception as persistence_exc:
                recovery_persistence_failure = type(
                    persistence_exc
                ).__name__
            if active_error is not None:
                active_error.recovery_cleanup_diagnostic = (
                    cleanup_diagnostic
                )
                if cleanup_persistence_failure is not None:
                    active_error.cleanup_diagnostic_persistence_failure = (
                        cleanup_persistence_failure
                    )
                if recovery_persistence_failure is not None:
                    active_error.cleanup_recovery_persistence_failure = (
                        recovery_persistence_failure
                    )
            else:
                cleanup_error = NativePayloadInstallerError(
                    "native resource cleanup failed",
                    failure_diagnostic=(
                        failure_diagnostic or cleanup_diagnostic
                    ),
                )
                if cleanup_persistence_failure is not None:
                    cleanup_error.cleanup_diagnostic_persistence_failure = (
                        cleanup_persistence_failure
                    )
                if recovery_persistence_failure is not None:
                    cleanup_error.cleanup_recovery_persistence_failure = (
                        recovery_persistence_failure
                    )
                raise cleanup_error from cleanup_errors[0]

    try:
        if (
            rpc_handles
            or not password_directory_closed
            or state_handle is not None
            or root_handle is not None
        ):
            raise NativePayloadInstallerError(
                "native resource cleanup incomplete"
            )

        committed = journal.complete_native_commit(
            commit_intent
        )

        if (
            committed["status"]
                != InstallationStatus.INSTALLED.value
            or committed["native_payload_transaction"]["phase"]
                != "committed"
            or committed["core_owner_service_transaction"]["phase"]
                != "committed"
            or journal.load() != committed
        ):
            raise NativePayloadInstallerError(
                "final installation commit readback failed"
            )
        owner_transaction.finalize_commit()
        try:
            runtime_descriptor = publish_installed_runtime_descriptor(
                api=api,
                journal=journal,
                configuration=core_owner_configuration,
                account_adapter=account_adapter,
            )
        except Exception as exc:
            return {
                "prepared": True,
                "journal_resources": len(expected_destinations),
                "root_identity": root_identity,
                "resource_readback_complete": True,
                "root_acl_verified": True,
                "password_readback_complete": True,
                "account_policy_verified": True,
                "commit_intent_recorded": True,
                "final_commit_pending": False,
                "installed": True,
                "production_ready": False,
                "installed_runtime_descriptor": {
                    "status": "failed",
                    "error": type(exc).__name__,
                    "retryable": getattr(exc, "retryable", False),
                },
                "service_startup": {
                    "status": "blocked",
                    "reason": "public runtime descriptor is not verified",
                },
            }
        service_startup = coordinate_post_commit_service_startup(
            journal=journal,
            service_contract=owner_transaction.contract,
            service_startup_boundary=service_startup_boundary,
            authorized=service_startup_authorized,
        )

        return {
            "prepared": True,
            "journal_resources": len(expected_destinations),
            "root_identity": root_identity,
            "resource_readback_complete": True,
            "root_acl_verified": True,
            "password_readback_complete": True,
            "account_policy_verified": True,
            "commit_intent_recorded": True,
            "final_commit_pending": False,
            "installed": True,
            "production_ready": False,
            "installed_runtime_descriptor": runtime_descriptor,
            "service_startup": service_startup,
        }

    except BaseException as exc:
        commit_outcome = getattr(
            exc, "native_commit_outcome", None
        )
        if commit_outcome not in (
            "not-persisted",
            "persisted",
            "unknown",
            "ambiguous",
        ):
            try:
                commit_outcome = journal.classify_native_commit(
                    commit_intent
                )
            except Exception:
                commit_outcome = "unknown"

        rollback_confirmed = False
        if (
            commit_outcome == "not-persisted"
            and owner_transaction is not None
        ):
            try:
                rollback_confirmed = (
                    owner_transaction.rollback() is True
                )
            except Exception:
                rollback_confirmed = False

        diagnostic = getattr(
            exc, "failure_diagnostic", None
        )
        if diagnostic is None:
            diagnostic = journal.build_failure_diagnostic(
                "native-commit", exc
            )
        try:
            diagnostic = journal.record_failure_diagnostic(
                diagnostic=diagnostic
            )
        except Exception:
            pass

        try:
            journal.require_recovery(
                (
                    "native commit was not persisted; CoreOwner rollback "
                    "was confirmed"
                    if commit_outcome == "not-persisted"
                    and rollback_confirmed
                    else "native commit was not persisted; CoreOwner rollback "
                    "remains uncertain"
                    if commit_outcome == "not-persisted"
                    else "durable native commit preserved; service handle "
                    "finalization requires recovery"
                    if commit_outcome == "persisted"
                    else "native commit outcome is ambiguous; resources "
                    "retained for recovery"
                )
            )
        except Exception:
            pass

        raise NativePayloadInstallerError(
            "native final commit requires recovery",
            failure_diagnostic=diagnostic,
        ) from None


def orchestrate_native_installer(
    *,
    api,
    plan,
    adapter,
    account_adapter,
    account_plan,
    password_store,
    parent_handle,
    parent_identity,
    parent_descriptor,
    journal,
    core_owner_configuration=None,
    service_registration_boundary=None,
    service_logon_rights_boundary=None,
    service_startup_boundary=None,
    service_startup_authorized=False,
    installation_route=None,
    recovery_transition_confirmation=None,
    allow_native_execution=False,
):
    from pathlib import PureWindowsPath

    from provisioning.install_state import InstallationStateStore

    if (
        allow_native_execution is not True
        or not native_gate_enabled(
            "native_installer_orchestration",
            _NATIVE_INSTALLER_ORCHESTRATION_ENABLED,
        )
    ):
        raise NativePayloadInstallerError(
            "native installer orchestration disabled"
        )
    if (
        type(api) is not _WindowsNativeApi
        or type(journal) is not InstallationStateStore
        or type(plan) is not InstallationPlan
    ):
        raise NativePayloadInstallerError(
            "canonical native components required"
        )

    runtime = PureWindowsPath(plan.runtime_root)
    from provisioning.installation_profiles import (
        installation_profile_for_runtime,
    )
    profile = installation_profile_for_runtime(str(runtime))
    if (
        not runtime.is_absolute()
        or profile is None
        or str(runtime) != profile.runtime_root
        or str(runtime.parent) != profile.installer_parent
        or not re.fullmatch(r"[A-Za-z]:", runtime.drive)
        or str(runtime) != plan.runtime_root
    ):
        raise NativePayloadInstallerError(
            "canonical installer runtime and journal paths required"
        )

    _require_trial_journal_path(journal, str(runtime.parent))
    _bind_trial_journal_parent(
        journal,
        api=api,
        parent_handle=parent_handle,
        parent_identity=parent_identity,
        parent_descriptor=parent_descriptor,
        expected_path=str(runtime.parent),
    )
    with journal.exclusive_lock():
        if installation_route is not None:
            from provisioning.installation_routing import (
                revalidate_installation_route,
            )

            revalidate_installation_route(
                api=api,
                account_adapter=account_adapter,
                journal=journal,
                parent_identity=parent_identity,
                runtime_root=str(runtime),
                route=installation_route,
                plan=plan,
                adapter=adapter,
            )
        return _orchestrate_native_installer_locked(
            api=api,
            plan=plan,
            adapter=adapter,
            account_adapter=account_adapter,
            account_plan=account_plan,
            password_store=password_store,
            parent_handle=parent_handle,
            parent_identity=parent_identity,
            parent_descriptor=parent_descriptor,
            journal=journal,
            core_owner_configuration=core_owner_configuration,
            service_registration_boundary=service_registration_boundary,
            service_logon_rights_boundary=service_logon_rights_boundary,
            service_startup_boundary=service_startup_boundary,
            service_startup_authorized=service_startup_authorized,
            installation_route=installation_route,
            recovery_transition_confirmation=(
                recovery_transition_confirmation
            ),
            allow_native_execution=allow_native_execution,
        )


def verify_native_final_resources(
    *,
    api,
    plan,
    adapter,
    core_sid,
    miner_sid,
    root_handle,
    root_identity,
    journal,
    previous_operations=None,
):
    from pathlib import PureWindowsPath
    from copy import deepcopy

    from provisioning.acl_policy import (
        OfflineAclAdapter,
        build_resource_acl,
    )
    from provisioning.install_state import (
        InstallationStateStore,
        InstallationStatus,
    )

    if not native_gate_enabled(
        "native_installer_orchestration",
        _NATIVE_INSTALLER_ORCHESTRATION_ENABLED,
    ):
        raise NativePayloadInstallerError(
            "native final readback disabled"
        )

    if (
        type(api) is not _WindowsNativeApi
        or type(journal) is not InstallationStateStore
    ):
        raise NativePayloadInstallerError(
            "canonical native components required"
        )

    validate_native_plan(plan, adapter)

    runtime = PureWindowsPath(plan.runtime_root)
    from provisioning.installation_profiles import (
        installation_profile_for_runtime,
    )
    profile = installation_profile_for_runtime(str(runtime))
    if profile is None or str(runtime) != profile.runtime_root:
        raise NativePayloadInstallerError(
            "approved TESTNET trial target required"
        )
    current = journal.load()
    transaction = current["native_payload_transaction"]

    if (
        current["status"] != InstallationStatus.INSTALLING.value
        or transaction.get("phase") != "payload-complete"
        or transaction.get("runtime_root") != str(runtime)
        or transaction.get("manifest_sha256")
            != plan.manifest_sha256.upper()
        or tuple(transaction.get("root_identity", ()))
            != root_identity
    ):
        raise NativePayloadInstallerError(
            "native transaction binding mismatch"
        )

    records = transaction["records"]

    operations = {
        entry["operation"].destination: entry["operation"]
        for entry in build_native_execution_sequence(
            plan, adapter
        )
    }

    extras = dict(NATIVE_ADDITIONAL_RESOURCE_OPERATIONS)
    expected_destinations = set(operations) | set(extras)

    if (
        set(operations)
            != {operation.destination for operation in plan.operations}
        or set(records) != expected_destinations
    ):
        raise NativePayloadInstallerError(
            "native resource inventory mismatch"
        )

    descriptors = build_native_descriptor_map(
        plan,
        adapter,
        core_sid,
        miner_sid,
    )

    resources = {
        item.resource: item
        for item in build_resource_acl(core_sid, miner_sid)
    }

    staging = api.restricted_staging_descriptor()

    descriptors["installation-state/protected-passwords"] = (
        deepcopy(staging)
    )

    for destination in extras:
        if extras[destination] == "credential":
            name = destination.rpartition("/")[2]
            descriptors[destination] = (
                OfflineAclAdapter._descriptor_for(
                    resources[name]
                )
            )

    retained = {}
    identities = {"": root_identity}
    seen = {root_identity}
    verified = 0

    try:
        verify_native_directory_binding(
            api,
            root_handle,
            root_identity,
            staging,
        )

        destinations = sorted(
            records,
            key=lambda value: (value.count("/"), value),
        )

        for destination in destinations:
            record = records[destination]
            parent = destination.rpartition("/")[0]

            if (
                record["status"] != "verified"
                or parent not in identities
                or tuple(record["parent_identity"])
                    != identities[parent]
            ):
                raise NativePayloadInstallerError(
                    "native resource parent binding mismatch"
                )

            identity = tuple(record["identity"])

            if identity in seen:
                raise NativePayloadInstallerError(
                    "duplicate native resource identity"
                )

            seen.add(identity)

            operation = operations.get(destination)

            if operation is not None:
                accepted = {
                    (operation.operation, operation.sha256.upper()),
                }
                if previous_operations is not None:
                    previous = previous_operations.get(destination)
                    if previous is not None:
                        accepted.add(
                            (previous[0], previous[1].upper())
                        )
                if (
                    (record["operation"], record["sha256"].upper())
                        not in accepted
                ):
                    raise NativePayloadInstallerError(
                        "native resource manifest mismatch"
                    )
            elif record["operation"] != extras[destination]:
                raise NativePayloadInstallerError(
                    "additional resource type mismatch"
                )

            descriptor = descriptors[destination]
            resource_path = str(runtime / destination)

            parent_handle = (
                root_handle if not parent
                else retained[parent]
            )

            parent_descriptor = (
                staging if not parent
                else descriptors[parent]
            )

            verify_native_directory_binding(
                api,
                parent_handle,
                identities[parent],
                parent_descriptor,
            )

            if record["operation"] == "directory":
                handle = api.retain_verified_directory(
                    resource_path,
                    identity,
                    descriptor,
                )

                retained[destination] = handle

                verify_native_directory_binding(
                    api,
                    handle,
                    identity,
                    descriptor,
                )

                identities[destination] = identity

            else:
                handle = api.open_handle(
                    resource_path,
                    api.GENERIC_READ
                    | api.READ_CONTROL
                    | api.FILE_READ_ATTRIBUTES,
                    share_mode=api.FILE_SHARE_NONE,
                )

                try:
                    if api.verify_payload_digest(
                        handle,
                        identity,
                        descriptor,
                        record["bytes"],
                        record["sha256"],
                    ) is not True:
                        raise NativePayloadInstallerError(
                            "native resource readback failed"
                        )
                finally:
                    api.close_handle(handle)

            verify_native_directory_binding(
                api,
                parent_handle,
                identities[parent],
                parent_descriptor,
            )

            verified += 1

        for destination, handle in retained.items():
            verify_native_directory_binding(
                api,
                handle,
                identities[destination],
                descriptors[destination],
            )

        verify_native_directory_binding(
            api,
            root_handle,
            root_identity,
            staging,
        )

        if verified != len(expected_destinations):
            raise NativePayloadInstallerError(
                "final readback incomplete"
            )

        for destination in reversed(tuple(retained)):
            api.close_handle(retained[destination])
            del retained[destination]

        return {
            "resources_verified": verified,
            "unique_resource_identities": len(seen) - 1,
            "resource_readback_complete": True,
            "installed": False,
            "production_ready": False,
        }

    except BaseException:
        try:
            journal.require_recovery(
                "native final resource readback incomplete"
            )
        except Exception:
            pass

        raise NativePayloadInstallerError(
            "native final resource verification failed"
        ) from None

    finally:
        cleanup_failed = False

        for handle in reversed(tuple(retained.values())):
            try:
                api.close_handle(handle)
            except Exception:
                cleanup_failed = True

        if cleanup_failed:
            journal.require_recovery(
                "native final readback cleanup uncertain"
            )
            raise NativePayloadInstallerError(
                "native final readback cleanup failed"
            ) from None

