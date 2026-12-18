from __future__ import annotations

import hashlib
import re
from pathlib import PureWindowsPath

from provisioning.install_state import (
    InstallationStateError,
    InstallationStatus,
)
from provisioning.native_trial_activation import (
    AuthenticatedInstallationRoute,
    TRIAL_RUNTIME_ROOT,
)
from provisioning.installation_profiles import (
    installation_profile_for_runtime,
)


class InstallationRouteError(RuntimeError):
    pass


def _identity(value, message):
    if (
        type(value) not in (tuple, list)
        or len(value) != 2
        or type(value[0]) is not int
        or not 0 <= value[0] < 2**64
        or type(value[1]) is not str
        or not re.fullmatch(r"[0-9a-f]{32}", value[1])
    ):
        raise InstallationRouteError(message)
    return tuple(value)


def _verify_accounts(state, account_adapter, *, committed, profile):
    accounts = state["accounts"]
    if accounts["uncertain"] or accounts["rollback"]:
        raise InstallationRouteError(
            "uncertain account ownership blocks recovery"
        )
    confirmed = {}
    for entry in accounts["confirmed"]:
        name = entry["name"]
        sid = entry["sid"]
        if (
            name in confirmed
            or name not in profile.account_names
            or not re.fullmatch(
                r"S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+",
                sid,
            )
        ):
            raise InstallationRouteError(
                "installation account inventory is ambiguous"
            )
        confirmed[name] = sid

    if committed and set(confirmed) != set(profile.account_names):
        raise InstallationRouteError(
            "committed installation account inventory is incomplete"
        )

    for name in profile.account_names:
        status = account_adapter.account_status(name)
        expected_sid = confirmed.get(name)
        if expected_sid is None:
            if status != "not-found":
                raise InstallationRouteError(
                    "unrecorded existing account blocks recovery"
                )
            continue
        if (
            status != "exists"
            or account_adapter.resolve_sid(name) != expected_sid
        ):
            raise InstallationRouteError(
                "recorded installation account identity changed"
            )
    if len(set(confirmed.values())) != len(confirmed):
        raise InstallationRouteError(
            "installation account SIDs are not distinct"
        )
    return tuple(sorted(confirmed.items()))


def _verify_runtime_resources(
    *,
    api,
    transaction,
    account_sids,
    expected_runtime,
    require_committed,
    profile,
    retained_handles=None,
):
    if not transaction:
        return None
    if transaction.get("runtime_root") != expected_runtime:
        raise InstallationRouteError(
            "journal runtime root does not match the canonical installation"
        )
    if require_committed and transaction.get("phase") != "committed":
        raise InstallationRouteError(
            "installed journal lacks a committed payload transaction"
        )
    if transaction.get("phase") not in (
        "installing",
        "payload-complete",
        "commit-pending",
        "committed",
        "recovery-required",
    ):
        raise InstallationRouteError(
            "payload transaction state is not recoverable"
        )

    root_identity = _identity(
        transaction["root_identity"],
        "runtime root identity is invalid",
    )
    access = (
        api.GENERIC_READ
        | api.READ_CONTROL
        | api.FILE_READ_ATTRIBUTES
    )
    if retained_handles is None:
        retained_handles = {}
    if (
        type(retained_handles) is not dict
        or set(retained_handles) - {
            "",
            "installation-state",
            "installation-state/protected-passwords",
        }
        or any(handle is None for handle in retained_handles.values())
    ):
        raise InstallationRouteError(
            "retained recovery handle bindings are invalid"
        )

    root_handle = retained_handles.get("")
    owned_handles = []
    if root_handle is None:
        root_handle = api.open_handle(
            expected_runtime,
            access,
            share_mode=api.FILE_SHARE_READ,
        )
        owned_handles.append(root_handle)
    try:
        api.verify_exact_handle_path(root_handle, expected_runtime)
        observed_root = api.identity(root_handle)
        if (
            tuple(observed_root.get("object_id", ())) != root_identity
            or observed_root.get("is_disk") is not True
            or observed_root.get("is_directory") is not True
            or observed_root.get("is_reparse") is not False
            or observed_root.get("delete_pending") is not False
            or observed_root.get("hard_link_count") != 1
        ):
            raise InstallationRouteError(
                "runtime root identity is not owned by this journal"
            )
        expected_accounts = set(profile.account_names)
        verified_accounts = dict(account_sids)
        if set(verified_accounts) == expected_accounts:
            from provisioning.acl_policy import (
                OfflineAclAdapter,
                build_resource_acl,
            )

            core_sid = verified_accounts[profile.core_owner_account]
            miner_sid = verified_accounts[profile.miner_reader_account]
            root_resource = next(
                item
                for item in build_resource_acl(core_sid, miner_sid)
                if item.resource == "runtime-root"
            )
            final_descriptor = OfflineAclAdapter._descriptor_for(
                root_resource
            )
            allowed_descriptors = [final_descriptor]
            if not require_committed:
                allowed_descriptors.append(
                    api.restricted_staging_descriptor()
                )
            if api.descriptor(root_handle) not in allowed_descriptors:
                raise InstallationRouteError(
                    "runtime root ACL does not match the installation state"
                )
        elif (
            require_committed
            or api.descriptor(root_handle)
            != api.restricted_staging_descriptor()
        ):
            raise InstallationRouteError(
                "runtime root ACL cannot be bound to recorded account identities"
            )

        records = transaction["records"]
        identities = {"": root_identity}
        for destination in sorted(
            records, key=lambda value: (value.count("/"), value)
        ):
            record = records[destination]
            status = record["status"]
            path = str(PureWindowsPath(expected_runtime) / destination)
            if status == "intent":
                absent = getattr(api, "path_is_absent", None)
                if callable(absent):
                    is_absent = absent(path) is True
                else:
                    from provisioning.native_payload_installer import (
                        _native_path_is_absent,
                    )

                    is_absent = _native_path_is_absent(api, path)
                if not is_absent:
                    raise InstallationRouteError(
                        "unidentified journal resource exists"
                    )
                continue
            expected_parent = destination.rpartition("/")[0]
            if (
                expected_parent not in identities
                or tuple(record["parent_identity"])
                    != identities[expected_parent]
            ):
                raise InstallationRouteError(
                    "journal resource parent identity is ambiguous"
                )
            identity = _identity(
                record["identity"],
                "journal resource identity is invalid",
            )
            handle = retained_handles.get(destination)
            if handle is None:
                handle = api.open_handle(
                    path,
                    access,
                    share_mode=api.FILE_SHARE_READ,
                )
                owned_handles.append(handle)
            api.verify_exact_handle_path(handle, path)
            observed = api.identity(handle)
            is_directory = record["operation"] == "directory"
            if (
                tuple(observed.get("object_id", ())) != identity
                or observed.get("is_disk") is not True
                or observed.get("is_directory") is not is_directory
                or observed.get("is_reparse") is not False
                or observed.get("delete_pending") is not False
                or observed.get("hard_link_count") != 1
            ):
                raise InstallationRouteError(
                    "journal resource identity changed"
                )
            if status == "verified":
                if is_directory:
                    if record["bytes"] != 0:
                        raise InstallationRouteError(
                            "journal directory evidence is invalid"
                        )
                else:
                    payload = api.read_file(handle)
                    if (
                        len(payload) != record["bytes"]
                        or hashlib.sha256(payload).hexdigest().upper()
                            != record["sha256"]
                    ):
                        raise InstallationRouteError(
                            "journal resource content changed"
                        )
            identities[destination] = identity

        if require_committed and any(
            record["status"] != "verified"
            for record in records.values()
        ):
            raise InstallationRouteError(
                "committed installation has incomplete resource evidence"
            )
        return root_identity
    except InstallationRouteError:
        raise
    except Exception as exc:
        raise InstallationRouteError(
            "installation resource evidence could not be verified"
        ) from exc
    finally:
        import sys

        cleanup_errors = []
        for handle in reversed(owned_handles):
            try:
                api.close_handle(handle)
            except Exception as exc:
                cleanup_errors.append(exc)
        if cleanup_errors:
            cleanup_error = InstallationRouteError(
                "installation validation handle cleanup failed"
            )
            active = sys.exc_info()[1]
            if active is not None:
                raise active from cleanup_error
            raise cleanup_error from cleanup_errors[0]


def _expected_child_descriptors(
    api,
    plan,
    adapter,
    account_sids,
    profile,
):
    from provisioning.installation_planner import (
        NATIVE_ADDITIONAL_RESOURCE_OPERATIONS,
    )

    account_map = dict(account_sids)
    if set(account_map) != set(profile.account_names):
        staging = api.restricted_staging_descriptor()
        return {
            **{
                operation.destination: staging
                for operation in plan.operations
            },
            **{
                destination: staging
                for destination, _ in NATIVE_ADDITIONAL_RESOURCE_OPERATIONS
            },
        }

    from provisioning.acl_policy import (
        OfflineAclAdapter,
        build_resource_acl,
    )
    from provisioning.native_payload_installer import (
        build_native_descriptor_map,
    )

    descriptors = build_native_descriptor_map(
        plan,
        adapter,
        account_map[profile.core_owner_account],
        account_map[profile.miner_reader_account],
    )
    policy = {
        item.resource: item
        for item in build_resource_acl(
            account_map[profile.core_owner_account],
            account_map[profile.miner_reader_account],
        )
    }
    for destination, operation in NATIVE_ADDITIONAL_RESOURCE_OPERATIONS:
        if destination == "installation-state/protected-passwords":
            descriptors[destination] = api.restricted_staging_descriptor()
        elif operation == "credential":
            resource_name = destination.rpartition("/")[2]
            resource = policy.get(resource_name)
            if resource is None:
                raise InstallationRouteError(
                    "additional resource ACL policy is unavailable"
                )
            descriptors[destination] = OfflineAclAdapter._descriptor_for(
                resource
            )
    return descriptors


def _verify_child_resource_acls(
    *,
    api,
    transaction,
    runtime_root,
    descriptors,
    retained_handles=None,
):
    if retained_handles is None:
        retained_handles = {}
    access = (
        api.GENERIC_READ
        | api.READ_CONTROL
        | api.FILE_READ_ATTRIBUTES
    )
    for destination, record in transaction["records"].items():
        if record["status"] == "intent":
            continue
        expected_descriptor = descriptors.get(destination)
        if expected_descriptor is None:
            raise InstallationRouteError(
                "journaled resource has no authenticated ACL policy"
            )
        path = str(PureWindowsPath(runtime_root) / destination)
        handle = retained_handles.get(destination)
        owns_handle = handle is None
        if owns_handle:
            handle = api.open_handle(
                path,
                access,
                share_mode=api.FILE_SHARE_READ,
            )
        try:
            api.verify_exact_handle_path(handle, path)
            observed = api.identity(handle)
            is_directory = record["operation"] == "directory"
            if (
                tuple(observed.get("object_id", ()))
                    != tuple(record["identity"])
                or observed.get("is_disk") is not True
                or observed.get("is_directory") is not is_directory
                or observed.get("is_reparse") is not False
                or observed.get("delete_pending") is not False
                or observed.get("hard_link_count") != 1
                or api.descriptor(handle) != expected_descriptor
            ):
                raise InstallationRouteError(
                    "journaled resource ACL or identity changed"
                )
        finally:
            if owns_handle:
                api.close_handle(handle)


def _route_for_snapshot(
    *,
    api,
    account_adapter,
    journal,
    state,
    digest,
    parent_identity,
    runtime_root,
    plan=None,
    adapter=None,
    retained_handles=None,
):
    profile = installation_profile_for_runtime(runtime_root)
    if profile is None:
        raise InstallationRouteError(
            "recovery is restricted to approved TESTNET runtime profiles"
        )
    allowed_journal_paths = {profile.journal_path.casefold()}
    if profile.profile_id == "PUBLIC-TRIAL":
        allowed_journal_paths.add(
            (
                profile.installer_parent
                + r"\installation-state.attempt7.json"
            ).casefold()
        )
    if (
        str(PureWindowsPath(str(journal.path))).casefold()
        not in allowed_journal_paths
    ):
        raise InstallationRouteError(
            "installation journal path is not canonical"
        )

    status = state["status"]
    payload_transaction = state["native_payload_transaction"]
    service_transaction = state["core_owner_service_transaction"]
    if status == InstallationStatus.NOT_INSTALLED.value:
        if (
            state["created"]
            or payload_transaction
            or service_transaction
            or state["protected_refs"]
            or state["native_password_records"]
            or any(state["accounts"].values())
        ):
            raise InstallationRouteError(
                "fresh journal contains existing installation state"
            )
        for name in profile.account_names:
            if account_adapter.account_status(name) != "not-found":
                raise InstallationRouteError(
                    "unrecorded existing account blocks fresh installation"
                )
        return AuthenticatedInstallationRoute(
            "fresh",
            runtime_root,
            str(journal.path),
            digest,
            _identity(parent_identity, "installer parent identity is invalid"),
            None,
            (),
            profile.profile_id,
        )

    if status in (
        InstallationStatus.INSTALLING.value,
        InstallationStatus.INTERRUPTED.value,
        InstallationStatus.RECOVERY_REQUIRED.value,
    ):
        if not payload_transaction and not service_transaction:
            raise InstallationRouteError(
                "interrupted journal has no authenticated transaction"
            )
        accounts = _verify_accounts(
            state,
            account_adapter,
            committed=False,
            profile=profile,
        )
        if service_transaction:
            owner_sid = dict(accounts).get(profile.core_owner_account)
            if owner_sid is not None and (
                service_transaction["core_owner_sid"] != owner_sid
            ):
                raise InstallationRouteError(
                    "CoreOwner transaction SID conflicts with account evidence"
                )
        root_identity = _verify_runtime_resources(
            api=api,
            transaction=payload_transaction,
            account_sids=accounts,
            expected_runtime=runtime_root,
            require_committed=False,
            profile=profile,
            retained_handles=retained_handles,
        )
        if plan is not None or adapter is not None:
            if plan is None or adapter is None:
                raise InstallationRouteError(
                    "recovery resource ACL verification context is incomplete"
                )
            _verify_child_resource_acls(
                api=api,
                transaction=payload_transaction,
                runtime_root=runtime_root,
                descriptors=_expected_child_descriptors(
                    api,
                    plan,
                    adapter,
                    accounts,
                    profile,
                ),
                retained_handles=retained_handles,
            )
        if service_transaction:
            if (
                service_transaction.get("phase") == "committed"
                and service_transaction.get("recovery_required")
                is not True
                and status != InstallationStatus.INSTALLED.value
            ):
                raise InstallationRouteError(
                    "committed service transaction conflicts with install state"
                )
        return AuthenticatedInstallationRoute(
            "interrupted",
            runtime_root,
            str(journal.path),
            digest,
            _identity(parent_identity, "installer parent identity is invalid"),
            root_identity,
            accounts,
            profile.profile_id,
        )

    if status == InstallationStatus.INSTALLED.value:
        if not payload_transaction or not service_transaction:
            raise InstallationRouteError(
                "installed journal has ambiguous commit evidence"
            )
        accounts = _verify_accounts(
            state,
            account_adapter,
            committed=True,
            profile=profile,
        )
        from provisioning.native_payload_installer import (
            core_owner_service_configuration_path,
        )

        core_sid = dict(accounts)[profile.core_owner_account]
        service = service_transaction.get("service", {})
        configuration = service_transaction.get("configuration", {})
        permission = service_transaction.get("permission", {})
        if (
            service_transaction.get("phase") != "committed"
            or service_transaction.get("recovery_required")
            or not payload_transaction.get("records")
            or service_transaction.get("core_owner_sid") != core_sid
            or service_transaction.get("service_name")
                != "VAQYRON-CoreOwner-"
                + service_transaction.get("installation_id", "")
            or configuration.get("status") != "verified"
            or configuration.get("path")
                != core_owner_service_configuration_path(
                    service_transaction.get("installation_id", ""),
                    runtime_root=runtime_root,
                )
            or service.get("status") not in ("verified", "committed")
            or service.get("account")
                != ".\\" + profile.core_owner_account
            or service.get("account_sid") != core_sid
            or not re.fullmatch(
                r"[0-9A-F]{64}",
                service.get("command_sha256", ""),
            )
            or permission.get("status") not in (
                "verified",
                "preexisting-verified",
                "committed",
            )
            or permission.get("right") != "SeServiceLogonRight"
        ):
            raise InstallationRouteError(
                "installed journal has ambiguous commit evidence"
            )
        root_identity = _verify_runtime_resources(
            api=api,
            transaction=payload_transaction,
            account_sids=accounts,
            expected_runtime=runtime_root,
            require_committed=True,
            profile=profile,
        )
        if plan is not None or adapter is not None:
            if plan is None or adapter is None:
                raise InstallationRouteError(
                    "recovery resource ACL verification context is incomplete"
                )
            from provisioning.installation_planner import (
                NATIVE_ADDITIONAL_RESOURCE_OPERATIONS,
            )

            expected_destinations = {
                operation.destination for operation in plan.operations
            } | {
                destination
                for destination, _ in NATIVE_ADDITIONAL_RESOURCE_OPERATIONS
            }
            if (
                payload_transaction.get("manifest_sha256")
                    != plan.manifest_sha256.upper()
                or set(payload_transaction["records"])
                    != expected_destinations
                or any(
                    record["status"] != "verified"
                    for record in payload_transaction["records"].values()
                )
            ):
                raise InstallationRouteError(
                    "committed payload inventory does not match the validated plan"
                )
            _verify_child_resource_acls(
                api=api,
                transaction=payload_transaction,
                runtime_root=runtime_root,
                descriptors=_expected_child_descriptors(
                    api,
                    plan,
                    adapter,
                    accounts,
                    profile,
                ),
            )
        return AuthenticatedInstallationRoute(
            "committed",
            runtime_root,
            str(journal.path),
            digest,
            _identity(parent_identity, "installer parent identity is invalid"),
            root_identity,
            accounts,
            profile.profile_id,
        )

    raise InstallationRouteError(
        "installation journal state is not eligible for routing"
    )


def inspect_installation_route(
    *,
    api,
    account_adapter,
    journal,
    parent_identity,
    runtime_root,
):
    from provisioning.install_state import InstallationStateStore

    if type(journal) is not InstallationStateStore:
        raise InstallationRouteError(
            "canonical installation journal is required"
        )
    try:
        with journal.exclusive_lock():
            state, digest = journal.load_stable_snapshot()
            return _route_for_snapshot(
                api=api,
                account_adapter=account_adapter,
                journal=journal,
                state=state,
                digest=digest,
                parent_identity=parent_identity,
                runtime_root=runtime_root,
            )
    except (InstallationStateError, OSError) as exc:
        raise InstallationRouteError(
            "installation journal could not be authenticated"
        ) from exc


def revalidate_installation_route(
    *,
    api,
    account_adapter,
    journal,
    parent_identity,
    runtime_root,
    route,
    plan=None,
    adapter=None,
    retained_handles=None,
):
    try:
        state, digest = journal.load_stable_snapshot()
        if digest != route.journal_sha256:
            raise InstallationRouteError(
                "installation journal changed after recovery routing"
            )
        current = _route_for_snapshot(
            api=api,
            account_adapter=account_adapter,
            journal=journal,
            state=state,
            digest=digest,
            parent_identity=parent_identity,
            runtime_root=runtime_root,
            plan=plan,
            adapter=adapter,
            retained_handles=retained_handles,
        )
        if current != route:
            raise InstallationRouteError(
                "installation ownership changed after recovery routing"
            )
        return current
    except InstallationStateError as exc:
        raise InstallationRouteError(
            "installation journal could not be revalidated"
        ) from exc


INSTALLATION_JOURNAL_PATH = (
    TRIAL_RUNTIME_ROOT.rsplit("\\", 1)[0]
    + "\\installation-state.json"
)
