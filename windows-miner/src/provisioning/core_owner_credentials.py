"""Independent CoreOwner credential validation."""

import hmac
import re

from provisioning.rpc_credentials import (
    CORE_USERNAME,
    generate_rpcauth,
)


class CoreOwnerCredentialError(RuntimeError):
    pass


def validate_core_owner_credentials(
    data: bytes,
    expected_rpcauth: str,
) -> tuple[str, str]:
    """Validate canonical credential bytes against installed RPC authentication."""

    if type(data) is not bytes or len(data) > 256:
        raise CoreOwnerCredentialError("Invalid credential data")

    if type(expected_rpcauth) is not str:
        raise CoreOwnerCredentialError("Invalid authentication directive")

    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        raise CoreOwnerCredentialError("Invalid credential encoding") from None

    match = re.fullmatch(
        re.escape(CORE_USERNAME) + r":([A-Za-z0-9_-]{43})",
        text,
    )

    if match is None:
        raise CoreOwnerCredentialError("Invalid CoreOwner credential format")

    auth = re.fullmatch(
        r"rpcauth=" + re.escape(CORE_USERNAME)
        + r":([0-9a-f]{32})\$([0-9a-f]{64})",
        expected_rpcauth,
    )

    if auth is None:
        raise CoreOwnerCredentialError("Invalid CoreOwner authentication format")

    password = match.group(1)

    calculated = generate_rpcauth(
        CORE_USERNAME,
        password,
        auth.group(1),
    )

    if not hmac.compare_digest(calculated, expected_rpcauth):
        raise CoreOwnerCredentialError("CoreOwner authentication mismatch")

    return CORE_USERNAME, password


def read_protected_core_owner_credentials(
    runtime,
    expected_rpcauth: str,
    *,
    credential_path: str | None = None,
) -> tuple[str, str]:
    """Read installation-specific credentials under the CoreOwner identity."""

    from miner.independent_runtime import (
        IndependentRuntimeConfig,
        STANDARD_RUNTIME_PROFILE,
    )
    from miner.windows_rpc_identity import NativeWindowsIdentityAdapter
    from provisioning.acl_policy import (
        _WindowsNativeApi,
        WindowsAclProvider,
        OfflineAclAdapter,
        build_resource_acl,
    )

    if (
        type(runtime) is not IndependentRuntimeConfig
        or runtime.runtime_profile != STANDARD_RUNTIME_PROFILE
    ):
        raise CoreOwnerCredentialError("Independent runtime required")

    identity = NativeWindowsIdentityAdapter()

    if (
        identity.current_process_sid().casefold()
        != runtime.core_owner_sid.casefold()
        or identity.is_elevated_administrator()
    ):
        raise CoreOwnerCredentialError("CoreOwner identity required")

    policy = build_resource_acl(
        runtime.core_owner_sid,
        runtime.miner_reader_sid,
    )

    resources = [
        item for item in policy
        if item.resource == "core-rpc.credentials"
    ]

    if len(resources) != 1:
        raise CoreOwnerCredentialError("Credential ACL policy unavailable")

    expected_descriptor = OfflineAclAdapter._descriptor_for(resources[0])

    if credential_path is None:
        path = str(runtime.datadir / "core-rpc.credentials")
    else:
        if type(credential_path) is not str:
            raise CoreOwnerCredentialError("Credential path is invalid")
        from pathlib import PureWindowsPath
        from pathlib import Path
        credential = PureWindowsPath(credential_path)
        if (
            not credential.is_absolute()
            or ".." in credential.parts
            or credential.drive.startswith("\\\\")
            or credential.name != "core-rpc.credentials"
        ):
            raise CoreOwnerCredentialError("Credential path is invalid")
        path = str(Path(credential_path))

    api = _WindowsNativeApi()
    provider = WindowsAclProvider()
    ancestors = []
    handle = None

    try:
        ancestors = provider._open_safe_ancestors(path)

        handle = api.open_handle(
            path,
            api.GENERIC_READ
            | api.READ_CONTROL
            | api.FILE_READ_ATTRIBUTES,
            share_mode=1,
        )

        before = api.identity(handle)

        if (
            before.get("is_disk") is not True
            or before.get("is_directory") is not False
            or before.get("is_reparse") is not False
            or before.get("delete_pending") is not False
            or before.get("hard_link_count") != 1
            or before.get("object_id") in (None, "")
        ):
            raise CoreOwnerCredentialError("Unsafe credential file")

        if api.verify_file_descriptor(
            handle, expected_descriptor
        ) is not True:
            raise CoreOwnerCredentialError("Credential ACL mismatch")

        data = api.read_file(handle)

        if api.identity(handle) != before:
            raise CoreOwnerCredentialError("Credential identity changed")

        if api.verify_file_descriptor(
            handle, expected_descriptor
        ) is not True:
            raise CoreOwnerCredentialError("Credential ACL changed")

        return validate_core_owner_credentials(
            data, expected_rpcauth
        )

    except Exception:
        raise CoreOwnerCredentialError(
            "Protected CoreOwner credential read rejected"
        ) from None

    finally:
        try:
            if handle is not None:
                api.close_handle(handle)
        finally:
            for ancestor in reversed(ancestors):
                provider._api.close_handle(ancestor)
