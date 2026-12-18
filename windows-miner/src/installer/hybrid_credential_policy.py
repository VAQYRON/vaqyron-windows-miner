"""Fail-closed credential set preservation policy."""

class CredentialSetError(RuntimeError):
    pass


def credential_set_action(present, *, repair=False, upgrade=False):
    if (
        type(present) is not tuple
        or len(present) != 3
        or any(type(item) is not bool for item in present)
        or type(repair) is not bool
        or type(upgrade) is not bool
        or (repair and upgrade)
    ):
        raise CredentialSetError("Invalid credential set request")

    if repair or upgrade:
        if all(present):
            return "preserve-and-verify"
        raise CredentialSetError("Existing credential set is incomplete")

    if any(present):
        raise CredentialSetError("Existing credentials must not be overwritten")

    return "generate"


def upgrade_core_policy(payload, configuration):
    # Only the exact prior CoreOwner whitelist can change. Preserve both auth records.
    from config.rpc_policy import CORE_OWNER_BITCOIND_RPC_WHITELIST, CORE_RPC_METHODS
    prefix = "rpcwhitelist=" + configuration.core_rpc_identity + ":"
    prior_sets = (
        CORE_RPC_METHODS - {"getbalances", "listtransactions", "listreceivedbyaddress"},
        CORE_RPC_METHODS - {"listreceivedbyaddress"},
        CORE_RPC_METHODS,
    )
    old_lines = {
        (prefix + ",".join(sorted(methods))).encode()
        for methods in prior_sets
    }
    new = (prefix + ",".join(sorted(CORE_OWNER_BITCOIND_RPC_WHITELIST))).encode()
    lines = payload.splitlines(keepends=True)
    out = []
    for line in lines:
        stripped = line.rstrip(b"\r\n")
        if stripped in old_lines:
            out.append(new + line[len(stripped):])
        else:
            out.append(line)
    return b"".join(out)


def verify_existing_credential_set(configuration, *, api=None, upgrade=False):
    from miner.windows_hybrid_verification import (
        Win32HybridVerificationApi,
        WindowsHybridRuntimeVerifier,
        _verify_credentials,
        _verify_core_rpc_configuration,
        _expected_resource_acl,
    )

    if api is None:
        api = Win32HybridVerificationApi()

    verifier = WindowsHybridRuntimeVerifier(api)

    try:
        credentials = _verify_credentials(api, configuration)

        config = verifier._inspect_file(
            str(configuration.resources["core_config"] / "vaqyron.conf"),
            max_bytes=64 * 1024,
        )

        if (
            config.owner_sid != "S-1-5-18"
            or config.security_descriptor != _expected_resource_acl(
                configuration, "core_config", is_directory=False
            )
        ):
            raise CredentialSetError("Core configuration ACL is invalid")

        candidate = upgrade_core_policy(config.content, configuration) if upgrade else config.content
        _verify_core_rpc_configuration(
            candidate,
            configuration,
            credentials[0].content,
            credentials[1].content,
        )

        if candidate != config.content:
            return config.content, candidate
        return True

    except Exception as exc:
        raise CredentialSetError(
            "Existing credential set verification failed"
        ) from exc


def build_protected_credential_plan(configuration):
    from config.hybrid_runtime import (
        build_hybrid_runtime_configuration,
    )
    from miner.windows_hybrid_verification import (
        _expected_resource_acl,
    )
    from installer.hybrid_sid_policy import (
        validate_hybrid_descriptor,
    )

    canonical = build_hybrid_runtime_configuration(
        "testnet",
        program_files_root=configuration.program_files_root,
        program_data_root=configuration.program_data_root,
    )

    if configuration != canonical:
        raise CredentialSetError(
            "Canonical TESTNET configuration required"
        )

    resources = (
        (
            "core_credentials",
            configuration.core_rpc_credentials,
        ),
        (
            "miner_credentials",
            configuration.miner_rpc_credentials,
        ),
        (
            "core_config",
            configuration.resources["core_config"] / "vaqyron.conf",
        ),
    )

    result = {}

    for resource, path in resources:
        parent = configuration.resources[resource]

        if path.parent != parent:
            raise CredentialSetError(
                "Credential parent binding mismatch"
            )

        descriptor = _expected_resource_acl(
            configuration, resource, is_directory=False
        )

        parent_descriptor = _expected_resource_acl(
            configuration, resource, is_directory=True
        )

        validate_hybrid_descriptor("testnet", descriptor)
        validate_hybrid_descriptor("testnet", parent_descriptor)

        if str(path) in result:
            raise CredentialSetError(
                "Duplicate credential target"
            )

        result[str(path)] = {
            "resource": resource,
            "parent": str(parent),
            "descriptor": descriptor,
            "parent_descriptor": parent_descriptor,
        }

    return result
