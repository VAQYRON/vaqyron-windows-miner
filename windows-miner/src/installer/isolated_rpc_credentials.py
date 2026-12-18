"""Run-scoped RPC credentials for the signed isolated TESTNET runtime."""

from __future__ import annotations

from dataclasses import dataclass, field
import ctypes
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
from pathlib import PureWindowsPath
from typing import Protocol


_SYSTEM_SID = "S-1-5-18"
_PASSWORD = re.compile(r"[A-Za-z0-9_-]{43}")
_SALT = re.compile(r"[0-9a-f]{32}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_CORE_RESOURCE = "core-rpc-credential"
_MINER_RESOURCE = "miner-rpc-credential"
_CONFIG_RESOURCE = "core-rpc-config"


class IsolatedRpcCredentialError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class IsolatedRpcCredentialMaterial:
    core_username: str
    core_password: str = field(repr=False)
    core_salt: str = field(repr=False)
    miner_username: str
    miner_password: str = field(repr=False)
    miner_salt: str = field(repr=False)


@dataclass(frozen=True, slots=True)
class ProtectedCredentialRecord:
    resource_id: str
    path: str
    acl_profile: str
    payload: bytes = field(repr=False)


class ProtectedCredentialStore(Protocol):
    native_provenance: bool

    def begin_transaction(self, run_id: str): ...

    def create_exclusive(
        self,
        transaction,
        path: str,
        *,
        resource_id: str,
        acl_profile: str,
    ): ...

    def write(self, handle, payload: bytes) -> int: ...

    def flush(self, handle) -> None: ...

    def read(self, handle) -> bytes: ...

    def identity(self, handle) -> dict: ...

    def verify_acl(self, handle, acl_profile: str) -> bool: ...

    def close(self, handle) -> None: ...

    def inspect_identity(self, path: str) -> dict | None: ...

    def read_verified(
        self,
        path: str,
        *,
        resource_id: str,
        acl_profile: str,
    ) -> dict: ...

    def delete_if_identity_matches(
        self,
        path: str,
        identity: dict,
    ) -> bool: ...

    def commit_transaction(self, transaction) -> None: ...

    def rollback_transaction(self, transaction) -> dict[str, str]: ...


@dataclass(slots=True)
class _CreatedCredential:
    resource_id: str
    path: str
    acl_profile: str
    descriptor: dict
    identity: dict = field(default_factory=dict)
    expected_payload: bytes | None = field(default=None, repr=False)
    readback_verified: bool = False


@dataclass(slots=True)
class _CredentialTransaction:
    run_id: str
    resources: list[_CreatedCredential] = field(default_factory=list)
    active: bool = True


@dataclass(slots=True)
class _OpenCredential:
    transaction: _CredentialTransaction
    created: _CreatedCredential
    handle: object


class WindowsIsolatedTestnetCredentialStore:
    _ACL_MASKS = {
        "full-control": 0x001F01FF,
        "read-only": 0x00120089,
    }

    def __init__(self, configuration, *, api=None) -> None:
        from config.hybrid_runtime import IsolatedTestnetRuntimeConfiguration
        from provisioning.acl_policy import _WindowsNativeApi

        if type(configuration) is not IsolatedTestnetRuntimeConfiguration:
            raise IsolatedRpcCredentialError(
                "Verified isolated TESTNET configuration is required"
            )
        if api is None:
            if os.name != "nt":
                raise IsolatedRpcCredentialError(
                    "Windows protected credential storage is unavailable"
                )
            api = _WindowsNativeApi()
        self.configuration = configuration
        self._api = api
        self._native_api_type = _WindowsNativeApi
        self._native_provenance = (
            type(api) is _WindowsNativeApi
            and os.name == "nt"
            and ctypes.sizeof(ctypes.c_void_p) == 8
        )
        self._lock = threading.RLock()
        self._open: dict[int, _OpenCredential] = {}
        self._transactions: dict[int, _CredentialTransaction] = {}
        self._paths = {
            _CORE_RESOURCE: (
                str(configuration.core_rpc_credentials),
                "core-credential-file",
                "core",
            ),
            _MINER_RESOURCE: (
                str(configuration.miner_rpc_credentials),
                "miner-credential-file",
                "miner",
            ),
            _CONFIG_RESOURCE: (
                str(configuration.resources["core_config"] / "vaqyron.conf"),
                "core-config-file",
                "core",
            ),
        }

    @property
    def native_provenance(self) -> bool:
        return self._native_provenance

    def _service_sid(self, role: str) -> str:
        return dict(self.configuration.runtime_plan.service_sids)[role]

    def _descriptor(self, acl_profile: str) -> dict:
        if acl_profile not in {
            "core-credential-file",
            "miner-credential-file",
            "core-config-file",
            "core-readonly",
            "miner-readonly",
        }:
            raise IsolatedRpcCredentialError(
                "Credential ACL profile is not authorized"
            )
        role = "miner" if acl_profile.startswith("miner") else "core"
        aces = [
            {
                "type": "allow",
                "sid": sid,
                "mask": self._ACL_MASKS[access],
                "inherit": "none",
                "inherit_only": False,
                "no_propagate": False,
                "inherited": False,
            }
            for sid, access in sorted((
                (_SYSTEM_SID, "full-control"),
                ("S-1-5-32-544", "full-control"),
                (self._service_sid(role), "read-only"),
            ))
        ]
        return {
            "owner": _SYSTEM_SID,
            "protected": True,
            "inherited": False,
            "aces": aces,
        }

    def _resource(self, resource_id: str) -> tuple[str, str, str]:
        if type(resource_id) is not str or resource_id not in self._paths:
            raise IsolatedRpcCredentialError(
                "Credential resource is outside the isolated runtime"
            )
        return self._paths[resource_id]

    def _transaction(self, transaction) -> _CredentialTransaction:
        if (
            type(transaction) is not _CredentialTransaction
            or transaction.run_id != self.configuration.run_id
            or not transaction.active
            or id(transaction) not in self._transactions
        ):
            raise IsolatedRpcCredentialError(
                "Credential transaction is not active for this run"
            )
        return transaction

    def _handle(self, handle) -> _OpenCredential:
        opened = self._open.get(id(handle))
        if opened is None or opened.handle is not handle:
            raise IsolatedRpcCredentialError(
                "Credential handle is not owned by this store"
            )
        self._transaction(opened.transaction)
        return opened

    def _canonical_descriptor(self, handle, expected: dict) -> bool:
        try:
            return self._api.descriptor(handle) == expected
        except (OSError, RuntimeError, TypeError, ValueError):
            return False

    def _identity(self, handle, path: str, descriptor: dict) -> dict:
        native = self._api.identity(handle)
        if (
            type(native) is not dict
            or native.get("is_disk") is not True
            or native.get("is_reparse") is not False
            or native.get("delete_pending") is not False
            or native.get("is_directory") is not False
            or native.get("hard_link_count") != 1
            or self._api.verify_exact_handle_path(handle, path) is not True
            or self._api.descriptor(handle) != descriptor
        ):
            raise IsolatedRpcCredentialError(
                "Credential file identity or ACL is unsafe"
            )
        object_id = native.get("object_id")
        if (
            type(object_id) is not tuple
            or len(object_id) != 2
            or type(object_id[0]) is not int
            or type(object_id[1]) is not str
            or re.fullmatch(r"[0-9a-f]{32}", object_id[1]) is None
        ):
            raise IsolatedRpcCredentialError(
                "Credential file identity is malformed"
            )
        descriptor_digest = hashlib.sha256(
            json.dumps(
                descriptor,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("ascii")
        ).hexdigest()
        return {
            "object_id": [object_id[0], object_id[1]],
            "volume_serial": object_id[0],
            "file_id": object_id[1],
            "is_disk": True,
            "is_directory": False,
            "is_reparse": False,
            "delete_pending": False,
            "hard_link_count": 1,
            "owner_sid": _SYSTEM_SID,
            "descriptor_sha256": descriptor_digest,
            "canonical_path": path,
            "content_sha256": hashlib.sha256(
                self._api.read_file(handle)
            ).hexdigest(),
        }

    def begin_transaction(self, run_id: str) -> _CredentialTransaction:
        if run_id != self.configuration.run_id:
            raise IsolatedRpcCredentialError(
                "Credential transaction run ID does not match"
            )
        transaction = _CredentialTransaction(run_id)
        with self._lock:
            self._transactions[id(transaction)] = transaction
        return transaction

    def create_exclusive(
        self,
        transaction,
        path: str,
        *,
        resource_id: str,
        acl_profile: str,
    ):
        active = self._transaction(transaction)
        expected_path, expected_profile, role = self._resource(resource_id)
        if (
            type(path) is not str
            or PureWindowsPath(path) != PureWindowsPath(expected_path)
            or acl_profile != expected_profile
            or any(item.resource_id == resource_id for item in active.resources)
        ):
            raise IsolatedRpcCredentialError(
                "Credential creation path or ACL is not authorized"
            )
        parent_path = str(PureWindowsPath(path).parent)
        parent_profile = "miner-readonly" if role == "miner" else "core-readonly"
        parent_descriptor = self._descriptor(parent_profile)
        parent = self._api.open_handle(
            parent_path,
            self._api.FILE_READ_ATTRIBUTES | self._api.READ_CONTROL,
        )
        try:
            parent_identity = self._api.identity(parent)
            if (
                self._api.verify_exact_handle_path(parent, parent_path) is not True
                or parent_identity.get("is_disk") is not True
                or parent_identity.get("is_directory") is not True
                or parent_identity.get("is_reparse") is not False
                or parent_identity.get("delete_pending") is not False
                or self._api.descriptor(parent) != parent_descriptor
            ):
                raise IsolatedRpcCredentialError(
                    "Credential parent directory identity or ACL is unsafe"
                )
            descriptor = self._descriptor(acl_profile)
            handle, object_id = self._api.create_protected_file(
                path,
                descriptor,
                parent_identity["object_id"],
            )
        finally:
            self._api.close_handle(parent)
        created = _CreatedCredential(
            resource_id,
            expected_path,
            acl_profile,
            descriptor,
        )
        active.resources.append(created)
        opened = _OpenCredential(active, created, handle)
        with self._lock:
            self._open[id(handle)] = opened
        identity = self._identity(handle, expected_path, descriptor)
        if identity["object_id"] != list(object_id):
            raise IsolatedRpcCredentialError(
                "Exclusive credential creation returned a different file identity"
            )
        created.identity = identity
        return handle

    def write(self, handle, payload: bytes) -> int:
        opened = self._handle(handle)
        if type(payload) is not bytes or not payload or len(payload) > 16384:
            raise IsolatedRpcCredentialError(
                "Credential record payload size is invalid"
            )
        opened.created.expected_payload = payload
        return self._api.write_file(handle, payload)

    def flush(self, handle) -> None:
        self._handle(handle)
        self._api.flush_file(handle)

    def read(self, handle) -> bytes:
        opened = self._handle(handle)
        payload = self._api.read_file(handle)
        if type(payload) is not bytes or len(payload) > 16384:
            raise IsolatedRpcCredentialError(
                "Credential record readback is invalid"
            )
        if (
            opened.created.expected_payload is not None
            and hmac.compare_digest(
                payload,
                opened.created.expected_payload,
            )
        ):
            opened.created.readback_verified = True
        return payload

    def identity(self, handle) -> dict:
        opened = self._handle(handle)
        return self._identity(
            handle,
            opened.created.path,
            opened.created.descriptor,
        )

    def verify_acl(self, handle, acl_profile: str) -> bool:
        opened = self._handle(handle)
        return (
            acl_profile == opened.created.acl_profile
            and self._canonical_descriptor(
                handle,
                opened.created.descriptor,
            )
        )

    def close(self, handle) -> None:
        opened = self._handle(handle)
        self._api.close_handle(handle)
        with self._lock:
            self._open.pop(id(handle), None)

    def inspect_identity(self, path: str) -> dict | None:
        matching = [
            (resource_id, values)
            for resource_id, values in self._paths.items()
            if PureWindowsPath(path) == PureWindowsPath(values[0])
        ]
        if len(matching) != 1:
            raise IsolatedRpcCredentialError(
                "Credential recovery path is outside the signed runtime"
            )
        resource_id, (expected_path, acl_profile, _) = matching[0]
        try:
            handle = self._api.open_handle(
                expected_path,
                self._api.GENERIC_READ
                | self._api.READ_CONTROL
                | self._api.FILE_READ_ATTRIBUTES,
                share_mode=self._api.FILE_SHARE_READ_WRITE,
            )
        except (OSError, RuntimeError) as exc:
            if (
                isinstance(exc, FileNotFoundError)
                or getattr(exc, "winerror", None) in {2, 3}
                or getattr(exc, "native_status", None)
                in {0xC0000034, 0xC000003A}
            ):
                return None
            raise
        try:
            descriptor = self._descriptor(acl_profile)
            identity = self._identity(handle, expected_path, descriptor)
            return identity
        finally:
            self._api.close_handle(handle)

    def read_verified(
        self,
        path: str,
        *,
        resource_id: str,
        acl_profile: str,
    ) -> dict:
        expected_path, expected_profile, _ = self._resource(resource_id)
        if (
            PureWindowsPath(path) != PureWindowsPath(expected_path)
            or acl_profile != expected_profile
        ):
            raise IsolatedRpcCredentialError(
                "Credential retrieval path or ACL is not authorized"
            )
        handle = self._api.open_handle(
            expected_path,
            self._api.GENERIC_READ
            | self._api.READ_CONTROL
            | self._api.FILE_READ_ATTRIBUTES,
            share_mode=self._api.FILE_SHARE_READ_WRITE,
        )
        try:
            descriptor = self._descriptor(acl_profile)
            payload = self._api.read_file(handle)
            if type(payload) is not bytes or len(payload) > 16384:
                raise IsolatedRpcCredentialError(
                    "Credential record size is invalid"
                )
            identity = self._identity(handle, expected_path, descriptor)
            identity["content_sha256"] = hashlib.sha256(payload).hexdigest()
            return {"identity": identity, "payload": payload}
        finally:
            self._api.close_handle(handle)

    def delete_if_identity_matches(
        self,
        path: str,
        identity: dict,
    ) -> bool:
        matched = [
            values
            for values in self._paths.values()
            if PureWindowsPath(path) == PureWindowsPath(values[0])
        ]
        if (
            len(matched) != 1
            or type(identity) is not dict
            or type(identity.get("object_id")) is not list
            or len(identity["object_id"]) != 2
            or type(identity.get("content_sha256")) is not str
            or _SHA256.fullmatch(identity["content_sha256"]) is None
        ):
            raise IsolatedRpcCredentialError(
                "Credential cleanup identity is invalid"
            )
        _, acl_profile, _ = matched[0]
        descriptor = self._descriptor(acl_profile)
        return self._api.delete_if_identity(
            path,
            tuple(identity["object_id"]),
            expected_sha256=identity["content_sha256"],
            expected_descriptor=descriptor,
        )

    def commit_transaction(self, transaction) -> None:
        active = self._transaction(transaction)
        expected = set(self._paths)
        if (
            {item.resource_id for item in active.resources} != expected
            or any(
                item.expected_payload is None
                or not item.readback_verified
                for item in active.resources
            )
        ):
            raise IsolatedRpcCredentialError(
                "Credential transaction is incomplete"
            )
        if any(opened.transaction is active for opened in self._open.values()):
            raise IsolatedRpcCredentialError(
                "Credential transaction has open file handles"
            )
        active.active = False
        self._transactions.pop(id(active), None)

    def rollback_transaction(
        self,
        transaction,
    ) -> dict[str, str]:
        active = self._transaction(transaction)
        outcomes = {}
        for opened in tuple(self._open.values()):
            if opened.transaction is active:
                self.close(opened.handle)
        for item in reversed(active.resources):
            current = self.inspect_identity(item.path)
            if current is None:
                outcomes[item.resource_id] = "CLEANED"
                continue
            if (
                current.get("object_id") != item.identity.get("object_id")
                or current.get("descriptor_sha256")
                != item.identity.get("descriptor_sha256")
            ):
                outcomes[item.resource_id] = "RECOVERY_REQUIRED"
                continue
            try:
                snapshot = self.read_verified(
                    item.path,
                    resource_id=item.resource_id,
                    acl_profile=item.acl_profile,
                )
            except (OSError, RuntimeError, TypeError, ValueError):
                outcomes[item.resource_id] = "RECOVERY_REQUIRED"
                continue
            payload = snapshot.get("payload")
            if (
                type(payload) is not bytes
                or (
                    item.expected_payload is None
                    and payload
                )
                or (
                    item.expected_payload is not None
                    and (
                        len(payload) > len(item.expected_payload)
                        or not item.expected_payload.startswith(payload)
                    )
                )
            ):
                outcomes[item.resource_id] = "RECOVERY_REQUIRED"
                continue
            current = snapshot["identity"]
            if not self.delete_if_identity_matches(item.path, current):
                outcomes[item.resource_id] = "RECOVERY_REQUIRED"
                continue
            if self.inspect_identity(item.path) is not None:
                outcomes[item.resource_id] = "RECOVERY_REQUIRED"
                continue
            outcomes[item.resource_id] = "CLEANED"
        active.active = False
        self._transactions.pop(id(active), None)
        return outcomes


class ProcessIdentityProvider(Protocol):
    def current_process_sid(self) -> str: ...


def create_credential_material(configuration) -> IsolatedRpcCredentialMaterial:
    from config.hybrid_runtime import IsolatedTestnetRuntimeConfiguration

    if (
        type(configuration) is not IsolatedTestnetRuntimeConfiguration
        or configuration.network.name != "testnet"
    ):
        raise IsolatedRpcCredentialError(
            "Signed isolated TESTNET configuration is required"
        )
    core_password = secrets.token_urlsafe(32)
    miner_password = secrets.token_urlsafe(32)
    if core_password == miner_password:
        raise IsolatedRpcCredentialError(
            "Independent RPC credential generation failed"
        )
    return IsolatedRpcCredentialMaterial(
        core_username=configuration.core_rpc_identity,
        core_password=core_password,
        core_salt=secrets.token_bytes(16).hex(),
        miner_username=configuration.miner_rpc_identity,
        miner_password=miner_password,
        miner_salt=secrets.token_bytes(16).hex(),
    )


def _rpcauth(username: str, password: str, salt: str) -> str:
    digest = hmac.new(
        salt.encode("ascii"),
        password.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    return f"{username}:{salt}${digest}"


def _records(configuration, material) -> tuple[ProtectedCredentialRecord, ...]:
    from config.hybrid_runtime import IsolatedTestnetRuntimeConfiguration
    from config.rpc_policy import CORE_OWNER_BITCOIND_RPC_WHITELIST, MINER_RPC_METHODS

    if (
        type(configuration) is not IsolatedTestnetRuntimeConfiguration
        or type(material) is not IsolatedRpcCredentialMaterial
        or configuration.network.name != "testnet"
        or material.core_username != configuration.core_rpc_identity
        or material.miner_username != configuration.miner_rpc_identity
        or material.core_username == material.miner_username
        or not _PASSWORD.fullmatch(material.core_password)
        or not _PASSWORD.fullmatch(material.miner_password)
        or material.core_password == material.miner_password
        or not _SALT.fullmatch(material.core_salt)
        or not _SALT.fullmatch(material.miner_salt)
        or material.core_salt == material.miner_salt
    ):
        raise IsolatedRpcCredentialError(
            "RPC credential material does not match the isolated run"
        )

    core_directory = configuration.resources["core_config"]
    miner_directory = configuration.resources["miner_config"]
    config_directory = configuration.resources["core_config"]
    core_auth = _rpcauth(
        material.core_username,
        material.core_password,
        material.core_salt,
    )
    miner_auth = _rpcauth(
        material.miner_username,
        material.miner_password,
        material.miner_salt,
    )
    core_methods = ",".join(sorted(CORE_OWNER_BITCOIND_RPC_WHITELIST))
    miner_methods = ",".join(sorted(MINER_RPC_METHODS))
    core_config = "\n".join((
        "server=1",
        "chain=" + configuration.network.chain_id,
        "[vaqyron-testnet]",
        "rpcbind=127.0.0.1",
        "rpcallowip=127.0.0.1",
        "rpcport=" + str(configuration.rpc_port),
        "port=" + str(configuration.p2p_port),
        'walletdir="' + str(configuration.resources["wallet_root"]) + '"',
        'debuglogfile="' + str(
            configuration.resources["core_logs"] / "debug.log"
        ) + '"',
        "rpcwhitelistdefault=1",
        "rpcauth=" + core_auth,
        "rpcauth=" + miner_auth,
        "rpcwhitelist=" + material.core_username + ":" + core_methods,
        "rpcwhitelist=" + material.miner_username + ":" + miner_methods,
        "",
    )).encode("ascii")
    return (
        ProtectedCredentialRecord(
            _CORE_RESOURCE,
            str(core_directory / "core-rpc.credentials"),
            "core-credential-file",
            f"{material.core_username}:{material.core_password}".encode(
                "ascii"
            ),
        ),
        ProtectedCredentialRecord(
            _MINER_RESOURCE,
            str(miner_directory / "miner-rpc.credentials"),
            "miner-credential-file",
            f"{material.miner_username}:{material.miner_password}".encode(
                "ascii"
            ),
        ),
        ProtectedCredentialRecord(
            _CONFIG_RESOURCE,
            str(config_directory / "vaqyron.conf"),
            "core-config-file",
            core_config,
        ),
    )


class IsolatedRpcCredentialProvider:
    def __init__(
        self,
        configuration,
        store: ProtectedCredentialStore,
        identity_provider: ProcessIdentityProvider,
        *,
        diagnostics=None,
    ) -> None:
        from config.hybrid_runtime import (
            IsolatedTestnetRuntimeConfiguration,
            require_supported_runtime_configuration,
        )

        if (
            type(configuration) is not IsolatedTestnetRuntimeConfiguration
            or configuration.network.name != "testnet"
            or not callable(getattr(identity_provider, "current_process_sid", None))
            or type(getattr(store, "native_provenance", None)) is not bool
        ):
            raise IsolatedRpcCredentialError(
                "Isolated TESTNET credential dependencies are invalid"
            )
        try:
            require_supported_runtime_configuration(configuration)
        except (TypeError, ValueError, RuntimeError) as exc:
            raise IsolatedRpcCredentialError(
                "Isolated TESTNET configuration is not verified"
            ) from exc
        self.configuration = configuration
        self.store = store
        self.identity_provider = identity_provider
        self.diagnostics = diagnostics
        self._retrieval_lock = threading.Lock()
        self._consumed_retrieval_tokens: set[str] = set()

    def matches_hybrid_runtime(self, configuration) -> bool:
        from config.hybrid_runtime import (
            HybridRuntimeConfiguration,
            is_supported_runtime_configuration,
        )

        if (
            type(configuration) is not HybridRuntimeConfiguration
            or not is_supported_runtime_configuration(configuration)
        ):
            return False
        service_sids = dict(self.configuration.runtime_plan.service_sids)
        return (
            configuration.network.name == "testnet"
            and configuration.network.chain_id
            == self.configuration.network.chain_id
            and configuration.network.genesis_hash
            == self.configuration.network.genesis_hash
            and configuration.rpc_host == self.configuration.rpc_host
            and configuration.rpc_port == self.configuration.rpc_port
            and configuration.core_rpc_identity
            == self.configuration.core_rpc_identity
            and configuration.miner_rpc_identity
            == self.configuration.miner_rpc_identity
            and configuration.wallet_name == self.configuration.wallet_name
            and str(configuration.resources["core_config"]).casefold()
            == str(self.configuration.resources["core_config"]).casefold()
            and str(configuration.resources["core_data"]).casefold()
            == str(self.configuration.resources["core_data"]).casefold()
            and str(configuration.resources["wallet_root"]).casefold()
            == str(self.configuration.resources["wallet_root"]).casefold()
            and str(configuration.resources["core_credentials"]).casefold()
            == str(self.configuration.resources["core_credentials"]).casefold()
            and str(configuration.resources["miner_credentials"]).casefold()
            == str(self.configuration.resources["miner_credentials"]).casefold()
            and configuration.core_service_sid == service_sids["core"]
            and configuration.miner_service_sid == service_sids["miner"]
        )

    def verify_provisioned(self, session) -> bool:
        from installer.hybrid_activation_gate import (
            IsolatedTestnetActivationSession,
            require_verified_activation,
        )

        if (
            type(session) is not IsolatedTestnetActivationSession
            or session.configuration is not self.configuration
            or session.authorization_type != "execution"
            or session.ledger.run_id != self.configuration.run_id
        ):
            raise IsolatedRpcCredentialError(
                "Signed isolated TESTNET startup authorization is required"
            )
        try:
            core_resource = self.configuration.authorizations.execution.resource(
                _CORE_RESOURCE
            )
            require_verified_activation(
                session.issue("rpc-connect", core_resource.locator)
            )
            pending = {
                item["resource_id"]: item
                for item in session.ledger.pending_resources()
            }
            verified = {}
            for resource_id, acl_profile in (
                (_CORE_RESOURCE, "core-credential-file"),
                (_MINER_RESOURCE, "miner-credential-file"),
                (_CONFIG_RESOURCE, "core-config-file"),
            ):
                entry = pending.get(resource_id)
                resource = self.configuration.authorizations.provisioning.resource(
                    resource_id
                )
                snapshot = self.store.read_verified(
                    resource.locator,
                    resource_id=resource_id,
                    acl_profile=acl_profile,
                )
                identity = snapshot.get("identity")
                payload = snapshot.get("payload")
                if (
                    type(entry) is not dict
                    or entry.get("owner_id") != session.ledger.owner_id
                    or entry.get("owner_sid") != _SYSTEM_SID
                    or entry.get("status") != "OWNED"
                    or type(identity) is not dict
                    or identity != entry.get("actual_identity")
                    or type(payload) is not bytes
                    or hashlib.sha256(payload).hexdigest()
                    != identity.get("content_sha256")
                ):
                    raise IsolatedRpcCredentialError(
                        "Isolated TESTNET credential ownership is not verified"
                    )
                verified[resource_id] = payload
            identities = []
            for resource_id, expected_username in (
                (_CORE_RESOURCE, self.configuration.core_rpc_identity),
                (_MINER_RESOURCE, self.configuration.miner_rpc_identity),
            ):
                username, separator, password = verified[
                    resource_id
                ].decode("ascii").partition(":")
                if (
                    not separator
                    or username != expected_username
                    or not _PASSWORD.fullmatch(password)
                ):
                    raise IsolatedRpcCredentialError(
                        "Isolated TESTNET credential record is invalid"
                    )
                identities.append((username, password))
            if identities[0][1] == identities[1][1]:
                raise IsolatedRpcCredentialError(
                    "Core and Miner credentials are not distinct"
                )
            config = verified[_CONFIG_RESOURCE].decode("ascii")
            required = (
                "server=1",
                "chain=" + self.configuration.network.chain_id,
                "rpcbind=127.0.0.1",
                "rpcallowip=127.0.0.1",
                "rpcport=" + str(self.configuration.rpc_port),
            )
            config_lines = config.splitlines()
            auth_lines = [
                line for line in config_lines if line.startswith("rpcauth=")
            ]
            if (
                any(line not in config_lines for line in required)
                or len(auth_lines) != 2
                or not any(
                    line.startswith(
                        "rpcauth="
                        + self.configuration.core_rpc_identity
                        + ":"
                    )
                    for line in config_lines
                )
                or not any(
                    line.startswith(
                        "rpcauth="
                        + self.configuration.miner_rpc_identity
                        + ":"
                    )
                    for line in config_lines
                )
            ):
                raise IsolatedRpcCredentialError(
                    "Isolated TESTNET Core RPC configuration is invalid"
                )
            return True
        except (
            IsolatedRpcCredentialError,
            OSError,
            RuntimeError,
            TypeError,
            UnicodeDecodeError,
            ValueError,
        ):
            self._record_failure("credential-startup", "rejected")
            raise IsolatedRpcCredentialError(
                "Isolated TESTNET credential startup verification failed"
            ) from None

    def provision(self, session, material: IsolatedRpcCredentialMaterial) -> dict:
        from installer.hybrid_activation_gate import (
            IsolatedTestnetActivationSession,
            require_verified_activation,
        )

        if (
            type(session) is not IsolatedTestnetActivationSession
            or session.configuration is not self.configuration
            or session.authorization_type != "provisioning"
            or session.ledger.run_id != self.configuration.run_id
        ):
            raise IsolatedRpcCredentialError(
                "Signed run-scoped provisioning authorization is required"
            )
        self._require_system_identity()
        records = _records(self.configuration, material)
        operation_by_resource = {
            _CORE_RESOURCE: "core-credential-provision",
            _MINER_RESOURCE: "miner-credential-provision",
            _CONFIG_RESOURCE: "core-config-provision",
        }
        created = []
        begun = []
        transaction = self.store.begin_transaction(
            self.configuration.run_id
        )
        try:
            for record in records:
                resource = session.authorization.resource(record.resource_id)
                component = resource.component
                session.ledger.begin_create(
                    session.authorization,
                    component=component,
                    resource_id=record.resource_id,
                )
                begun.append(record.resource_id)
                evidence = require_verified_activation(
                    session.issue(
                        operation_by_resource[record.resource_id],
                        record.path,
                    )
                )
                handle = self.store.create_exclusive(
                    transaction,
                    record.path,
                    resource_id=record.resource_id,
                    acl_profile=record.acl_profile,
                )
                try:
                    if self.store.verify_acl(
                        handle,
                        record.acl_profile,
                    ) is not True:
                        raise IsolatedRpcCredentialError(
                            "Protected credential ACL verification failed"
                        )
                    identity = self.store.identity(handle)
                    session.ledger.record_create_identity(
                        session.authorization,
                        component=component,
                        resource_id=record.resource_id,
                        actual_identity=identity,
                    )
                    written = self.store.write(handle, record.payload)
                    if (
                        type(written) is not int
                        or written != len(record.payload)
                    ):
                        raise IsolatedRpcCredentialError(
                            "Protected credential write was incomplete"
                        )
                    self.store.flush(handle)
                    written_identity = self.store.identity(handle)
                    stable_identity = {
                        key: value
                        for key, value in identity.items()
                        if key != "content_sha256"
                    }
                    stable_written_identity = {
                        key: value
                        for key, value in written_identity.items()
                        if key != "content_sha256"
                    }
                    if (
                        self.store.read(handle) != record.payload
                        or self.store.verify_acl(
                            handle,
                            record.acl_profile,
                        ) is not True
                        or stable_written_identity != stable_identity
                    ):
                        raise IsolatedRpcCredentialError(
                            "Protected credential verification failed"
                        )
                    identity = dict(written_identity)
                    if (
                        identity.get("content_sha256")
                        != hashlib.sha256(record.payload).hexdigest()
                    ):
                        raise IsolatedRpcCredentialError(
                            "Protected credential content digest changed"
                        )
                    session.ledger.record_created(record.resource_id, identity)
                    created.append((record, identity))
                    if evidence.canonical_target != record.path:
                        raise IsolatedRpcCredentialError(
                            "Credential activation target changed"
                        )
                finally:
                    self.store.close(handle)
            self.store.commit_transaction(transaction)
            return {
                "run_id": self.configuration.run_id,
                "resources": tuple(
                    (record.resource_id, record.path, identity["content_sha256"])
                    for record, identity in created
                ),
                "persisted": self.store.native_provenance,
                "simulated": not self.store.native_provenance,
            }
        except (
            IsolatedRpcCredentialError,
            OSError,
            RuntimeError,
            TypeError,
            ValueError,
        ) as exc:
            self._record_failure("credential-provision", "rejected")
            try:
                self.store.rollback_transaction(transaction)
                if begun:
                    rollback = session.ledger.record_transaction_rollback(
                        session.authorization,
                        resource_ids=tuple(begun),
                        inspect_identity=self.store.inspect_identity,
                    )
                    if any(
                        status != "CLEANED"
                        for status in rollback.values()
                    ):
                        self._record_failure(
                            "credential-rollback",
                            "recovery-required",
                        )
                        raise IsolatedRpcCredentialError(
                            "Credential transaction requires separately authorized recovery"
                        )
            except (OSError, RuntimeError, TypeError, ValueError):
                self._record_failure(
                    "credential-rollback",
                    "recovery-required",
                )
                raise IsolatedRpcCredentialError(
                    "Credential transaction requires separately authorized recovery"
                ) from None
            if isinstance(exc, IsolatedRpcCredentialError):
                raise
            raise IsolatedRpcCredentialError(
                "Run-scoped credential provisioning failed"
            ) from None

    def retrieve(
        self,
        evidence,
        *,
        role: str,
    ) -> tuple[str, str]:
        from installer.hybrid_activation_gate import require_verified_activation

        if type(role) is not str or role not in {"core", "miner"}:
            raise IsolatedRpcCredentialError("Credential role is invalid")
        try:
            verified = require_verified_activation(evidence)
        except (TypeError, ValueError, RuntimeError) as exc:
            raise IsolatedRpcCredentialError(
                "Signed RPC activation evidence is required"
            ) from exc
        if (
            verified.configuration is not self.configuration
            or verified.authorization_type != "execution"
            or verified.operation not in {"rpc-connect", "mining-authorize"}
            or (role == "core" and verified.operation != "rpc-connect")
            or (
                role == "miner"
                and verified.operation not in {"rpc-connect", "mining-authorize"}
            )
        ):
            raise IsolatedRpcCredentialError(
                "Credential access is outside the signed run scope"
            )
        nonce = getattr(verified, "_operation_nonce", None)
        if type(nonce) is not str:
            raise IsolatedRpcCredentialError(
                "Credential activation replay binding is invalid"
            )
        with self._retrieval_lock:
            if nonce in self._consumed_retrieval_tokens:
                raise IsolatedRpcCredentialError(
                    "Credential activation replay is rejected"
                )
            self._consumed_retrieval_tokens.add(nonce)
        expected_sid = dict(self.configuration.runtime_plan.service_sids)[role]
        self._require_identity(expected_sid)
        resource_id = _CORE_RESOURCE if role == "core" else _MINER_RESOURCE
        resource = self.configuration.authorizations.execution.resource(
            resource_id
        )
        if (
            verified.resource_id != resource_id
            or verified.canonical_target != resource.locator
        ):
            raise IsolatedRpcCredentialError(
                "Credential resource binding is invalid"
            )
        pending = {
            item["resource_id"]: item
            for item in verified.session.ledger.pending_resources()
        }
        entry = pending.get(resource_id)
        if (
            type(entry) is not dict
            or entry.get("owner_id") != verified.session.ledger.owner_id
            or entry.get("owner_sid") != _SYSTEM_SID
            or entry.get("status") != "OWNED"
        ):
            raise IsolatedRpcCredentialError(
                "Credential ownership is not verified"
            )
        snapshot = self.store.read_verified(
            resource.locator,
            resource_id=resource_id,
            acl_profile=(
                "core-credential-file"
                if role == "core"
                else "miner-credential-file"
            ),
        )
        identity = snapshot.get("identity") if type(snapshot) is dict else None
        payload = snapshot.get("payload") if type(snapshot) is dict else None
        if (
            type(identity) is not dict
            or identity != entry.get("actual_identity")
            or type(payload) is not bytes
            or hashlib.sha256(payload).hexdigest()
            != identity.get("content_sha256")
        ):
            raise IsolatedRpcCredentialError(
                "Credential record ownership or integrity verification failed"
            )
        try:
            username, separator, password = payload.decode("ascii").partition(":")
        except UnicodeDecodeError as exc:
            raise IsolatedRpcCredentialError(
                "Credential record encoding is invalid"
            ) from exc
        expected_username = (
            self.configuration.core_rpc_identity
            if role == "core"
            else self.configuration.miner_rpc_identity
        )
        if (
            not separator
            or username != expected_username
            or not _PASSWORD.fullmatch(password)
        ):
            raise IsolatedRpcCredentialError(
                "Credential record identity is invalid"
            )
        return username, password

    def read_for_operation(
        self,
        session,
        *,
        role: str,
        operation: str,
    ) -> tuple[str, str]:
        from installer.hybrid_activation_gate import (
            IsolatedTestnetActivationSession,
        )

        if (
            type(session) is not IsolatedTestnetActivationSession
            or session.configuration is not self.configuration
            or session.authorization_type != "execution"
            or session.ledger.run_id != self.configuration.run_id
            or type(role) is not str
            or role not in {"core", "miner"}
            or type(operation) is not str
            or operation not in {"rpc-connect", "mining-authorize"}
            or (role == "core" and operation != "rpc-connect")
        ):
            raise IsolatedRpcCredentialError(
                "Signed isolated TESTNET credential consumer is invalid"
            )
        resource_id = _CORE_RESOURCE if role == "core" else _MINER_RESOURCE
        resource = self.configuration.authorizations.execution.resource(
            resource_id
        )
        try:
            evidence = session.issue(operation, resource.locator)
            return self.retrieve(evidence, role=role)
        except (OSError, RuntimeError, TypeError, ValueError):
            self._record_failure("credential-consumer", "rejected")
            raise IsolatedRpcCredentialError(
                "Signed isolated TESTNET credential access failed"
            ) from None

    def recover(self, session, resource_ids: tuple[str, ...]) -> dict[str, str]:
        from installer.hybrid_activation_gate import (
            IsolatedTestnetActivationSession,
            require_verified_activation,
        )

        operations = {
            _CORE_RESOURCE: ("core-credential-recovery", _CORE_RESOURCE),
            _MINER_RESOURCE: ("miner-credential-recovery", _MINER_RESOURCE),
            _CONFIG_RESOURCE: ("core-config-recovery", _CONFIG_RESOURCE),
        }
        if (
            type(session) is not IsolatedTestnetActivationSession
            or session.configuration is not self.configuration
            or session.authorization_type != "recovery"
            or type(resource_ids) is not tuple
            or not resource_ids
            or any(type(resource_id) is not str for resource_id in resource_ids)
            or len(set(resource_ids)) != len(resource_ids)
            or any(resource_id not in operations for resource_id in resource_ids)
            or session.ledger.run_id != self.configuration.run_id
        ):
            raise IsolatedRpcCredentialError(
                "Separately signed run-scoped recovery authorization is required"
            )
        self._require_system_identity()
        for resource_id in resource_ids:
            resource = session.authorization.resource(resource_id)
            operation, _ = operations[resource_id]
            evidence = require_verified_activation(
                session.issue(operation, resource.locator)
            )
            if (
                evidence.authorization_type != "recovery"
                or evidence.resource_id != resource_id
            ):
                raise IsolatedRpcCredentialError(
                    "Credential recovery scope is invalid"
                )
        try:
            return session.ledger.recover(
                inspect_identity=self.store.inspect_identity,
                delete_if_identity_matches=(
                    self.store.delete_if_identity_matches
                ),
                resource_ids=resource_ids,
            )
        except (OSError, RuntimeError, TypeError, ValueError):
            self._record_failure("credential-recovery", "rejected")
            raise IsolatedRpcCredentialError(
                "Run-scoped credential recovery failed"
            ) from None

    def _require_system_identity(self) -> None:
        self._require_identity(_SYSTEM_SID)

    def _require_identity(self, expected_sid: str) -> None:
        try:
            actual_sid = self.identity_provider.current_process_sid()
        except (OSError, RuntimeError, TypeError, ValueError):
            raise IsolatedRpcCredentialError(
                "Process identity could not be verified"
            ) from None
        if actual_sid != expected_sid:
            raise IsolatedRpcCredentialError(
                "Process identity is not authorized for credential access"
            )

    def _record_failure(self, stage: str, outcome: str) -> None:
        if self.diagnostics is None:
            return
        self.diagnostics.record(
            stage,
            outcome,
            reason="Run-scoped credential operation failed",
        )
