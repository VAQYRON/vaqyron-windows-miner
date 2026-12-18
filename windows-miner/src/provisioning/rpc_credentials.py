from __future__ import annotations

from provisioning.native_trial_activation import native_gate_enabled

import base64
import ctypes
import hashlib
import hmac
import os
import re
import secrets
import stat
import tempfile
from dataclasses import dataclass, field
from pathlib import Path


CORE_USERNAME = "vaqyron-core-owner"
MINER_USERNAME = "vaqyron-independent-miner"
MINER_WHITELIST = (
    "getaddressinfo","getblock","getblockchaininfo","getblockhash",
    "getblocktemplate","getmininginfo","getwalletinfo","submitblock",
)
CORE_WHITELIST = (
    "getblockchaininfo",
    "getblockhash",
    "getmininginfo",
    "stop",
    "backupwallet",
    "createwallet",
    "getaddressinfo",
    "getnewaddress",
    "getwalletinfo",
    "listwalletdir",
    "listwallets",
    "loadwallet",
)
CORE_FUTURE_WALLET_WHITELIST = (
    "backupwallet",
    "createwallet",
    "getaddressinfo",
    "getnewaddress",
    "getwalletinfo",
    "listwalletdir",
    "loadwallet",
)


class RpcCredentialError(RuntimeError):
    pass


@dataclass(frozen=True)
class RpcCredentials:
    core_username: str
    core_password: str = field(repr=False)
    core_rpcauth: str
    miner_username: str
    miner_password: str = field(repr=False)
    miner_rpcauth: str
    miner_whitelist: tuple[str, ...]
    core_salt: str = field(default="", repr=False)
    miner_salt: str = field(default="", repr=False)


@dataclass(frozen=True)
class ProtectedRpcConfiguration:
    core_username: str
    miner_username: str
    core_rpcauth: str
    miner_rpcauth: str
    core_whitelist: tuple[str, ...]
    miner_whitelist: tuple[str, ...]


def load_protected_rpc_configuration(
    path: str | os.PathLike[str],
    *,
    core_owner_sid: str | None = None,
) -> ProtectedRpcConfiguration:
    """Load and validate the installed protected Core RPC config without logging secrets."""
    if not isinstance(path, (str, os.PathLike)):
        raise RpcCredentialError("protected RPC configuration path is missing")
    configured = Path(path)
    if not configured.is_absolute():
        raise RpcCredentialError("protected RPC configuration path is not absolute")
    pure = configured.as_posix()
    if ".." in configured.parts:
        raise RpcCredentialError("protected RPC configuration path is unsafe")
    try:
        info = configured.lstat()
        content = configured.read_text(encoding="ascii")
    except (OSError, UnicodeDecodeError) as exc:
        raise RpcCredentialError("protected RPC configuration unavailable") from exc
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 16 * 1024:
        raise RpcCredentialError("protected RPC configuration is not a safe regular file")

    directives: dict[str, list[str]] = {}
    for line in content.splitlines():
        line = line.strip()
        if not line:
            continue
        if "=" not in line:
            raise RpcCredentialError("protected RPC configuration directive is malformed")
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not key or not value:
            raise RpcCredentialError("protected RPC configuration directive is incomplete")
        directives.setdefault(key, []).append(value)

    rpcauth = directives.get("rpcauth", [])
    if len(rpcauth) != 2 or any(len(item) > 1024 for item in rpcauth):
        raise RpcCredentialError("protected RPC authentication directives are missing or duplicate")
    core_auth = [item for item in rpcauth if item.startswith(CORE_USERNAME + ":")]
    miner_auth = [item for item in rpcauth if item.startswith(MINER_USERNAME + ":")]
    if len(core_auth) != 1 or len(miner_auth) != 1:
        raise RpcCredentialError("protected RPC identities are invalid")

    whitelist_default = directives.get("rpcwhitelistdefault", [])
    if whitelist_default != ["1"]:
        raise RpcCredentialError("protected RPC whitelist default is unsafe")
    whitelist_lines = directives.get("rpcwhitelist", [])
    if len(whitelist_lines) != 2:
        raise RpcCredentialError("protected RPC whitelist is incomplete")
    core_lines = [item for item in whitelist_lines if item.startswith(CORE_USERNAME + ":")]
    miner_lines = [item for item in whitelist_lines if item.startswith(MINER_USERNAME + ":")]
    if len(core_lines) != 1 or len(miner_lines) != 1:
        raise RpcCredentialError("protected RPC whitelist identities are invalid")
    core_methods = tuple(core_lines[0].split(":", 1)[1].split(","))
    if (
        tuple(sorted(core_methods)) != tuple(sorted(CORE_WHITELIST))
        or len(set(core_methods)) != len(core_methods)
    ):
        raise RpcCredentialError("protected CoreOwner whitelist is unsafe")
    miner_methods = tuple(miner_lines[0].split(":", 1)[1].split(","))
    if (
        tuple(sorted(miner_methods)) != tuple(sorted(MINER_WHITELIST))
        or len(set(miner_methods)) != len(miner_methods)
    ):
        raise RpcCredentialError("protected MinerReader whitelist is not exact")
    unexpected = set(directives) - {
        "rpcauth",
        "rpcwhitelistdefault",
        "rpcwhitelist",
    }
    if unexpected:
        raise RpcCredentialError("protected RPC configuration contains unauthorized directives")
    return ProtectedRpcConfiguration(
        CORE_USERNAME,
        MINER_USERNAME,
        "rpcauth=" + core_auth[0],
        "rpcauth=" + miner_auth[0],
        tuple(sorted(core_methods)),
        tuple(sorted(miner_methods)),
    )


def generate_password() -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode("ascii")


def generate_rpcauth(username: str, password: str, salt: str | None = None) -> str:
    if username not in (CORE_USERNAME, MINER_USERNAME):
        raise RpcCredentialError("invalid RPC username")
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", password):
        raise RpcCredentialError("invalid RPC password")
    if salt is None:
        salt = secrets.token_bytes(16).hex()
    if not re.fullmatch(r"[0-9a-f]{32}", salt):
        raise RpcCredentialError("invalid RPC salt")
    digest = hmac.new(salt.encode("ascii"), password.encode("ascii"), hashlib.sha256).hexdigest()
    return f"rpcauth={username}:{salt}${digest}"


def build_rpc_credentials() -> RpcCredentials:
    core_password = generate_password()
    miner_password = generate_password()
    if core_password == miner_password:
        raise RpcCredentialError("independent RPC password collision")
    core_salt = secrets.token_bytes(16).hex()
    miner_salt = secrets.token_bytes(16).hex()
    if core_salt == miner_salt:
        raise RpcCredentialError("RPC salt collision")
    return RpcCredentials(
        CORE_USERNAME,
        core_password,
        generate_rpcauth(CORE_USERNAME, core_password, core_salt),
        MINER_USERNAME,
        miner_password,
        generate_rpcauth(MINER_USERNAME, miner_password, miner_salt),
        MINER_WHITELIST,
        core_salt,
        miner_salt,
    )


def core_rpc_auth_arguments(credentials: RpcCredentials) -> tuple[str, ...]:
    if (
        not isinstance(credentials, RpcCredentials)
        or credentials.core_username != CORE_USERNAME
        or credentials.miner_username != MINER_USERNAME
        or credentials.miner_whitelist != MINER_WHITELIST
    ):
        raise RpcCredentialError("invalid canonical RPC credential bundle")
    return (
        "-" + credentials.core_rpcauth,
        "-" + credentials.miner_rpcauth,
        "-rpcwhitelistdefault=1",
        "-rpcwhitelist=vaqyron-core-owner:" + ",".join(sorted(CORE_WHITELIST)),
        "-rpcwhitelist=vaqyron-independent-miner:" + ",".join(
            sorted(credentials.miner_whitelist)
        ),
    )


def persist_synthetic_credentials(
    root: str,
    credentials: RpcCredentials,
    allow_mutation: bool = False,
    *,
    core_sid: str | None = None,
    miner_sid: str | None = None,
    resource_policy=None,
    expected_parent_identities: dict | None = None,
) -> dict:
    if not allow_mutation:
        return {"persisted": False, "execution": "disabled"}
    if not root or root.startswith(("\\\\", "\\\\?\\", "\\\\.\\")):
        raise RpcCredentialError("unsafe credential destination")
    if core_sid is None or miner_sid is None:
        raise RpcCredentialError("synthetic account identities are required")
    destination = Path(root).resolve()
    temporary_root = Path(tempfile.gettempdir()).resolve()
    try:
        common_root = os.path.commonpath((str(temporary_root), str(destination)))
        if os.path.normcase(common_root) != os.path.normcase(str(temporary_root)):
            raise RpcCredentialError("synthetic credentials must remain in a temporary directory")
    except ValueError:
        raise RpcCredentialError("unsafe credential destination") from None
    if destination == temporary_root:
        raise RpcCredentialError("synthetic credentials require a dedicated temporary directory")

    try:
        from provisioning.acl_policy import resource_path_map

        paths = resource_path_map(str(destination))
        for parent in {
            Path(paths["miner-rpc.credentials"]).parent,
            Path(paths["rpc-authentication.conf"]).parent,
        }:
            parent.mkdir(parents=True, exist_ok=True)
        boundary = SyntheticFilesystemCredentialBoundary()
        result = persist_protected_credentials(
            str(destination),
            credentials,
            core_sid,
            miner_sid,
            boundary,
            resource_policy=resource_policy,
            expected_parent_identities=expected_parent_identities,
        )
    except RpcCredentialError:
        raise
    except Exception:
        raise RpcCredentialError("synthetic protected credential persistence failed") from None
    return {
        **result,
        "miner_file": paths["miner-rpc.credentials"],
        "core_file": paths["core-rpc.credentials"],
        "owner_file": paths["rpc-authentication.conf"],
    }


class SyntheticProtectedCredentialBoundary:
    def __init__(self):
        self.files = {}
        self._handles = {}
        self._next_id = 1
        self.calls = []
        self.failures = {}

    def _fails(self, operation):
        count = sum(1 for name in self.calls if name == operation)
        return count in self.failures.get(operation, set())

    def create_exclusive(self, path, descriptor, expected_parent_identity=None):
        self.calls.append("create")
        if path in self.files:
            raise FileExistsError("protected credential already exists")
        if self._fails("create"):
            raise OSError("synthetic create failure")
        identity = ("synthetic-volume", self._next_id)
        handle = self._next_id
        self._next_id += 1
        self.files[path] = {
            "identity": identity,
            "descriptor": descriptor,
            "data": bytearray(),
            "flushed": False,
            "closed": False,
        }
        self._handles[handle] = path
        self.calls.append("create-after-object")
        if self._fails("create-after-object"):
            raise OSError("synthetic uncertain create failure")
        return handle

    def identity(self, handle):
        self.calls.append("identity")
        if self._fails("identity"):
            raise OSError("synthetic identity failure")
        entry = self.files[self._handles[handle]]
        self.calls.append("identity-substitution")
        if self._fails("identity-substitution"):
            entry["identity"] = ("substituted-volume", entry["identity"][1])
        return entry["identity"]

    def write(self, handle, data):
        self.calls.append("write")
        if self._fails("write"):
            return max(0, len(data) - 1)
        self.files[self._handles[handle]]["data"].extend(data)
        return len(data)

    def flush(self, handle):
        self.calls.append("flush")
        if self._fails("flush"):
            raise OSError("synthetic flush failure")
        self.files[self._handles[handle]]["flushed"] = True

    def verify_descriptor(self, handle, expected):
        self.calls.append("verify-descriptor")
        if self._fails("verify-descriptor"):
            return False
        return self.files[self._handles[handle]]["descriptor"] == expected

    def read(self, handle):
        self.calls.append("read")
        if self._fails("read"):
            raise OSError("synthetic read failure")
        return bytes(self.files[self._handles[handle]]["data"])

    def close(self, handle):
        self.calls.append("close")
        if self._fails("close"):
            raise OSError("synthetic close failure")
        self.files[self._handles[handle]]["closed"] = True

    def delete_if_identity(self, path, expected_identity):
        self.calls.append("delete")
        if self._fails("delete"):
            return False
        current = self.files.get(path)
        if current is None or current["identity"] != expected_identity:
            return False
        del self.files[path]
        return path not in self.files


class SyntheticFilesystemCredentialBoundary:
    def __init__(self):
        self.files = {}
        self._handles = {}

    @staticmethod
    def _identity(info):
        return int(info.st_dev), int(info.st_ino)

    def create_exclusive(self, path, descriptor, expected_parent_identity=None):
        parent = Path(path).parent
        parent_info = parent.lstat()
        if not stat.S_ISDIR(parent_info.st_mode) or stat.S_ISLNK(parent_info.st_mode):
            raise RpcCredentialError("synthetic credential parent is unsafe")
        if (
            expected_parent_identity is not None
            and self._identity(parent_info) != expected_parent_identity
        ):
            raise RpcCredentialError("synthetic credential parent identity mismatch")
        flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        handle = os.open(path, flags, 0o600)
        try:
            info = os.fstat(handle)
            if not stat.S_ISREG(info.st_mode):
                raise RpcCredentialError("synthetic credential object is not a regular file")
            identity = self._identity(info)
            self.files[path] = {
                "identity": identity,
                "descriptor": descriptor,
            }
            self._handles[handle] = path
            return handle
        except Exception:
            os.close(handle)
            raise

    def identity(self, handle):
        return self._identity(os.fstat(handle))

    def write(self, handle, data):
        return os.write(handle, data)

    def flush(self, handle):
        os.fsync(handle)

    def verify_descriptor(self, handle, expected):
        path = self._handles.get(handle)
        return bool(
            path is not None
            and self.files.get(path, {}).get("descriptor") == expected
        )

    def read(self, handle):
        os.lseek(handle, 0, os.SEEK_SET)
        chunks = []
        while True:
            chunk = os.read(handle, 4096)
            if not chunk:
                return b"".join(chunks)
            chunks.append(chunk)

    def close(self, handle):
        os.close(handle)
        self._handles.pop(handle, None)

    def delete_if_identity(self, path, expected_identity):
        entry = self.files.get(path)
        if entry is None or entry["identity"] != expected_identity:
            return False
        try:
            info = Path(path).lstat()
        except FileNotFoundError:
            return False
        if (
            self._identity(info) != expected_identity
            or not stat.S_ISREG(info.st_mode)
            or stat.S_ISLNK(info.st_mode)
        ):
            return False
        Path(path).unlink()
        if os.path.lexists(path):
            return False
        del self.files[path]
        return True


class WindowsProtectedCredentialBoundary:
    def __init__(self, api=None):
        from provisioning.acl_policy import _WindowsNativeApi

        self._api = api if api is not None else _WindowsNativeApi()
        self.native_provenance = bool(
            type(self._api) is _WindowsNativeApi
            and os.name == "nt"
            and ctypes.sizeof(ctypes.c_void_p) == 8
        )

    def create_exclusive(self, path, descriptor, expected_parent_identity=None):
        if expected_parent_identity is None:
            raise RpcCredentialError("protected credential parent identity is required")
        try:
            return self._api.create_protected_file(
                path,
                descriptor,
                expected_parent_identity,
            )
        except Exception:
            raise RpcCredentialError("protected credential creation failed") from None

    def identity(self, handle):
        try:
            identity = self._api.identity(handle)
        except Exception:
            raise RpcCredentialError("protected credential identity query failed") from None
        if not isinstance(identity, dict) or identity.get("object_id") in (None, ""):
            raise RpcCredentialError("protected credential identity is incomplete")
        return identity["object_id"]

    def write(self, handle, data):
        try:
            return self._api.write_file(handle, data)
        except Exception:
            raise RpcCredentialError("protected credential write failed") from None

    def flush(self, handle):
        try:
            self._api.flush_file(handle)
        except Exception:
            raise RpcCredentialError("protected credential flush failed") from None

    def verify_descriptor(self, handle, expected):
        try:
            return self._api.verify_file_descriptor(handle, expected)
        except Exception:
            raise RpcCredentialError("protected credential descriptor query failed") from None

    def read(self, handle):
        try:
            data = self._api.read_file(handle)
        except Exception:
            raise RpcCredentialError("protected credential read failed") from None
        if not isinstance(data, bytes):
            raise RpcCredentialError("protected credential read returned invalid data")
        return data

    def close(self, handle):
        try:
            self._api.close_handle(handle)
        except Exception:
            raise RpcCredentialError("protected credential handle close failed") from None

    def delete_if_identity(self, path, expected_identity):
        try:
            return self._api.delete_if_identity(path, expected_identity)
        except Exception:
            raise RpcCredentialError("protected credential cleanup failed") from None


def _protected_credential_payloads(credentials: RpcCredentials) -> tuple[tuple[str, bytes], ...]:
    if not isinstance(credentials, RpcCredentials):
        raise RpcCredentialError("invalid RPC credential bundle")
    if (
        credentials.core_username != CORE_USERNAME
        or credentials.miner_username != MINER_USERNAME
        or credentials.miner_whitelist != MINER_WHITELIST
        or credentials.core_password == credentials.miner_password
    ):
        raise RpcCredentialError("invalid canonical RPC credential bundle")
    core_salt = credentials.core_salt
    miner_salt = credentials.miner_salt
    if not core_salt:
        match = re.search(r"^rpcauth=[^:]+:([0-9a-f]{32})\$", credentials.core_rpcauth)
        core_salt = match.group(1) if match else ""
    if not miner_salt:
        match = re.search(r"^rpcauth=[^:]+:([0-9a-f]{32})\$", credentials.miner_rpcauth)
        miner_salt = match.group(1) if match else ""
    if (
        not re.fullmatch(r"[A-Za-z0-9_-]{43}", credentials.core_password)
        or not re.fullmatch(r"[A-Za-z0-9_-]{43}", credentials.miner_password)
        or not re.fullmatch(r"[0-9a-f]{32}", core_salt)
        or not re.fullmatch(r"[0-9a-f]{32}", miner_salt)
        or core_salt == miner_salt
        or not hmac.compare_digest(
            credentials.core_rpcauth,
            generate_rpcauth(CORE_USERNAME, credentials.core_password, core_salt),
        )
        or not hmac.compare_digest(
            credentials.miner_rpcauth,
            generate_rpcauth(MINER_USERNAME, credentials.miner_password, miner_salt),
        )
    ):
        raise RpcCredentialError("invalid canonical RPC credential material")
    return (
        (
            "miner-rpc.credentials",
            f"{MINER_USERNAME}:{credentials.miner_password}".encode("ascii"),
        ),
        (
            "core-rpc.credentials",
            f"{CORE_USERNAME}:{credentials.core_password}".encode("ascii"),
        ),
        (
            "rpc-authentication.conf",
            (
                f"{credentials.core_rpcauth}\n"
                f"{credentials.miner_rpcauth}\n"
                "rpcwhitelistdefault=1\n"
                f"rpcwhitelist={CORE_USERNAME}:{','.join(sorted(CORE_WHITELIST))}\n"
                f"rpcwhitelist={MINER_USERNAME}:{','.join(MINER_WHITELIST)}"
            ).encode("ascii"),
        ),
    )


def _acl_descriptor(resource) -> dict:
    from provisioning.acl_policy import _mask_for_rule

    return {
        "owner": resource.owner,
        "protected": resource.protected,
        "inherited": False,
        "aces": [
            {
                "type": rule.ace_type,
                "sid": rule.identity,
                "mask": _mask_for_rule(rule),
                "inherit": rule.inherit,
                "inherited": False,
                "inherit_only": False,
                "no_propagate": False,
            }
            for rule in resource.rules
        ],
    }


def persist_protected_credentials(
    root: str,
    credentials: RpcCredentials,
    core_sid: str,
    miner_sid: str,
    boundary,
    *,
    resource_policy=None,
    expected_parent_identities: dict | None = None,
) -> dict:
    allowed_boundary = (
        type(boundary) in (
            SyntheticProtectedCredentialBoundary,
            SyntheticFilesystemCredentialBoundary,
        )
        or (
            type(boundary) is WindowsProtectedCredentialBoundary
            and boundary.native_provenance is False
        )
    )
    if not allowed_boundary:
        raise RpcCredentialError("protected credential creation is disabled")
    if getattr(boundary, "native_provenance", False):
        raise RpcCredentialError("native protected credential creation is disabled")
    from provisioning.acl_policy import build_resource_acl, resource_path_map

    try:
        payloads = _protected_credential_payloads(credentials)
        policy = tuple(build_resource_acl(core_sid, miner_sid))
        if resource_policy is not None and tuple(resource_policy) != policy:
            raise RpcCredentialError("credential policy does not match account identities")
        paths = resource_path_map(root)
        resources = {
            item.resource: item
            for item in policy
            if item.resource in {
                "miner-rpc.credentials",
                "core-rpc.credentials",
                "rpc-authentication.conf",
            }
        }
    except Exception:
        raise RpcCredentialError("protected credential preflight failed") from None

    if (
        type(boundary) is WindowsProtectedCredentialBoundary
        and (
            not isinstance(expected_parent_identities, dict)
            or any(
                expected_parent_identities.get(parent) in (None, "")
                for parent in ("testnet-data", "protected-config")
            )
        )
    ):
        raise RpcCredentialError("protected credential parent identities are required")

    created = []
    open_handles = []
    uncertain = False
    seen_identities = []
    try:
        for name, data in payloads:
            resource = resources[name]
            parent_resource = (
                "protected-config"
                if name == "rpc-authentication.conf"
                else "testnet-data"
            )
            parent_identity = (
                expected_parent_identities.get(parent_resource)
                if isinstance(expected_parent_identities, dict)
                else None
            )
            try:
                handle = boundary.create_exclusive(
                    paths[name],
                    _acl_descriptor(resource),
                    parent_identity,
                )
            except FileExistsError:
                raise
            except Exception:
                uncertain = True
                raise
            open_handles.append(handle)
            try:
                identity = boundary.identity(handle)
            except Exception:
                uncertain = True
                raise
            if identity in (None, ""):
                uncertain = True
                raise RpcCredentialError("protected credential identity unavailable")
            try:
                if identity in seen_identities:
                    uncertain = True
                    raise RpcCredentialError("protected credential identity collision")
                seen_identities.append(identity)
            except TypeError:
                uncertain = True
                raise RpcCredentialError("protected credential identity is invalid") from None
            created.append({
                "name": name,
                "path": paths[name],
                "handle": handle,
                "identity": identity,
                "identity_uncertain": False,
            })
            if boundary.verify_descriptor(
                handle,
                _acl_descriptor(resource),
            ) is not True:
                raise RpcCredentialError("protected credential initial ACL verification failed")
            written = boundary.write(handle, data)
            if type(written) is not int or written != len(data):
                raise RpcCredentialError("protected credential short write")
            boundary.flush(handle)
            if boundary.identity(handle) != identity:
                uncertain = True
                created[-1]["identity_uncertain"] = True
                raise RpcCredentialError("protected credential identity changed")
            if boundary.verify_descriptor(
                handle,
                _acl_descriptor(resource),
            ) is not True:
                raise RpcCredentialError("protected credential ACL verification failed")
            if not hmac.compare_digest(boundary.read(handle), data):
                raise RpcCredentialError("protected credential byte verification failed")
            if boundary.identity(handle) != identity:
                uncertain = True
                created[-1]["identity_uncertain"] = True
                raise RpcCredentialError("protected credential identity changed")
            try:
                boundary.close(handle)
            except Exception:
                uncertain = True
                created[-1]["identity_uncertain"] = True
                raise RpcCredentialError("protected credential handle close failure") from None
            open_handles.remove(handle)
    except Exception:
        rollback_failed = False
        for handle in reversed(open_handles):
            try:
                boundary.close(handle)
            except Exception:
                rollback_failed = True
        for item in reversed(created):
            if item["identity_uncertain"]:
                rollback_failed = True
                continue
            try:
                if boundary.delete_if_identity(
                    item["path"],
                    item["identity"],
                ) is not True:
                    rollback_failed = True
            except Exception:
                rollback_failed = True
        if rollback_failed or uncertain:
            raise RpcCredentialError(
                "protected credential recovery required"
            ) from None
        raise RpcCredentialError(
            "protected credential persistence failed; rollback verified"
        ) from None

    return {
        "persisted": True,
        "resources": tuple(name for name, _data in payloads),
        "protected_transaction": True,
        "initial_security_descriptors_verified": True,
        "backend": (
            "native-api-test-double"
            if type(boundary) is WindowsProtectedCredentialBoundary
            else "synthetic"
        ),
    }


def read_synthetic_miner_credentials(path: str) -> tuple[str, str]:
    from pathlib import Path
    data = Path(path).read_bytes()
    if b"\n" in data or b"\r" in data or data.startswith(b"\xef\xbb\xbf"):
        raise RpcCredentialError("non-canonical miner credential bytes")
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        raise RpcCredentialError("non-ASCII miner credential") from None
    username, separator, password = text.partition(":")
    if separator != ":" or text.count(":") != 1:
        raise RpcCredentialError("invalid miner credential file")
    if username != MINER_USERNAME or not re.fullmatch(r"[A-Za-z0-9_-]{43}", password):
        raise RpcCredentialError("invalid miner credential file")
    try:
        import base64
        if len(base64.urlsafe_b64decode(password + "=")) != 32:
            raise RpcCredentialError("invalid miner credential strength")
    except Exception:
        raise RpcCredentialError("invalid miner credential encoding") from None
    return username, password



_NATIVE_RPC_TRANSACTION_ENABLED = False


def persist_native_rpc_credentials(
    *,
    api,
    plan,
    credentials,
    core_sid,
    miner_sid,
    root_handle,
    root_identity,
    parent_handles,
    journal,
):
    from pathlib import PureWindowsPath
    from provisioning.acl_policy import (
        _WindowsNativeApi,
        build_resource_acl,
        resource_path_map,
        validate_resource_acl_policy,
    )
    from provisioning.install_state import (
        InstallationStateStore,
        InstallationStatus,
    )
    from provisioning.native_payload_installer import (
        verify_native_directory_binding,
    )
    from provisioning.installation_profiles import (
        installation_profile_for_runtime,
    )

    if not native_gate_enabled(
        "rpc_transaction",
        _NATIVE_RPC_TRANSACTION_ENABLED,
    ):
        raise RpcCredentialError(
            "native RPC transaction disabled"
        )

    if type(api) is not _WindowsNativeApi:
        raise RpcCredentialError(
            "canonical native API required"
        )

    if type(journal) is not InstallationStateStore:
        raise RpcCredentialError(
            "canonical installation journal required"
        )

    if os.name != "nt" or ctypes.sizeof(ctypes.c_void_p) != 8:
        raise RpcCredentialError(
            "Windows x64 required"
        )

    if (
        type(parent_handles) is not dict
        or set(parent_handles) != {
            "testnet-data",
            "protected-config",
        }
    ):
        raise RpcCredentialError(
            "canonical RPC parent handles required"
        )

    runtime = PureWindowsPath(plan.runtime_root)
    profile = installation_profile_for_runtime(str(runtime))
    if profile is None:
        raise RpcCredentialError(
            "RPC transaction runtime is not an approved profile"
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
        raise RpcCredentialError(
            "verified installation transaction required"
        )

    expected_accounts = {
        (profile.core_owner_account, core_sid),
        (profile.miner_reader_account, miner_sid),
    }

    confirmed_accounts = {
        (entry["name"], entry["sid"])
        for entry in current["accounts"]["confirmed"]
    }

    if (
        confirmed_accounts != expected_accounts
        or len(current["accounts"]["confirmed"]) != 2
        or current["accounts"]["uncertain"]
        or current["accounts"]["rollback"]
    ):
        raise RpcCredentialError(
            "confirmed account inventory mismatch"
        )

    password_inventory = (
        journal.get_native_password_recovery_inventory()
    )

    if (
        password_inventory["recovery_required"]
        or password_inventory["incomplete"]
        or len(password_inventory["committed"]) != 2
        or {
            (entry["name"], entry["sid"])
            for entry in password_inventory["committed"].values()
        } != expected_accounts
    ):
        raise RpcCredentialError(
            "verified account passwords required"
        )

    payloads = _protected_credential_payloads(credentials)

    policy = build_resource_acl(core_sid, miner_sid)

    validate_resource_acl_policy(
        policy,
        str(runtime),
    )

    resources = {
        item.resource: item
        for item in policy
    }

    paths = resource_path_map(str(runtime))

    staging = api.restricted_staging_descriptor()

    verify_native_directory_binding(
        api,
        root_handle,
        root_identity,
        staging,
    )

    parents = {}
    reserved_identities = {root_identity}

    for record in transaction["records"].values():
        if record["status"] != "verified":
            raise RpcCredentialError(
                "incomplete payload inventory"
            )

        reserved_identities.add(tuple(record["identity"]))

    for name, handle in parent_handles.items():
        record = transaction["records"].get(name)

        if (
            record is None
            or record["operation"] != "directory"
            or record["status"] != "verified"
        ):
            raise RpcCredentialError(
                "RPC directory journal mismatch"
            )

        identity = tuple(record["identity"])
        descriptor = _acl_descriptor(resources[name])

        verify_native_directory_binding(
            api,
            handle,
            identity,
            descriptor,
        )

        parents[name] = (
            handle,
            identity,
            descriptor,
        )

    created = {}
    retained = {}

    try:
        for name, data in payloads:
            parent_name = (
                "protected-config"
                if name == "rpc-authentication.conf"
                else "testnet-data"
            )

            expected_path = runtime / parent_name / name

            if PureWindowsPath(paths[name]) != expected_path:
                raise RpcCredentialError(
                    "canonical RPC destination mismatch"
                )

            (
                parent_handle,
                parent_identity,
                parent_descriptor,
            ) = parents[parent_name]

            descriptor = _acl_descriptor(resources[name])

            verify_native_directory_binding(
                api,
                parent_handle,
                parent_identity,
                parent_descriptor,
            )

            destination = parent_name + "/" + name
            digest = hashlib.sha256(data).hexdigest()

            journal.record_additional_intent(
                destination,
                "credential",
                parent_identity,
                digest,
            )

            handle, identity = (
                api.create_protected_payload_file(
                    parent_handle,
                    parent_identity,
                    parent_descriptor,
                    name,
                    descriptor,
                )
            )

            retained[name] = handle

            if identity in reserved_identities:
                raise RpcCredentialError(
                    "RPC credential object identity collision"
                )

            reserved_identities.add(identity)

            journal.record_additional_created(
                destination,
                identity,
            )

            written = api.write_verified_payload(
                handle,
                identity,
                descriptor,
                data,
                digest,
            )

            if type(written) is not int or written != len(data):
                raise RpcCredentialError(
                    "RPC credential write length mismatch"
                )

            if api.verify_payload_digest(
                handle,
                identity,
                descriptor,
                len(data),
                digest,
            ) is not True:
                raise RpcCredentialError(
                    "RPC credential verification failed"
                )

            journal.record_additional_verified(
                destination,
                identity,
                digest,
                len(data),
            )

            created[name] = {
                "identity": identity,
                "bytes": len(data),
            }

        for name, data in payloads:
            item = created[name]

            if api.verify_payload_digest(
                retained[name],
                item["identity"],
                _acl_descriptor(resources[name]),
                len(data),
                hashlib.sha256(data).hexdigest(),
            ) is not True:
                raise RpcCredentialError(
                    "final RPC credential verification failed"
                )

        for handle, identity, descriptor in parents.values():
            verify_native_directory_binding(
                api,
                handle,
                identity,
                descriptor,
            )

        verify_native_directory_binding(
            api,
            root_handle,
            root_identity,
            staging,
        )

        for name in tuple(retained):
            api.close_handle(retained[name])
            del retained[name]

        return {
            "persisted": True,
            "resources": tuple(created),
            "verified_objects": created,
            "backend": "native-windows",
            "production_ready": False,
        }

    except BaseException as exc:
        try:
            journal.require_recovery(
                "native RPC credential persistence incomplete"
            )
        except Exception:
            pass

        raise RpcCredentialError(
            "native RPC credential recovery required"
        ) from exc

    finally:
        for handle in retained.values():
            try:
                api.close_handle(handle)
            except Exception:
                try:
                    journal.require_recovery(
                        "RPC credential handle cleanup uncertain"
                    )
                except Exception:
                    pass
