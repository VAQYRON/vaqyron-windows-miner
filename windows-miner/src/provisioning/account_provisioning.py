from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes as wintypes
import hmac
import secrets
import re
from dataclasses import dataclass, field
from typing import Protocol
from provisioning.native_trial_activation import native_gate_enabled


class AccountProvisioningError(RuntimeError):
    def __init__(self, message, *, failure_diagnostic=None):
        super().__init__(message)
        self.failure_diagnostic = failure_diagnostic


@dataclass(frozen=True)
class LocalAccountSpec:
    name: str
    sid: str = ""

    def __post_init__(self):
        if not 1 <= len(self.name) <= 20:
            raise AccountProvisioningError("invalid local account name")
        if any(ch.isspace() or ch in r'<>"/\|:*?' for ch in self.name):
            raise AccountProvisioningError("invalid local account name")


class AccountAdapter(Protocol):
    def account_status(self, name: str) -> str: ...
    def create_account(self, name: str, password: str) -> str: ...
    def resolve_sid(self, name: str) -> str: ...


def generate_password() -> str:
    return "Aa7!" + base64.urlsafe_b64encode(
        secrets.token_bytes(32)
    ).rstrip(b"=").decode("ascii")


def validate_distinct_account_names(core_name: str, miner_name: str) -> None:
    LocalAccountSpec(core_name)
    LocalAccountSpec(miner_name)
    if core_name.casefold() == miner_name.casefold():
        raise AccountProvisioningError("duplicate account identity")


def validate_administrator_prerequisite(
    *,
    is_administrator: bool,
    elevated: bool,
) -> None:
    if type(is_administrator) is not bool or type(elevated) is not bool:
        raise AccountProvisioningError("administrator prerequisite unavailable")
    if not is_administrator or not elevated:
        raise AccountProvisioningError("administrator prerequisite is not satisfied")


@dataclass(frozen=True)
class AccountInspection:
    name: str
    sid: str
    standard_privilege: bool
    enabled: bool
    password_required: bool
    users_member: bool
    privileged_memberships: tuple[str, ...] = ()


@dataclass(frozen=True)
class ProtectedAccountPasswordReference:
    account_name: str
    account_sid: str
    protected_store_key: str

    def __repr__(self) -> str:
        return (
            "ProtectedAccountPasswordReference("
            f"account_name={self.account_name!r}, "
            f"account_sid={self.account_sid!r}, "
            "protected_store_key=<redacted>)"
        )


class ProtectedPasswordPersistenceInterface(Protocol):
    def persist(self, account_name: str, account_sid: str, password: str) -> ProtectedAccountPasswordReference: ...
    def verify(self, reference: ProtectedAccountPasswordReference) -> bool: ...
    def retrieve(self, reference: ProtectedAccountPasswordReference) -> str: ...
    def remove(self, reference: ProtectedAccountPasswordReference) -> bool: ...


class SyntheticProtectedPasswordStore:
    """Fail-closed in-memory password store for isolated offline orchestration."""

    def __init__(self) -> None:
        self._records: dict[str, tuple[str, str, str]] = {}
        self.persist_calls: list[tuple[str, str]] = []
        self.verify_calls: list[str] = []
        self.retrieve_calls: list[str] = []
        self.remove_calls: list[str] = []
        self.fail_persist_name: str | None = None
        self.fail_verify_name: str | None = None
        self.fail_retrieve_name: str | None = None
        self.substitute_retrieval_name: str | None = None

    def allocate_reference_id(self) -> str:
        candidate = f"synthetic-{secrets.token_hex(16)}"
        while candidate in self._records:
            candidate = f"synthetic-{secrets.token_hex(16)}"
        return candidate

    def persist(
        self,
        account_name: str,
        account_sid: str,
        password: str,
        reference_id: str | None = None,
    ) -> ProtectedAccountPasswordReference:
        from provisioning.installation_profiles import (
            PUBLIC_TRIAL_PROFILE,
            HP_TRIAL_02_PROFILE,
        )
        if account_name not in (
            *PUBLIC_TRIAL_PROFILE.account_names,
            *HP_TRIAL_02_PROFILE.account_names,
        ):
            raise AccountProvisioningError("unsupported protected password identity")
        if not re.fullmatch(r"S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+", account_sid or ""):
            raise AccountProvisioningError("invalid protected password SID")
        if not isinstance(password, str) or not password:
            raise AccountProvisioningError("invalid protected password")
        self.persist_calls.append((account_name, account_sid))
        if account_name == self.fail_persist_name:
            raise AccountProvisioningError("synthetic password persistence failure")
        key = reference_id or f"synthetic-{secrets.token_hex(16)}"
        if reference_id is not None and not re.fullmatch(r"synthetic-[0-9a-f]{32}", key):
            raise AccountProvisioningError("invalid protected password reference id")
        if key in self._records:
            raise AccountProvisioningError("protected password record collision")
        self._records[key] = (account_name, account_sid, password)
        return ProtectedAccountPasswordReference(account_name, account_sid, key)

    def verify(self, reference: ProtectedAccountPasswordReference) -> bool:
        if not isinstance(reference, ProtectedAccountPasswordReference):
            return False
        self.verify_calls.append(reference.protected_store_key)
        record = self._records.get(reference.protected_store_key)
        if record is None:
            return False
        if record[0] != reference.account_name or record[1] != reference.account_sid:
            return False
        return reference.account_name != self.fail_verify_name

    def retrieve(self, reference: ProtectedAccountPasswordReference) -> str:
        if not isinstance(reference, ProtectedAccountPasswordReference):
            raise AccountProvisioningError("invalid protected password reference")
        self.retrieve_calls.append(reference.protected_store_key)
        record = self._records.get(reference.protected_store_key)
        if record is None:
            raise AccountProvisioningError("protected password reference missing")
        if record[0] != reference.account_name or record[1] != reference.account_sid:
            raise AccountProvisioningError("protected password reference mismatch")
        if reference.account_name == self.fail_retrieve_name:
            raise AccountProvisioningError("synthetic protected password retrieval failure")
        if reference.account_name == self.substitute_retrieval_name:
            return "substituted-protected-password"
        return record[2]

    def remove(self, reference: ProtectedAccountPasswordReference) -> bool:
        if not isinstance(reference, ProtectedAccountPasswordReference):
            return False
        self.remove_calls.append(reference.protected_store_key)
        record = self._records.get(reference.protected_store_key)
        if record is None:
            return True
        if record[0] != reference.account_name or record[1] != reference.account_sid:
            return False
        del self._records[reference.protected_store_key]
        return True


def inspect_account_snapshot(
    *,
    name: str,
    sid: str,
    privilege: int,
    flags: int,
    users_member: bool,
    group_memberships: tuple[str, ...],
    expected_sid: str | None = None,
) -> AccountInspection:
    import re

    if not isinstance(name, str) or name != name.strip() or not name:
        raise AccountProvisioningError("invalid account name")
    if not re.fullmatch(r"S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+", sid or ""):
        raise AccountProvisioningError("invalid account SID")
    if expected_sid is not None and sid != expected_sid:
        raise AccountProvisioningError("account SID mismatch")
    if type(privilege) is not int or privilege != 1:
        raise AccountProvisioningError("account is not standard user privilege")
    if type(flags) is not int:
        raise AccountProvisioningError("account flags unavailable")
    if flags & 0x000002:
        raise AccountProvisioningError("account is disabled")
    if flags & 0x000020:
        raise AccountProvisioningError("account does not require a password")
    if not flags & 0x00000200:
        raise AccountProvisioningError("account is not a normal account")
    if users_member is not True or "S-1-5-32-545" not in group_memberships:
        raise AccountProvisioningError("account is not in the Users group")

    # Dedicated VAQYRON local accounts have one explicit allowed group:
    # BUILTIN\Users.  Enumerated indirect memberships are therefore also
    # denied unless they resolve to this exact SID.
    allowed_group_sids = frozenset({"S-1-5-32-545"})
    unexpected = tuple(
        sid_value for sid_value in group_memberships
        if sid_value not in allowed_group_sids
    )
    if unexpected:
        raise AccountProvisioningError("unexpected privileged group membership")

    return AccountInspection(
        name=name,
        sid=sid,
        standard_privilege=True,
        enabled=True,
        password_required=True,
        users_member=True,
        privileged_memberships=unexpected,
    )


def lookup_account_name_sid_two_pass(
    advapi,
    kernel,
    account_name: str,
) -> str:
    if not isinstance(account_name, str) or not account_name:
        raise AccountProvisioningError("invalid account name")

    sid_size = wintypes.DWORD(0)
    domain_size = wintypes.DWORD(0)
    use = wintypes.DWORD()

    result = advapi.LookupAccountNameW(
        None,
        account_name,
        None,
        ctypes.byref(sid_size),
        None,
        ctypes.byref(domain_size),
        ctypes.byref(use),
    )
    if result or ctypes.get_last_error() != 122:
        raise AccountProvisioningError("account SID sizing failed")
    if not 8 <= sid_size.value <= 68:
        raise AccountProvisioningError("invalid account SID buffer size")
    if not 1 <= domain_size.value <= 32768:
        raise AccountProvisioningError("invalid account domain buffer size")

    sid_buffer = ctypes.create_string_buffer(sid_size.value)
    domain_buffer = ctypes.create_unicode_buffer(domain_size.value)

    if not advapi.LookupAccountNameW(
        None,
        account_name,
        sid_buffer,
        ctypes.byref(sid_size),
        domain_buffer,
        ctypes.byref(domain_size),
        ctypes.byref(use),
    ):
        raise AccountProvisioningError("account SID lookup failed")
    if use.value not in (2, 4, 5):
        raise AccountProvisioningError("unexpected account SID type")

    sid_string = wintypes.LPWSTR()
    if not advapi.ConvertSidToStringSidW(
        sid_buffer,
        ctypes.byref(sid_string),
    ):
        raise AccountProvisioningError("account SID conversion failed")
    try:
        sid = sid_string.value
        if not sid or not re.fullmatch(
            r"S-[0-9]+(?:-[0-9]+)+",
            sid,
        ):
            raise AccountProvisioningError("invalid converted account SID")
        return sid
    finally:
        kernel.LocalFree(ctypes.cast(sid_string, ctypes.c_void_p))


class RealWindowsAccountAdapter:
    USER_INFO_LEVEL_1 = 1
    USER_PRIV_USER = 1
    UF_SCRIPT = 0x0001
    UF_DONT_EXPIRE_PASSWD = 0x10000
    UF_PASSWD_NOTREQD = 0x0020
    UF_NORMAL_ACCOUNT = 0x0200
    def __init__(self, allow_real_mutation: bool = False):
        self.allow_real_mutation = allow_real_mutation

    def _query_account_snapshot(self, name: str) -> dict:
        LocalAccountSpec(name)
        netapi = ctypes.WinDLL("Netapi32.dll", use_last_error=True)
        advapi = ctypes.WinDLL("Advapi32.dll", use_last_error=True)
        kernel = ctypes.WinDLL("Kernel32.dll", use_last_error=True)

        class USER_INFO_1(ctypes.Structure):
            _fields_ = [
                ("name", wintypes.LPWSTR),
                ("password", wintypes.LPWSTR),
                ("password_age", wintypes.DWORD),
                ("privilege", wintypes.DWORD),
                ("home_dir", wintypes.LPWSTR),
                ("comment", wintypes.LPWSTR),
                ("flags", wintypes.DWORD),
                ("script_path", wintypes.LPWSTR),
            ]

        netapi.NetUserGetInfo.argtypes = [
            wintypes.LPCWSTR,
            wintypes.LPCWSTR,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        netapi.NetUserGetInfo.restype = wintypes.DWORD
        netapi.NetApiBufferFree.argtypes = [ctypes.c_void_p]
        netapi.NetApiBufferFree.restype = wintypes.DWORD

        buffer = ctypes.c_void_p()
        status = netapi.NetUserGetInfo(
            None, name, 1, ctypes.byref(buffer)
        )
        if status != 0 or not buffer:
            raise AccountProvisioningError(
                f"Account inspection failed: Win32 {status}"
            )
        try:
            info = ctypes.cast(
                buffer,
                ctypes.POINTER(USER_INFO_1),
            ).contents
            if not info.name or info.name.casefold() != name.casefold():
                raise AccountProvisioningError("Account inspection name mismatch")
            privilege = int(info.privilege)
            flags = int(info.flags)
        finally:
            netapi.NetApiBufferFree(buffer)

        netapi.NetUserGetLocalGroups.argtypes = [
            wintypes.LPCWSTR,
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD),
        ]
        netapi.NetUserGetLocalGroups.restype = wintypes.DWORD

        class LOCALGROUP_USERS_INFO_0(ctypes.Structure):
            _fields_ = [("name", wintypes.LPWSTR)]

        entries = wintypes.DWORD()
        total = wintypes.DWORD()
        groups = ctypes.c_void_p()
        status = netapi.NetUserGetLocalGroups(
            None,
            name,
            0,
            1,
            ctypes.byref(groups),
            64 * 1024,
            ctypes.byref(entries),
            ctypes.byref(total),
        )
        if status != 0 or (not groups and (entries.value != 0 or total.value != 0)):
            raise AccountProvisioningError(
                f"Account group inspection failed: Win32 {status}"
            )
        try:
            names = []
            for index in range(entries.value):
                item = ctypes.cast(
                    ctypes.addressof(ctypes.cast(
                        groups,
                        ctypes.POINTER(LOCALGROUP_USERS_INFO_0),
                    ).contents) + index * ctypes.sizeof(LOCALGROUP_USERS_INFO_0),
                    ctypes.POINTER(LOCALGROUP_USERS_INFO_0),
                ).contents
                if item.name:
                    names.append(item.name)
        finally:
            netapi.NetApiBufferFree(groups)

        advapi.LookupAccountNameW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.LPCWSTR,
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.DWORD),
            wintypes.LPWSTR,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi.LookupAccountNameW.restype = wintypes.BOOL

        advapi.ConvertSidToStringSidW.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.LPWSTR),
        ]
        advapi.ConvertSidToStringSidW.restype = wintypes.BOOL

        kernel.LocalFree.argtypes = [ctypes.c_void_p]
        kernel.LocalFree.restype = ctypes.c_void_p

        kernel.GetLastError.argtypes = []
        kernel.GetLastError.restype = wintypes.DWORD

        if entries.value != total.value or len(names) != entries.value:
            raise AccountProvisioningError(
                "Incomplete account group enumeration"
            )

        sid_values = [
            lookup_account_name_sid_two_pass(
                advapi,
                kernel,
                group_name,
            )
            for group_name in names
        ]

        users_member = "S-1-5-32-545" in sid_values

        sid = self.resolve_sid(name)
        return {
            "name": name,
            "sid": sid,
            "privilege": privilege,
            "flags": flags,
            "users_member": users_member,
            "group_memberships": tuple(sid_values),
        }

    def inspect_account(
        self,
        name: str,
        expected_sid: str | None = None,
    ) -> AccountInspection:
        try:
            snapshot = self._query_account_snapshot(name)
        except AccountProvisioningError:
            raise
        except Exception as exc:
            raise AccountProvisioningError(
                "Account inspection failed"
            ) from exc
        if type(snapshot) is not dict:
            raise AccountProvisioningError("Account inspection snapshot invalid")
        return inspect_account_snapshot(
            name=snapshot.get("name"),
            sid=snapshot.get("sid"),
            privilege=snapshot.get("privilege"),
            flags=snapshot.get("flags"),
            users_member=snapshot.get("users_member"),
            group_memberships=tuple(
                snapshot.get("group_memberships", ())
            ),
            expected_sid=expected_sid,
        )

    def account_status(self, name: str) -> str:
        netapi = ctypes.WinDLL("Netapi32.dll")
        netapi.NetUserGetInfo.argtypes = [
            wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        netapi.NetUserGetInfo.restype = wintypes.DWORD
        netapi.NetApiBufferFree.argtypes = [ctypes.c_void_p]
        netapi.NetApiBufferFree.restype = wintypes.DWORD
        buffer = ctypes.c_void_p()
        status = netapi.NetUserGetInfo(None, name, 0, ctypes.byref(buffer))
        if buffer:
            netapi.NetApiBufferFree(buffer)
        if status == 0:
            return "exists"
        if status == 2221:
            return "not-found"
        if status == 5:
            raise AccountProvisioningError("account query access denied")
        raise AccountProvisioningError(f"account query failed: Win32 {status}")

    def resolve_sid(self, name: str) -> str:
        LocalAccountSpec(name)

        class USER_INFO_23(ctypes.Structure):
            _fields_ = [
                ("name", wintypes.LPWSTR),
                ("full_name", wintypes.LPWSTR),
                ("comment", wintypes.LPWSTR),
                ("flags", wintypes.DWORD),
                ("sid", ctypes.c_void_p),
            ]

        netapi = ctypes.WinDLL("Netapi32.dll")
        advapi = ctypes.WinDLL("Advapi32.dll")
        kernel = ctypes.WinDLL("Kernel32.dll")

        netapi.NetUserGetInfo.argtypes = [
            wintypes.LPCWSTR,
            wintypes.LPCWSTR,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        netapi.NetUserGetInfo.restype = wintypes.DWORD

        netapi.NetApiBufferFree.argtypes = [ctypes.c_void_p]
        netapi.NetApiBufferFree.restype = wintypes.DWORD

        advapi.ConvertSidToStringSidW.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.LPWSTR),
        ]
        advapi.ConvertSidToStringSidW.restype = wintypes.BOOL

        kernel.LocalFree.argtypes = [ctypes.c_void_p]
        kernel.LocalFree.restype = ctypes.c_void_p

        buffer = ctypes.c_void_p()

        try:
            status = netapi.NetUserGetInfo(
                None, name, 23, ctypes.byref(buffer)
            )

            if status != 0 or not buffer:
                raise AccountProvisioningError(
                    f"Local SID query failed: Win32 {status}"
                )

            info = ctypes.cast(
                buffer,
                ctypes.POINTER(USER_INFO_23)
            ).contents

            if not info.name or info.name.casefold() != name.casefold():
                raise AccountProvisioningError("Local account name mismatch")

            if not info.sid:
                raise AccountProvisioningError("Local account SID missing")

            sid_string = wintypes.LPWSTR()

            if not advapi.ConvertSidToStringSidW(
                info.sid, ctypes.byref(sid_string)
            ):
                raise AccountProvisioningError("SID conversion failed")

            try:
                value = sid_string.value
            finally:
                kernel.LocalFree(
                    ctypes.cast(sid_string, ctypes.c_void_p)
                )

            import re

            if not value or not re.fullmatch(
                r"S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+",
                value
            ):
                raise AccountProvisioningError("Invalid local user SID")

            return value

        finally:
            if buffer:
                netapi.NetApiBufferFree(buffer)

    def _users_group_name(self) -> str:
        advapi = ctypes.WinDLL("Advapi32.dll")
        kernel = ctypes.WinDLL("Kernel32.dll")

        advapi.ConvertStringSidToSidW.argtypes = [
            wintypes.LPCWSTR,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        advapi.ConvertStringSidToSidW.restype = wintypes.BOOL

        advapi.LookupAccountSidW.argtypes = [
            wintypes.LPCWSTR,
            ctypes.c_void_p,
            wintypes.LPWSTR,
            ctypes.POINTER(wintypes.DWORD),
            wintypes.LPWSTR,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi.LookupAccountSidW.restype = wintypes.BOOL

        kernel.LocalFree.argtypes = [ctypes.c_void_p]
        kernel.LocalFree.restype = ctypes.c_void_p

        sid = ctypes.c_void_p()

        if not advapi.ConvertStringSidToSidW(
            "S-1-5-32-545", ctypes.byref(sid)
        ):
            raise AccountProvisioningError("Users group SID conversion failed")

        try:
            name = ctypes.create_unicode_buffer(256)
            domain = ctypes.create_unicode_buffer(256)
            name_size = wintypes.DWORD(len(name))
            domain_size = wintypes.DWORD(len(domain))
            sid_type = wintypes.DWORD()

            if not advapi.LookupAccountSidW(
                None, sid,
                name, ctypes.byref(name_size),
                domain, ctypes.byref(domain_size),
                ctypes.byref(sid_type)
            ):
                raise AccountProvisioningError("Users group lookup failed")

            if sid_type.value != 4 or not name.value:
                raise AccountProvisioningError("Unexpected Users group identity")

            return name.value

        finally:
            kernel.LocalFree(sid)

    def create_account(
        self,
        name: str,
        password: str,
        confirmed_callback=None,
        *,
        preserve_on_failure=False,
    ) -> str:
        if type(preserve_on_failure) is not bool:
            raise AccountProvisioningError(
                "invalid recovery preservation selection"
            )

        if not native_gate_enabled(
            "account_mutation",
            self.allow_real_mutation,
        ):
            raise AccountProvisioningError("real account creation disabled")
        LocalAccountSpec(name)

        if self.account_status(name) != "not-found":
            raise AccountProvisioningError("Account collision")

        group_name = self._users_group_name()
        class NET_USER_INFO_1(ctypes.Structure):
            _fields_ = [
                ("usri1_name", wintypes.LPWSTR),
                ("usri1_password", wintypes.LPWSTR),
                ("usri1_password_age", wintypes.DWORD),
                ("usri1_priv", wintypes.DWORD),
                ("usri1_home_dir", wintypes.LPWSTR),
                ("usri1_comment", wintypes.LPWSTR),
                ("usri1_flags", wintypes.DWORD),
                ("usri1_script_path", wintypes.LPWSTR),
            ]
        info = NET_USER_INFO_1(
            name, password, 0, self.USER_PRIV_USER,
            None, None,
            self.UF_SCRIPT | self.UF_NORMAL_ACCOUNT,
            None,
        )
        netapi = ctypes.WinDLL("Netapi32.dll")
        netapi.NetUserAdd.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD,
            ctypes.POINTER(NET_USER_INFO_1), ctypes.POINTER(wintypes.DWORD),
        ]
        netapi.NetUserAdd.restype = wintypes.DWORD
        error = wintypes.DWORD()
        status = netapi.NetUserAdd(None, 1, ctypes.byref(info), ctypes.byref(error))
        if status != 0:
            raise AccountProvisioningError(f"NetUserAdd failed: Win32 {status}")
        netapi.NetLocalGroupAddMembers.argtypes = [
            wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
            ctypes.c_void_p, wintypes.DWORD,
        ]
        netapi.NetLocalGroupAddMembers.restype = wintypes.DWORD
        sid_text = None

        try:
            sid_text = self.resolve_sid(name)
            if confirmed_callback is not None:
                confirmed_callback(name, sid_text)

            advapi = ctypes.WinDLL("Advapi32.dll")
            kernel = ctypes.WinDLL("Kernel32.dll")

            advapi.ConvertStringSidToSidW.argtypes = [
                wintypes.LPCWSTR,
                ctypes.POINTER(ctypes.c_void_p),
            ]
            advapi.ConvertStringSidToSidW.restype = wintypes.BOOL

            kernel.LocalFree.argtypes = [ctypes.c_void_p]
            kernel.LocalFree.restype = ctypes.c_void_p

            member_sid = ctypes.c_void_p()

            if not advapi.ConvertStringSidToSidW(
                sid_text, ctypes.byref(member_sid)
            ):
                raise AccountProvisioningError("Member SID conversion failed")

            class LOCALGROUP_MEMBERS_INFO_0(ctypes.Structure):
                _fields_ = [("sid", ctypes.c_void_p)]

            try:
                member = LOCALGROUP_MEMBERS_INFO_0(member_sid)

                status = netapi.NetLocalGroupAddMembers(
                    None, group_name, 0, ctypes.byref(member), 1
                )

                if status not in (0, 1378):
                    raise AccountProvisioningError(
                        f"Users membership failed: Win32 {status}"
                    )
            finally:
                kernel.LocalFree(member_sid)

            if self.account_status(name) != "exists":
                raise AccountProvisioningError("Created account verification failed")

            if self.resolve_sid(name) != sid_text:
                raise AccountProvisioningError("Created account SID changed")

            return sid_text

        except Exception as exc:
            if preserve_on_failure:
                raise AccountProvisioningError(
                    "account creation incomplete; recovery required",
                    failure_diagnostic=getattr(
                        exc, "failure_diagnostic", None
                    ),
                ) from None
            try:
                if sid_text is None or self.resolve_sid(name) != sid_text:
                    raise AccountProvisioningError(
                        "Account identity uncertain; recovery required"
                    )

                netapi.NetUserDel.argtypes = [
                    wintypes.LPCWSTR,
                    wintypes.LPCWSTR,
                ]
                netapi.NetUserDel.restype = wintypes.DWORD

                status = netapi.NetUserDel(None, name)

                if status != 0:
                    raise AccountProvisioningError(
                        f"Account rollback failed: Win32 {status}"
                    )

                if self.account_status(name) != "not-found":
                    raise AccountProvisioningError(
                        "Account rollback verification failed"
                    )

            except Exception as cleanup_error:
                raise AccountProvisioningError(
                    "Account provisioning recovery required"
                ) from cleanup_error

            raise AccountProvisioningError(
                "Account creation failed; rollback completed"
            ) from exc


    def delete_created_account(self, name: str, expected_sid: str):
        if not native_gate_enabled(
            "account_mutation",
            self.allow_real_mutation,
        ):
            raise AccountProvisioningError("real account deletion disabled")

        LocalAccountSpec(name)

        if self.account_status(name) != "exists":
            raise AccountProvisioningError("Rollback account missing")

        if self.resolve_sid(name) != expected_sid:
            raise AccountProvisioningError("Rollback SID mismatch")

        netapi = ctypes.WinDLL("Netapi32.dll")

        netapi.NetUserDel.argtypes = [
            wintypes.LPCWSTR,
            wintypes.LPCWSTR,
        ]
        netapi.NetUserDel.restype = wintypes.DWORD

        status = netapi.NetUserDel(None, name)

        if status != 0:
            raise AccountProvisioningError(
                f"Account deletion failed: Win32 {status}"
            )

        if self.account_status(name) != "not-found":
            raise AccountProvisioningError("Account deletion verification failed")


@dataclass(frozen=True)
class AccountProvisioningPlan:
    core_owner: LocalAccountSpec
    miner_reader: LocalAccountSpec
    core_password: str = field(repr=False)
    miner_password: str = field(repr=False)


def build_account_plan(
    adapter: AccountAdapter,
    *,
    core_name: str,
    miner_name: str,
) -> AccountProvisioningPlan:
    core = LocalAccountSpec(core_name)
    miner = LocalAccountSpec(miner_name)
    if core.name.casefold() == miner.name.casefold():
        raise AccountProvisioningError("account identities must differ")
    for spec in (core, miner):
        status = adapter.account_status(spec.name)
        if status == "exists":
            raise AccountProvisioningError(f"account collision: {spec.name}")
        if status != "not-found":
            raise AccountProvisioningError(f"unexpected account status: {status}")
    return AccountProvisioningPlan(
        core,
        miner,
        generate_password(),
        generate_password(),
    )


@dataclass(frozen=True)
class ProvisionedAccounts:
    core_owner: LocalAccountSpec
    miner_reader: LocalAccountSpec
    core_password: str = field(repr=False)
    miner_password: str = field(repr=False)
    password_refs: tuple[ProtectedAccountPasswordReference, ...] = field(
        default=(),
        repr=False,
    )


@dataclass(frozen=True)
class RealAccountProvisioningPlan:
    core_owner_name: str
    miner_reader_name: str
    core_password_ready: bool = field(repr=False)
    miner_password_ready: bool = field(repr=False)


def prepare_real_account_provisioning(
    adapter: AccountAdapter,
    *,
    plan: AccountProvisioningPlan,
    allow_real_mutation: bool = False,
) -> RealAccountProvisioningPlan:
    if type(allow_real_mutation) is not bool:
        raise AccountProvisioningError("real mutation selection must be explicit")
    if allow_real_mutation:
        raise AccountProvisioningError("real account mutation disabled")
    if isinstance(adapter, RealWindowsAccountAdapter):
        if getattr(adapter, "allow_real_mutation", False):
            raise AccountProvisioningError("real account mutation disabled")
    if plan.core_password == plan.miner_password:
        raise AccountProvisioningError("account passwords must differ")
    if not re.fullmatch(r"[A-Za-z0-9_!+=./-]{44,128}", plan.core_password):
        raise AccountProvisioningError("invalid core account password")
    if not re.fullmatch(r"[A-Za-z0-9_!+=./-]{44,128}", plan.miner_password):
        raise AccountProvisioningError("invalid miner account password")
    for spec in (plan.core_owner, plan.miner_reader):
        if spec.sid:
            raise AccountProvisioningError("preassigned account SID is not allowed")
        status = adapter.account_status(spec.name)
        if status != "not-found":
            raise AccountProvisioningError("existing or uncertain account preserved")
    return RealAccountProvisioningPlan(
        plan.core_owner.name,
        plan.miner_reader.name,
        True,
        True,
    )


def validate_controlled_real_account_provisioning(
    adapter: AccountAdapter,
    *,
    plan: AccountProvisioningPlan,
    allow_real_mutation: bool = False,
) -> RealAccountProvisioningPlan:
    if type(allow_real_mutation) is not bool:
        raise AccountProvisioningError("real mutation selection must be explicit")
    if allow_real_mutation:
        raise AccountProvisioningError("real account mutation disabled")
    if isinstance(adapter, RealWindowsAccountAdapter):
        if getattr(adapter, "allow_real_mutation", False):
            raise AccountProvisioningError("real account mutation disabled")
    validate_distinct_account_names(
        plan.core_owner.name,
        plan.miner_reader.name,
    )
    return prepare_real_account_provisioning(
        adapter,
        plan=plan,
        allow_real_mutation=False,
    )


@dataclass(frozen=True)
class RealAccountExecutionResult:
    core_owner: LocalAccountSpec
    miner_reader: LocalAccountSpec
    password_store_verified: bool


def provision_real_accounts(
    adapter: AccountAdapter,
    *,
    plan: AccountProvisioningPlan,
    identity_boundary,
    password_store,
    journal,
    approval: str = "",
    allow_real_mutation: bool = False,
) -> RealAccountExecutionResult:
    """Controlled real-account execution boundary.

    This function never enables mutation unless explicitly authorized by an
    external caller. The offline API intentionally requires synthetic
    authorization and synthetic boundaries.
    """
    import inspect

    if type(allow_real_mutation) is not bool:
        raise AccountProvisioningError("real mutation selection must be explicit")
    if allow_real_mutation:
        raise AccountProvisioningError("real account mutation disabled")
    if approval != "OFFLINE_REAL_ACCOUNT_TEST":
        raise AccountProvisioningError("real account execution authorization rejected")
    if isinstance(adapter, RealWindowsAccountAdapter):
        raise AccountProvisioningError("real Windows account adapter forbidden in offline execution")
    if getattr(adapter, "offline_mutation_authorized", False) is not True:
        raise AccountProvisioningError("offline account adapter authorization required")
    if journal is None or not hasattr(journal, "record_account_intent"):
        raise AccountProvisioningError("account recovery journal required")

    validate_controlled_real_account_provisioning(
        adapter,
        plan=plan,
        allow_real_mutation=False,
    )

    if not callable(getattr(identity_boundary, "is_administrator", None)):
        raise AccountProvisioningError("administrator identity boundary missing")
    if not callable(getattr(identity_boundary, "is_elevated", None)):
        raise AccountProvisioningError("elevation identity boundary missing")
    try:
        is_admin = identity_boundary.is_administrator()
        is_elevated = identity_boundary.is_elevated()
    except Exception as exc:
        raise AccountProvisioningError("administrator prerequisite query failed") from exc
    validate_administrator_prerequisite(
        is_administrator=is_admin,
        elevated=is_elevated,
    )

    if not callable(getattr(password_store, "persist", None)):
        raise AccountProvisioningError("protected password persistence interface missing")
    if not callable(getattr(password_store, "verify", None)):
        raise AccountProvisioningError("protected password verification interface missing")
    if not callable(getattr(password_store, "retrieve", None)):
        raise AccountProvisioningError("protected password retrieval interface missing")
    if not callable(getattr(password_store, "remove", None)):
        raise AccountProvisioningError("protected password removal interface missing")

    created: list[tuple[str, str]] = []
    confirmed_sids: dict[str, str] = {}
    confirmation_journal_failures: set[str] = set()
    password_refs: list[tuple[str, str, object]] = []

    def record_confirmed(name: str, sid: str) -> None:
        if not re.fullmatch(r"S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+", sid or ""):
            raise AccountProvisioningError("invalid confirmed account SID")
        if any(existing_sid == sid for existing_name, existing_sid in confirmed_sids.items() if existing_name != name):
            raise AccountProvisioningError("duplicate account SID")
        if name in confirmed_sids:
            if confirmed_sids[name] != sid:
                raise AccountProvisioningError("duplicate confirmation SID mismatch")
            return
        confirmed_sids[name] = sid
        try:
            journal.record_confirmed_account(name, sid)
        except Exception:
            confirmation_journal_failures.add(name)
            raise

    def rollback() -> bool:
        cleanup_failed = False
        for ref_name, ref_sid, reference in reversed(password_refs):
            try:
                removed = password_store.remove(reference)
                if removed is not True:
                    cleanup_failed = True
                    continue
                if password_store.verify(reference) is not False:
                    cleanup_failed = True
            except Exception:
                cleanup_failed = True
        for name, sid in reversed(created):
            try:
                if adapter.account_status(name) != "exists":
                    cleanup_failed = True
                    try:
                        journal.record_account_rollback(name, sid, "uncertain")
                    except Exception:
                        cleanup_failed = True
                    continue
                if adapter.resolve_sid(name) != sid:
                    cleanup_failed = True
                    try:
                        journal.record_account_rollback(name, sid, "uncertain")
                    except Exception:
                        cleanup_failed = True
                    continue
                adapter.delete_created_account(name, sid)
                if adapter.account_status(name) != "not-found":
                    cleanup_failed = True
                    try:
                        journal.record_account_rollback(name, sid, "uncertain")
                    except Exception:
                        cleanup_failed = True
                else:
                    try:
                        journal.record_account_rollback(name, sid, "verified")
                    except Exception:
                        cleanup_failed = True
            except Exception:
                cleanup_failed = True
                try:
                    journal.record_account_rollback(name, sid, "uncertain")
                except Exception:
                    pass
        return not cleanup_failed

    specs = (plan.core_owner, plan.miner_reader)
    passwords = (plan.core_password, plan.miner_password)
    try:
        for spec in specs:
            if adapter.account_status(spec.name) != "not-found":
                raise AccountProvisioningError("existing account preserved")
    except Exception as exc:
        raise AccountProvisioningError("account collision verification failed") from exc

    create_accepts_callback = False
    try:
        create_parameters = inspect.signature(adapter.create_account).parameters
        create_accepts_callback = "confirmed_callback" in create_parameters
    except (TypeError, ValueError):
        create_accepts_callback = False

    for spec, password in zip(specs, passwords):
        try:
            journal.record_account_intent(spec.name)
        except Exception as exc:
            rollback_ok = rollback()
            raise AccountProvisioningError(
                "Account intent journal persistence failed"
                + ("; rollback verified" if rollback_ok else "; recovery required")
            ) from exc

        try:
            status = adapter.account_status(spec.name)
        except Exception as exc:
            rollback_ok = rollback()
            raise AccountProvisioningError(
                "account status query failed"
                + ("; rollback verified" if rollback_ok else "; recovery required")
            ) from exc
        if status != "not-found":
            rollback_ok = rollback()
            raise AccountProvisioningError(
                "account collision during execution"
                + ("" if rollback_ok else "; recovery required")
            )

        try:
            def callback(callback_name: str, callback_sid: str) -> None:
                if callback_name != spec.name:
                    raise AccountProvisioningError("confirmation callback name mismatch")
                record_confirmed(callback_name, callback_sid)
            callback = callback if create_accepts_callback else None
            if callback is None:
                sid = adapter.create_account(spec.name, password)
            else:
                sid = adapter.create_account(
                    spec.name,
                    password,
                    confirmed_callback=callback,
                )
        except Exception as exc:
            confirmed_sid = confirmed_sids.get(spec.name)
            if confirmed_sid is not None:
                if (spec.name, confirmed_sid) not in created:
                    created.append((spec.name, confirmed_sid))
            else:
                try:
                    journal.record_uncertain_account(spec.name, "")
                except Exception:
                    pass
            rollback_ok = rollback()
            raise AccountProvisioningError(
                "account creation failed"
                + (
                    "; rollback verified"
                    if (
                        rollback_ok
                        and confirmed_sid is not None
                        and not confirmation_journal_failures
                    )
                    else "; recovery required"
                )
            ) from None

        if not isinstance(sid, str) or not re.fullmatch(
            r"S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+",
            sid,
        ):
            try:
                journal.record_uncertain_account(spec.name, "")
            except Exception:
                pass
            rollback_ok = rollback()
            raise AccountProvisioningError(
                "invalid created SID"
                + "; recovery required"
            )

        try:
            record_confirmed(spec.name, sid)
        except Exception:
            confirmed_sid = confirmed_sids.get(spec.name)
            if confirmed_sid is not None:
                identity = (spec.name, confirmed_sid)
                if identity not in created:
                    created.append(identity)
            rollback()
            raise AccountProvisioningError(
                "confirmed identity validation or journal failed; recovery required"
            ) from None

        created.append((spec.name, sid))

        try:
            inspection = None
            if callable(getattr(identity_boundary, "inspect_account", None)):
                inspection = identity_boundary.inspect_account(spec.name, sid)
            elif callable(getattr(adapter, "inspect_account", None)):
                inspection = adapter.inspect_account(spec.name, sid)
            else:
                raise AccountProvisioningError("account inspection capability missing")
            if inspection.name != spec.name or inspection.sid != sid:
                raise AccountProvisioningError("account identity verification mismatch")
            if not inspection.standard_privilege or not inspection.enabled:
                raise AccountProvisioningError("account inspection rejected standard state")
            if not inspection.password_required or not inspection.users_member:
                raise AccountProvisioningError("account inspection rejected group state")
            if inspection.privileged_memberships:
                raise AccountProvisioningError("unexpected privileged membership")
        except Exception as exc:
            rollback_ok = rollback()
            raise AccountProvisioningError(
                "account identity inspection failed"
                + ("; rollback verified" if rollback_ok else "; recovery required")
            ) from exc

        try:
            reference = password_store.persist(spec.name, sid, password)
            ref_name = getattr(reference, "account_name", None)
            ref_sid = getattr(reference, "account_sid", None)
            if isinstance(reference, dict):
                ref_name = reference.get("account_name", reference.get("name"))
                ref_sid = reference.get("account_sid", reference.get("sid"))
            if ref_name != spec.name or ref_sid != sid:
                raise AccountProvisioningError("password reference identity mismatch")
            password_refs.append((spec.name, sid, reference))
            if password_store.verify(reference) is not True:
                raise AccountProvisioningError("password store verification failed")
            try:
                retrieved = password_store.retrieve(reference)
            except Exception as exc:
                raise AccountProvisioningError(
                    "protected password retrieval failed"
                ) from None
            if not isinstance(retrieved, str) or not hmac.compare_digest(
                retrieved,
                password,
            ):
                raise AccountProvisioningError(
                    "protected password retrieval mismatch"
                )
        except Exception as exc:
            rollback_ok = rollback()
            raise AccountProvisioningError(
                "protected password persistence failed"
                + "; recovery required"
                + ("; account rollback verified" if rollback_ok else "")
                + "; credential cleanup uncertain"
            ) from None

    try:
        for name, sid in created:
            if adapter.account_status(name) != "exists":
                raise AccountProvisioningError(
                    "final account verification failed"
                )
            if adapter.resolve_sid(name) != sid:
                raise AccountProvisioningError(
                    "final account SID mismatch"
                )
    except Exception:
        rollback_ok = rollback()
        raise AccountProvisioningError(
            "final account verification failed"
            + ("; rollback verified" if rollback_ok else "; recovery required")
        ) from None

    return RealAccountExecutionResult(
        LocalAccountSpec(specs[0].name, confirmed_sids[specs[0].name]),
        LocalAccountSpec(specs[1].name, confirmed_sids[specs[1].name]),
        bool(password_refs),
    )


def provision_accounts(
    adapter: AccountAdapter,
    *,
    plan: AccountProvisioningPlan,
    approval: str,
    journal=None,
    password_store=None,
) -> ProvisionedAccounts:

    import re

    if approval != "OFFLINE_ACCOUNT_TEST":
        raise AccountProvisioningError(
            "Real integrated account provisioning disabled"
        )

    if isinstance(adapter, RealWindowsAccountAdapter):
        raise AccountProvisioningError(
            "Real Windows adapter forbidden in offline workflow"
        )

    if getattr(
        adapter, "offline_mutation_authorized", False
    ) is not True:
        raise AccountProvisioningError(
            "Offline account adapter authorization required"
        )

    specs = (plan.core_owner, plan.miner_reader)

    if specs[0].name.casefold() == specs[1].name.casefold():
        raise AccountProvisioningError(
            "Account identities must differ"
        )

    if plan.core_password == plan.miner_password:
        raise AccountProvisioningError(
            "Account passwords must differ"
        )

    for spec in specs:
        if spec.sid:
            raise AccountProvisioningError(
                "Unexpected preassigned SID"
            )

        if adapter.account_status(spec.name) != "not-found":
            raise AccountProvisioningError(
                "Account collision: " + spec.name
            )

    created = []
    resolved = []
    uncertain = False
    password_refs: list[tuple[str, str, ProtectedAccountPasswordReference]] = []
    password_failure = None

    if password_store is not None:
        for method_name in ("persist", "verify", "retrieve", "remove"):
            if not callable(getattr(password_store, method_name, None)):
                raise AccountProvisioningError(
                    "protected password persistence interface incomplete"
                )

    def record_uncertain(name):
        nonlocal uncertain
        uncertain = True
        if journal is not None:
            try:
                journal.record_uncertain_account(name)
            except Exception:
                uncertain = True

    try:
        for spec, password in (
            (plan.core_owner, plan.core_password),
            (plan.miner_reader, plan.miner_password),
        ):
            if adapter.account_status(spec.name) != "not-found":
                raise AccountProvisioningError(
                    "Account appeared during provisioning"
                )

            if journal is not None:
                try:
                    journal.record_account_intent(spec.name)
                except Exception as exc:
                    uncertain = True
                    raise AccountProvisioningError(
                        "Account intent journal persistence failed"
                    ) from exc

            try:
                import inspect
                create_parameters = inspect.signature(
                    adapter.create_account
                ).parameters
                if "confirmed_callback" in create_parameters:
                    def confirmed_callback(
                        confirmed_name,
                        confirmed_sid,
                    ):
                        journal.record_confirmed_account(
                            confirmed_name,
                            confirmed_sid,
                        ) if journal is not None else None
                    sid = adapter.create_account(
                        spec.name,
                        password,
                        confirmed_callback=confirmed_callback,
                    )
                else:
                    sid = adapter.create_account(spec.name, password)
            except Exception:
                try:
                    uncertain = (
                        adapter.account_status(spec.name)
                        != "not-found"
                    )
                except Exception:
                    uncertain = True
                if uncertain:
                    record_uncertain(spec.name)
                raise

            if not isinstance(sid, str) or not re.fullmatch(
                r"S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+",
                sid,
            ):
                record_uncertain(spec.name)
                raise AccountProvisioningError("Invalid created SID")

            created.append((spec.name, sid))

            if adapter.account_status(spec.name) != "exists":
                raise AccountProvisioningError(
                    "Created account missing"
                )

            if adapter.resolve_sid(spec.name) != sid:
                raise AccountProvisioningError(
                    "Created account SID mismatch"
                )

            if sid in resolved:
                raise AccountProvisioningError(
                    "Duplicate account SID"
                )

            resolved.append(sid)
            if journal is not None:
                try:
                    journal.record_confirmed_account(spec.name, sid)
                except Exception as exc:
                    uncertain = True
                    raise AccountProvisioningError(
                        "Confirmed account identity journal failed"
                    ) from exc

        for name, sid in created:
            if adapter.account_status(name) != "exists":
                raise AccountProvisioningError(
                    "Final account verification failed"
                )

            if adapter.resolve_sid(name) != sid:
                raise AccountProvisioningError(
                    "Final SID verification failed"
                )

        if password_store is not None:
            password_by_name = {
                plan.core_owner.name: plan.core_password,
                plan.miner_reader.name: plan.miner_password,
            }
            for name, sid in created:
                reference_id = (
                    password_store.allocate_reference_id()
                    if callable(getattr(password_store, "allocate_reference_id", None))
                    else f"synthetic-{secrets.token_hex(16)}"
                )
                expected_reference = ProtectedAccountPasswordReference(
                    name,
                    sid,
                    reference_id,
                )
                try:
                    import inspect
                    persist_parameters = inspect.signature(password_store.persist).parameters
                    if "reference_id" in persist_parameters:
                        reference = password_store.persist(
                            name,
                            sid,
                            password_by_name[name],
                            reference_id=reference_id,
                        )
                    else:
                        reference = password_store.persist(
                            name,
                            sid,
                            password_by_name[name],
                        )
                    if not isinstance(reference, ProtectedAccountPasswordReference):
                        raise AccountProvisioningError(
                            "protected password reference type is invalid"
                        )
                    if (
                        reference.account_name != name
                        or reference.account_sid != sid
                        or reference.protected_store_key != reference_id
                        or not isinstance(reference.protected_store_key, str)
                        or not reference.protected_store_key
                    ):
                        raise AccountProvisioningError(
                            "protected password reference identity mismatch"
                        )
                    password_refs.append((name, sid, reference))
                    if password_store.verify(reference) is not True:
                        raise AccountProvisioningError(
                            "protected password reference verification failed"
                        ) from None
                    retrieved = password_store.retrieve(reference)
                    if not hmac.compare_digest(
                        retrieved,
                        password_by_name[name],
                    ):
                        raise AccountProvisioningError(
                            "protected password retrieval identity mismatch"
                        )
                except Exception as exc:
                    uncertain = True
                    password_failure = exc
                    try:
                        if (
                            password_store.verify(expected_reference) is True
                            and not any(
                                item[2].protected_store_key == reference_id
                                for item in password_refs
                            )
                        ):
                            password_refs.append((
                                name,
                                sid,
                                expected_reference,
                            ))
                    except Exception:
                        uncertain = True
                    raise AccountProvisioningError(
                        "integrated protected password persistence failed"
                    ) from None

        return ProvisionedAccounts(
            LocalAccountSpec(plan.core_owner.name, resolved[0]),
            LocalAccountSpec(plan.miner_reader.name, resolved[1]),
            plan.core_password,
            plan.miner_password,
            tuple(reference for _name, _sid, reference in password_refs),
        )

    except Exception as exc:
        cleanup_failed = uncertain

        if password_store is not None:
            for ref_name, ref_sid, reference in reversed(password_refs):
                try:
                    if (
                        reference.account_name != ref_name
                        or reference.account_sid != ref_sid
                    ):
                        cleanup_failed = True
                        continue
                    removed = password_store.remove(reference)
                    if removed is not True:
                        cleanup_failed = True
                        continue
                    if password_store.verify(reference) is not False:
                        cleanup_failed = True
                except Exception:
                    cleanup_failed = True

        for name, sid in reversed(created):
            try:
                if adapter.account_status(name) != "exists":
                    cleanup_failed = True
                    record_uncertain(name)
                    continue

                if adapter.resolve_sid(name) != sid:
                    cleanup_failed = True
                    if journal is not None:
                        try:
                            journal.record_account_rollback(name, sid, "uncertain")
                        except Exception:
                            pass
                    continue

                adapter.delete_created_account(name, sid)

                if adapter.account_status(name) != "not-found":
                    cleanup_failed = True
                    if journal is not None:
                        try:
                            journal.record_account_rollback(name, sid, "uncertain")
                        except Exception:
                            pass
                else:
                    if journal is not None:
                        try:
                            journal.record_account_rollback(name, sid, "verified")
                        except Exception:
                            cleanup_failed = True

            except Exception:
                cleanup_failed = True
                if journal is not None:
                    try:
                        journal.record_account_rollback(name, sid, "uncertain")
                    except Exception:
                        pass

        if cleanup_failed:
            if password_failure is not None:
                raise AccountProvisioningError(
                    "integrated protected password persistence failed; recovery required"
                ) from None
            raise AccountProvisioningError(
                "Integrated account recovery required"
            ) from exc

        if password_failure is not None:
            raise AccountProvisioningError(
                "integrated protected password persistence failed; rollback verified"
            ) from None
        raise AccountProvisioningError(
            "Integrated account provisioning failed; rollback completed"
        ) from exc


def persist_protected_password_references(
    provisioned: ProvisionedAccounts,
    password_store,
    journal=None,
    owned_references=None,
) -> tuple[ProtectedAccountPasswordReference, ...]:
    """Persist and register references after the protected runtime boundary exists."""
    if not isinstance(provisioned, ProvisionedAccounts):
        raise AccountProvisioningError("invalid provisioned account bundle")
    if password_store is None:
        raise AccountProvisioningError("protected password store required")
    for method_name in ("persist", "verify", "retrieve", "remove"):
        if not callable(getattr(password_store, method_name, None)):
            raise AccountProvisioningError(
                "protected password persistence interface incomplete"
            )

    references: list[ProtectedAccountPasswordReference] = []
    def rollback_owned() -> bool:
        cleanup_ok = True
        for reference in reversed(references):
            try:
                if (
                    password_store.remove(reference) is not True
                    or password_store.verify(reference) is not False
                ):
                    cleanup_ok = False
                if journal is not None:
                    try:
                        journal.record_password_removed(
                            reference.account_name,
                            reference.account_sid,
                            reference.protected_store_key,
                            uncertain=not cleanup_ok,
                        )
                    except Exception:
                        cleanup_ok = False
            except Exception:
                cleanup_ok = False
                if journal is not None:
                    try:
                        journal.record_password_removed(
                            reference.account_name,
                            reference.account_sid,
                            reference.protected_store_key,
                            uncertain=True,
                        )
                    except Exception:
                        pass
        return cleanup_ok
    identities = (
        (
            provisioned.core_owner.name,
            provisioned.core_owner.sid,
            provisioned.core_password,
        ),
        (
            provisioned.miner_reader.name,
            provisioned.miner_reader.sid,
            provisioned.miner_password,
        ),
    )
    for name, sid, password in identities:
        try:
            reference_id = (
                f"synthetic-{secrets.token_hex(16)}"
                if hasattr(password_store, "allocate_reference_id") is False
                else password_store.allocate_reference_id()
            )
        except Exception:
            rollback_ok = rollback_owned()
            raise AccountProvisioningError(
                "protected password reference allocation failed"
                + (
                    "; recovery required"
                    if not rollback_ok
                    else "; rollback verified"
                )
            ) from None
        if journal is not None:
            try:
                journal.record_password_intent(name, sid, reference_id)
                saved = journal.load()
                if not any(
                    entry.get("name") == name
                    and entry.get("sid") == sid
                    and entry.get("reference") == reference_id
                    and entry.get("status") == "intent"
                    for entry in saved["protected_refs"]
                ):
                    raise AccountProvisioningError(
                        "protected password intent confirmation failed"
                    )
            except Exception:
                rollback_ok = rollback_owned()
                raise AccountProvisioningError(
                    "protected password recovery journal intent failed"
                    + (
                        "; recovery required"
                        if not rollback_ok
                        else "; rollback verified"
                    )
                ) from None
        try:
            try:
                reference = password_store.persist(
                    name,
                    sid,
                    password,
                    reference_id=reference_id,
                )
            except Exception:
                if journal is not None:
                    try:
                        journal.record_password_removed(
                            name,
                            sid,
                            reference_id,
                            uncertain=True,
                        )
                    except Exception:
                        pass

                raise AccountProvisioningError(
                    "protected password persistence failed; "
                    "recovery required"
                ) from None
            if not isinstance(reference, ProtectedAccountPasswordReference):
                raise AccountProvisioningError(
                    "protected password reference type is invalid"
                )
            if (
                reference.account_name != name
                or reference.account_sid != sid
                or reference.protected_store_key != reference_id
                or not isinstance(reference.protected_store_key, str)
                or not reference.protected_store_key
            ):
                raise AccountProvisioningError(
                    "protected password reference identity mismatch"
                )
        except AccountProvisioningError:
            rollback_ok = rollback_owned()
            raise AccountProvisioningError(
                "protected password reference identity mismatch"
                + (
                    "; recovery required"
                    if not rollback_ok
                    else "; rollback verified"
                )
            ) from None

        references.append(reference)
        if owned_references is not None:
            owned_references.append(reference)

        if password_store.verify(reference) is not True:
            rollback_ok = rollback_owned()
            raise AccountProvisioningError(
                "protected password reference verification failed"
                + (
                    "; recovery required"
                    if not rollback_ok
                    else "; rollback verified"
                )
            )
        try:
            retrieved = password_store.retrieve(reference)
        except Exception:
            rollback_ok = rollback_owned()
            raise AccountProvisioningError(
                "protected password retrieval failed"
                + (
                    "; recovery required"
                    if not rollback_ok
                    else "; rollback verified"
                )
            ) from None
        if not isinstance(retrieved, str) or not hmac.compare_digest(retrieved, password):
            rollback_ok = rollback_owned()
            raise AccountProvisioningError(
                "protected password retrieval identity mismatch"
                + (
                    "; recovery required"
                    if not rollback_ok
                    else "; rollback verified"
                )
            ) from None
        if journal is not None:
            try:
                journal.record_password_confirmed(
                    name,
                    sid,
                    reference.protected_store_key,
                )
            except Exception:
                rollback_ok = rollback_owned()
                raise AccountProvisioningError(
                    "protected password recovery journal confirmation failed"
                    + (
                        "; recovery required"
                        if not rollback_ok
                        else "; rollback verified"
                    )
                ) from None
    return tuple(references)



_NATIVE_ACCOUNT_TRANSACTION_ENABLED = False


def provision_native_accounts(
    *,
    adapter,
    plan,
    journal,
    password_store,
):
    from provisioning.installation_profiles import PUBLIC_TRIAL_PROFILE
    from provisioning.install_state import (
        InstallationStateStore,
        InstallationStatus,
    )

    if not native_gate_enabled(
        "account_transaction",
        _NATIVE_ACCOUNT_TRANSACTION_ENABLED,
    ):
        raise AccountProvisioningError(
            "native account transaction disabled"
        )

    if type(adapter) is not RealWindowsAccountAdapter:
        raise AccountProvisioningError(
            "canonical Windows account adapter required"
        )

    if type(journal) is not InstallationStateStore:
        raise AccountProvisioningError(
            "canonical installation journal required"
        )

    if not native_gate_enabled(
        "account_mutation",
        getattr(adapter, "allow_real_mutation", False),
    ):
        raise AccountProvisioningError(
            "native account mutation not authorized"
        )

    from provisioning.password_storage import (
        WindowsDpapiPasswordStorage,
    )

    if not native_gate_enabled(
        "password_transaction",
        _NATIVE_PASSWORD_TRANSACTION_ENABLED,
    ):
        raise AccountProvisioningError(
            "native password transaction disabled"
        )

    if type(password_store) is not WindowsDpapiPasswordStorage:
        raise AccountProvisioningError(
            "canonical DPAPI storage required"
        )

    if (
        not native_gate_enabled(
            "dpapi_persistence",
            password_store.native_persistence_enabled,
        )
        or not native_gate_enabled(
            "dpapi_retrieval",
            password_store.native_retrieval_enabled,
        )
        or password_store._native_directory_prepared is not True
        or password_store._native_directory_handle_bound is not True
        or password_store._retained_native_handle is None
        or password_store._native_journal is not journal
        or password_store._native_recovery_required
    ):
        raise AccountProvisioningError(
            "native password storage unavailable"
        )

    password_store._verify_bound_native_directory()

    specs = (plan.core_owner, plan.miner_reader)
    passwords = (plan.core_password, plan.miner_password)
    profile = journal.installation_profile() or PUBLIC_TRIAL_PROFILE

    if tuple(spec.name for spec in specs) != (
        profile.core_owner_account,
        profile.miner_reader_account,
    ):
        raise AccountProvisioningError(
            "unsupported account identities"
        )

    if any(spec.sid for spec in specs):
        raise AccountProvisioningError(
            "preassigned account SID rejected"
        )

    if (
        passwords[0] == passwords[1]
        or any(
            type(password) is not str
            or not re.fullmatch(
                r"[A-Za-z0-9_!+=./-]{44,128}",
                password,
            )
            for password in passwords
        )
    ):
        raise AccountProvisioningError(
            "invalid account password policy"
        )

    current = journal.load()

    if current["status"] != InstallationStatus.INSTALLING.value:
        raise AccountProvisioningError(
            "existing installation state preserved"
        )

    transaction = current["native_payload_transaction"]
    records = transaction.get("records", {})

    required = {
        "installation-state",
        "installation-state/protected-passwords",
    }

    if (
        transaction.get("phase") != "installing"
        or set(records) != required
        or any(
            item["status"] != "verified"
            or item["operation"] != "directory"
            for item in records.values()
        )
        or current["protected_refs"]
        or current["native_password_records"]
        or current["created"]
    ):
        raise AccountProvisioningError(
            "existing transaction preserved"
        )

    directory_identity = tuple(
        records[
            "installation-state/protected-passwords"
        ]["identity"]
    )

    if (
        tuple(password_store._native_directory_identity)
        != directory_identity
    ):
        raise AccountProvisioningError(
            "protected password directory identity mismatch"
        )

    if any(current["accounts"].values()):
        raise AccountProvisioningError(
            "existing account transaction preserved"
        )

    for spec in specs:
        if adapter.account_status(spec.name) != "not-found":
            raise AccountProvisioningError(
                "existing account preserved"
            )

    confirmed = {}
    references = []

    try:
        for spec, password in zip(specs, passwords):
            journal.record_account_intent(spec.name)

            if adapter.account_status(spec.name) != "not-found":
                raise AccountProvisioningError(
                    "account collision during execution"
                )

            def callback(name, sid):
                if name != spec.name:
                    raise AccountProvisioningError(
                        "account confirmation name mismatch"
                    )

                if not isinstance(sid, str) or not re.fullmatch(
                    r"S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+",
                    sid,
                ):
                    raise AccountProvisioningError(
                        "invalid confirmed account SID"
                    )

                if name in confirmed:
                    if confirmed[name] != sid:
                        raise AccountProvisioningError(
                            "account confirmation changed"
                        )
                    return

                if sid in confirmed.values():
                    raise AccountProvisioningError(
                        "duplicate account SID"
                    )

                journal.record_confirmed_account(name, sid)
                confirmed[name] = sid

                password_store._verify_bound_native_directory()

                reference_id = password_store.allocate_reference_id()

                journal.record_password_intent(
                    name,
                    sid,
                    reference_id,
                )

                reference = password_store.persist(
                    name,
                    sid,
                    password,
                    reference_id=reference_id,
                )

                if (
                    not isinstance(
                        reference,
                        ProtectedAccountPasswordReference,
                    )
                    or reference.account_name != name
                    or reference.account_sid != sid
                    or reference.protected_store_key != reference_id
                ):
                    raise AccountProvisioningError(
                        "protected password reference mismatch"
                    )

                if password_store.verify(reference) is not True:
                    raise AccountProvisioningError(
                        "protected password verification failed"
                    )

                retrieved = password_store.retrieve(reference)

                if (
                    not isinstance(retrieved, str)
                    or not hmac.compare_digest(retrieved, password)
                ):
                    raise AccountProvisioningError(
                        "protected password readback mismatch"
                    )

                del retrieved

                journal.record_password_confirmed(
                    name,
                    sid,
                    reference_id,
                )

                references.append(reference)

            try:
                sid = adapter.create_account(
                    spec.name,
                    password,
                    confirmed_callback=callback,
                    preserve_on_failure=True,
                )
            except Exception:
                if spec.name not in confirmed:
                    try:
                        journal.record_uncertain_account(
                            spec.name, ""
                        )
                    except Exception:
                        pass
                raise

            if confirmed.get(spec.name) != sid:
                raise AccountProvisioningError(
                    "missing account creation confirmation"
                )

            if adapter.account_status(spec.name) != "exists":
                raise AccountProvisioningError(
                    "created account unavailable"
                )

            if adapter.resolve_sid(spec.name) != sid:
                raise AccountProvisioningError(
                    "created account SID mismatch"
                )

            inspection = adapter.inspect_account(
                spec.name, sid
            )

            if (
                inspection.name != spec.name
                or inspection.sid != sid
                or not inspection.standard_privilege
                or not inspection.enabled
                or not inspection.password_required
                or not inspection.users_member
                or inspection.privileged_memberships
            ):
                raise AccountProvisioningError(
                    "created account policy mismatch"
                )

        inventory = journal.get_native_password_recovery_inventory()

        expected_accounts = {
            (name, sid)
            for name, sid in confirmed.items()
        }

        if (
            len(confirmed) != 2
            or len(references) != 2
            or inventory["recovery_required"]
            or inventory["incomplete"]
            or set(inventory["committed"]) != {
                ref.protected_store_key
                for ref in references
            }
            or {
                (entry["name"], entry["sid"])
                for entry in inventory["committed"].values()
            } != expected_accounts
            or any(
                tuple(entry["directory_identity"])
                != directory_identity
                for entry in inventory["committed"].values()
            )
        ):
            raise AccountProvisioningError(
                "immediate password persistence incomplete"
            )

        password_store._verify_bound_native_directory()

        return ProvisionedAccounts(
            LocalAccountSpec(
                specs[0].name,
                confirmed[specs[0].name],
            ),
            LocalAccountSpec(
                specs[1].name,
                confirmed[specs[1].name],
            ),
            passwords[0],
            passwords[1],
            password_refs=tuple(references),
        )

    except BaseException as exc:
        # Preserve confirmed and uncertain identities.
        # Never automatically delete accounts during
        # an incomplete native provisioning transaction.
        diagnostic = getattr(
            exc, "failure_diagnostic", None
        )
        if diagnostic is None:
            diagnostic = journal.build_failure_diagnostic(
                "account-provisioning", exc
            )
        try:
            diagnostic = journal.record_failure_diagnostic(
                diagnostic=diagnostic
            )
        except Exception:
            pass

        try:
            journal.require_recovery(
                "native account provisioning incomplete"
            )
        except Exception:
            pass

        raise AccountProvisioningError(
            "native account provisioning failed; recovery required",
            failure_diagnostic=diagnostic,
        ) from None



_NATIVE_PASSWORD_TRANSACTION_ENABLED = False


def persist_native_account_passwords(
    *,
    provisioned,
    password_store,
    journal,
):
    from provisioning.install_state import (
        InstallationStateStore,
        InstallationStatus,
    )
    from provisioning.password_storage import (
        WindowsDpapiPasswordStorage,
    )

    if not native_gate_enabled(
        "password_transaction",
        _NATIVE_PASSWORD_TRANSACTION_ENABLED,
    ):
        raise AccountProvisioningError(
            "native password transaction disabled"
        )

    if type(provisioned) is not ProvisionedAccounts:
        raise AccountProvisioningError(
            "canonical provisioned accounts required"
        )

    if type(password_store) is not WindowsDpapiPasswordStorage:
        raise AccountProvisioningError(
            "canonical DPAPI storage required"
        )

    if type(journal) is not InstallationStateStore:
        raise AccountProvisioningError(
            "canonical installation journal required"
        )

    if (
        not native_gate_enabled(
            "dpapi_persistence",
            password_store.native_persistence_enabled,
        )
        or not native_gate_enabled(
            "dpapi_retrieval",
            password_store.native_retrieval_enabled,
        )
        or password_store._native_directory_prepared is not True
        or password_store._native_directory_handle_bound is not True
        or password_store._retained_native_handle is None
        or password_store._native_journal is not journal
        or password_store._native_recovery_required
    ):
        raise AccountProvisioningError(
            "native password storage boundary unavailable"
        )

    current = journal.load()

    if current["status"] != InstallationStatus.INSTALLING.value:
        raise AccountProvisioningError(
            "installation transaction not active"
        )

    transaction = current["native_payload_transaction"]

    if transaction.get("phase") != "payload-complete":
        raise AccountProvisioningError(
            "payload installation incomplete"
        )

    inventory = journal.get_native_password_recovery_inventory()

    if (
        inventory["recovery_required"]
        or inventory["committed"]
        or current["protected_refs"]
        or current["accounts"]["uncertain"]
        or current["accounts"]["rollback"]
    ):
        raise AccountProvisioningError(
            "existing recovery state preserved"
        )

    identities = (
        (
            provisioned.core_owner.name,
            provisioned.core_owner.sid,
            provisioned.core_password,
        ),
        (
            provisioned.miner_reader.name,
            provisioned.miner_reader.sid,
            provisioned.miner_password,
        ),
    )

    expected_accounts = {
        (name, sid)
        for name, sid, password in identities
    }

    actual_accounts = {
        (entry["name"], entry["sid"])
        for entry in current["accounts"]["confirmed"]
    }

    if (
        len(expected_accounts) != 2
        or len(current["accounts"]["confirmed"]) != 2
        or expected_accounts != actual_accounts
    ):
        raise AccountProvisioningError(
            "confirmed account inventory mismatch"
        )

    references = []

    try:
        for name, sid, password in identities:
            reference_id = password_store.allocate_reference_id()

            journal.record_password_intent(
                name,
                sid,
                reference_id,
            )

            reference = password_store.persist(
                name,
                sid,
                password,
                reference_id=reference_id,
            )

            if (
                not isinstance(
                    reference,
                    ProtectedAccountPasswordReference,
                )
                or reference.account_name != name
                or reference.account_sid != sid
                or reference.protected_store_key != reference_id
            ):
                raise AccountProvisioningError(
                    "protected password reference mismatch"
                )

            if password_store.verify(reference) is not True:
                raise AccountProvisioningError(
                    "protected password verification failed"
                )

            retrieved = password_store.retrieve(reference)

            if (
                not isinstance(retrieved, str)
                or not hmac.compare_digest(retrieved, password)
            ):
                raise AccountProvisioningError(
                    "protected password readback mismatch"
                )

            del retrieved

            journal.record_password_confirmed(
                name,
                sid,
                reference_id,
            )

            references.append(reference)

        inventory = journal.get_native_password_recovery_inventory()

        if (
            inventory["recovery_required"]
            or inventory["incomplete"]
            or set(inventory["committed"]) != {
                item.protected_store_key
                for item in references
            }
            or len(references) != 2
        ):
            raise AccountProvisioningError(
                "native password transaction incomplete"
            )

        for reference in references:
            record = inventory["committed"][
                reference.protected_store_key
            ]

            if (
                record["name"] != reference.account_name
                or record["sid"] != reference.account_sid
                or record["status"] != "committed"
            ):
                raise AccountProvisioningError(
                    "committed password identity mismatch"
                )

        return tuple(references)

    except BaseException:
        # Preserve accounts and protected records for recovery.
        # Never automatically delete native credentials here.
        try:
            journal.require_recovery(
                "native password provisioning incomplete"
            )
        except Exception:
            pass

        raise AccountProvisioningError(
            "native password provisioning failed; recovery required"
        ) from None
