from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass


SERVICE_LOGON_RIGHT = "SeServiceLogonRight"
DENY_SERVICE_LOGON_RIGHT = "SeDenyServiceLogonRight"
CORE_OWNER_ACCOUNT = "VAQYRON-CoreOwner"


class ServiceLogonRightsError(RuntimeError):
    pass


@dataclass(frozen=True)
class ServiceLogonPolicy:
    direct_rights: frozenset[str]
    group_rights: tuple[tuple[str, frozenset[str]], ...]
    verified: bool

    @property
    def effective_rights(self) -> frozenset[str]:
        rights = set(self.direct_rights)
        for _, group_rights in self.group_rights:
            rights.update(group_rights)
        return frozenset(rights)


@dataclass(frozen=True)
class ServiceLogonGrant:
    account_name: str
    sid: str
    added_by_installation: bool
    baseline: ServiceLogonPolicy


class ServiceLogonRightsTransaction:
    def __init__(
        self,
        boundary,
        *,
        journal=None,
        installation_id=None,
        account_name=CORE_OWNER_ACCOUNT,
    ):
        from provisioning.installation_profiles import (
            PUBLIC_TRIAL_PROFILE,
            HP_TRIAL_02_PROFILE,
        )

        if account_name not in (
            PUBLIC_TRIAL_PROFILE.core_owner_account,
            HP_TRIAL_02_PROFILE.core_owner_account,
        ):
            raise ServiceLogonRightsError(
                "unsupported CoreOwner service account"
            )
        self._boundary = boundary
        self._journal = journal
        self._installation_id = installation_id
        self._account_name = account_name
        self._grant = None
        self._committed = False
        self._commit_prepared = False

    @classmethod
    def from_persisted_journal(
        cls,
        boundary,
        journal,
        *,
        installation_id,
        expected_sid,
        account_name=CORE_OWNER_ACCOUNT,
    ):
        transaction = cls(
            boundary,
            journal=journal,
            installation_id=installation_id,
            account_name=account_name,
        )
        current = journal.load()["core_owner_service_transaction"]
        if (
            not current
            or current["installation_id"] != installation_id
            or current["core_owner_sid"] != expected_sid
        ):
            raise ServiceLogonRightsError(
                "persisted service permission identity is inconsistent"
            )
        permission = current["permission"]
        events = [
            event for event in current["events"]
            if event["stage"] in {
                "permission-intent",
                "permission-preexisting-verified",
                "permission-verified",
                "permission-uncertain",
                "permission-commit-intent",
                "rollback-permission-intent",
                "rollback-permission-verified",
                "rollback-permission-uncertain",
            }
        ]
        if not events and permission["status"] == "not-started":
            return transaction
        if not events:
            raise ServiceLogonRightsError(
                "persisted service permission baseline is unavailable"
            )
        evidence = events[0]["evidence"]
        required = {
            "sid",
            "right",
            "preexisting",
            "baseline_sha256",
            "baseline_direct_rights",
            "baseline_group_rights",
        }
        if set(evidence) != required:
            raise ServiceLogonRightsError(
                "persisted service permission baseline is incomplete"
            )
        direct = evidence["baseline_direct_rights"]
        groups = evidence["baseline_group_rights"]
        if (
            evidence["sid"] != expected_sid
            or evidence["right"] != SERVICE_LOGON_RIGHT
            or type(evidence["preexisting"]) is not bool
            or type(direct) is not list
            or any(type(right) is not str or not right for right in direct)
            or direct != sorted(set(direct))
            or type(groups) is not list
        ):
            raise ServiceLogonRightsError(
                "persisted service permission baseline is invalid"
            )
        normalized_groups = []
        seen_sids = set()
        for item in groups:
            if (
                type(item) is not list
                or len(item) != 2
                or type(item[0]) is not str
                or not re.fullmatch(
                    r"S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+",
                    item[0],
                )
                or item[0] in seen_sids
                or type(item[1]) is not list
                or any(type(right) is not str or not right for right in item[1])
                or item[1] != sorted(set(item[1]))
            ):
                raise ServiceLogonRightsError(
                    "persisted group permission baseline is invalid"
                )
            seen_sids.add(item[0])
            normalized_groups.append(
                (item[0], frozenset(item[1]))
            )
        if groups != sorted(groups, key=lambda item: item[0]):
            raise ServiceLogonRightsError(
                "persisted group permission baseline is not canonical"
            )
        baseline = ServiceLogonPolicy(
            frozenset(direct),
            tuple(normalized_groups),
            True,
        )
        serialized = json.dumps(
            [sorted(baseline.direct_rights), [
                [sid, sorted(rights)]
                for sid, rights in baseline.group_rights
            ]],
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        digest = hashlib.sha256(serialized).hexdigest().upper()
        if (
            digest != evidence["baseline_sha256"]
            or any(
                event["evidence"] != evidence
                for event in events
            )
            or permission["preexisting"] != evidence["preexisting"]
            or permission["baseline_sha256"] != digest
        ):
            raise ServiceLogonRightsError(
                "persisted service permission events conflict"
            )
        transaction._grant = ServiceLogonGrant(
            transaction._account_name,
            expected_sid,
            not evidence["preexisting"],
            baseline,
        )
        return transaction

    def _record(self, stage, *, baseline, added):
        if self._journal is None:
            return
        recorder = getattr(
            self._journal,
            "record_core_owner_service_permission",
            None,
        )
        if not callable(recorder):
            raise ServiceLogonRightsError(
                "persistent service-permission journal is unavailable"
            )
        recorder(
            installation_id=self._installation_id,
            sid=self._grant.sid if self._grant else "",
            account_name=self._account_name,
            right=SERVICE_LOGON_RIGHT,
            stage=stage,
            preexisting=not added,
            baseline_direct_rights=sorted(baseline.direct_rights),
            baseline_group_rights=[
                [sid, sorted(rights)]
                for sid, rights in sorted(
                    baseline.group_rights,
                    key=lambda item: item[0],
                )
            ],
        )

    def _policy(self, sid):
        reader = getattr(
            self._boundary,
            "enumerate_effective_rights",
            None,
        )
        if not callable(reader):
            raise ServiceLogonRightsError(
                "effective group policy cannot be determined"
            )
        policy = reader(sid)
        if (
            type(policy) is not ServiceLogonPolicy
            or policy.verified is not True
            or type(policy.direct_rights) is not frozenset
            or type(policy.group_rights) is not tuple
            or any(
                type(item) is not tuple
                or len(item) != 2
                or not isinstance(item[0], str)
                or type(item[1]) is not frozenset
                for item in policy.group_rights
            )
        ):
            raise ServiceLogonRightsError(
                "effective service-logon policy is unverified"
            )
        return policy

    def provision(self, expected_sid):
        if self._grant is not None:
            raise ServiceLogonRightsError(
                "Permission transaction already active"
            )

        if (
            not isinstance(expected_sid, str)
            or not re.fullmatch(
                r"S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+",
                expected_sid,
            )
        ):
            raise ServiceLogonRightsError("Invalid expected SID")

        actual_sid = self._boundary.resolve_local_account_sid(
            self._account_name
        )

        if actual_sid != expected_sid:
            raise ServiceLogonRightsError("CoreOwner SID mismatch")

        baseline = self._policy(expected_sid)
        rights = baseline.effective_rights

        if DENY_SERVICE_LOGON_RIGHT in rights:
            raise ServiceLogonRightsError(
                "Service logon is denied by the account or an applicable group"
            )

        already_present = SERVICE_LOGON_RIGHT in rights

        self._grant = ServiceLogonGrant(
            self._account_name,
            expected_sid,
            not already_present,
            baseline,
        )

        if already_present:
            self._record(
                "preexisting-verified",
                baseline=baseline,
                added=False,
            )
            return self._grant

        self._record("intent", baseline=baseline, added=True)
        try:
            changed = self._boundary.add_right(
                expected_sid,
                SERVICE_LOGON_RIGHT,
            )
        except Exception as exc:
            self._record("mutation-uncertain", baseline=baseline, added=True)
            raise ServiceLogonRightsError(
                "Service logon grant outcome is uncertain; recovery required"
            ) from exc

        if changed is not True:
            self._record("mutation-uncertain", baseline=baseline, added=True)
            raise ServiceLogonRightsError(
                "Service logon grant outcome is ambiguous; recovery required"
            )

        current = self._policy(expected_sid)
        expected_direct = baseline.direct_rights | {
            SERVICE_LOGON_RIGHT
        }
        if (
            self._boundary.resolve_local_account_sid(
                self._account_name
            ) != expected_sid
            or current.direct_rights != expected_direct
            or current.group_rights != baseline.group_rights
            or DENY_SERVICE_LOGON_RIGHT in current.effective_rights
        ):
            if (
                current.direct_rights == expected_direct
                and current.group_rights == baseline.group_rights
            ):
                if not self.rollback():
                    self._record(
                        "rollback-uncertain",
                        baseline=baseline,
                        added=True,
                    )
                    raise ServiceLogonRightsError(
                        "Permission rollback requires recovery"
                    )
            else:
                self._record(
                    "mutation-uncertain",
                    baseline=baseline,
                    added=True,
                )
            raise ServiceLogonRightsError(
                "Service logon permission verification failed"
            )

        self._record("verified", baseline=baseline, added=True)
        return self._grant

    def rollback(self):
        grant = self._grant

        if grant is None:
            return True
        if self._committed:
            return False

        try:
            self._record(
                "rollback-intent",
                baseline=grant.baseline,
                added=grant.added_by_installation,
            )
            if grant.added_by_installation:
                if self._boundary.resolve_local_account_sid(
                    grant.account_name
                ) != grant.sid:
                    return False

                current = self._policy(grant.sid)
                expected_direct = grant.baseline.direct_rights | {
                    SERVICE_LOGON_RIGHT
                }
                if (
                    current.group_rights != grant.baseline.group_rights
                ):
                    return False

                if current.direct_rights == expected_direct:
                    if self._boundary.remove_right(
                        grant.sid, SERVICE_LOGON_RIGHT
                    ) is not True:
                        return False
                elif current.direct_rights != grant.baseline.direct_rights:
                    return False

                after = self._policy(grant.sid)
                if (
                    after.direct_rights != grant.baseline.direct_rights
                    or after.group_rights != grant.baseline.group_rights
                    or self._boundary.resolve_local_account_sid(
                        grant.account_name
                    ) != grant.sid
                ):
                    return False
            else:
                if (
                    self._boundary.resolve_local_account_sid(
                        grant.account_name
                    ) != grant.sid
                    or self._policy(grant.sid) != grant.baseline
                ):
                    return False

            self._record(
                "rollback-verified",
                baseline=grant.baseline,
                added=grant.added_by_installation,
            )
            self._grant = None
            return True

        except Exception:
            return False

    def verify_persisted_grant(self):
        grant = self._grant
        if grant is None:
            return False
        if self._boundary.resolve_local_account_sid(
            grant.account_name
        ) != grant.sid:
            return False
        current = self._policy(grant.sid)
        expected_direct = grant.baseline.direct_rights
        if grant.added_by_installation:
            expected_direct = expected_direct | {SERVICE_LOGON_RIGHT}
        return (
            current.direct_rights == expected_direct
            and current.group_rights == grant.baseline.group_rights
            and SERVICE_LOGON_RIGHT in current.effective_rights
            and DENY_SERVICE_LOGON_RIGHT not in current.effective_rights
        )

    def commit(self):
        self.prepare_commit()
        return self.finalize_commit()

    def prepare_commit(self):
        if self._grant is None:
            raise ServiceLogonRightsError(
                "Permission transaction is not active"
            )
        if self._committed:
            raise ServiceLogonRightsError(
                "Permission transaction is already committed"
            )
        if not self._commit_prepared:
            self._record(
                "commit-intent",
                baseline=self._grant.baseline,
                added=self._grant.added_by_installation,
            )
            self._commit_prepared = True
        return self._grant

    def finalize_commit(self):
        if self._grant is None or not self._commit_prepared:
            raise ServiceLogonRightsError(
                "Permission commit intent is not recorded"
            )
        self._committed = True
        return self._grant


class Win32ServiceLogonRightsBoundary:

    def __init__(
        self,
        *,
        library_factory=None,
        account_name=CORE_OWNER_ACCOUNT,
    ):
        from provisioning.installation_profiles import (
            PUBLIC_TRIAL_PROFILE,
            HP_TRIAL_02_PROFILE,
        )

        if account_name not in (
            PUBLIC_TRIAL_PROFILE.core_owner_account,
            HP_TRIAL_02_PROFILE.core_owner_account,
        ):
            raise ServiceLogonRightsError(
                "unsupported CoreOwner service account"
            )
        import ctypes
        from ctypes import wintypes

        self._ct = ctypes
        self._wt = wintypes
        self._factory = library_factory
        self._account_name = account_name

        class LSA_UNICODE_STRING(ctypes.Structure):
            _fields_ = [
                ("Length", wintypes.USHORT),
                ("MaximumLength", wintypes.USHORT),
                ("Buffer", ctypes.c_void_p),
            ]

        class LSA_OBJECT_ATTRIBUTES(ctypes.Structure):
            _fields_ = [
                ("Length", wintypes.ULONG),
                ("RootDirectory", wintypes.HANDLE),
                ("ObjectName", ctypes.c_void_p),
                ("Attributes", wintypes.ULONG),
                ("SecurityDescriptor", ctypes.c_void_p),
                ("SecurityQualityOfService", ctypes.c_void_p),
            ]

        self._unicode = LSA_UNICODE_STRING
        self._attributes = LSA_OBJECT_ATTRIBUTES

    def _library(self, name):
        factory = self._factory or getattr(
            self._ct, "WinDLL", None
        )
        if not callable(factory):
            raise ServiceLogonRightsError(
                "Windows native APIs unavailable"
            )
        return factory(name, use_last_error=True)

    def _bind(self, lib, name, args, result):
        fn = getattr(lib, name)
        fn.argtypes = args
        fn.restype = result
        return fn

    def _check(self, status):
        if status != 0:
            raise ServiceLogonRightsError(
                f"LSA operation failed: 0x{status & 0xffffffff:08X}"
            )

    def resolve_local_account_sid(self, name):
        if name != self._account_name:
            raise ServiceLogonRightsError("Account not permitted")

        ct, wt = self._ct, self._wt
        adv = self._library("advapi32")
        kernel = self._library("kernel32")

        lookup = self._bind(
            adv, "LookupAccountNameW",
            [
                wt.LPCWSTR, wt.LPCWSTR, ct.c_void_p,
                ct.POINTER(wt.DWORD), wt.LPWSTR,
                ct.POINTER(wt.DWORD), ct.POINTER(wt.DWORD),
            ],
            wt.BOOL,
        )

        computer_name = self._bind(
            kernel, "GetComputerNameW",
            [wt.LPWSTR, ct.POINTER(wt.DWORD)],
            wt.BOOL,
        )

        machine = ct.create_unicode_buffer(256)
        machine_size = wt.DWORD(len(machine))

        if not computer_name(machine, ct.byref(machine_size)):
            raise ServiceLogonRightsError(
                "Local computer identity unavailable"
            )

        qualified = machine.value + "\\" + name
        sid_size = wt.DWORD()
        domain_size = wt.DWORD()
        sid_type = wt.DWORD()

        lookup(
            None, qualified, None, ct.byref(sid_size),
            None, ct.byref(domain_size), ct.byref(sid_type),
        )

        if (
            ct.get_last_error() != 122
            or not 0 < sid_size.value <= 1024
            or not 0 < domain_size.value <= 1024
        ):
            raise ServiceLogonRightsError("Account lookup failed")

        sid = ct.create_string_buffer(sid_size.value)
        domain = ct.create_unicode_buffer(domain_size.value)

        if not lookup(
            None, qualified, sid, ct.byref(sid_size),
            domain, ct.byref(domain_size), ct.byref(sid_type),
        ):
            raise ServiceLogonRightsError("Account lookup failed")

        if (
            sid_type.value != 1
            or domain.value.casefold() != machine.value.casefold()
        ):
            raise ServiceLogonRightsError(
                "Expected local user account"
            )

        convert = self._bind(
            adv, "ConvertSidToStringSidW",
            [ct.c_void_p, ct.POINTER(ct.c_void_p)],
            wt.BOOL,
        )
        free = self._bind(
            kernel, "LocalFree", [ct.c_void_p], ct.c_void_p
        )

        result = ct.c_void_p()

        if not convert(sid, ct.byref(result)):
            raise ServiceLogonRightsError("SID conversion failed")

        try:
            return ct.wstring_at(result)
        finally:
            free(result)

    def _with_policy(
        self,
        sid,
        access,
        operation,
        *,
        require_core_owner=True,
    ):
        ct, wt = self._ct, self._wt
        adv = self._library("advapi32")
        kernel = self._library("kernel32")

        convert = self._bind(
            adv, "ConvertStringSidToSidW",
            [wt.LPCWSTR, ct.POINTER(ct.c_void_p)],
            wt.BOOL,
        )

        free = self._bind(
            kernel, "LocalFree", [ct.c_void_p], ct.c_void_p
        )

        open_policy = self._bind(
            adv, "LsaOpenPolicy",
            [
                ct.c_void_p,
                ct.POINTER(self._attributes),
                wt.DWORD,
                ct.POINTER(wt.HANDLE),
            ],
            ct.c_long,
        )

        close = self._bind(
            adv, "LsaClose", [wt.HANDLE], ct.c_long
        )

        if (
            require_core_owner
            and self.resolve_local_account_sid(self._account_name) != sid
        ):
            raise ServiceLogonRightsError("CoreOwner SID mismatch")

        native_sid = ct.c_void_p()

        if not convert(sid, ct.byref(native_sid)):
            raise ServiceLogonRightsError("Invalid SID")

        handle = wt.HANDLE()
        attrs = self._attributes()
        attrs.Length = ct.sizeof(attrs)

        try:
            self._check(open_policy(
                None, ct.byref(attrs), access, ct.byref(handle)
            ))

            try:
                return operation(adv, handle, native_sid)
            finally:
                self._check(close(handle))
        finally:
            free(native_sid)

    def enumerate_rights(self, sid, *, _group=False):
        ct, wt = self._ct, self._wt

        def operation(adv, handle, native_sid):
            enumerate_api = self._bind(
                adv, "LsaEnumerateAccountRights",
                [
                    wt.HANDLE, ct.c_void_p,
                    ct.POINTER(ct.POINTER(self._unicode)),
                    ct.POINTER(wt.ULONG),
                ],
                ct.c_long,
            )

            free = self._bind(
                adv, "LsaFreeMemory", [ct.c_void_p], ct.c_long
            )

            rights = ct.POINTER(self._unicode)()
            count = wt.ULONG()

            status = enumerate_api(
                handle, native_sid,
                ct.byref(rights), ct.byref(count),
            )

            try:
                if status & 0xffffffff == 0xC0000034:
                    return frozenset()

                self._check(status)

                if count.value > 1024:
                    raise ServiceLogonRightsError(
                        "Invalid rights inventory"
                    )

                result = set()

                for i in range(count.value):
                    item = rights[i]

                    if (
                        item.Length % 2
                        or item.Length > item.MaximumLength
                        or not item.Buffer
                    ):
                        raise ServiceLogonRightsError(
                            "Invalid native rights entry"
                        )

                    result.add(
                        ct.wstring_at(item.Buffer, item.Length // 2)
                    )

                return frozenset(result)

            finally:
                if rights:
                    self._check(free(rights))

        return self._with_policy(
            sid,
            0x0800,
            operation,
            require_core_owner=not _group,
        )

    def _resolve_local_group_sid(self, name):
        ct, wt = self._ct, self._wt
        adv = self._library("advapi32")
        kernel = self._library("kernel32")
        lookup = self._bind(
            adv,
            "LookupAccountNameW",
            [
                wt.LPCWSTR,
                wt.LPCWSTR,
                ct.c_void_p,
                ct.POINTER(wt.DWORD),
                wt.LPWSTR,
                ct.POINTER(wt.DWORD),
                ct.POINTER(wt.DWORD),
            ],
            wt.BOOL,
        )
        computer_name = self._bind(
            kernel,
            "GetComputerNameW",
            [wt.LPWSTR, ct.POINTER(wt.DWORD)],
            wt.BOOL,
        )
        machine = ct.create_unicode_buffer(256)
        machine_size = wt.DWORD(len(machine))
        if not computer_name(machine, ct.byref(machine_size)):
            raise ServiceLogonRightsError(
                "Local group account authority is unavailable"
            )
        qualified = machine.value + "\\" + name
        sid_size = wt.DWORD()
        domain_size = wt.DWORD()
        sid_type = wt.DWORD()
        lookup(
            None,
            qualified,
            None,
            ct.byref(sid_size),
            None,
            ct.byref(domain_size),
            ct.byref(sid_type),
        )
        if (
            ct.get_last_error() != 122
            or not 0 < sid_size.value <= 1024
            or not 0 < domain_size.value <= 1024
        ):
            raise ServiceLogonRightsError(
                "Applicable local group SID lookup failed"
            )
        sid = ct.create_string_buffer(sid_size.value)
        domain = ct.create_unicode_buffer(domain_size.value)
        if not lookup(
            None,
            qualified,
            sid,
            ct.byref(sid_size),
            domain,
            ct.byref(domain_size),
            ct.byref(sid_type),
        ):
            raise ServiceLogonRightsError(
                "Applicable local group SID lookup failed"
            )
        if (
            sid_type.value not in (4, 5)
            or domain.value.casefold()
            not in (machine.value.casefold(), "builtin")
        ):
            raise ServiceLogonRightsError(
                "Unexpected non-local group membership"
            )
        convert = self._bind(
            adv,
            "ConvertSidToStringSidW",
            [ct.c_void_p, ct.POINTER(ct.c_void_p)],
            wt.BOOL,
        )
        free = self._bind(
            kernel,
            "LocalFree",
            [ct.c_void_p],
            ct.c_void_p,
        )
        result = ct.c_void_p()
        if not convert(sid, ct.byref(result)):
            raise ServiceLogonRightsError(
                "Applicable local group SID conversion failed"
            )
        try:
            return ct.wstring_at(result)
        finally:
            free(result)

    def _local_group_sids(self):
        ct, wt = self._ct, self._wt
        netapi = self._library("netapi32")

        class LOCALGROUP_USERS_INFO_0(ct.Structure):
            _fields_ = [("lgrui0_name", wt.LPWSTR)]

        enumerate_groups = self._bind(
            netapi,
            "NetUserGetLocalGroups",
            [
                wt.LPCWSTR,
                wt.LPCWSTR,
                wt.DWORD,
                wt.DWORD,
                ct.POINTER(ct.c_void_p),
                wt.DWORD,
                ct.POINTER(wt.DWORD),
                ct.POINTER(wt.DWORD),
            ],
            wt.DWORD,
        )
        free = self._bind(
            netapi,
            "NetApiBufferFree",
            [ct.c_void_p],
            wt.DWORD,
        )
        buffer = ct.c_void_p()
        entries = wt.DWORD()
        total = wt.DWORD()
        status = enumerate_groups(
            None,
            self._account_name,
            0,
            1,
            ct.byref(buffer),
            0xFFFFFFFF,
            ct.byref(entries),
            ct.byref(total),
        )
        try:
            if status != 0 or entries.value > 1024:
                raise ServiceLogonRightsError(
                    "Applicable local group policy could not be enumerated"
                )
            group_entries = ct.cast(
                buffer,
                ct.POINTER(LOCALGROUP_USERS_INFO_0),
            )
            names = set()
            for index in range(entries.value):
                name = group_entries[index].lgrui0_name
                if (
                    not isinstance(name, str)
                    or not name
                    or len(name) > 256
                    or any(ord(char) < 32 for char in name)
                ):
                    raise ServiceLogonRightsError(
                        "Applicable local group name is invalid"
                    )
                names.add(name)
            return tuple(
                sorted(
                    self._resolve_local_group_sid(name)
                    for name in names
                )
            )
        finally:
            if buffer:
                free(buffer)

    def enumerate_effective_rights(self, sid):
        if self.resolve_local_account_sid(self._account_name) != sid:
            raise ServiceLogonRightsError("CoreOwner SID mismatch")
        direct = self.enumerate_rights(sid)
        groups = tuple(
            (
                group_sid,
                self.enumerate_rights(group_sid, _group=True),
            )
            for group_sid in self._local_group_sids()
        )
        if len({group_sid for group_sid, _ in groups}) != len(groups):
            raise ServiceLogonRightsError(
                "Applicable group identity is ambiguous"
            )
        return ServiceLogonPolicy(direct, groups, True)

    def _change_right(self, sid, right, *, remove):
        if right != SERVICE_LOGON_RIGHT:
            raise ServiceLogonRightsError("Right not permitted")

        ct, wt = self._ct, self._wt

        def operation(adv, handle, native_sid):
            buffer = ct.create_unicode_buffer(right)
            value = self._unicode(
                len(right.encode("utf-16-le")),
                len(right.encode("utf-16-le")) + 2,
                ct.addressof(buffer),
            )

            args = [
                wt.HANDLE,
                ct.c_void_p,
            ]

            if remove:
                args.append(ct.c_ubyte)

            args.extend([
                ct.POINTER(self._unicode),
                wt.ULONG,
            ])

            fn = self._bind(
                adv,
                "LsaRemoveAccountRights" if remove
                else "LsaAddAccountRights",
                args,
                ct.c_long,
            )

            if remove:
                status = fn(
                    handle, native_sid, 0, ct.byref(value), 1
                )
            else:
                status = fn(
                    handle, native_sid, ct.byref(value), 1
                )

            self._check(status)
            return True

        return self._with_policy(
            sid, 0x0800 if remove else 0x0810, operation
        )

    def add_right(self, sid, right):
        return self._change_right(sid, right, remove=False)

    def remove_right(self, sid, right):
        return self._change_right(sid, right, remove=True)
