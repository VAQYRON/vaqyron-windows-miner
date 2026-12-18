from __future__ import annotations

import base64
import ctypes
import json
import os
import re
import secrets
from dataclasses import dataclass
from pathlib import Path

from provisioning.account_provisioning import (
    AccountProvisioningError,
    ProtectedAccountPasswordReference,
)
from provisioning.native_trial_activation import native_gate_enabled


class PasswordStorageError(RuntimeError):
    def __init__(self, message, *, failure_diagnostic=None):
        super().__init__(message)
        self.failure_diagnostic = failure_diagnostic


class _DataBlob(ctypes.Structure):
    _fields_ = (
        ("cb_data", ctypes.c_uint32),
        ("pb_data", ctypes.c_void_p),
    )


class WindowsDpapiPasswordStorage:
    """Windows DPAPI wrapper; all mutation/retrieval gates remain disabled."""

    CRYPTPROTECT_UI_FORBIDDEN = 0x00000001
    CRYPTPROTECT_LOCAL_MACHINE = 0x00000004

    def __init__(self, storage_root: str, api=None, filesystem_api=None):
        if not isinstance(storage_root, str) or not storage_root:
            raise PasswordStorageError("protected password storage root is required")
        self.storage_root = Path(storage_root)
        self._api = api
        self._filesystem_api = filesystem_api
        self.native_persistence_enabled = False
        self.native_retrieval_enabled = False
        self.native_removal_enabled = False
        self._native_directory_prepared = False
        self._native_directory_identity = None
        self._native_directory_handle_bound = False
        self._retained_native_handle = None
        self._native_record_descriptor = None
        self._native_records = {}
        self._native_journal = None
        self._native_recovery_required = False


    def bind_native_directory(
        self,
        native_fs,
        expected_identity,
        expected_descriptor: dict,
        record_descriptor: dict,
        journal,
        *,
        recovery_route=None,
    ):
        if not native_gate_enabled(
            "dpapi_persistence",
            self.native_persistence_enabled,
        ):
            raise PasswordStorageError("native directory binding is disabled")

        if self._filesystem_api is not None:
            raise PasswordStorageError("filesystem provider already configured")

        if getattr(self, "_retained_native_handle", None) is not None:
            raise PasswordStorageError("native directory already bound")

        if expected_identity in (None, ""):
            raise PasswordStorageError("trusted directory identity required")

        from provisioning.install_state import InstallationStateStore

        if not isinstance(journal, InstallationStateStore):
            raise PasswordStorageError(
                "trusted installation journal required"
            )

        inventory = journal.get_native_password_recovery_inventory()

        if recovery_route is not None or inventory["recovery_required"]:
            from provisioning.install_state import (
                InstallationStatus,
            )
            from provisioning.installation_profiles import (
                HP_TRIAL_02_PROFILE,
            )
            from provisioning.native_trial_activation import (
                AuthenticatedInstallationRoute,
            )

            try:
                state, digest = journal.load_stable_snapshot()
            except Exception:
                raise PasswordStorageError(
                    "profile recovery journal could not be authenticated"
                ) from None
            transaction = state["native_payload_transaction"]
            account_sids = tuple(sorted(
                (item["name"], item["sid"])
                for item in state["accounts"]["confirmed"]
            ))
            expected_refs = {
                (item["name"], item["sid"], key, status)
                for key, item in inventory["committed"].items()
                for status in ("intent", "confirmed")
            }
            actual_refs = {
                (
                    item["name"],
                    item["sid"],
                    item["reference"],
                    item["status"],
                )
                for item in state["protected_refs"]
            }
            phase_is_recoverable = (
                state["status"]
                    == InstallationStatus.RECOVERY_REQUIRED.value
                and transaction.get("phase") == "recovery-required"
            ) or (
                state["status"] == InstallationStatus.INSTALLING.value
                and transaction.get("phase") in (
                    "installing",
                    "payload-complete",
                )
                and transaction.get("manifest_transition") is not None
            )
            if (
                type(recovery_route) is not AuthenticatedInstallationRoute
                or recovery_route.kind != "interrupted"
                or recovery_route.profile_id != "HP-TRIAL-02"
                or recovery_route.runtime_root
                    != HP_TRIAL_02_PROFILE.runtime_root
                or recovery_route.journal_path.casefold()
                    != HP_TRIAL_02_PROFILE.journal_path.casefold()
                or recovery_route.journal_sha256 != digest
                or journal.installation_profile()
                    != HP_TRIAL_02_PROFILE
                or transaction.get("runtime_root")
                    != HP_TRIAL_02_PROFILE.runtime_root
                or not phase_is_recoverable
                or state["core_owner_service_transaction"]
                or inventory["incomplete"]
                or len(inventory["committed"]) != 2
                or len(state["protected_refs"]) != 4
                or actual_refs != expected_refs
                or account_sids != recovery_route.account_sids
                or {
                    (item["name"], item["sid"])
                    for item in inventory["committed"].values()
                } != set(account_sids)
            ):
                raise PasswordStorageError(
                    "HP-TRIAL-02 password recovery route is invalid"
                )
        elif inventory["incomplete"]:
            raise PasswordStorageError(
                "incomplete password transaction requires recovery"
            )

        from copy import deepcopy
        from provisioning.acl_policy import _native_acl_entries

        expected_descriptor = deepcopy(expected_descriptor)
        record_descriptor = deepcopy(record_descriptor)

        _native_acl_entries(expected_descriptor)
        _native_acl_entries(record_descriptor)

        if not record_descriptor["aces"]:
            raise PasswordStorageError(
                "protected record DACL cannot be empty"
            )

        handle = native_fs.retain_verified_directory(
            str(self.storage_root),
            expected_identity,
            expected_descriptor,
        )

        self._retained_native_api = native_fs
        self._retained_native_handle = handle
        self._native_directory_identity = expected_identity
        self._native_directory_descriptor = expected_descriptor
        self._native_record_descriptor = record_descriptor
        self._native_journal = journal
        self._native_directory_prepared = True
        self._native_directory_handle_bound = True

        try:
            self._restore_native_records(inventory["committed"])
        except Exception as exc:
            self._native_recovery_required = True
            cleanup_failure = None
            try:
                self.close_native_directory()
            except Exception as cleanup_exc:
                cleanup_failure = type(cleanup_exc).__name__
            error = PasswordStorageError(
                "native password restoration failed; recovery required"
            )
            if cleanup_failure is not None:
                error.cleanup_failure = cleanup_failure
            raise error from exc

        return handle

    def close_native_directory(self) -> None:
        handle = getattr(self, "_retained_native_handle", None)
        native_api = getattr(self, "_retained_native_api", None)
        self._retained_native_handle = None
        self._native_directory_prepared = False
        self._native_directory_handle_bound = False
        self._native_directory_identity = None

        if handle is not None:
            native_api.close_handle(handle)

    def _verify_bound_native_directory(self):
        fs = self._retained_native_api
        handle = self._retained_native_handle

        if handle is None:
            raise PasswordStorageError(
                "native password directory is not bound"
            )

        identity = fs.identity(handle)

        if (
            identity.get("object_id") != self._native_directory_identity
            or identity.get("is_disk") is not True
            or identity.get("is_directory") is not True
            or identity.get("is_reparse") is not False
            or identity.get("delete_pending") is not False
            or fs.descriptor(handle) != self._native_directory_descriptor
        ):
            raise PasswordStorageError(
                "native password directory verification failed"
            )
        return handle

    def _persist_bound_native_record(self, key, payload):
        import hashlib

        self._verify_bound_native_directory()

        if key in self._native_records:
            raise PasswordStorageError("password reference collision")

        journal = self._native_journal

        if journal is None:
            raise PasswordStorageError("password journal unavailable")

        current = journal.load()

        if key in current["native_password_records"]:
            raise PasswordStorageError("journal reference collision")

        record = json.loads(payload.decode("utf-8", errors="strict"))

        metadata = {
            "name": record["account_name"],
            "sid": record["account_sid"],
            "directory_identity": list(self._native_directory_identity),
            "file_identity": None,
            "payload_sha256": hashlib.sha256(payload).hexdigest(),
            "status": "intent",
        }

        fs = self._retained_native_api
        descriptor = self._native_record_descriptor
        handle = None

        stage = "password-journal-intent"

        try:
            journal.record_native_password_transaction(key, metadata)
            stage = "password-file-create"
            handle, identity = fs.create_protected_password_file(
                self._retained_native_handle,
                self._native_directory_identity,
                self._native_directory_descriptor,
                key + ".json",
                descriptor,
            )

            metadata["file_identity"] = list(identity)
            metadata["status"] = "created"

            stage = "password-journal-created"
            journal.record_native_password_transaction(key, metadata)

            self._native_records[key] = {
                "identity": identity,
                "payload": payload,
                "committed": False,
            }

            stage = "password-file-write"
            written = fs.write_password_file(
                handle, identity, descriptor, payload
            )

            if written != len(payload):
                raise PasswordStorageError("native password write incomplete")

            stage = "password-directory-verify"
            self._verify_bound_native_directory()

            closing_handle = handle
            handle = None
            stage = "password-file-close"
            fs.close_handle(closing_handle)

            metadata["status"] = "committed"
            stage = "password-journal-commit"
            journal.record_native_password_transaction(key, metadata)

            self._native_records[key]["committed"] = True

        except Exception as exc:
            self._native_recovery_required = True
            diagnostic = journal.build_failure_diagnostic(
                stage, exc
            )

            transaction_persistence_failure = None
            try:
                metadata["status"] = "uncertain"
                journal.record_native_password_transaction(key, metadata)
            except Exception as persistence_exc:
                transaction_persistence_failure = type(
                    persistence_exc
                ).__name__

            diagnostic_persistence_failure = None
            try:
                diagnostic = journal.record_failure_diagnostic(
                    diagnostic=diagnostic
                )
            except Exception as persistence_exc:
                diagnostic_persistence_failure = type(
                    persistence_exc
                ).__name__

            error = PasswordStorageError(
                "native password transaction failed; recovery required",
                failure_diagnostic=diagnostic,
            )
            if transaction_persistence_failure is not None:
                error.transaction_persistence_failure = (
                    transaction_persistence_failure
                )
            if diagnostic_persistence_failure is not None:
                error.diagnostic_persistence_failure = (
                    diagnostic_persistence_failure
                )
            raise error from exc

        finally:
            if handle is not None:
                import sys

                primary_error = sys.exc_info()[1]
                closing_handle = handle
                handle = None
                try:
                    fs.close_handle(closing_handle)
                except Exception as cleanup_exc:
                    self._native_recovery_required = True
                    cleanup_diagnostic = journal.build_failure_diagnostic(
                        "password-file-close", cleanup_exc
                    )
                    if primary_error is not None:
                        primary_error.password_cleanup_diagnostic = (
                            cleanup_diagnostic
                        )
                    else:
                        raise PasswordStorageError(
                            "native password file cleanup failed",
                            failure_diagnostic=cleanup_diagnostic,
                        ) from cleanup_exc
                    raise PasswordStorageError(
                        "native password handle cleanup failed",
                        failure_diagnostic=diagnostic,
                    ) from None


    def _restore_native_records(self, committed):
        import hashlib

        self._verify_bound_native_directory()
        fs = self._retained_native_api
        restored = {}

        for key, metadata in committed.items():
            if tuple(metadata["directory_identity"]) != (
                self._native_directory_identity
            ):
                raise PasswordStorageError(
                    "restored directory identity mismatch"
                )

            identity = tuple(metadata["file_identity"])

            arguments = (
                self._retained_native_handle,
                self._native_directory_identity,
                self._native_directory_descriptor,
                key + ".json",
                identity,
                self._native_record_descriptor,
            )

            handle = fs.open_password_record(*arguments)

            if handle is None:
                raise PasswordStorageError(
                    "committed password record missing"
                )

            try:
                payload = fs.read_password_file(
                    handle,
                    identity,
                    self._native_record_descriptor,
                )

                if hashlib.sha256(payload).hexdigest() != (
                    metadata["payload_sha256"]
                ):
                    raise PasswordStorageError(
                        "restored password digest mismatch"
                    )

                record = json.loads(
                    payload.decode("utf-8", errors="strict")
                )

                if (
                    record.get("account_name") != metadata["name"]
                    or record.get("account_sid") != metadata["sid"]
                    or record.get("protected_store_key") != key
                    or record.get("format") != "DPAPI-MACHINE-SCOPE"
                ):
                    raise PasswordStorageError(
                        "restored password metadata mismatch"
                    )

                if not base64.b64decode(
                    record["protected"], validate=True
                ):
                    raise PasswordStorageError(
                        "empty restored password payload"
                    )

                restored[key] = {
                    "identity": identity,
                    "payload": payload,
                    "committed": True,
                }
            except BaseException as exc:
                try:
                    fs.close_handle(handle)
                except Exception as cleanup_exc:
                    raise exc from cleanup_exc
                raise
            else:
                fs.close_handle(handle)

        self._verify_bound_native_directory()
        self._native_records = restored

    def _bound_record_arguments(self, reference):
        self._validate_reference_shape(reference)
        self._verify_bound_native_directory()

        if self._native_recovery_required:
            raise PasswordStorageError("password storage recovery required")

        key = reference.protected_store_key
        entry = self._native_records.get(key)

        if not entry or entry.get("committed") is not True:
            raise PasswordStorageError("trusted password record unavailable")

        arguments = (
            self._retained_native_handle,
            self._native_directory_identity,
            self._native_directory_descriptor,
            key + ".json",
            entry["identity"],
            self._native_record_descriptor,
        )
        return entry, arguments

    def _read_bound_native_record(self, reference):
        entry, arguments = self._bound_record_arguments(reference)
        fs = self._retained_native_api

        handle = fs.open_password_record(*arguments)

        if handle is None:
            raise PasswordStorageError("protected password record missing")

        try:
            payload = fs.read_password_file(
                handle,
                entry["identity"],
                self._native_record_descriptor,
            )

            if payload != entry["payload"]:
                raise PasswordStorageError("protected password payload changed")

            self._verify_bound_native_directory()

            record = json.loads(payload.decode("utf-8", errors="strict"))

            if (
                record.get("account_name") != reference.account_name
                or record.get("account_sid") != reference.account_sid
                or record.get("protected_store_key")
                != reference.protected_store_key
                or record.get("format") != "DPAPI-MACHINE-SCOPE"
            ):
                raise PasswordStorageError("protected password identity mismatch")

            protected = base64.b64decode(
                record["protected"], validate=True
            )

            if not protected:
                raise PasswordStorageError("empty protected password")

        except BaseException as exc:
            try:
                fs.close_handle(handle)
            except Exception as cleanup_exc:
                raise exc from cleanup_exc
            raise
        else:
            fs.close_handle(handle)
        return protected

    def _remove_bound_native_record(self, reference):
        import hashlib

        self._read_bound_native_record(reference)
        entry, arguments = self._bound_record_arguments(reference)

        key = reference.protected_store_key
        journal = self._native_journal

        metadata = journal.load()["native_password_records"].get(key)

        if (
            not metadata
            or metadata["status"] != "committed"
            or metadata["name"] != reference.account_name
            or metadata["sid"] != reference.account_sid
            or tuple(metadata["file_identity"]) != entry["identity"]
            or tuple(metadata["directory_identity"])
                != self._native_directory_identity
            or metadata["payload_sha256"]
                != hashlib.sha256(entry["payload"]).hexdigest()
        ):
            self._native_recovery_required = True
            raise PasswordStorageError(
                "password removal journal mismatch"
            )

        metadata = dict(metadata)
        metadata["status"] = "removal-intent"

        try:
            journal.record_native_password_transaction(
                key, metadata
            )

            removed = self._retained_native_api.delete_password_record(
                *arguments,
                expected_payload=entry["payload"],
            )

            if removed is not True:
                raise PasswordStorageError(
                    "password removal not verified"
                )

            self._verify_bound_native_directory()

            metadata["status"] = "removed"

            journal.record_native_password_transaction(
                key, metadata
            )

        except Exception:
            self._native_recovery_required = True

            try:
                metadata["status"] = "uncertain"
                journal.record_native_password_transaction(
                    key, metadata
                )
            except Exception:
                pass

            raise PasswordStorageError(
                "password removal failed; recovery required"
            ) from None

        del self._native_records[key]
        return True

    def allocate_reference_id(self) -> str:
        return f"vaqyron-{secrets.token_hex(16)}"

    def _native_api(self):
        if self._api is not None:
            return self._api
        if os.name != "nt" or ctypes.sizeof(ctypes.c_void_p) != 8:
            raise PasswordStorageError("native DPAPI storage requires Windows x64")
        crypt32 = ctypes.WinDLL("Crypt32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        crypt32.CryptProtectData.argtypes = (
            ctypes.POINTER(_DataBlob),
            ctypes.c_wchar_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(_DataBlob),
        )
        crypt32.CryptProtectData.restype = ctypes.c_int32
        crypt32.CryptUnprotectData.argtypes = (
            ctypes.POINTER(_DataBlob),
            ctypes.POINTER(ctypes.c_wchar_p),
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(_DataBlob),
        )
        crypt32.CryptUnprotectData.restype = ctypes.c_int32
        kernel32.LocalFree.argtypes = (ctypes.c_void_p,)
        kernel32.LocalFree.restype = ctypes.c_void_p
        return crypt32, kernel32

    @staticmethod
    def _validate_identity(account_name: str, account_sid: str) -> None:
        from provisioning.installation_profiles import (
            PUBLIC_TRIAL_PROFILE,
            HP_TRIAL_02_PROFILE,
        )
        if account_name not in (
            *PUBLIC_TRIAL_PROFILE.account_names,
            *HP_TRIAL_02_PROFILE.account_names,
        ):
            raise PasswordStorageError("unsupported protected password identity")
        if not re.fullmatch(r"S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+", account_sid or ""):
            raise PasswordStorageError("invalid protected password SID")

    def prepare_protected_directory(self, expected_identity=None) -> dict:
        if not native_gate_enabled(
            "dpapi_persistence",
            self.native_persistence_enabled,
        ):
            raise PasswordStorageError("native protected password directory mutation is disabled")
        if self._filesystem_api is not None:
            if not callable(getattr(self._filesystem_api, "prepare_directory", None)):
                raise PasswordStorageError("native protected password directory boundary unavailable")
            try:
                result = self._filesystem_api.prepare_directory(
                    str(self.storage_root),
                    expected_identity,
                )
            except Exception:
                raise PasswordStorageError("native protected password directory verification failed") from None
            if (
                not isinstance(result, dict)
                or result.get("prepared") is not True
                or result.get("identity") in (None, "")
            ):
                raise PasswordStorageError("native protected password directory verification failed")
            identity = result["identity"]
            if expected_identity is not None and identity != expected_identity:
                raise PasswordStorageError("native protected password directory identity mismatch")
            self._native_directory_prepared = True
            self._native_directory_identity = identity
            self._native_directory_handle_bound = True
            return result
        if os.name == "nt" or self._api is None:
            raise PasswordStorageError(
                "Explicit protected password filesystem provider required"
            )
        if self.storage_root.is_symlink():
            raise PasswordStorageError("protected password storage directory is a reparse point")
        if not self.storage_root.exists():
            raise PasswordStorageError("protected password storage directory is not prepared")
        info = self.storage_root.stat()
        import stat
        if not stat.S_ISDIR(info.st_mode):
            raise PasswordStorageError("protected password storage boundary is not a directory")
        identity = (int(info.st_dev), int(info.st_ino))
        if expected_identity is not None and identity != expected_identity:
            raise PasswordStorageError("protected password storage directory identity mismatch")
        self._native_directory_prepared = True
        self._native_directory_identity = identity
        return {"prepared": True, "identity": identity}

    def persist(
        self,
        account_name: str,
        account_sid: str,
        password: str,
        reference_id: str | None = None,
    ) -> ProtectedAccountPasswordReference:
        if not native_gate_enabled(
            "dpapi_persistence",
            self.native_persistence_enabled,
        ):
            raise PasswordStorageError("native protected password persistence is disabled")
        self._validate_identity(account_name, account_sid)
        if not isinstance(password, str) or not password:
            raise PasswordStorageError("invalid password material")
        if not self._native_directory_prepared:
            raise PasswordStorageError("protected password storage directory was not verified")
        if self._native_recovery_required:
            raise PasswordStorageError(
                "password storage recovery required"
            )

        if self._retained_native_handle is not None:
            self._verify_bound_native_directory()
        else:
            if os.name == "nt" and self._filesystem_api is None:
                raise PasswordStorageError(
                    "native password provider required"
                )
            if not self.storage_root.is_dir() or self.storage_root.is_symlink():
                raise PasswordStorageError("protected password storage directory substituted")
            import stat
            info = self.storage_root.stat()
            if not stat.S_ISDIR(info.st_mode):
                raise PasswordStorageError("protected password storage boundary is not a directory")
            if (
                self._filesystem_api is None
                and self._native_directory_handle_bound is False
                and self._native_directory_identity != (int(info.st_dev), int(info.st_ino))
            ):
                raise PasswordStorageError("protected password storage directory identity changed")
        native = self._api if self._api is not None else self._native_api()[0]
        local_free = (
            getattr(self._api, "LocalFree", None)
            if self._api is not None
            else self._native_api()[1].LocalFree
        )
        if not hasattr(native, "CryptProtectData"):
            raise PasswordStorageError("native DPAPI protection boundary unavailable")

        plain = password.encode("utf-8")
        source = ctypes.create_string_buffer(plain)
        input_blob = _DataBlob(len(plain), ctypes.cast(source, ctypes.c_void_p))
        output_blob = _DataBlob()
        if not native.CryptProtectData(
            ctypes.byref(input_blob),
            "VAQYRON protected account password",
            None,
            None,
            None,
            self.CRYPTPROTECT_UI_FORBIDDEN | self.CRYPTPROTECT_LOCAL_MACHINE,
            ctypes.byref(output_blob),
        ):
            raise PasswordStorageError("native protected password persistence failed")

        try:
            if not output_blob.pb_data or output_blob.cb_data == 0:
                raise PasswordStorageError("native protection returned an empty buffer")
            protected = ctypes.string_at(output_blob.pb_data, output_blob.cb_data)
        finally:
            if callable(local_free):
                local_free(output_blob.pb_data)

        key = reference_id or self.allocate_reference_id()
        if not re.fullmatch(r"vaqyron-[0-9a-f]{32}", key):
            raise PasswordStorageError("invalid protected password reference id")
        record = {
            "account_name": account_name,
            "account_sid": account_sid,
            "protected_store_key": key,
            "protected": base64.b64encode(protected).decode("ascii"),
            "format": "DPAPI-MACHINE-SCOPE",
        }
        path = self.storage_root / f"{key}.json"
        descriptor = {
            "owner": "S-1-5-18",
            "protected": True,
            "inherited": False,
            "aces": [],
        }
        payload = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")

        if self._retained_native_handle is not None:
            self._persist_bound_native_record(key, payload)
            return ProtectedAccountPasswordReference(
                account_name, account_sid, key
            )

        if self._filesystem_api is not None:
            fs = self._filesystem_api
            if not callable(getattr(fs, "create_exclusive", None)):
                raise PasswordStorageError("native password file boundary unavailable")
            try:
                handle = fs.create_exclusive(str(path), descriptor)
                created_identity = fs.identity(handle)
                if created_identity in (None, ""):
                    raise PasswordStorageError("native password file identity unavailable")
                if fs.verify_descriptor(handle, descriptor) is not True:
                    raise PasswordStorageError("native password file descriptor verification failed")
                written = fs.write(handle, payload)
                if type(written) is not int or written != len(payload):
                    raise PasswordStorageError("native password file short write")
                fs.flush(handle)
                if fs.identity(handle) != created_identity:
                    raise PasswordStorageError("native password file identity changed")
                if fs.verify_descriptor(handle, descriptor) is not True:
                    raise PasswordStorageError("native password file descriptor changed")
                if fs.read(handle) != payload:
                    raise PasswordStorageError("native password file readback mismatch")
                fs.close(handle)
            except PasswordStorageError:
                try:
                    if "handle" in locals():
                        fs.close(handle)
                except Exception:
                    pass
                raise
            except Exception:
                raise PasswordStorageError("native password file transaction failed") from None
            return ProtectedAccountPasswordReference(account_name, account_sid, key)
        if path.exists():
            raise PasswordStorageError("protected password record collision")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            payload = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
            os.write(fd, payload)
            os.fsync(fd)
        except Exception:
            os.close(fd)
            try:
                path.unlink()
            except FileNotFoundError:
                pass
            raise PasswordStorageError("protected password record write failed") from None
        os.close(fd)
        return ProtectedAccountPasswordReference(account_name, account_sid, key)

    def verify(self, reference: ProtectedAccountPasswordReference) -> bool:
        if not isinstance(reference, ProtectedAccountPasswordReference):
            return False
        self._validate_reference_shape(reference)
        if self._retained_native_handle is not None:
            try:
                self._read_bound_native_record(reference)
                return True
            except Exception:
                return False

        if os.name == "nt" and self._filesystem_api is None:
            return False

        path = self._record_path(reference)
        if self._filesystem_api is not None:
            fs = self._filesystem_api
            try:
                if callable(getattr(fs, "verify_file", None)):
                    return fs.verify_file(
                        str(path),
                        reference.account_name,
                        reference.account_sid,
                        reference.protected_store_key,
                    ) is True
            except Exception:
                return False
        if not path.is_file():
            return False
        try:
            record = json.loads(path.read_text(encoding="utf-8", errors="strict"))
        except Exception:
            return False
        return (
            record.get("account_name") == reference.account_name
            and record.get("account_sid") == reference.account_sid
            and record.get("protected_store_key") == reference.protected_store_key
            and record.get("format") == "DPAPI-MACHINE-SCOPE"
        )

    def _unprotect_bytes(self, protected: bytes) -> str:
        native = self._api if self._api is not None else self._native_api()[0]
        local_free = (
            getattr(self._api, "LocalFree", None)
            if self._api is not None
            else self._native_api()[1].LocalFree
        )
        if not hasattr(native, "CryptUnprotectData"):
            raise PasswordStorageError("native DPAPI unprotection boundary unavailable")
        source = ctypes.create_string_buffer(protected)
        input_blob = _DataBlob(len(protected), ctypes.cast(source, ctypes.c_void_p))
        output_blob = _DataBlob()
        if not native.CryptUnprotectData(
            ctypes.byref(input_blob),
            ctypes.POINTER(ctypes.c_wchar_p)(),
            None,
            None,
            None,
            self.CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(output_blob),
        ):
            raise PasswordStorageError("native protected password retrieval failed")
        try:
            if not output_blob.pb_data or output_blob.cb_data == 0:
                raise PasswordStorageError("native unprotection returned an empty buffer")
            plain = ctypes.string_at(output_blob.pb_data, output_blob.cb_data)
        finally:
            if callable(local_free):
                local_free(output_blob.pb_data)
        try:
            return plain.rstrip(b"\x00").decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            raise PasswordStorageError("protected password plaintext is malformed") from None

    def retrieve(self, reference: ProtectedAccountPasswordReference) -> str:
        if not native_gate_enabled(
            "dpapi_retrieval",
            self.native_retrieval_enabled,
        ):
            raise PasswordStorageError("native protected password retrieval is disabled")
        self._validate_reference_shape(reference)
        if self._retained_native_handle is not None:
            protected = self._read_bound_native_record(reference)
            return self._unprotect_bytes(protected)

        if os.name == "nt" and self._filesystem_api is None:
            raise PasswordStorageError("native password provider required")

        path = self._record_path(reference)
        if self._filesystem_api is not None:
            fs = self._filesystem_api
            if callable(getattr(fs, "retrieve_file", None)):
                try:
                    payload = fs.retrieve_file(
                        str(path),
                        reference.account_name,
                        reference.account_sid,
                        reference.protected_store_key,
                    )
                except Exception:
                    raise PasswordStorageError("native password file retrieval failed") from None
                if not isinstance(payload, bytes):
                    raise PasswordStorageError("native password file read returned invalid data")
                try:
                    record = json.loads(payload.decode("utf-8", errors="strict"))
                    protected = base64.b64decode(record["protected"], validate=True)
                except Exception:
                    raise PasswordStorageError("native password file record malformed") from None
                if (
                    record.get("account_name") != reference.account_name
                    or record.get("account_sid") != reference.account_sid
                    or record.get("protected_store_key") != reference.protected_store_key
                ):
                    raise PasswordStorageError("native password file identity mismatch")
                # Continue through DPAPI unprotection below.
                return self._unprotect_bytes(protected)
        if not path.is_file():
            raise PasswordStorageError("protected password reference missing")
        try:
            record = json.loads(path.read_text(encoding="utf-8", errors="strict"))
            encoded = record["protected"]
            protected = base64.b64decode(encoded, validate=True)
        except Exception:
            raise PasswordStorageError("protected password record is malformed") from None
        if (
            record.get("account_name") != reference.account_name
            or record.get("account_sid") != reference.account_sid
            or record.get("protected_store_key") != reference.protected_store_key
        ):
            raise PasswordStorageError("protected password reference mismatch")
        native = self._api if self._api is not None else self._native_api()[0]
        local_free = (
            getattr(self._api, "LocalFree", None)
            if self._api is not None
            else self._native_api()[1].LocalFree
        )
        if not hasattr(native, "CryptUnprotectData"):
            raise PasswordStorageError("native DPAPI unprotection boundary unavailable")

        source = ctypes.create_string_buffer(protected)
        input_blob = _DataBlob(len(protected), ctypes.cast(source, ctypes.c_void_p))
        output_blob = _DataBlob()
        description = ctypes.c_wchar_p()
        if not native.CryptUnprotectData(
            ctypes.byref(input_blob),
            ctypes.byref(description),
            None,
            None,
            None,
            self.CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(output_blob),
        ):
            raise PasswordStorageError("native protected password retrieval failed")
        try:
            if not output_blob.pb_data or output_blob.cb_data == 0:
                raise PasswordStorageError("native unprotection returned an empty buffer")
            plain = ctypes.string_at(output_blob.pb_data, output_blob.cb_data)
        finally:
            if callable(local_free):
                local_free(output_blob.pb_data)
        try:
            return plain.rstrip(b"\x00").decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            raise PasswordStorageError("protected password plaintext is malformed") from None

    def remove(self, reference: ProtectedAccountPasswordReference) -> bool:
        if not self.native_removal_enabled:
            raise PasswordStorageError("native protected password removal is disabled")
        self._validate_reference_shape(reference)
        if self._retained_native_handle is not None:
            return self._remove_bound_native_record(reference)

        if os.name == "nt" and self._filesystem_api is None:
            raise PasswordStorageError("native password provider required")

        if self._filesystem_api is not None:
            fs = self._filesystem_api
            if callable(getattr(fs, "delete_if_identity", None)):
                try:
                    removed = fs.delete_if_identity(
                        str(self._record_path(reference)),
                        reference.account_name,
                        reference.account_sid,
                        reference.protected_store_key,
                    )
                except Exception:
                    return False
                if removed is not True:
                    return False
                if callable(getattr(fs, "verify_file", None)):
                    return fs.verify_file(
                        str(self._record_path(reference)),
                        reference.account_name,
                        reference.account_sid,
                        reference.protected_store_key,
                    ) is False
        if not self.verify(reference):
            return False
        path = self._record_path(reference)
        try:
            path.unlink()
        except FileNotFoundError:
            return not path.exists()
        except Exception:
            return False
        if path.exists():
            return False
        try:
            return not path.exists() and self.verify(reference) is False
        except Exception:
            return False

    def _validate_reference_shape(self, reference: ProtectedAccountPasswordReference) -> None:
        if not isinstance(reference, ProtectedAccountPasswordReference):
            raise PasswordStorageError("protected password reference type is invalid")
        self._validate_identity(reference.account_name, reference.account_sid)
        if (
            not re.fullmatch(r"vaqyron-[0-9a-f]{32}", reference.protected_store_key or "")
        ):
            raise PasswordStorageError("protected password reference key is invalid")

    def _record_path(self, reference: ProtectedAccountPasswordReference) -> Path:
        return self.storage_root / f"{reference.protected_store_key}.json"
