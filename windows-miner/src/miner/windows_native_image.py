"""Handle-pinned validation and restricted loading for Windows native images."""

from __future__ import annotations

import ctypes
import hashlib
import os
import re
import threading
from enum import Enum
from pathlib import Path
from typing import Callable, Protocol

from miner import windows_rpc_identity as identity


_SID_RE = re.compile(r"^S-\d-\d+(?:-\d+)+$", re.IGNORECASE)
_SYSTEM_SID = "S-1-5-18"
_ADMINISTRATORS_SID = "S-1-5-32-544"
_LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR = 0x00000100
_LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800
_PRODUCTION_CRT_DEPENDENCIES = (
    ("vcruntime140.dll", "d1f4225df2cd877dbf130d5668a021dce3f94118455ff5ec952061c30afc9ce7", 178616),
    ("vcruntime140_1.dll", "a7146c08f89fe5b04541ab507cdb59ff7b44534d4ba3c668a426c6450a03434e", 50112),
    ("msvcp140.dll", "0f885b509a685d2bbfa652fed26b5fb31d88fbdab0a978c641d1c7b8aa460aa9", 557728),
    ("msvcp140_atomic_wait.dll", "640b2aefced484d0368eea5bdd06addd0658a3a70a49256e560d6923b404a479", 50304),
)
_MAX_NATIVE_IMAGE_BYTES = 128 * 1024 * 1024


class NativeImageSecurityError(RuntimeError):
    """A native image or its Windows package path failed security validation."""


class NativeImageKind(Enum):
    VERIFIER = "verifier"
    WORKER = "worker"


class NativeImageLease(Protocol):
    path: Path

    def read_all(self, maximum_bytes: int) -> bytes: ...

    def close(self) -> None: ...


_PROCESS_NATIVE_IMAGE_LOCK = threading.RLock()
_PROCESS_NATIVE_IMAGE_RESOURCES: list[tuple[object, NativeImageLease]] = []


class WindowsNativeImageLease:
    """Keep package ancestors and the image open without write/delete sharing."""

    def __init__(
        self,
        image_path: str | os.PathLike[str],
        expected_directory: str | os.PathLike[str],
        *,
        expected_reader_sid: str | None = None,
        image_kind: NativeImageKind = NativeImageKind.VERIFIER,
    ) -> None:
        if os.name != "nt":
            raise NativeImageSecurityError("native image loading requires Windows")
        if type(image_kind) is not NativeImageKind:
            raise NativeImageSecurityError("native image kind is invalid")
        self._handles: list[int] = []
        self._image_handle: int | None = None
        self._identity: tuple[int, int, int, int] | None = None
        self._maximum_size = _MAX_NATIVE_IMAGE_BYTES
        self.path = Path()
        try:
            requested_image = _absolute_local_path(image_path, "native image")
            requested_directory = _absolute_local_path(
                expected_directory, "approved native image directory"
            )
            if requested_directory == Path(requested_directory.anchor):
                raise NativeImageSecurityError(
                    "native image directory cannot be a volume root"
                )
            if requested_image.parent != requested_directory:
                raise NativeImageSecurityError(
                    "native image must be a direct child of its approved directory"
                )
            if requested_image.suffix.casefold() != ".dll":
                raise NativeImageSecurityError("native image path must name a DLL")

            reader_sid = expected_reader_sid
            if reader_sid is None:
                reader_sid = identity.NativeWindowsIdentityAdapter().current_process_sid()
            if (
                not isinstance(reader_sid, str)
                or not _SID_RE.fullmatch(reader_sid)
                or reader_sid.casefold()
                in {_SYSTEM_SID.casefold(), _ADMINISTRATORS_SID.casefold()}
            ):
                raise NativeImageSecurityError(
                    "an expected dedicated native-image reader SID is required"
                )
            current_sid = identity.NativeWindowsIdentityAdapter().current_process_sid()
            if current_sid.casefold() != reader_sid.casefold():
                raise NativeImageSecurityError(
                    "native-image reader SID does not match the current process"
                )

            self._open_verified_ancestors(requested_directory, reader_sid)
            image_handle, final_path = identity._open_windows_file(
                requested_image, directory=False, share_write=False
            )
            self._image_handle = image_handle
            self._handles.append(image_handle)
            if _normalized(final_path) != _normalized(str(requested_image)):
                raise NativeImageSecurityError(
                    "native image path resolves through an unexpected filesystem path"
                )
            hybrid_file_policy = (
                identity._hybrid_native_image_acl_policy(
                    requested_image,
                    directory=False,
                )
                if reader_sid.casefold()
                == identity._HYBRID_MINER_SERVICE_SID.casefold()
                else None
            )
            if hybrid_file_policy is not None:
                identity._validate_handle_security(
                    image_handle,
                    identity._HYBRID_CORE_SERVICE_SID,
                    reader_sid,
                    directory=False,
                    core_owned=False,
                    policy=hybrid_file_policy,
                )
            elif image_kind is NativeImageKind.VERIFIER:
                identity._validate_native_image_file_security(
                    image_handle,
                    requested_image,
                    final_path,
                    reader_sid,
                )
            elif image_kind is NativeImageKind.WORKER:
                identity._validate_native_worker_image_file_security(
                    image_handle,
                    requested_image,
                    final_path,
                    reader_sid,
                )
            else:
                raise NativeImageSecurityError("native image kind is unsupported")
            info = identity._file_info(image_handle)
            if info["links"] != 1:
                raise NativeImageSecurityError("native image must not be hard-linked")
            if not 0 < info["size"] <= self._maximum_size:
                raise NativeImageSecurityError("native image size is outside the safe limit")
            self._identity = identity._file_identity(info)
            self.path = Path(final_path)
        except (identity.WindowsIdentityError, OSError, TypeError, ValueError) as exc:
            self.close()
            raise NativeImageSecurityError(
                "native image package path failed Windows security checks"
            ) from exc
        except Exception:
            self.close()
            raise

    def _open_verified_ancestors(self, directory: Path, reader_sid: str) -> None:
        components = directory.parts
        if not components:
            raise NativeImageSecurityError("native image directory is invalid")
        current = Path(components[0])
        for index, component in enumerate(components):
            if index:
                current = current / component
            handle, final_path = identity._open_windows_file(
                current, directory=True, share_write=False
            )
            self._handles.append(handle)
            if _normalized(final_path) != _normalized(str(current)):
                raise NativeImageSecurityError(
                    "native image ancestor contains a reparse point"
                )
            hybrid_dir_policy = (
                identity._hybrid_native_image_acl_policy(
                    current,
                    directory=True,
                )
                if reader_sid.casefold()
                == identity._HYBRID_MINER_SERVICE_SID.casefold()
                else None
            )
            if index == 0:
                identity._validate_native_volume_root_security(
                    handle,
                    current,
                    final_path,
                    reader_sid,
                )
            elif hybrid_dir_policy is not None:
                identity._validate_handle_security(
                    handle,
                    identity._HYBRID_CORE_SERVICE_SID,
                    reader_sid,
                    directory=True,
                    core_owned=False,
                    policy=hybrid_dir_policy,
                )
            elif (
                index == len(components) - 2
                and _normalized(str(current))
                == _normalized(
                    str(identity._NATIVE_RUNTIME_INTERMEDIATE_DIRECTORY)
                )
            ):
                identity._validate_native_runtime_intermediate_directory_security(
                    handle,
                    current,
                    final_path,
                    reader_sid,
                )
            elif index == len(components) - 1:
                identity._validate_native_package_directory_security(
                    handle,
                    current,
                    final_path,
                    reader_sid,
                )
            else:
                identity._validate_handle_security(
                    handle,
                    _SYSTEM_SID,
                    reader_sid,
                    directory=True,
                    core_owned=False,
                )

    def read_all(self, maximum_bytes: int) -> bytes:
        if (
            self._image_handle is None
            or self._identity is None
            or type(maximum_bytes) is not int
            or not 0 < maximum_bytes <= self._maximum_size
        ):
            raise NativeImageSecurityError("native image lease is invalid")
        before = identity._file_info(self._image_handle)
        if identity._file_identity(before) != self._identity:
            raise NativeImageSecurityError("native image identity changed")
        if before["size"] > maximum_bytes:
            raise NativeImageSecurityError("native image exceeds its configured size")
        data = identity._read_windows_handle(self._image_handle, maximum_bytes + 1)
        after = identity._file_info(self._image_handle)
        if (
            identity._file_identity(after) != self._identity
            or len(data) != after["size"]
            or len(data) > maximum_bytes
        ):
            raise NativeImageSecurityError("native image changed while being inspected")
        return data

    def close(self) -> None:
        first_error: Exception | None = None
        while self._handles:
            handle = self._handles.pop()
            if self._image_handle == handle:
                self._image_handle = None
            try:
                identity._close_windows_handle(handle)
            except Exception as exc:
                if first_error is None:
                    first_error = exc
        self._image_handle = None
        if first_error is not None:
            raise NativeImageSecurityError(
                "native image security handles could not be closed"
            ) from first_error

    def __enter__(self) -> WindowsNativeImageLease:
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.close()


def load_verified_native_image(
    image_path: str | os.PathLike[str],
    expected_directory: str | os.PathLike[str],
    *,
    expected_sha256: str,
    expected_size: int,
    expected_reader_sid: str | None,
    validate_image: Callable[[bytes], None],
    image_kind: NativeImageKind = NativeImageKind.VERIFIER,
    lease_factory: Callable[..., NativeImageLease] = WindowsNativeImageLease,
    loader: Callable[..., object] | None = None,
    module_name: str | None = None,
    module_path_provider: Callable[[str], str | None] | None = None,
    retain_until_process_exit: bool = False,
) -> tuple[object, Path]:
    if (
        not isinstance(expected_sha256, str)
        or not re.fullmatch(r"[0-9a-fA-F]{64}", expected_sha256)
        or type(expected_size) is not int
        or not 0 < expected_size <= _MAX_NATIVE_IMAGE_BYTES
        or not callable(validate_image)
        or type(image_kind) is not NativeImageKind
        or (
            module_name is not None
            and (
                type(module_name) is not str
                or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}\.dll", module_name, re.IGNORECASE)
            )
        )
        or (
            module_path_provider is not None
            and not callable(module_path_provider)
        )
        or type(retain_until_process_exit) is not bool
    ):
        raise ValueError("pinned native image validation parameters are invalid")
    if loader is None:
        loader = ctypes.CDLL
    if module_path_provider is None:
        module_path_provider = _loaded_module_path
    lease = lease_factory(
        image_path,
        expected_directory,
        expected_reader_sid=expected_reader_sid,
        image_kind=image_kind,
    )
    retained = False
    library = None
    loader_attempted = False
    try:
        if module_name is not None:
            existing_path = module_path_provider(module_name)
            if existing_path is not None and (
                type(existing_path) is not str
                or _normalized(existing_path) != _normalized(str(lease.path))
            ):
                raise NativeImageSecurityError(
                    "a loaded native module name resolves outside its pinned image"
                )
        before = lease.read_all(expected_size)
        if (
            len(before) != expected_size
            or hashlib.sha256(before).hexdigest().casefold()
            != expected_sha256.casefold()
        ):
            raise NativeImageSecurityError(
                "native image size or SHA-256 does not match its pin"
            )
        validate_image(before)
        loader_attempted = True
        library = loader(
            str(lease.path),
            winmode=(
                _LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR
                | _LOAD_LIBRARY_SEARCH_SYSTEM32
            ),
        )
        if retain_until_process_exit:
            _retain_process_native_image(library, lease)
            retained = True
        after = lease.read_all(expected_size)
        if after != before:
            raise NativeImageSecurityError(
                "native image changed while Windows loaded it"
            )
        if module_name is not None:
            loaded_path = module_path_provider(module_name)
            if (
                type(loaded_path) is not str
                or _normalized(loaded_path) != _normalized(str(lease.path))
            ):
                raise NativeImageSecurityError(
                    "loaded native module origin differs from its pinned image"
                )
        return library, lease.path
    finally:
        if not retained:
            if retain_until_process_exit and loader_attempted:
                _retain_process_native_image(library, lease)
            else:
                lease.close()


def load_verified_native_dependencies(
    expected_directory: str | os.PathLike[str],
    *,
    expected_reader_sid: str | None,
    approved_preloaded_directory: str | os.PathLike[str] | None = None,
    module_path_provider: Callable[[str], str | None] | None = None,
    module_pinner: Callable[[str], object] | None = None,
    lease_factory: Callable[..., NativeImageLease] = WindowsNativeImageLease,
    loader: Callable[..., object] | None = None,
    pins: tuple[tuple[str, str, int], ...] = _PRODUCTION_CRT_DEPENDENCIES,
) -> tuple[object, ...]:
    if (
        not isinstance(pins, tuple)
        or not pins
        or any(
            type(pin) is not tuple
            or len(pin) != 3
            or type(pin[0]) is not str
            or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}\.dll", pin[0], re.IGNORECASE)
            or type(pin[1]) is not str
            or not re.fullmatch(r"[0-9a-f]{64}", pin[1])
            or type(pin[2]) is not int
            or pin[2] <= 0
            for pin in pins
        )
        or len({pin[0].casefold() for pin in pins}) != len(pins)
    ):
        raise ValueError("pinned native dependency set is invalid")
    directory = Path(expected_directory)
    if module_path_provider is None:
        module_path_provider = _loaded_module_path
    if module_pinner is None:
        module_pinner = _pin_loaded_module
    if not callable(module_path_provider) or not callable(module_pinner):
        raise ValueError("loaded native module verification boundary is invalid")
    approved_directory = (
        None
        if approved_preloaded_directory is None
        else _absolute_local_path(
            approved_preloaded_directory,
            "approved preloaded CRT directory",
        )
    )
    libraries = []
    for name, digest, size in pins:
        existing_path = module_path_provider(name)
        if existing_path is not None:
            if type(existing_path) is not str:
                raise NativeImageSecurityError(
                    "preloaded native dependency path is malformed"
                )
            resolved_existing_path = _absolute_local_path(
                existing_path,
                "loaded native dependency path",
            )
            if _normalized(str(resolved_existing_path)) == _normalized(
                str(directory / name)
            ):
                pass
            elif (
                approved_directory is not None
                and _normalized(str(resolved_existing_path.parent))
                == _normalized(str(approved_directory))
                and resolved_existing_path.name.casefold() == name.casefold()
            ):
                libraries.append(
                    _retain_verified_preloaded_dependency(
                        name,
                        str(resolved_existing_path),
                        approved_directory,
                        expected_reader_sid=expected_reader_sid,
                        expected_sha256=digest,
                        expected_size=size,
                        module_path_provider=module_path_provider,
                        module_pinner=module_pinner,
                        lease_factory=lease_factory,
                    )
                )
                continue
            else:
                raise NativeImageSecurityError(
                    "a loaded CRT module resolves outside its approved pinned locations"
                )
        library, _ = load_verified_native_image(
            directory / name,
            directory,
            expected_sha256=digest,
            expected_size=size,
            expected_reader_sid=expected_reader_sid,
            validate_image=_validate_pe_x64_image,
            image_kind=NativeImageKind.WORKER,
            lease_factory=lease_factory,
            loader=loader,
            module_name=name,
            module_path_provider=module_path_provider,
            retain_until_process_exit=True,
        )
        libraries.append(library)
    return tuple(libraries)


def _retain_verified_preloaded_dependency(
    module_name: str,
    module_path: str,
    expected_directory: Path,
    *,
    expected_reader_sid: str | None,
    expected_sha256: str,
    expected_size: int,
    module_path_provider: Callable[[str], str | None],
    module_pinner: Callable[[str], object],
    lease_factory: Callable[..., NativeImageLease],
) -> object:
    lease = lease_factory(
        module_path,
        expected_directory,
        expected_reader_sid=expected_reader_sid,
        image_kind=NativeImageKind.WORKER,
    )
    retained = False
    try:
        module_handle = module_pinner(module_name)
        data = lease.read_all(expected_size)
        if (
            len(data) != expected_size
            or hashlib.sha256(data).hexdigest().casefold()
            != expected_sha256.casefold()
        ):
            raise NativeImageSecurityError(
                "preloaded CRT dependency does not match its pin"
            )
        _validate_pe_x64_image(data)
        loaded_path = module_path_provider(module_name)
        if (
            type(loaded_path) is not str
            or _normalized(loaded_path) != _normalized(module_path)
        ):
            raise NativeImageSecurityError(
                "preloaded CRT module origin changed during verification"
            )
        _retain_process_native_image(module_handle, lease)
        retained = True
        return module_handle
    finally:
        if not retained:
            lease.close()


def _validate_pe_x64_image(data: bytes) -> None:
    if (
        type(data) is not bytes
        or len(data) < 70
        or data[:2] != b"MZ"
    ):
        raise NativeImageSecurityError("native dependency is not a PE image")
    pe_offset = int.from_bytes(data[60:64], "little")
    if (
        pe_offset < 64
        or pe_offset + 6 > len(data)
        or data[pe_offset : pe_offset + 4] != b"PE\0\0"
        or int.from_bytes(data[pe_offset + 4 : pe_offset + 6], "little")
        != 0x8664
    ):
        raise NativeImageSecurityError(
            "native dependency is not a Windows x64 PE image"
        )


def _retain_process_native_image(
    library: object,
    lease: NativeImageLease,
) -> None:
    with _PROCESS_NATIVE_IMAGE_LOCK:
        _PROCESS_NATIVE_IMAGE_RESOURCES.append((library, lease))


def require_retained_native_image(library, path, *, expected_sha256, expected_size):
    """Recheck the actual bridge library against its retained Windows image lease."""
    with _PROCESS_NATIVE_IMAGE_LOCK:
        matches = [lease for retained, lease in _PROCESS_NATIVE_IMAGE_RESOURCES
                   if retained is library and library is not None
                   and type(lease) is WindowsNativeImageLease
                   and _normalized(str(lease.path)) == _normalized(str(path))]
        if len(matches) != 1:
            raise NativeImageSecurityError("native module has no unique retained image lease")
        data = matches[0].read_all(expected_size)
        loaded = _loaded_module_path(Path(path).name)
        handle = getattr(library, "_handle", None)
        if (len(data) != expected_size
                or hashlib.sha256(data).hexdigest().casefold() != expected_sha256.casefold()
                or loaded is None
                or _normalized(loaded) != _normalized(str(path))
                or type(handle) is not int or handle <= 0
                or _loaded_module_path_from_handle(handle) != loaded):
            raise NativeImageSecurityError("retained native module identity mismatch")


def _loaded_module_path(module_name: str) -> str | None:
    if os.name != "nt":
        raise NativeImageSecurityError(
            "loaded module provenance requires the Windows loader"
        )
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    get_module_handle = kernel32.GetModuleHandleW
    get_module_handle.argtypes = (ctypes.c_wchar_p,)
    get_module_handle.restype = ctypes.c_void_p
    module = get_module_handle(module_name)
    if not module:
        return None
    return _loaded_module_path_from_handle(module)


def _loaded_module_path_from_handle(module):
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    get_module_filename = kernel32.GetModuleFileNameW
    get_module_filename.argtypes = (
        ctypes.c_void_p,
        ctypes.c_wchar_p,
        ctypes.c_uint32,
    )
    get_module_filename.restype = ctypes.c_uint32
    buffer = ctypes.create_unicode_buffer(32768)
    length = get_module_filename(module, buffer, len(buffer))
    if length == 0 or length >= len(buffer):
        raise NativeImageSecurityError(
            "loaded native module path could not be verified"
        )
    return buffer.value


def loaded_windows_process_modules(process_id):
    """Return paths reported by the Windows loader for the specified process."""
    from ctypes import wintypes as w

    class ModuleEntry(ctypes.Structure):
        _fields_ = [
            ("size", w.DWORD), ("module_id", w.DWORD), ("pid", w.DWORD),
            ("global_usage", w.DWORD), ("process_usage", w.DWORD),
            ("base", ctypes.c_void_p), ("base_size", w.DWORD), ("module", w.HMODULE),
            ("name", w.WCHAR * 256), ("path", w.WCHAR * 260),
        ]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    snapshot = kernel.CreateToolhelp32Snapshot
    snapshot.argtypes, snapshot.restype = (w.DWORD, w.DWORD), w.HANDLE
    close = kernel.CloseHandle
    close.argtypes, close.restype = (w.HANDLE,), w.BOOL
    handle = snapshot(0x08 | 0x10, process_id)
    if handle in (None, ctypes.c_void_p(-1).value):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        first, advance = kernel.Module32FirstW, kernel.Module32NextW
        for function in (first, advance):
            function.argtypes = (w.HANDLE, ctypes.POINTER(ModuleEntry))
            function.restype = w.BOOL
        entry = ModuleEntry()
        entry.size = ctypes.sizeof(entry)
        if not first(handle, ctypes.byref(entry)):
            raise ctypes.WinError(ctypes.get_last_error())
        paths = []
        while True:
            if entry.pid != process_id or not entry.path:
                raise NativeImageSecurityError("module snapshot does not match target process")
            paths.append(entry.path)
            if not advance(handle, ctypes.byref(entry)):
                if ctypes.get_last_error() != 18:  # ERROR_NO_MORE_FILES
                    raise ctypes.WinError(ctypes.get_last_error())
                return tuple(paths)
    finally:
        close(handle)


def _pin_loaded_module(module_name: str) -> object:
    if os.name != "nt":
        raise NativeImageSecurityError(
            "loaded module pinning requires the Windows loader"
        )
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    get_module_handle_ex = kernel32.GetModuleHandleExW
    get_module_handle_ex.argtypes = (
        ctypes.c_uint32,
        ctypes.c_wchar_p,
        ctypes.POINTER(ctypes.c_void_p),
    )
    get_module_handle_ex.restype = ctypes.c_int
    module = ctypes.c_void_p()
    if not get_module_handle_ex(0x00000001, module_name, ctypes.byref(module)):
        raise NativeImageSecurityError(
            "preloaded CRT module could not be pinned until process exit"
        )
    return module


def _absolute_local_path(
    value: str | os.PathLike[str],
    label: str,
) -> Path:
    raw = os.fspath(value)
    if (
        not isinstance(raw, str)
        or not raw
        or not Path(raw).is_absolute()
        or raw.startswith(("\\\\", "\\\\?\\", "\\\\.\\", "\\??\\", "//"))
        or ".." in Path(raw).parts
    ):
        raise NativeImageSecurityError(f"{label} must be an absolute local path")
    return Path(os.path.abspath(raw))


def _normalized(value: str) -> str:
    if value.startswith("\\\\?\\"):
        value = value[4:]
    return os.path.normcase(os.path.normpath(value)).rstrip("\\/")
