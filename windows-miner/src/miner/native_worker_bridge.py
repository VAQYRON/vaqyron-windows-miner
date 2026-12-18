"""Explicit-path, offline ctypes client for the native bounded mining worker."""

from __future__ import annotations

import ctypes
import hashlib
import os
import stat
import struct
import threading
from pathlib import Path
from typing import Callable

from miner.block_assembler import OfflineBlockJob
from miner.canonical_job_builder import CanonicalMiningJob, build_canonical_job
from miner.foundation import GENESIS_HASH, VAQYRON_TESTNET_IDENTITY
from miner.mining_controller import (
    MiningJobSnapshot,
    WorkerCandidateEvidence,
    WorkerScanResult,
    WorkerScanStatus,
)
from miner.rpc_client import BlockTemplate, WalletOwnedPayout
from miner.windows_native_image import (
    NativeImageKind,
    NativeImageSecurityError,
    load_verified_native_dependencies,
    load_verified_native_image,
)


ABI_VERSION = 1
MAX_SCAN_ATTEMPTS = 4096
LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR = 0x00000100
LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800
WORKER_RELEASE_ID = "N28.9D-offline-native-build-20261113"
WORKER_DLL_SHA256 = "A2F3BE5624AE64D040D8553F44E47D817B1C20E7E7EB006881B0416E75329B7C"
WORKER_DLL_SIZE = 162304
WORKER_DLL_EXPORTS = frozenset(
    {
        "vaqyron_miner_bridge_abi_info",
        "vaqyron_miner_bridge_cancel",
        "vaqyron_miner_bridge_get_candidate",
        "vaqyron_miner_bridge_recompute_digest",
        "vaqyron_miner_bridge_runtime_create",
        "vaqyron_miner_bridge_runtime_destroy",
        "vaqyron_miner_bridge_scan",
        "vaqyron_miner_bridge_submit_job",
        "vaqyron_miner_bridge_update_generation",
    }
)
_EXPECTED_CHAIN = b"vaqyron-testnet"
_EXPECTED_GENESIS = GENESIS_HASH.encode("ascii")
_UINT32_SPACE_END = 1 << 32
_MAX_PE_SECTIONS = 96
_MAX_PE_EXPORTS = 4096


class NativeWorkerError(RuntimeError):
    """Sanitized failure at the Python/native worker boundary."""


class _AbiInfo(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_uint32),
        ("abi_version", ctypes.c_uint32),
        ("job_size", ctypes.c_uint32),
        ("result_size", ctypes.c_uint32),
        ("candidate_size", ctypes.c_uint32),
        ("reserved", ctypes.c_uint32),
    ]


class _JobV1(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_uint32),
        ("abi_version", ctypes.c_uint32),
        ("chain_type", ctypes.c_char * 32),
        ("genesis_hash", ctypes.c_char * 65),
        ("header_template", ctypes.c_uint8 * 80),
        ("expected_parent", ctypes.c_uint8 * 32),
        ("generation", ctypes.c_uint64),
        ("nonce_begin", ctypes.c_uint64),
        ("nonce_end_exclusive", ctypes.c_uint64),
    ]


class _ScanResultV1(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_uint32),
        ("abi_version", ctypes.c_uint32),
        ("status", ctypes.c_uint32),
        ("reserved", ctypes.c_uint32),
        ("attempts", ctypes.c_uint64),
        ("next_nonce", ctypes.c_uint64),
    ]


class _CandidateV1(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_uint32),
        ("abi_version", ctypes.c_uint32),
        ("generation", ctypes.c_uint64),
        ("nonce", ctypes.c_uint32),
        ("reserved", ctypes.c_uint32),
        ("header", ctypes.c_uint8 * 80),
        ("digest", ctypes.c_uint8 * 32),
        ("target", ctypes.c_uint8 * 32),
    ]


def prepare_native_job(
    template: BlockTemplate,
    payout: WalletOwnedPayout,
    *,
    nonce_start: int | None = None,
    nonce_end: int | None = None,
    extra_nonce: bytes = b"",
) -> CanonicalMiningJob:
    """Create the canonical TESTNET header snapshot that the native worker scans."""
    if type(template) is not BlockTemplate:
        raise ValueError("template must be a validated BlockTemplate")
    if type(payout) is not WalletOwnedPayout:
        raise ValueError("payout must be validated wallet-owned evidence")
    if payout.network != VAQYRON_TESTNET_IDENTITY:
        raise ValueError("payout evidence does not match VAQYRON TESTNET")
    offline_template = OfflineBlockJob.from_template(template, payout.script_pub_key)
    range_start = int(template.nonce_range[:8], 16)
    range_end = int(template.nonce_range[8:], 16)
    if range_start > range_end:
        raise ValueError("template nonce range is reversed")
    if nonce_start is None:
        nonce_start = range_start
    if nonce_end is None:
        nonce_end = min(range_end, nonce_start + MAX_SCAN_ATTEMPTS - 1)
    if (
        type(nonce_start) is not int
        or type(nonce_end) is not int
        or not range_start <= nonce_start <= nonce_end <= range_end
        or nonce_end - nonce_start + 1 > MAX_SCAN_ATTEMPTS
    ):
        raise ValueError("assigned nonce interval is outside the template range or batch bound")
    return build_canonical_job(
        offline_template,
        payout_script=payout.script_pub_key,
        timestamp=template.current_time,
        nonce_start=nonce_start,
        nonce_end=nonce_end,
        extra_nonce=extra_nonce,
        witness_reserved_value=(
            bytes(32)
            if any(rule.lstrip("!") == "segwit" for rule in template.rules)
            else None
        ),
    )


def _generation_number(generation: str) -> int:
    if not isinstance(generation, str) or not generation.isascii() or not generation:
        raise ValueError("generation must be non-empty ASCII")
    number = int.from_bytes(hashlib.sha256(generation.encode("ascii")).digest()[:8], "little")
    return number or 1


def _unpack_pe(fmt: str, data: bytes, offset: int) -> tuple:
    size = struct.calcsize(fmt)
    if offset < 0 or offset > len(data) - size:
        raise ValueError("native DLL PE structure is truncated")
    return struct.unpack_from(fmt, data, offset)


def _parse_pe_exports(data: bytes) -> frozenset[str]:
    if type(data) is not bytes or len(data) < 64 or data[:2] != b"MZ":
        raise ValueError("native DLL DOS header is invalid")
    pe_offset = _unpack_pe("<I", data, 60)[0]
    if pe_offset < 64 or data[pe_offset : pe_offset + 4] != b"PE\0\0":
        raise ValueError("native DLL PE signature is invalid")

    coff_offset = pe_offset + 4
    machine, section_count, _, _, _, optional_size, _ = _unpack_pe(
        "<HHIIIHH", data, coff_offset
    )
    if machine != 0x8664:
        raise ValueError("native DLL must target Windows x64")
    if not 0 < section_count <= _MAX_PE_SECTIONS:
        raise ValueError("native DLL PE section count is invalid")

    optional_offset = coff_offset + 20
    if optional_size < 120 or _unpack_pe("<H", data, optional_offset)[0] != 0x20B:
        raise ValueError("native DLL must use a complete PE32+ optional header")
    size_of_headers = _unpack_pe("<I", data, optional_offset + 60)[0]
    directory_count = _unpack_pe("<I", data, optional_offset + 108)[0]
    if directory_count < 1:
        raise ValueError("native DLL has no export directory")
    export_rva, export_size = _unpack_pe("<II", data, optional_offset + 112)

    section_table = optional_offset + optional_size
    _unpack_pe(f"<{section_count * 40}s", data, section_table)
    sections: list[tuple[int, int, int]] = []
    for index in range(section_count):
        offset = section_table + index * 40
        virtual_size, virtual_address, raw_size, raw_offset = _unpack_pe(
            "<IIII", data, offset + 8
        )
        if raw_offset > len(data) or raw_size > len(data) - raw_offset:
            raise ValueError("native DLL PE section exceeds the file")
        sections.append((virtual_address, raw_size, raw_offset))

    def rva_to_offset(rva: int, size: int) -> int:
        if rva < 0 or size <= 0 or rva > 0xFFFFFFFF - size:
            raise ValueError("native DLL export RVA is invalid")
        if rva < size_of_headers and rva + size <= size_of_headers:
            if rva + size <= len(data):
                return rva
        matches = [
            raw_offset + (rva - virtual_address)
            for virtual_address, raw_size, raw_offset in sections
            if virtual_address <= rva
            and rva + size <= virtual_address + raw_size
        ]
        if len(matches) != 1 or matches[0] > len(data) - size:
            raise ValueError("native DLL export RVA is outside a unique file section")
        return matches[0]

    if export_rva == 0 or export_size < 40:
        raise ValueError("native DLL export directory is absent or truncated")
    export_offset = rva_to_offset(export_rva, 40)
    fields = _unpack_pe("<IIHHIIIIIII", data, export_offset)
    _, _, _, _, _, _, function_count, name_count, functions_rva, names_rva, ordinals_rva = fields
    if (
        function_count == 0
        or name_count == 0
        or function_count != name_count
        or function_count > _MAX_PE_EXPORTS
    ):
        raise ValueError("native DLL exports must be fully named and bounded")

    functions_offset = rva_to_offset(functions_rva, function_count * 4)
    names_offset = rva_to_offset(names_rva, name_count * 4)
    ordinals_offset = rva_to_offset(ordinals_rva, name_count * 2)
    function_rvas = _unpack_pe(f"<{function_count}I", data, functions_offset)
    name_rvas = _unpack_pe(f"<{name_count}I", data, names_offset)
    ordinals = _unpack_pe(f"<{name_count}H", data, ordinals_offset)
    if set(ordinals) != set(range(function_count)):
        raise ValueError("native DLL export ordinals are invalid or duplicated")

    exports: set[str] = set()
    for name_rva in name_rvas:
        name = bytearray()
        for index in range(257):
            char_offset = rva_to_offset(name_rva + index, 1)
            char = data[char_offset]
            if char == 0:
                break
            if char > 0x7F or index == 256:
                raise ValueError("native DLL export name is invalid")
            name.append(char)
        else:
            raise ValueError("native DLL export name is unterminated")
        try:
            decoded = name.decode("ascii")
        except UnicodeDecodeError as exc:
            raise ValueError("native DLL export name is invalid") from exc
        if not decoded or decoded in exports:
            raise ValueError("native DLL export names are empty or duplicated")
        exports.add(decoded)

    export_end = export_rva + export_size
    for function_rva in function_rvas:
        if function_rva == 0 or export_rva <= function_rva < export_end:
            raise ValueError("native DLL contains a null or forwarded export")
        rva_to_offset(function_rva, 1)
    return frozenset(exports)


def _verify_dll_file(
    dll_path: str | os.PathLike[str],
    expected_sha256: str,
    expected_directory: str | os.PathLike[str],
    *,
    expected_size: int | None = None,
    expected_exports: frozenset[str] | None = None,
) -> Path:
    raw_path = os.fspath(dll_path)
    if not isinstance(raw_path, str) or not raw_path or not Path(raw_path).is_absolute():
        raise ValueError("native DLL path must be absolute")
    if raw_path.startswith(("\\\\", "\\\\?\\", "\\\\.\\", "//")):
        raise ValueError("network and device DLL paths are not allowed")
    raw_directory = os.fspath(expected_directory)
    if (
        not isinstance(raw_directory, str)
        or not raw_directory
        or not Path(raw_directory).is_absolute()
        or raw_directory.startswith(("\\\\", "\\\\?\\", "\\\\.\\", "//"))
    ):
        raise ValueError("approved native DLL directory must be an absolute local path")
    if not isinstance(expected_sha256, str) or len(expected_sha256) != 64 or any(
        character not in "0123456789abcdefABCDEF" for character in expected_sha256
    ):
        raise ValueError("an expected DLL SHA-256 is required")
    if expected_size is not None and (type(expected_size) is not int or expected_size <= 0):
        raise ValueError("expected native DLL size is invalid")
    if expected_exports is not None and (
        type(expected_exports) is not frozenset
        or not expected_exports
        or any(
            not isinstance(name, str) or not name or not name.isascii()
            for name in expected_exports
        )
    ):
        raise ValueError("expected native DLL export set is invalid")

    raw = Path(raw_path)
    try:
        file_stat = raw.lstat()
        resolved = raw.resolve(strict=True)
        allowed_directory = Path(raw_directory).resolve(strict=True)
    except OSError as exc:
        raise ValueError("native DLL or approved directory is unavailable") from exc
    if stat.S_ISLNK(file_stat.st_mode) or not stat.S_ISREG(file_stat.st_mode):
        raise ValueError("native DLL must be a regular, non-symlink file")
    if resolved.suffix.lower() != ".dll" or resolved.parent != allowed_directory:
        raise ValueError("native DLL is outside the explicitly approved directory")
    if file_stat.st_size <= 0 or file_stat.st_size > 128 * 1024 * 1024:
        raise ValueError("native DLL size is outside the configured limit")
    if expected_size is not None and file_stat.st_size != expected_size:
        raise ValueError("native DLL size does not match the pinned value")

    try:
        data = resolved.read_bytes()
    except OSError as exc:
        raise ValueError("native DLL could not be inspected") from exc
    if len(data) != file_stat.st_size:
        raise ValueError("native DLL changed while being inspected")
    if hashlib.sha256(data).hexdigest().lower() != expected_sha256.lower():
        raise ValueError("native DLL SHA-256 does not match the controlled build value")
    _validate_dll_image_bytes(
        data,
        expected_size=expected_size,
        expected_exports=expected_exports,
    )
    return resolved


def _validate_dll_image_bytes(
    data: bytes,
    *,
    expected_size: int | None,
    expected_exports: frozenset[str] | None,
) -> None:
    if type(data) is not bytes:
        raise ValueError("native library bytes are malformed")
    if expected_size is not None and len(data) != expected_size:
        raise ValueError("native DLL size does not match the pinned value")
    if len(data) < 64 or data[:2] != b"MZ":
        raise ValueError("native library is not a Windows PE DLL")
    pe_offset = _unpack_pe("<I", data, 60)[0]
    if pe_offset < 64 or data[pe_offset : pe_offset + 4] != b"PE\0\0":
        raise ValueError("native DLL PE signature is invalid")
    machine = _unpack_pe("<H", data, pe_offset + 4)[0]
    if machine != 0x8664:
        raise ValueError("native DLL must target Windows x64")
    if expected_exports is not None and _parse_pe_exports(data) != expected_exports:
        raise ValueError("native DLL exports do not match the pinned worker ABI")


def _native_error(code: int, operation: str) -> None:
    if code == 0:
        return
    labels = {
        1: "invalid argument or ABI structure",
        2: "invalid runtime state",
        3: "native worker failure",
        4: "native internal failure",
    }
    label = labels.get(code, "unknown native failure")
    raise NativeWorkerError(f"{operation} failed: {label} (code {code})")


def _validate_scan_result(
    snapshot: MiningJobSnapshot,
    job: CanonicalMiningJob,
    status: WorkerScanStatus,
    candidate: WorkerCandidateEvidence | None,
    attempts: int,
    next_nonce: int,
) -> WorkerScanResult:
    start = job.nonce_start
    end_exclusive = job.nonce_end + 1
    assigned_count = end_exclusive - start
    if (
        type(status) is not WorkerScanStatus
        or type(attempts) is not int
        or not 0 <= attempts <= min(MAX_SCAN_ATTEMPTS, assigned_count)
        or type(next_nonce) is not int
        or next_nonce != start + attempts
        or next_nonce > end_exclusive
    ):
        raise NativeWorkerError("native worker returned inconsistent scan progress")
    if status is WorkerScanStatus.FOUND:
        if (
            attempts == 0
            or type(candidate) is not WorkerCandidateEvidence
            or candidate.generation != snapshot.generation
            or type(candidate.nonce) is not int
            or not start <= candidate.nonce < end_exclusive
            or candidate.nonce != next_nonce - 1
        ):
            raise NativeWorkerError("native worker returned inconsistent candidate evidence")
    elif candidate is not None:
        raise NativeWorkerError("non-found scan unexpectedly returned candidate evidence")
    if (
        status is WorkerScanStatus.RANGE_EXHAUSTED
        and (attempts != assigned_count or next_nonce != end_exclusive)
    ):
        raise NativeWorkerError("native worker exhausted the range with inconsistent progress")
    return WorkerScanResult(
        status,
        candidate,
        attempts=attempts,
        next_nonce=next_nonce,
    )


class _Runtime:
    def __init__(self, library: ctypes.CDLL):
        self._library = library
        pointer = ctypes.c_void_p()
        _native_error(
            library.vaqyron_miner_bridge_runtime_create(ctypes.byref(pointer)),
            "runtime creation",
        )
        if not pointer.value:
            raise NativeWorkerError("runtime creation returned a null handle")
        self._pointer = pointer

    def close(self) -> None:
        pointer = self._pointer
        if pointer is None:
            return
        self._pointer = None
        _native_error(
            self._library.vaqyron_miner_bridge_runtime_destroy(pointer),
            "runtime destruction",
        )

    def __enter__(self) -> _Runtime:
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.close()


class NativeWorkerBridge:
    """Verified DLL client; no arbitrary PATH search or implicit worker fallback."""

    def __init__(
        self,
        dll_path: str | os.PathLike[str],
        *,
        expected_directory: str | os.PathLike[str],
        expected_miner_sid: str | None = None,
        approved_preloaded_directory: str | os.PathLike[str] | None = None,
        independent_pins=None,
    ):
        if os.name != "nt":
            raise OSError("the native mining bridge is supported only on Windows")
        try:
            if independent_pins is None:
                self._native_dependency_libraries = (
                    load_verified_native_dependencies(
                        expected_directory,
                        expected_reader_sid=expected_miner_sid,
                        approved_preloaded_directory=approved_preloaded_directory,
                    )
                )
                self._library, self._dll_path = load_verified_native_image(
                    dll_path,
                    expected_directory,
                    expected_sha256=WORKER_DLL_SHA256,
                    expected_size=WORKER_DLL_SIZE,
                    expected_reader_sid=expected_miner_sid,
                    image_kind=NativeImageKind.WORKER,
                    validate_image=lambda data: _validate_dll_image_bytes(
                        data,
                        expected_size=WORKER_DLL_SIZE,
                        expected_exports=WORKER_DLL_EXPORTS,
                    ),
                    module_name=Path(dll_path).name,
                    retain_until_process_exit=True,
                )
            else:
                from miner.independent_native_image import IndependentNativeImagePins
                if type(independent_pins) is not IndependentNativeImagePins:
                    raise NativeImageSecurityError("Independent pins required")
                from miner.independent_native_loader import load_independent_native_image
                self._library, self._dll_path = load_independent_native_image(
                    independent_pins,
                    NativeImageKind.WORKER,
                )
        except (NativeImageSecurityError, OSError, ValueError) as exc:
            raise NativeWorkerError(
                "native worker DLL failed its pinned path, ACL, or image checks"
            ) from exc
        self._bind_functions()
        info = _AbiInfo()
        info.struct_size = ctypes.sizeof(_AbiInfo)
        info.abi_version = ABI_VERSION
        _native_error(
            self._library.vaqyron_miner_bridge_abi_info(ctypes.byref(info)),
            "ABI query",
        )
        expected_sizes = (
            ctypes.sizeof(_JobV1),
            ctypes.sizeof(_ScanResultV1),
            ctypes.sizeof(_CandidateV1),
        )
        if (
            info.abi_version != ABI_VERSION
            or (info.job_size, info.result_size, info.candidate_size) != expected_sizes
        ):
            raise NativeWorkerError("native DLL ABI version or structure sizes do not match")

    def _bind_functions(self) -> None:
        library = self._library
        library.vaqyron_miner_bridge_abi_info.argtypes = [ctypes.POINTER(_AbiInfo)]
        library.vaqyron_miner_bridge_abi_info.restype = ctypes.c_int32
        library.vaqyron_miner_bridge_runtime_create.argtypes = [
            ctypes.POINTER(ctypes.c_void_p)
        ]
        library.vaqyron_miner_bridge_runtime_create.restype = ctypes.c_int32
        library.vaqyron_miner_bridge_submit_job.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(_JobV1),
        ]
        library.vaqyron_miner_bridge_submit_job.restype = ctypes.c_int32
        library.vaqyron_miner_bridge_scan.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(_ScanResultV1),
        ]
        library.vaqyron_miner_bridge_scan.restype = ctypes.c_int32
        library.vaqyron_miner_bridge_cancel.argtypes = [ctypes.c_void_p]
        library.vaqyron_miner_bridge_cancel.restype = ctypes.c_int32
        library.vaqyron_miner_bridge_update_generation.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint64,
        ]
        library.vaqyron_miner_bridge_update_generation.restype = ctypes.c_int32
        library.vaqyron_miner_bridge_get_candidate.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(_CandidateV1),
        ]
        library.vaqyron_miner_bridge_get_candidate.restype = ctypes.c_int32
        library.vaqyron_miner_bridge_recompute_digest.argtypes = [
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.c_uint32,
        ]
        library.vaqyron_miner_bridge_recompute_digest.restype = ctypes.c_int32
        library.vaqyron_miner_bridge_runtime_destroy.argtypes = [ctypes.c_void_p]
        library.vaqyron_miner_bridge_runtime_destroy.restype = ctypes.c_int32

    def scan_job(
        self,
        snapshot: MiningJobSnapshot,
        job: CanonicalMiningJob,
        cancellation: threading.Event,
        *,
        current_generation: Callable[[], str] | None = None,
    ) -> WorkerScanResult:
        if type(snapshot) is not MiningJobSnapshot or type(job) is not CanonicalMiningJob:
            raise ValueError("native scan requires a validated snapshot and canonical job")
        if type(cancellation) is not threading.Event:
            raise TypeError("cancellation must be a threading.Event")
        if (
            job.generation_id != snapshot.generation
            or snapshot.chain_type != VAQYRON_TESTNET_IDENTITY.chain_type
            or snapshot.genesis_hash != VAQYRON_TESTNET_IDENTITY.genesis_hash
            or snapshot.payout.network != VAQYRON_TESTNET_IDENTITY
            or job.previous_block_hash[::-1].hex() != snapshot.parent_hash
            or not 1 <= job.nonce_end - job.nonce_start + 1 <= MAX_SCAN_ATTEMPTS
            or job.nonce_end >= _UINT32_SPACE_END
        ):
            raise ValueError("canonical native job does not match the validated snapshot")
        if cancellation.is_set():
            return WorkerScanResult(
                WorkerScanStatus.CANCELLED,
                attempts=0,
                next_nonce=job.nonce_start,
            )
        if current_generation is not None:
            if not callable(current_generation):
                raise TypeError("current_generation must be callable")
            if current_generation() != snapshot.generation:
                return WorkerScanResult(
                    WorkerScanStatus.STALE_GENERATION,
                    attempts=0,
                    next_nonce=job.nonce_start,
                )

        native_job = _JobV1()
        native_job.struct_size = ctypes.sizeof(_JobV1)
        native_job.abi_version = ABI_VERSION
        native_job.chain_type = _EXPECTED_CHAIN
        native_job.genesis_hash = _EXPECTED_GENESIS
        native_job.header_template[:] = job.header_template
        native_job.expected_parent[:] = job.previous_block_hash
        native_job.generation = _generation_number(snapshot.generation)
        native_job.nonce_begin = job.nonce_start
        native_job.nonce_end_exclusive = job.nonce_end + 1
        result = _ScanResultV1()
        result.struct_size = ctypes.sizeof(_ScanResultV1)
        result.abi_version = ABI_VERSION

        with _Runtime(self._library) as runtime:
            _native_error(
                self._library.vaqyron_miner_bridge_submit_job(
                    runtime._pointer, ctypes.byref(native_job)
                ),
                "job submission",
            )
            stop_watch = threading.Event()
            watcher_errors: list[Exception] = []

            def monitor() -> None:
                last_generation = snapshot.generation
                while not stop_watch.wait(0.005):
                    try:
                        if cancellation.is_set():
                            _native_error(
                                self._library.vaqyron_miner_bridge_cancel(runtime._pointer),
                                "cancellation",
                            )
                            return
                        if current_generation is not None:
                            current = current_generation()
                            if current != last_generation:
                                _native_error(
                                    self._library.vaqyron_miner_bridge_update_generation(
                                        runtime._pointer,
                                        _generation_number(current),
                                    ),
                                    "generation update",
                                )
                                last_generation = current
                    except Exception as exc:
                        watcher_errors.append(exc)
                        self._library.vaqyron_miner_bridge_cancel(runtime._pointer)
                        return

            watcher = threading.Thread(target=monitor, name="vaqyron-native-watch", daemon=True)
            watcher.start()
            try:
                _native_error(
                    self._library.vaqyron_miner_bridge_scan(
                        runtime._pointer, ctypes.byref(result)
                    ),
                    "native scan",
                )
            finally:
                stop_watch.set()
                watcher.join()
            if watcher_errors:
                raise NativeWorkerError("native cancellation or generation monitor failed") from watcher_errors[0]

            status_map = {
                1: WorkerScanStatus.FOUND,
                2: WorkerScanStatus.RANGE_EXHAUSTED,
                3: WorkerScanStatus.CANCELLED,
                4: WorkerScanStatus.STALE_GENERATION,
            }
            try:
                status = status_map[result.status]
            except KeyError as exc:
                raise NativeWorkerError("native worker returned an unknown status") from exc

            candidate = None
            if status is WorkerScanStatus.FOUND:
                evidence = _CandidateV1()
                evidence.struct_size = ctypes.sizeof(_CandidateV1)
                evidence.abi_version = ABI_VERSION
                _native_error(
                    self._library.vaqyron_miner_bridge_get_candidate(
                        runtime._pointer, ctypes.byref(evidence)
                    ),
                    "candidate retrieval",
                )
                if evidence.generation != _generation_number(snapshot.generation):
                    raise NativeWorkerError("native candidate generation does not match the job")
                candidate = WorkerCandidateEvidence(
                    generation=snapshot.generation,
                    nonce=int(evidence.nonce),
                    header=bytes(evidence.header),
                    digest=bytes(evidence.digest),
                    target=bytes(evidence.target),
                )
            return _validate_scan_result(
                snapshot,
                job,
                status,
                candidate,
                int(result.attempts),
                int(result.next_nonce),
            )

    def verify_candidate(
        self,
        snapshot: MiningJobSnapshot,
        job: CanonicalMiningJob,
        candidate: WorkerCandidateEvidence,
    ) -> bool:
        if (
            type(snapshot) is not MiningJobSnapshot
            or type(job) is not CanonicalMiningJob
            or type(candidate) is not WorkerCandidateEvidence
            or candidate.generation != snapshot.generation
        ):
            return False
        try:
            expected_header = job.reconstruct_header(candidate.nonce)
        except ValueError:
            return False
        target = job.full_target.to_bytes(32, "little")
        if (
            candidate.header != expected_header
            or candidate.target != target
            or len(candidate.digest) != 32
        ):
            return False
        header = (ctypes.c_uint8 * len(candidate.header)).from_buffer_copy(
            candidate.header
        )
        digest = (ctypes.c_uint8 * 32)()
        _native_error(
            self._library.vaqyron_miner_bridge_recompute_digest(
                header, len(candidate.header), digest, len(digest)
            ),
            "independent candidate digest verification",
        )
        recomputed = bytes(digest)
        return (
            recomputed == candidate.digest
            and int.from_bytes(recomputed, "little") <= job.full_target
        )
