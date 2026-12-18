"""Explicit ctypes bridge to the isolated VAQYRON native Yespower DLL."""

from __future__ import annotations

import ctypes
from pathlib import Path
import struct
import sys

from miner.native_worker_bridge import (
    _validate_dll_image_bytes,
)
from miner.foundation import (
    NetworkIdentity,
    VAQYRON_TESTNET_IDENTITY,
    validate_network_identity,
)
from miner.windows_native_image import (
    NativeImageSecurityError,
    load_verified_native_dependencies,
    load_verified_native_image,
)
from miner.windows_rpc_identity import NativeWindowsIdentityAdapter


DEFAULT_LIBRARY_PATH = Path(r"E:\VAQYRON-SecureRuntime\miner-bin\vaqyron_yespower_bridge.dll")
DEFAULT_LIBRARY_SHA256 = "73A06601F8D80CF0E95FB76EAEBAB37E4DD0A7BD65C67A3EA530EB161C1D6202"
DEFAULT_LIBRARY_SIZE = 73216
DEFAULT_LIBRARY_EXPORTS = frozenset({"vaqyron_yespower_hash_one"})


class YespowerBridgeError(RuntimeError):
    pass


class NativeYespowerVerifier:
    def __init__(
        self,
        library_path: str | Path | None = None,
        *,
        expected_windows_x64: bool = True,
        expected_miner_sid: str | None = None,
        approved_preloaded_directory: str | Path | None = None,
        independent_pins=None,
    ):
        if expected_windows_x64 and (sys.platform != "win32" or struct.calcsize("P") != 8):
            raise YespowerBridgeError("native Yespower bridge requires Windows x64")
        requested_path = DEFAULT_LIBRARY_PATH if library_path is None else library_path
        try:
            if independent_pins is None:
                expected_directory = Path(requested_path).parent
                self._native_dependency_libraries = (
                    load_verified_native_dependencies(
                        expected_directory,
                        expected_reader_sid=expected_miner_sid,
                        approved_preloaded_directory=approved_preloaded_directory,
                    )
                )
                self._library, path = load_verified_native_image(
                    requested_path,
                    expected_directory,
                    expected_sha256=DEFAULT_LIBRARY_SHA256,
                    expected_size=DEFAULT_LIBRARY_SIZE,
                    expected_reader_sid=expected_miner_sid,
                    validate_image=lambda data: _validate_dll_image_bytes(
                        data,
                        expected_size=DEFAULT_LIBRARY_SIZE,
                        expected_exports=DEFAULT_LIBRARY_EXPORTS,
                    ),
                    module_name=Path(requested_path).name,
                    retain_until_process_exit=True,
                )
            else:
                from miner.independent_native_image import IndependentNativeImagePins
                if type(independent_pins) is not IndependentNativeImagePins:
                    raise NativeImageSecurityError("Independent pins required")
                from miner.independent_native_loader import load_independent_native_image
                from miner.windows_native_image import NativeImageKind
                self._library, path = load_independent_native_image(
                    independent_pins,
                    NativeImageKind.VERIFIER,
                )
        except (NativeImageSecurityError, OSError, ValueError) as exc:
            raise YespowerBridgeError(
                "native Yespower bridge path, ACL, or image verification failed"
            ) from exc
        self._library_path = path
        self.reader_sid = (
            expected_miner_sid
            if expected_miner_sid is not None
            else NativeWindowsIdentityAdapter().current_process_sid()
        )
        function = getattr(self._library, "vaqyron_yespower_hash_one", None)
        if function is None:
            raise YespowerBridgeError("native Yespower bridge ABI is missing")
        function.argtypes = (
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.c_size_t,
        )
        function.restype = ctypes.c_int
        self._function = function

    def recompute_digest(
        self,
        header: bytes,
        network: NetworkIdentity = VAQYRON_TESTNET_IDENTITY,
    ) -> bytes:
        try:
            validate_network_identity(network)
        except ValueError as exc:
            raise YespowerBridgeError("native Yespower bridge network is unsupported") from exc
        if network is not VAQYRON_TESTNET_IDENTITY:
            raise YespowerBridgeError("native Yespower bridge is TESTNET-only")
        if type(header) is not bytes or len(header) != 80:
            raise YespowerBridgeError("Yespower header must be exactly 80 bytes")
        header_buffer = (ctypes.c_uint8 * 80).from_buffer_copy(header)
        digest_buffer = (ctypes.c_uint8 * 32)()
        status = self._function(header_buffer, 80, digest_buffer, 32)
        if status != 0:
            raise YespowerBridgeError(f"native Yespower computation failed with status {status}")
        result = bytes(digest_buffer)
        if len(result) != 32:
            raise YespowerBridgeError("native Yespower bridge returned an invalid digest")
        return result


def compute_yespower_digest(header: bytes, library_path: str | Path | None = None) -> bytes:
    return NativeYespowerVerifier(library_path).recompute_digest(
        header,
        VAQYRON_TESTNET_IDENTITY,
    )
