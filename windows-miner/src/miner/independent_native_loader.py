"""Handle-pinned native loading for independent TESTNET installations."""

from pathlib import Path

from miner import windows_rpc_identity as identity
from miner.independent_native_image import IndependentNativeImagePins
from miner.windows_native_image import (
    WindowsNativeImageLease,
    NativeImageSecurityError,
    NativeImageKind,
    load_verified_native_image,
    _normalized,
)
from miner.native_worker_bridge import (
    _validate_dll_image_bytes,
    WORKER_DLL_EXPORTS,
)


class IndependentNativeImageLease(WindowsNativeImageLease):

    def __init__(
        self, image_path, expected_directory, *,
        expected_reader_sid, image_kind, pins
    ):
        if type(pins) is not IndependentNativeImagePins:
            raise NativeImageSecurityError("Independent pins required")

        self._pins = pins

        expected_image = (
            pins.worker_path
            if image_kind is NativeImageKind.WORKER
            else pins.yespower_path
        )

        if (
            Path(image_path) != Path(expected_image)
            or Path(expected_directory) != Path(pins.directory)
            or expected_reader_sid != pins.reader_sid
        ):
            raise NativeImageSecurityError("Independent image identity mismatch")

        self._handles = []
        self._image_handle = None
        self._identity = None
        self._maximum_size = 128 * 1024 * 1024
        self.path = Path()

        try:
            adapter = identity.NativeWindowsIdentityAdapter()

            if adapter.current_process_sid().casefold() != (
                expected_reader_sid.casefold()
            ):
                raise NativeImageSecurityError("Miner SID mismatch")

            if adapter.is_elevated_administrator():
                raise NativeImageSecurityError("Elevated miner not allowed")

            directory = Path(expected_directory)
            current = Path(directory.anchor)

            for index, component in enumerate(directory.parts):
                if index:
                    current = current / component

                handle, final_path = identity._open_windows_file(
                    current, directory=True, share_write=False
                )
                self._handles.append(handle)

                if _normalized(final_path) != _normalized(str(current)):
                    raise NativeImageSecurityError("Directory identity mismatch")

                if index == 0:
                    identity._validate_native_volume_root_security(
                        handle, current, final_path, expected_reader_sid
                    )
                else:
                    identity._validate_handle_security(
                        handle,
                        pins.runtime.core_owner_sid,
                        expected_reader_sid,
                        directory=True,
                        core_owned=False,
                        policy=identity._HandleAclPolicy.INDEPENDENT_NATIVE_DIRECTORY,
                    )

            handle, final_path = identity._open_windows_file(
                Path(image_path), directory=False, share_write=False
            )

            self._handles.append(handle)
            self._image_handle = handle

            if _normalized(final_path) != _normalized(str(image_path)):
                raise NativeImageSecurityError("DLL path identity mismatch")

            identity._validate_handle_security(
                handle,
                pins.runtime.core_owner_sid,
                expected_reader_sid,
                directory=False,
                core_owned=False,
                policy=identity._HandleAclPolicy.INDEPENDENT_NATIVE_IMAGE_FILE,
            )

            info = identity._file_info(handle)

            if info["links"] != 1:
                raise NativeImageSecurityError("Hard-linked DLL rejected")

            if not 0 < info["size"] <= self._maximum_size:
                raise NativeImageSecurityError("Invalid DLL size")

            self._identity = identity._file_identity(info)
            self.path = Path(final_path)

        except Exception:
            self.close()
            raise


def load_independent_native_image(pins, image_kind):
    if type(pins) is not IndependentNativeImagePins:
        raise TypeError("Independent pins required")

    from miner.native_worker_bridge import (
        WORKER_DLL_SHA256,
        WORKER_DLL_SIZE,
    )
    from miner.yespower_bridge import (
        DEFAULT_LIBRARY_SHA256,
        DEFAULT_LIBRARY_SIZE,
    )
    if (
        pins.worker_sha256.casefold() != WORKER_DLL_SHA256.casefold()
        or pins.worker_size != WORKER_DLL_SIZE
        or pins.yespower_sha256.casefold() != DEFAULT_LIBRARY_SHA256.casefold()
        or pins.yespower_size != DEFAULT_LIBRARY_SIZE
    ):
        raise NativeImageSecurityError("Independent native pins mismatch authoritative source pins")

    if image_kind is NativeImageKind.WORKER:
        path = pins.worker_path
        digest = pins.worker_sha256
        size = pins.worker_size
        exports = WORKER_DLL_EXPORTS
    elif image_kind is NativeImageKind.VERIFIER:
        path = pins.yespower_path
        digest = pins.yespower_sha256
        size = pins.yespower_size
        exports = frozenset({"vaqyron_yespower_hash_one"})
    else:
        raise NativeImageSecurityError("Invalid image kind")

    def lease_factory(*args, **kwargs):
        return IndependentNativeImageLease(
            *args, pins=pins, **kwargs
        )

    return load_verified_native_image(
        path,
        pins.directory,
        expected_sha256=digest,
        expected_size=size,
        expected_reader_sid=pins.reader_sid,
        image_kind=image_kind,
        lease_factory=lease_factory,
        validate_image=lambda data: _validate_dll_image_bytes(
            data,
            expected_size=size,
            expected_exports=exports,
        ),
    )
