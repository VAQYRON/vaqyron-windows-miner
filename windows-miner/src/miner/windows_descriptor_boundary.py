"""Read-only, handle-bound Windows descriptor file verification."""

from __future__ import annotations

from dataclasses import dataclass


MAX_DESCRIPTOR_BYTES = 16 * 1024


class DescriptorBoundaryError(RuntimeError):
    def __init__(self, message: str, *, winerror: int | None = None):
        super().__init__(message)
        self.winerror = winerror


@dataclass(frozen=True, slots=True)
class InstalledRuntimeDescriptorSnapshot:
    path: str
    payload: bytes
    descriptor: dict
    identity: tuple[int, str]
    size: int
    is_disk: bool
    is_directory: bool
    is_reparse: bool
    delete_pending: bool
    hard_link_count: int


def read_windows_descriptor_snapshot(
    path: str,
    *,
    max_bytes: int = MAX_DESCRIPTOR_BYTES,
    api_factory=None,
) -> InstalledRuntimeDescriptorSnapshot | None:
    from provisioning.acl_policy import (
        AclPolicyError,
        read_verified_descriptor_snapshot,
    )

    try:
        snapshot = read_verified_descriptor_snapshot(
            path,
            max_bytes=max_bytes,
            api_factory=api_factory,
        )
    except AclPolicyError as exc:
        raise DescriptorBoundaryError(
            str(exc),
            winerror=getattr(exc, "winerror", None),
        ) from exc
    if snapshot is None:
        return None
    return InstalledRuntimeDescriptorSnapshot(**snapshot)
