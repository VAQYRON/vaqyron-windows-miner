from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Protocol


class CoreLifecycleError(RuntimeError):
    pass


class CoreOperation(str, Enum):
    START = "start"
    STATUS = "status"
    STOP = "stop"


class CoreLifecycleAction(str, Enum):
    START = "start"
    STOP = "stop"
    RESTART = "restart"


class CoreProcessState(str, Enum):
    ABSENT = "absent"
    RUNNING = "running"
    STOPPING = "stopping"
    FAILED = "failed"


@dataclass(frozen=True)
class CoreOperationPermit:
    action: CoreLifecycleAction
    installation_id: str
    authorization_id: str


@dataclass(frozen=True)
class CoreLifecycleExpectation:
    installation_id: str
    core_owner_sid: str
    profile_id: str
    executable_path: str
    executable_sha256: str
    executable_size: int
    command_line_sha256: str
    chain: str
    genesis: str
    wallet_name: str
    startup_timeout_seconds: float = 60.0
    stop_timeout_seconds: float = 30.0


@dataclass(frozen=True)
class CoreProcessSnapshot:
    state: CoreProcessState
    pid: int | None = None
    creation_time: int | None = None
    owner_sid: str | None = None
    executable_path: str | None = None
    executable_sha256: str | None = None
    executable_size: int | None = None
    profile_id: str | None = None
    command_line_sha256: str | None = None
    chain: str | None = None
    genesis: str | None = None
    rpc_available: bool = False
    synchronized: bool = False
    exit_code: int | None = None
    rpc_failure_transient: bool | None = None


@dataclass(frozen=True)
class CoreBrokerResponse:
    operation: CoreOperation
    snapshot: CoreProcessSnapshot
    authenticated_stop_accepted: bool = False
    process_started: bool = False


@dataclass(frozen=True)
class SynchronizationPolicy:
    timeout_seconds: float = 7 * 24 * 60 * 60
    poll_interval_seconds: float = 5.0

    def __post_init__(self):
        if (
            type(self.timeout_seconds) not in (int, float)
            or not 60 <= float(self.timeout_seconds) <= 30 * 24 * 60 * 60
            or type(self.poll_interval_seconds) not in (int, float)
            or not 0.1 <= float(self.poll_interval_seconds) <= 60.0
        ):
            raise CoreLifecycleError("synchronization policy is invalid")


@dataclass(frozen=True)
class CoreStatus:
    process_running: bool
    rpc_available: bool
    chain_identity_verified: bool
    genesis_verified: bool
    synchronized: bool
    pid: int | None = None
    creation_time: int | None = None
    owner_sid: str | None = None
    profile_id: str | None = None
    process_state: CoreProcessState | None = None
    process_exit_code: int | None = None
    rpc_failure_transient: bool | None = None

    @property
    def ready_for_wallet(self) -> bool:
        return (
            type(self.process_running) is bool
            and self.process_running
            and self.process_state is CoreProcessState.RUNNING
            and type(self.rpc_available) is bool
            and self.rpc_available
            and type(self.chain_identity_verified) is bool
            and self.chain_identity_verified
            and type(self.genesis_verified) is bool
            and self.genesis_verified
        )

    @property
    def ready_for_mining(self) -> bool:
        return (
            self.ready_for_wallet
            and type(self.synchronized) is bool
            and self.synchronized
        )


class CoreLifecycleAdapter(Protocol):
    def start(self, permit: CoreOperationPermit) -> CoreStatus: ...
    def start_for_wallet(
        self,
        permit: CoreOperationPermit,
        *,
        cancellation=None,
        policy=None,
        process_observer=None,
    ) -> CoreStatus: ...
    def status(self) -> CoreStatus: ...
    def stop(self, permit: CoreOperationPermit) -> CoreStatus: ...
    def restart(self, permit: CoreOperationPermit) -> CoreStatus: ...
