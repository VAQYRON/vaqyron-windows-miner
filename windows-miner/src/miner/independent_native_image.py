"""Native image identity pins for independent Windows TESTNET runtimes."""

from dataclasses import dataclass
from pathlib import PureWindowsPath

from miner.independent_runtime import IndependentRuntimeConfig


@dataclass(frozen=True)
class IndependentNativeImagePins:
    runtime: IndependentRuntimeConfig

    def __post_init__(self):
        if type(self.runtime) is not IndependentRuntimeConfig:
            raise TypeError("Independent runtime configuration required")

    @property
    def directory(self) -> PureWindowsPath:
        return self.runtime.miner_directory

    @property
    def reader_sid(self) -> str:
        return self.runtime.miner_reader_sid

    @property
    def worker_path(self) -> PureWindowsPath:
        return self.runtime.worker_dll

    @property
    def worker_sha256(self) -> str:
        return "A2F3BE5624AE64D040D8553F44E47D817B1C20E7E7EB006881B0416E75329B7C"

    @property
    def worker_size(self) -> int:
        return 162304

    @property
    def yespower_path(self) -> PureWindowsPath:
        return self.runtime.yespower_dll

    @property
    def yespower_sha256(self) -> str:
        return "73A06601F8D80CF0E95FB76EAEBAB37E4DD0A7BD65C67A3EA530EB161C1D6202"

    @property
    def yespower_size(self) -> int:
        return 73216
