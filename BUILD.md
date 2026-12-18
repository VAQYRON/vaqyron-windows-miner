# Building VAQYRON from Source (Windows x64 TESTNET Beta)

> **TESTNET ONLY — MAINNET IS DISABLED.**

## Prerequisites

- **OS**: Windows 10 or Windows 11 (64-bit x64)
- **C++ Toolchain**: Visual Studio 2022 (Desktop development with C++, MSVC x64) + CMake 3.24+ + vcpkg (for `core/` dependencies: `libevent`, `sqlite3`, `boost`, etc.)
- **.NET SDK**: .NET 8.0 SDK (x64) for `windows-gui/dashboard-host/` and `windows-gui/launcher/`
- **Python**: Python 3.12+ (64-bit x64) for `windows-miner/` and automated tests
- **WiX Toolset**: WiX v4 (`wix.exe`) for unsigned MSI packaging (`installer/operational_msi.wxs`)

## 1. Build VAQYRON Core (`core/`)

```powershell
cd core
cmake -B build -G "Visual Studio 17 2022" -A x64 -DENABLE_WALLET=ON -DBUILD_GUI=OFF -DBUILD_TESTS=ON
cmake --build build --config Release --target bitcoind
```

Output binary: `core/build/bin/Release/bitcoind.exe`.

## 2. Build Native Yespower Mining Worker (`native-miner/`)

```powershell
cd native-miner
cmake -B build -G "Visual Studio 17 2022" -A x64 -DVAQYRON_CORE_DIR="$PWD\..\core"
cmake --build build --config Release
```

Output DLLs: `vaqyron_mining_worker.dll` and `vaqyron_yespower_bridge.dll`.

## 3. Build Windows Dashboard Host (`windows-gui/dashboard-host/`)

```powershell
cd windows-gui\dashboard-host
dotnet publish VaqyronDashboard.csproj -c Release -r win-x64 --self-contained false
```

## 4. Build Testnet Launcher (`windows-gui/launcher/StartTestnet.cs`)

Compile `StartTestnet.cs` using the Windows .NET C# compiler (`csc.exe` or a minimal `.csproj` targeting `net8.0-windows` / `winexe`).

## 5. Package Unsigned MSI Candidates (Standalone)

Once you have staged a `VAQYRON/` runtime tree containing the compiled binaries, `windows-miner/src/`, `windows-gui/web/`, embedded CPython x64, and `licenses/`, build unsigned clean-install and upgrade MSI candidates using WiX v4:

```powershell
python -I -B installer\build_unsigned_msi.py --payload-dir <PATH_TO_STAGED_VAQYRON> --out-dir .\out-msi
```

`installer/build_unsigned_msi.py` is fully standalone (no private workspace dependencies). Official release signatures are produced offline by the VAQYRON release authority and verified against `installer/public-key.b64`.

## 6. Run Standalone Automated Regression Tests (`tests/`)

Run directly from the root of this repository (Windows 64-bit, Python 3.12+):

```powershell
python -I -B tests\run_standalone_tests.py
```

This executes all 6 standalone suites directly against `windows-miner/src/` and `installer/Install-VaqyronTestnet.ps1`:
- `tests/test_gui09h_native_history_auth.py`
- `tests/test_gui09g_reinstall_and_rollback.py`
- `tests/test_gui09e_durable_release_authorization.py`
- `tests/test_gui09e_lifecycle_compat.py`
- `tests/test_gui09b_maintenance_recovery.py`
- `tests/test_gui09b_custom_action_rollback.py`

> **Note**: `tests/test_gui09f_blockers.py` additionally exercises a native `bitcoind.exe` process in Part D and requires a compiled `bitcoind.exe` staged at `VAQYRON/core-bin/bitcoind.exe`.

## 7. Reproducibility Notice

Bit-for-bit binary reproducibility of the compiled C++ and C# binaries (`bitcoind.exe`, `vaqyron_mining_worker.dll`, `vaqyron_yespower_bridge.dll`, `VaqyronDashboard.exe`, `VaqyronDashboard.dll`, `StartTestnet.exe`) has **not** been verified in this release. See [docs/PROVENANCE.md](docs/PROVENANCE.md) for measured PE metadata and exact hashes of the shipped `1.1.25` / `1.1.26` binaries.
