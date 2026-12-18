# VAQYRON PoW Prototype Benchmark

This directory is an isolated, non-consensus benchmark prototype and is not
included by VAQYRON's production build. It must never be used for block
validation, mining, genesis generation, or consensus decisions.

It contains a SHA-256d baseline and pinned RandomX/yespower 1.0 evaluation
backends. Neither candidate is selected as VAQYRON production PoW.

## Pinned candidate sources

The source checkouts are isolated under `deps\` and CMake rejects a checkout
whose `HEAD` does not match these immutable pins:

- RandomX: `tevador/RandomX` at
  `7607fb2faed24d5a679e139a9828d194bbc644a4`
- yespower: `openwall/yespower` at
  `1977c283bc43eed5a2c2579e02d6d996e49866b0`

Preserve the source notices when redistributing. RandomX has a BSD 3-Clause
root `LICENSE`; its included Argon2 reference code identifies its CC0 notice
in `src\argon2_core.c`. yespower carries BSD-style copyright, conditions, and
disclaimers in its source files rather than a root license file. In
particular, preserve the notices in the yespower reference/optimized sources,
SHA-256 support, platform and endian helpers, and the Windows build script.

## Upstream correctness gate

Run the upstream suites before changing or using the harness integrations:

```powershell
cmake -S contrib\pow-prototype\deps\RandomX `
  -B contrib\pow-prototype\build\randomx-release -A x64 `
  -DCMAKE_BUILD_TYPE=Release
cmake --build contrib\pow-prototype\build\randomx-release `
  --config Release --target randomx-tests
& .\contrib\pow-prototype\build\randomx-release\Release\randomx-tests.exe

Push-Location contrib\pow-prototype\deps\yespower
powershell -ExecutionPolicy Bypass -File .\build.ps1 -Target check
powershell -ExecutionPolicy Bypass -File .\build.ps1 -Target check-ref
Pop-Location
```

The pinned RandomX suite covers fixed known-answer hashes for its
non-JIT/interpreter and compiler/JIT paths. The harness additionally compares
the same prototype key/input across interpreter light mode, JIT light mode,
and JIT full-memory mode. This full-dataset check allocates about 2080 MiB in
addition to the cache; expect material RAM use and initialization time.

Both yespower implementations are tested against upstream `TESTS-OK`; the
harness also compares reference and optimized output for an upstream
YESPOWER_1_0 test-profile tuple. Any N/r values in the harness are test-only
inputs, not VAQYRON consensus parameters.

## Build (Windows x64)

Requirements:

- Windows x64
- CMake 3.20 or newer
- Visual Studio 2022 or newer with the Desktop development with C++ workload
- Windows SDK providing CNG (`bcrypt.h`) and process memory counters (`psapi.h`)
- Both pinned source checkouts under `contrib\pow-prototype\deps\`

From the repository root, configure and build this directory independently:

```powershell
cmake -S contrib\pow-prototype -B contrib\pow-prototype\build\harness-release -A x64 -DCMAKE_BUILD_TYPE=Release
cmake --build contrib\pow-prototype\build\harness-release --config Release
& ".\contrib\pow-prototype\build\harness-release\Release\vaqyron-pow-prototype.exe" --seconds 1
```

The CMake configure checks both dependency SHAs before defining the harness.
The build links the pinned RandomX library and compiles yespower's optimized
and reference implementations into separate symbol namespaces. The
SHA-256d baseline uses Windows CNG; its measurements include CNG hash-object
overhead and are not a claim about VAQYRON production SHA-256 performance.
No production target or top-level CMake file is changed.

## Android ARM64 yespower known-answer prototype

The standalone `android` CMake project builds separate reference and generic
optimized YESPOWER_1_0 known-answer executables for Android `arm64-v8a`.
It checks the pinned yespower commit and does not define x86 SIMD macros, so
the optimized source uses its generic non-x86 path. It uses the same
80-byte `header-zero` input and test-only `N=1024`, `r=32`, and no
personalization as the Windows harness; these are not production parameters.

With the Android NDK, CMake, and Ninja available, configure and build from
the core repository root (use the Ninja generator; Visual Studio's generator
is not supported by this Android toolchain):

```powershell
cmake -G Ninja -S contrib\pow-prototype\android `
  -B contrib\pow-prototype\build\android-arm64-release `
  -DCMAKE_TOOLCHAIN_FILE=E:\Android\sdk\ndk\27.2.12479018\build\cmake\android.toolchain.cmake `
  -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-23 `
  -DCMAKE_BUILD_TYPE=Release
cmake --build contrib\pow-prototype\build\android-arm64-release --config Release --verbose
```

The executables print the digest and return nonzero on a known-answer
mismatch. They require an ARM64 Android runtime to execute; successful
cross-compilation alone is not runtime parity evidence. These targets are
isolated research tools and are not connected to production mining or
consensus.

If Ninja is unavailable, the same sources can be compiled directly with the
NDK API-23 compiler wrapper:

```powershell
$clang = "E:\Android\sdk\ndk\27.2.12479018\toolchains\llvm\prebuilt\windows-x86_64\bin\aarch64-linux-android23-clang.cmd"
$yespower = "contrib\pow-prototype\deps\yespower"
$runner = "contrib\pow-prototype\android\yespower_vector.c"
$output = "contrib\pow-prototype\build\android-arm64-direct"
New-Item -ItemType Directory -Force -Path $output | Out-Null
& $clang -O2 -Wall -Wextra -std=c11 -I $yespower $runner "$yespower\yespower-ref.c" "$yespower\sha256.c" -o "$output\yespower-arm64-reference"
& $clang -O2 -Wall -Wextra -std=c11 -I $yespower $runner "$yespower\yespower-opt.c" "$yespower\sha256.c" -o "$output\yespower-arm64-generic-opt"
```

The driver prints CSV to stdout with this schema:

```text
record_type,algorithm,status,measurement,vector,threads,samples,elapsed_ns,ops_per_second,p50_ns,p95_ns,working_set_delta_bytes,private_bytes_delta_bytes,details
```

Empty measurement fields are emitted as empty CSV cells. `NOT_AVAILABLE`
records contain no digest or fabricated timing. Preserve the complete output,
the command line, and a filled copy of `manifest.template.json` with each
benchmark run. The harness reports process-wide memory deltas; these are
resource hooks, not precise per-thread attribution.
Latency includes hashing and a fixed benchmark-only target comparison;
throughput counts hash attempts and also performs that comparison.

## Inputs and scope

The driver defines deterministic 80-byte inputs in the usual serialized
header field order: little-endian version, 32-byte previous hash, 32-byte
merkle root, little-endian time, compact bits, and nonce. These are arbitrary
benchmark byte vectors, not valid VAQYRON blocks, consensus fixtures, or
proposed genesis data.

The invalid-PoW timing uses target 1 solely inside the benchmark harness. It
hashes each input and measures the overwhelmingly likely invalid result; it
does not exercise VAQYRON validation or claim that a candidate header is
consensus-invalid. The harness verifies its target comparison result and
fails explicitly if an input unexpectedly meets that target.

The worker counts are 1, 2, 4, and 8. SHA-256d initialization, per-input
latency, throughput, process memory deltas, and repeated invalid-work timing
are reported separately. Set `--seconds` to a duration from 1 to 60 seconds;
the default is 2 seconds per throughput point.

## Candidate backend boundary

RandomX output is checked for equality across interpreter/JIT and light/full
memory modes before it is marked available. The benchmark then reports
full-memory JIT measurements. yespower output is checked against its
reference implementation before optimized measurements are reported. The
yespower test profile is `YESPOWER_1_0`, `N=1024`, `r=32`, no personalization;
these are only a convenient upstream test profile and are not proposed
consensus parameters. The RandomX key `test key 000` and all serialized inputs
are arbitrary prototype labels/data, not VAQYRON block or genesis material.

The process-wide memory deltas are observations, not per-thread attribution.
Benchmark duration is bounded to 1–60 seconds per throughput point; use
`--seconds 1` for a short smoke run. Do not interpret a desktop smoke run as
evidence of Android/mobile suitability, energy efficiency, or mining fairness.

## STEP 33H recorded gate

On the recorded Windows 11 x64 host (Intel Core i5-1135G7, 4 cores / 8 logical
processors), the toolchain was Visual Studio Build Tools 2022 17.14.41,
MSVC 19.44.35229.0, Windows SDK 10.0.26100.0, and CMake 4.4.3, Release x64.
RandomX upstream `randomx-tests` reported all 107 tests passed, including
interpreter and compiler/JIT hash tests. yespower's pinned MSVC script
reported `PASSED` for both `check` (optimized) and `check-ref` (reference).
Although the pinned yespower README names Visual Studio 2026, its provided
script completed successfully with this installed VS 2022 toolset.

The final harness smoke run used `--seconds 1`. Both candidates initialized
and matched their required outputs. RandomX's cache/full-dataset setup took
about 55.6 seconds in the final run and increased process working set by about
2.45 GB (about 2.28 GiB). The run reported identical interpreter, JIT-light,
and JIT-full hashes. The host had about 3.9 GiB free before this allocation. yespower
reference/optimized initialization and comparison took about 38.6 ms and
increased process working set by about 4.4 MB. These are single-host
observations, not suitability conclusions. RandomX's MSVC Release build
emitted upstream warnings including C4244, C4267, C4099, C4804, and C4067;
its JIT path ran without a runtime warning. No upstream source was patched
to suppress warnings. Initialization times varied between smoke runs and
should not be interpreted as stable performance measurements.

The smoke-run CSV is saved at `build\harness-smoke.csv` (build outputs are
ignored by this prototype's local `.gitignore`).

## Manifest

Fill in `manifest.template.json` for each run. Do not select or imply final
consensus parameters from prototype-only input keys, yespower profiles, or
benchmark results. In particular, the RandomX key and yespower personalization
are arbitrary fixed benchmark labels, not a genesis bootstrap/key-schedule
proposal.
