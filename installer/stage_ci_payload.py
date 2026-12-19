"""Stage a canonical VAQYRON/ Windows x64 TESTNET payload tree for unsigned MSI packaging.

Assembles freshly built VAQYRON Core, native Yespower worker/bridge DLLs, .NET 8
Dashboard host, StartTestnet launcher, Python miner source, web assets, licenses,
and a SHA-256 verified Embedded CPython 3.14.x x64 runtime into the exact directory
layout required by installer/operational_msi.wxs and installer/build_unsigned_msi.py.

Zero private workspace dependencies. MAINNET remains disabled.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

INSTALLER_DIR = Path(__file__).resolve().parent
REPO_ROOT = INSTALLER_DIR.parent
SRC_DIR = REPO_ROOT / "windows-miner" / "src"
sys.path.insert(0, str(SRC_DIR))

from miner.windows_hybrid_verification import _REQUIRED_PAYLOADS

PINNED_CPYTHON_314_SHA256 = (
    "d297e5ff019966817ad8502465176139f2d3d840fa4ed84b13bed399a6ab1f15"
)

CORE_VCPKG_DLLS = (
    "event_core.dll",
    "event_extra.dll",
    "sqlite3.dll",
)

MSVC_RUNTIME_DLLS = (
    "vcruntime140.dll",
    "vcruntime140_1.dll",
    "msvcp140.dll",
    "msvcp140_atomic_wait.dll",
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def copy_required(src: Path, dst: Path) -> None:
    if not src.is_file():
        raise FileNotFoundError(f"Required build artifact not found: {src}")
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)


def copy_tree_filtered(src_root: Path, dst_root: Path, *, exclude_suffixes: tuple[str, ...] = ()) -> None:
    for item in sorted(src_root.rglob("*")):
        if not item.is_file():
            continue
        if "__pycache__" in item.parts:
            continue
        if exclude_suffixes and item.suffix.lower() in exclude_suffixes:
            continue
        rel = item.relative_to(src_root)
        target = dst_root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(item, target)


def extract_embedded_python(zip_path: Path, expected_sha256: str, dest_dir: Path, extra_pth_line: str) -> None:
    actual = sha256_file(zip_path)
    if expected_sha256 and actual != expected_sha256.lower():
        raise RuntimeError(
            f"Embedded CPython SHA-256 mismatch for {zip_path}: expected {expected_sha256}, got {actual}"
        )
    dest_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path, "r") as zf:
        for member in zf.infolist():
            if member.is_dir():
                continue
            member_path = Path(member.filename)
            if member_path.is_absolute() or ".." in member_path.parts or len(member_path.parts) != 1:
                raise RuntimeError(f"Unexpected nested or unsafe entry in embedded Python ZIP: {member.filename}")
            with zf.open(member, "r") as src_f, (dest_dir / member_path.name).open("wb") as dst_f:
                shutil.copyfileobj(src_f, dst_f)

    pth_files = sorted(dest_dir.glob("python*._pth"))
    if len(pth_files) != 1:
        raise RuntimeError(f"Expected exactly one ._pth file in {dest_dir}, found {pth_files}")
    pth_path = pth_files[0]
    zip_name = pth_path.stem + ".zip"
    pth_path.write_bytes(f"{zip_name}\n.\n{extra_pth_line}\n".encode("ascii"))


def validate_against_wxs(stage_dir: Path) -> dict[str, str]:
    tree = ET.parse(INSTALLER_DIR / "operational_msi.wxs")
    valid_dirs: set[str] = set()

    def scan(node: ET.Element, rel: str) -> None:
        valid_dirs.add(rel)
        for child in node.findall("{*}Directory"):
            child_rel = f"{rel}/{child.get('Name')}" if rel else child.get("Name")
            scan(child, child_rel)

    root_dir = tree.find(".//{*}Directory[@Id='VAQYRONROOT']")
    if root_dir is None:
        raise RuntimeError("VAQYRONROOT directory not found in operational_msi.wxs")
    scan(root_dir, "")

    staged_files: dict[str, str] = {}
    for item in sorted(stage_dir.rglob("*")):
        if not item.is_file():
            continue
        rel = item.relative_to(stage_dir).as_posix()
        parent = rel.rsplit("/", 1)[0] if "/" in rel else ""
        if parent not in valid_dirs:
            raise RuntimeError(f"Staged file directory '{parent}' is not declared in operational_msi.wxs (file: {rel})")
        staged_files[rel] = sha256_file(item)

    missing_required = sorted(set(_REQUIRED_PAYLOADS) - set(staged_files))
    if missing_required:
        raise RuntimeError(f"Missing required payload files: {missing_required}")

    return staged_files


def main() -> int:
    ap = argparse.ArgumentParser(description="Stage canonical VAQYRON/ payload tree for unsigned MSI packaging.")
    ap.add_argument("--core-bin-dir", required=True, help="Directory containing built bitcoind.exe and vcpkg DLLs")
    ap.add_argument("--miner-worker-dll", required=True, help="Path to built vaqyron_mining_worker.dll")
    ap.add_argument("--yespower-bridge-dll", required=True, help="Path to built vaqyron_yespower_bridge.dll")
    ap.add_argument("--dashboard-dir", required=True, help="Directory containing dotnet publish output for VaqyronDashboard")
    ap.add_argument("--launcher-exe", required=True, help="Path to built StartTestnet.exe")
    ap.add_argument("--msvc-redist-dir", required=True, help="Directory containing MSVC x64 CRT DLLs")
    ap.add_argument("--embedded-python-zip", required=True, help="Path to pinned python-3.14.7-embed-amd64.zip")
    ap.add_argument(
        "--embedded-python-sha256",
        default=PINNED_CPYTHON_314_SHA256,
        help="Expected SHA-256 of embedded Python ZIP",
    )
    ap.add_argument("--out-dir", required=True, help="Destination directory for staged VAQYRON payload tree")
    args = ap.parse_args()

    raw_out = Path(args.out_dir)
    if raw_out.is_symlink() or raw_out.exists():
        raise FileExistsError(
            f"Destination path already exists (refusing to overwrite or delete): {raw_out.resolve(strict=False)}"
        )
    out_dir = raw_out.resolve(strict=False)
    if out_dir.exists():
        raise FileExistsError(
            f"Destination path already exists (refusing to overwrite or delete): {out_dir}"
        )
    out_dir.mkdir(parents=True, exist_ok=False)

    core_bin_src = Path(args.core_bin_dir).resolve()
    msvc_src = Path(args.msvc_redist_dir).resolve()
    dashboard_src = Path(args.dashboard_dir).resolve()
    embedded_py_zip = Path(args.embedded_python_zip).resolve()

    # 1. core-bin/
    copy_required(core_bin_src / "bitcoind.exe", out_dir / "core-bin" / "bitcoind.exe")
    for dll in CORE_VCPKG_DLLS:
        copy_required(core_bin_src / dll, out_dir / "core-bin" / dll)
    for dll in MSVC_RUNTIME_DLLS:
        copy_required(msvc_src / dll, out_dir / "core-bin" / dll)

    # 2. miner-bin/
    copy_required(Path(args.miner_worker_dll).resolve(), out_dir / "miner-bin" / "vaqyron_mining_worker.dll")
    copy_required(Path(args.yespower_bridge_dll).resolve(), out_dir / "miner-bin" / "vaqyron_yespower_bridge.dll")
    for dll in MSVC_RUNTIME_DLLS:
        copy_required(msvc_src / dll, out_dir / "miner-bin" / dll)

    # 3. python/ and gui/python/ (pinned Embedded CPython 3.14.x x64)
    extract_embedded_python(embedded_py_zip, args.embedded_python_sha256, out_dir / "python", "../miner-python/src")
    extract_embedded_python(embedded_py_zip, args.embedded_python_sha256, out_dir / "gui" / "python", "../src")

    # 4. miner-python/src/
    copy_tree_filtered(REPO_ROOT / "windows-miner" / "src", out_dir / "miner-python" / "src", exclude_suffixes=(".pyc", ".pyo"))

    # 5. gui/ (dotnet publish outputs + StartTestnet.exe + windows-gui/web/)
    copy_tree_filtered(dashboard_src, out_dir / "gui", exclude_suffixes=(".pdb", ".xml"))
    copy_required(Path(args.launcher_exe).resolve(), out_dir / "gui" / "StartTestnet.exe")
    copy_tree_filtered(REPO_ROOT / "windows-gui" / "web", out_dir / "gui", exclude_suffixes=(".pyc", ".pyo"))

    # 6. licenses/
    copy_tree_filtered(REPO_ROOT / "licenses", out_dir / "licenses")

    # 7. Validate exact WiX directory & _REQUIRED_PAYLOADS contract
    staged_files = validate_against_wxs(out_dir)

    print(
        json.dumps(
            {
                "staged_root": str(out_dir),
                "total_files": len(staged_files),
                "required_payloads_verified": len(_REQUIRED_PAYLOADS),
                "embedded_python_sha256": sha256_file(embedded_py_zip),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
