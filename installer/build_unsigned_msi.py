"""Standalone offline unsigned MSI builder for VAQYRON Public Windows x64 TESTNET Beta.

Zero private workspace dependencies. Stages a release-inventory.txt, runtime-manifest.json,
payload.wxs, and unsigned clean-install + upgrade MSI candidates using WiX v4.
Official release signatures are produced offline by the VAQYRON release authority and
verified against installer/public-key.b64.

MAINNET DISABLED.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import runpy
import secrets
import shutil
import subprocess
import sys
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path

INSTALLER_DIR = Path(__file__).resolve().parent
REPO_ROOT = INSTALLER_DIR.parent
SRC_DIR = REPO_ROOT / "windows-miner" / "src"
sys.path.insert(0, str(SRC_DIR))

from config.hybrid_runtime import build_hybrid_runtime_configuration
from installer.hybrid_payload_security import build_payload_targets
from installer.hybrid_release_inventory import (
    _HEADER as INVENTORY_HEADER,
    build_runtime_manifest,
    verify_exact_release_tree,
)

UPGRADE_CODE_UUID = uuid.UUID("4c7f26e1-1766-4b71-ae5b-6de776c1afb7")
PINNED_KEY_ID = "4d81d0ba080a7f32b45f291a7033632c4a56f1ee4004eafc5a523c66cd0e0ded"
_MSI_VERSION_RE = re.compile(r"^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,4})$")


def validate_msi_version(label: str, value: str) -> tuple[int, int, int]:
    match = _MSI_VERSION_RE.fullmatch(value)
    if not match:
        raise ValueError(
            f"Invalid {label} '{value}': must match MSI major.minor.build "
            "(digits and dots only, no leading zeros)."
        )
    major, minor, build = (int(match.group(1)), int(match.group(2)), int(match.group(3)))
    if not (0 <= major <= 255 and 0 <= minor <= 255 and 0 <= build <= 65535):
        raise ValueError(
            f"Invalid {label} '{value}': MSI version bounds are 0-255.0-255.0-65535."
        )
    return (major, minor, build)


def safe_id(relative: str) -> str:
    digest = hashlib.sha256(relative.encode("utf-8")).hexdigest()[:28]
    return "Payload_" + digest


def stable_guid(relative: str) -> str:
    return str(uuid.uuid5(UPGRADE_CODE_UUID, relative)).upper()


def find_wix() -> str:
    env_wix = os.environ.get("WIX_EXE", "").strip()
    if env_wix and Path(env_wix).is_file():
        return env_wix
    found = shutil.which("wix")
    if found:
        return found
    raise FileNotFoundError(
        "WiX v4 CLI ('wix') not found on PATH. Install WiX v4 or set WIX_EXE."
    )


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def collect_files(folder: Path) -> dict[str, str]:
    return {
        p.relative_to(folder).as_posix(): sha(p)
        for p in sorted(folder.rglob("*"))
        if p.is_file() and "__pycache__" not in p.parts
    }


def stage_payload(app_dir: Path, work_dir: Path, cfg) -> tuple[dict[str, str], int]:
    payload = collect_files(app_dir)
    inventory = list(INVENTORY_HEADER) + [f"{v}  VAQYRON/{k}" for k, v in sorted(payload.items())]
    inv_path = work_dir / "release-inventory.txt"
    inv_path.write_bytes(("\n".join(inventory) + "\n").encode("ascii"))
    manifest = build_runtime_manifest(
        inv_path.read_bytes(),
        expected_inventory_sha256=sha(inv_path),
        configuration=cfg,
    )
    (work_dir / "runtime-manifest.json").write_bytes(manifest)

    verify_exact_release_tree(
        app_dir, inv_path.read_bytes(), expected_inventory_sha256=sha(inv_path)
    )
    targets = build_payload_targets(cfg, payload)

    tree = ET.parse(INSTALLER_DIR / "operational_msi.wxs")
    dirs: dict[str, str] = {}

    def scan(node, path: str) -> None:
        dirs[path] = node.get("Id")
        for child in node.findall("{*}Directory"):
            scan(child, (path + "/" if path else "") + child.get("Name"))

    scan(tree.find(".//{*}Directory[@Id='VAQYRONROOT']"), "")
    lines = [
        '<Wix xmlns="http://wixtoolset.org/schemas/v4/wxs">'
        '<Fragment><ComponentGroup Id="OperationalPayload">'
    ]
    for rel in sorted(payload):
        if rel == "python/python.exe":
            continue
        parent = dirs[rel.rsplit("/", 1)[0]]
        fid = "File_" + hashlib.sha256(rel.encode()).hexdigest()[:16]
        lines.append(
            f'<Component Id="{safe_id(rel)}" Guid="{stable_guid(rel)}" Directory="{parent}">'
            f'<File Id="{fid}" Source="{rel}" KeyPath="yes" /></Component>'
        )
    lines.append("</ComponentGroup></Fragment></Wix>")
    (work_dir / "payload.wxs").write_bytes("\n".join(lines).encode("ascii"))
    return payload, len(targets)


def build_msi(
    *,
    wix: str,
    app_dir: Path,
    work_dir: Path,
    out_base: Path,
    operation: str,
    version: str,
    cfg,
) -> dict:
    output = out_base / operation
    bundle = output / "unsigned"
    bundle.mkdir(parents=True, exist_ok=True)
    msi = bundle / f"VAQYRON-Public-Testnet-x64-{version}.msi"
    condition = (
        "NOT WIX_UPGRADE_DETECTED"
        if operation == "provision"
        else "WIX_UPGRADE_DETECTED"
    )
    subprocess.run(
        [
            wix,
            "build",
            "-nologo",
            "-arch",
            "x64",
            "-b",
            str(app_dir),
            "-d",
            "M5Version=" + version,
            "-d",
            "M5Condition=" + condition,
            "-out",
            str(msi),
            "-pdb",
            str(output / "symbols.wixpdb"),
            str(INSTALLER_DIR / "operational_msi.wxs"),
            str(work_dir / "payload.wxs"),
        ],
        check=True,
    )
    for src_f in (
        work_dir / "release-inventory.txt",
        work_dir / "runtime-manifest.json",
        INSTALLER_DIR / "Install-VaqyronTestnet.ps1",
        INSTALLER_DIR / "public-key.b64",
    ):
        shutil.copyfile(src_f, bundle / src_f.name)

    tx_id = secrets.token_hex(16)
    inv_sha = sha(work_dir / "release-inventory.txt")
    for op in (operation, "rollback"):
        draft = {
            "schema_version": 4,
            "purpose": "vaqyron-public-testnet-durable-release",
            "release_id": f"public-testnet-{version}-{tx_id[:12]}",
            "network": "testnet",
            "architecture": "windows-x64",
            "release_inventory_sha256": inv_sha,
            "key_id": PINNED_KEY_ID,
            "installation_id": cfg.installation_id,
            "transaction_id": tx_id,
            "operation": op,
            "canonical_target": str(cfg.storage.state_root),
            "issued_at": None,
            "expires_at": None,
        }
        (bundle / f"{op}.unsigned.json").write_bytes(
            json.dumps(draft, sort_keys=True, separators=(",", ":")).encode("ascii")
        )

    query = runpy.run_path(str(INSTALLER_DIR / "msi_read.py"))["query"]
    props = dict(query(msi, "SELECT * FROM Property"))
    return {
        "operation": operation,
        "version": version,
        "msi_path": str(msi),
        "msi_sha256": sha(msi),
        "product_code": props["ProductCode"],
        "upgrade_code": props["UpgradeCode"],
        "transaction_id": tx_id,
    }


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Build unsigned VAQYRON TESTNET MSI candidates from a staged VAQYRON payload tree."
    )
    ap.add_argument("--payload-dir", required=True, help="Path to staged VAQYRON/ runtime directory")
    ap.add_argument("--out-dir", required=True, help="Output directory for unsigned MSI candidates")
    ap.add_argument("--clean-version", default="1.1.33")
    ap.add_argument("--upgrade-version", default="1.1.34")
    args = ap.parse_args()

    clean_tuple = validate_msi_version("clean-version", args.clean_version)
    upgrade_tuple = validate_msi_version("upgrade-version", args.upgrade_version)
    if upgrade_tuple <= clean_tuple:
        raise ValueError(
            f"Invalid version pair: upgrade-version ({args.upgrade_version}) must be "
            f"strictly greater than clean-version ({args.clean_version})."
        )

    wix = find_wix()
    app_dir = Path(args.payload_dir).resolve()
    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    cfg = build_hybrid_runtime_configuration(
        "testnet",
        program_files_root=r"C:\Program Files",
        program_data_root=r"C:\ProgramData",
    )
    payload, acl_count = stage_payload(app_dir, out_dir, cfg)
    r_clean = build_msi(
        wix=wix, app_dir=app_dir, work_dir=out_dir, out_base=out_dir,
        operation="provision", version=args.clean_version, cfg=cfg,
    )
    r_upg = build_msi(
        wix=wix, app_dir=app_dir, work_dir=out_dir, out_base=out_dir,
        operation="upgrade", version=args.upgrade_version, cfg=cfg,
    )
    print(json.dumps({
        "payload_files": len(payload),
        "acl_targets": acl_count,
        "clean": r_clean,
        "upgrade": r_upg,
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
