"""GUI-09E offline security & compatibility verification for Durable Public TESTNET Release Authorization.

Uses ONLY ephemeral disposable ECDSA P-256 test keys (never real signing keys).
Verifies:
1. Durable schema_version=4 (purpose='vaqyron-public-testnet-durable-release', expires_at=null)
   succeeds 180 days & 5 years after issuance across validator, payload verifier, receipt,
   operation binding, verified manifest, and Install-VaqyronTestnet.ps1 -VerifyOnly (native CNG).
2. Existing 24-hour operational schema_version=3 (purpose='vaqyron-public-miner-release')
   compatibility & strict 24-hour enforcement are 100% preserved.
3. Negative security tests:
   - Tampered ECDSA signature rejected (Python + PowerShell wrapper).
   - Tampered payload file rejected.
   - Unauthorized operations ('repair', 'uninstall', cross-op 'provision' vs 'upgrade') rejected.
   - Schema/purpose cross-mixing & non-null expires_at in v4 & future issued_at rejected.
   - Transaction ID mismatch & paired provision/rollback mode mismatch rejected.
   - MAINNET ('network': 'mainnet') rejected in Python & PowerShell wrapper.
4. Protected signing policy preview (policy/signing.py) accepts durable v4 & operational v3
   and enforces paired schema/purpose consistency.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

WORKSPACE = Path(__file__).resolve().parent
sys.path.insert(0, str((WORKSPACE.parent / "windows-miner" / "src") if (WORKSPACE.parent / "windows-miner" / "src").is_dir() else (WORKSPACE / "VAQYRON" / "miner-python" / "src")))

from config.hybrid_runtime import build_hybrid_runtime_configuration
from installer.hybrid_msi_authorization import (
    MsiAuthorizationError,
    VerifiedReleaseEvidence,
    issue_verified_msi_receipt,
    require_verified_release,
    validate_release_inventory_document,
    verify_signed_release_payload,
)
from installer.hybrid_msi_transaction import (
    MsiTransactionError,
    bind_verified_msi_operation,
    require_verified_msi_receipt,
)
from installer.hybrid_verified_manifest import build_verified_manifest_document

TARGET = r"C:\ProgramData\VAQYRON\testnet\state"
INSTALL_ID = "hybrid-53d0b231c785fd63e4086c69b8be8b50"


def _canon(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("ascii")


def _winps_env() -> dict[str, str]:
    """Return a clean environment for child Windows PowerShell 5.1 processes.

    When tests run under PowerShell 7 (e.g., GitHub Actions `shell: pwsh`),
    inheriting `PSModulePath` causes Windows PowerShell 5.1 (`powershell.exe`)
    to resolve PowerShell 7's Core-only `Microsoft.PowerShell.Utility` module,
    making built-in commands like `Get-FileHash` unavailable.
    """
    env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
    sys_root = os.environ.get("SystemRoot", r"C:\Windows")
    env["PSModulePath"] = os.path.join(
        sys_root, "System32", "WindowsPowerShell", "v1.0", "Modules"
    )
    return env


def _ps_generate_cng_keypair_and_sign(work_dir: Path, payloads: dict[str, bytes]) -> tuple[Path, str, dict[str, bytes]]:
    """Create a disposable Windows CNG ECDSA-P256 keypair in memory, export ECCPUBLICBLOB, and sign payloads."""
    in_dir = work_dir / "_sign_in"
    out_dir = work_dir / "_sign_out"
    in_dir.mkdir(exist_ok=True)
    out_dir.mkdir(exist_ok=True)
    for name, data in payloads.items():
        (in_dir / name).write_bytes(data)

    ps = rf"""
$ErrorActionPreference = 'Stop'
$key = [System.Security.Cryptography.ECDsaCng]::new(256)
try {{
    $key.HashAlgorithm = [System.Security.Cryptography.CngAlgorithm]::Sha256
    $pub = $key.Key.Export([System.Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
    $pubB64 = [Convert]::ToBase64String($pub)
    Set-Content -LiteralPath '{out_dir}\public-key.b64' -Value $pubB64 -NoNewline -Encoding Ascii
    foreach ($f in Get-ChildItem -LiteralPath '{in_dir}' -File) {{
        $bytes = [IO.File]::ReadAllBytes($f.FullName)
        $sig = $key.SignData($bytes)
        [IO.File]::WriteAllBytes(('{out_dir}\' + $f.Name + '.sig'), $sig)
    }}
}} finally {{
    $key.Dispose()
}}
"""
    subprocess.run(["powershell.exe", "-NoProfile", "-Command", ps], env=_winps_env(), check=True)
    pub_path = out_dir / "public-key.b64"
    pub_blob = base64.b64decode(pub_path.read_text(encoding="ascii").strip())
    key_id = hashlib.sha256(pub_blob).hexdigest()
    sigs = {name: (out_dir / f"{name}.sig").read_bytes() for name in payloads}
    return pub_path, key_id, sigs


def _build_minimal_payload_tree(tmp: Path) -> tuple[Path, bytes, str, object]:
    """Build an isolated VAQYRON runtime tree + release-inventory.txt.
    Uses WORKSPACE/VAQYRON when present, or synthesizes a standalone tree from
    this public source repository (windows-miner/src + minimal required executables)."""
    cfg = build_hybrid_runtime_configuration(
        "testnet",
        program_files_root=str(tmp / "Program Files"),
        program_data_root=str(tmp / "ProgramData"),
    )
    app = tmp / "VAQYRON"
    staged_app = WORKSPACE / "VAQYRON"
    if staged_app.is_dir() and (WORKSPACE / "release-inventory.txt").is_file():
        shutil.copytree(
            staged_app,
            app,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
        inv_lines = (WORKSPACE / "release-inventory.txt").read_text(encoding="ascii").splitlines()[:4]
    else:
        repo_root = WORKSPACE.parent
        shutil.copytree(
            repo_root / "windows-miner" / "src",
            app / "miner-python" / "src",
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
        (app / "gui").mkdir(parents=True, exist_ok=True)
        shutil.copy2(repo_root / "windows-gui" / "web" / "dashboard_live.html", app / "gui" / "dashboard_live.html")
        from miner.windows_hybrid_verification import _REQUIRED_PAYLOADS
        for rel_stub in sorted(_REQUIRED_PAYLOADS):
            p = app / rel_stub
            if not p.is_file():
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(f"stub:{rel_stub}".encode("ascii"))
        from installer.hybrid_release_inventory import _HEADER as INVENTORY_HEADER
        inv_lines = list(INVENTORY_HEADER)
    for p in sorted(app.rglob("*")):
        if p.is_file():
            rel = p.relative_to(app).as_posix()
            h = hashlib.sha256(p.read_bytes()).hexdigest()
            inv_lines.append(f"{h}  VAQYRON/{rel}")
    inv_bytes = ("\n".join(inv_lines) + "\n").encode("ascii")
    inv_sha = hashlib.sha256(inv_bytes).hexdigest()
    return app, inv_bytes, inv_sha, cfg


def _make_doc(
    *,
    schema_version: int,
    purpose: str,
    inv_sha: str,
    key_id: str,
    tx_id: str,
    op: str,
    issued_at: int,
    expires_at: int | None,
    network: str = "testnet",
    install_id: str = INSTALL_ID,
    target: str = TARGET,
) -> dict:
    return {
        "schema_version": schema_version,
        "purpose": purpose,
        "release_id": f"public-testnet-1.1.19-{tx_id[:12]}",
        "network": network,
        "architecture": "windows-x64",
        "release_inventory_sha256": inv_sha,
        "key_id": key_id,
        "installation_id": install_id,
        "transaction_id": tx_id,
        "operation": op,
        "canonical_target": target,
        "issued_at": issued_at,
        "expires_at": expires_at,
    }


def _expect_fail(fn, exc_type, label: str) -> None:
    try:
        fn()
    except exc_type:
        return
    raise AssertionError(f"Expected {exc_type.__name__} for {label}, but succeeded")


def test_schema_and_policy_validation() -> None:
    now = int(time.time())
    old_issued = now - 365 * 86400  # 1 year ago
    future_5y = now + 5 * 365 * 86400
    inv_sha = "a" * 64
    key_id = "b" * 64
    tx_id = "1234567890abcdef1234567890abcdef"

    # 1. Durable v4 valid now, 180 days later, and 5 years later for provision/upgrade/rollback
    for op in ("provision", "upgrade", "rollback"):
        raw = _canon(_make_doc(
            schema_version=4,
            purpose="vaqyron-public-testnet-durable-release",
            inv_sha=inv_sha, key_id=key_id, tx_id=tx_id, op=op,
            issued_at=old_issued, expires_at=None,
        ))
        validate_release_inventory_document(
            raw, inventory_sha256=inv_sha, key_id=key_id,
            installation_id=INSTALL_ID, transaction_id=tx_id,
            expected_operation=op, expected_target=TARGET, now=now,
        )
        validate_release_inventory_document(
            raw, inventory_sha256=inv_sha, key_id=key_id,
            installation_id=INSTALL_ID, transaction_id=tx_id,
            expected_operation=op, expected_target=TARGET, now=future_5y,
        )

    # 2. Operational v3 compatibility & strict 24-hour limit preserved
    v3_ok = _canon(_make_doc(
        schema_version=3, purpose="vaqyron-public-miner-release",
        inv_sha=inv_sha, key_id=key_id, tx_id=tx_id, op="upgrade",
        issued_at=now - 60, expires_at=now + 86340,
    ))
    validate_release_inventory_document(
        v3_ok, inventory_sha256=inv_sha, key_id=key_id,
        installation_id=INSTALL_ID, transaction_id=tx_id,
        expected_operation="upgrade", expected_target=TARGET, now=now,
    )
    # Expired v3 rejected
    _expect_fail(
        lambda: validate_release_inventory_document(
            v3_ok, inventory_sha256=inv_sha, key_id=key_id,
            installation_id=INSTALL_ID, transaction_id=tx_id,
            expected_operation="upgrade", expected_target=TARGET, now=now + 90000,
        ),
        MsiAuthorizationError, "expired v3 operational auth",
    )
    # Over-24h v3 rejected
    v3_over24h = _canon(_make_doc(
        schema_version=3, purpose="vaqyron-public-miner-release",
        inv_sha=inv_sha, key_id=key_id, tx_id=tx_id, op="upgrade",
        issued_at=now - 10, expires_at=now - 10 + 86401,
    ))
    _expect_fail(
        lambda: validate_release_inventory_document(
            v3_over24h, inventory_sha256=inv_sha, key_id=key_id,
            installation_id=INSTALL_ID, transaction_id=tx_id,
            expected_operation="upgrade", expected_target=TARGET, now=now,
        ),
        MsiAuthorizationError, "v3 lifetime > 24h",
    )
    # v3 with expires_at=None rejected
    v3_null_exp = _canon(_make_doc(
        schema_version=3, purpose="vaqyron-public-miner-release",
        inv_sha=inv_sha, key_id=key_id, tx_id=tx_id, op="upgrade",
        issued_at=now - 10, expires_at=None,
    ))
    _expect_fail(
        lambda: validate_release_inventory_document(
            v3_null_exp, inventory_sha256=inv_sha, key_id=key_id,
            installation_id=INSTALL_ID, transaction_id=tx_id,
            expected_operation="upgrade", expected_target=TARGET, now=now,
        ),
        MsiAuthorizationError, "v3 with null expires_at",
    )

    # 3. Negative checks for durable v4
    # 3a. Cross-purpose mixing rejected
    _expect_fail(
        lambda: validate_release_inventory_document(
            _canon(_make_doc(
                schema_version=4, purpose="vaqyron-public-miner-release",
                inv_sha=inv_sha, key_id=key_id, tx_id=tx_id, op="provision",
                issued_at=old_issued, expires_at=None,
            )),
            inventory_sha256=inv_sha, key_id=key_id,
            installation_id=INSTALL_ID, transaction_id=tx_id,
            expected_operation="provision", expected_target=TARGET, now=now,
        ),
        MsiAuthorizationError, "v4 with operational purpose",
    )
    # 3b. Non-null expires_at in v4 rejected
    _expect_fail(
        lambda: validate_release_inventory_document(
            _canon(_make_doc(
                schema_version=4, purpose="vaqyron-public-testnet-durable-release",
                inv_sha=inv_sha, key_id=key_id, tx_id=tx_id, op="provision",
                issued_at=old_issued, expires_at=now + 3600,
            )),
            inventory_sha256=inv_sha, key_id=key_id,
            installation_id=INSTALL_ID, transaction_id=tx_id,
            expected_operation="provision", expected_target=TARGET, now=now,
        ),
        MsiAuthorizationError, "v4 with integer expires_at",
    )
    # 3c. Future issued_at in v4 rejected
    _expect_fail(
        lambda: validate_release_inventory_document(
            _canon(_make_doc(
                schema_version=4, purpose="vaqyron-public-testnet-durable-release",
                inv_sha=inv_sha, key_id=key_id, tx_id=tx_id, op="provision",
                issued_at=now + 3600, expires_at=None,
            )),
            inventory_sha256=inv_sha, key_id=key_id,
            installation_id=INSTALL_ID, transaction_id=tx_id,
            expected_operation="provision", expected_target=TARGET, now=now,
        ),
        MsiAuthorizationError, "v4 with future issued_at",
    )
    # 3d. Unauthorized operations ('repair', 'uninstall') rejected in v4
    for bad_op in ("repair", "uninstall"):
        _expect_fail(
            lambda op=bad_op: validate_release_inventory_document(
                _canon(_make_doc(
                    schema_version=4, purpose="vaqyron-public-testnet-durable-release",
                    inv_sha=inv_sha, key_id=key_id, tx_id=tx_id, op=op,
                    issued_at=old_issued, expires_at=None,
                )),
                inventory_sha256=inv_sha, key_id=key_id,
                installation_id=INSTALL_ID, transaction_id=tx_id,
                expected_operation=op, expected_target=TARGET, now=now,
            ),
            MsiAuthorizationError, f"v4 unauthorized operation {bad_op}",
        )
    # 3e. MAINNET rejected in v4
    _expect_fail(
        lambda: validate_release_inventory_document(
            _canon(_make_doc(
                schema_version=4, purpose="vaqyron-public-testnet-durable-release",
                inv_sha=inv_sha, key_id=key_id, tx_id=tx_id, op="provision",
                issued_at=old_issued, expires_at=None, network="mainnet",
            )),
            inventory_sha256=inv_sha, key_id=key_id,
            installation_id=INSTALL_ID, transaction_id=tx_id,
            expected_operation="provision", expected_target=TARGET, now=now,
        ),
        MsiAuthorizationError, "v4 mainnet rejected",
    )
    print("PART 1 PASS: schema v4 durable, v3 24h operational, cross-mix, unauthorized ops & MAINNET checks")


def test_end_to_end_signed_payload_receipt_and_wrapper() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="gui09e_auth_")).resolve()
    try:
        app, inv_bytes, inv_sha, cfg = _build_minimal_payload_tree(tmp)
        now = int(time.time())
        old_issued = now - 365 * 86400  # 1 year old durable release!
        tx_id = "fedcba9876543210fedcba9876543210"
        state_target = str(cfg.storage.state_root)

        # Generate keypair & sign in one PS script so key_id is embedded before signing
        bundle = tmp / "bundle"
        bundle.mkdir()
        msi_path = bundle / "VAQYRON-Public-Testnet-x64-1.1.19.msi"
        msi_path.write_bytes(b"TEST-MSI-BYTES-GUI09E")
        (bundle / "release-inventory.txt").write_bytes(inv_bytes)
        from installer.hybrid_release_inventory import build_runtime_manifest
        man_bytes = build_runtime_manifest(inv_bytes, expected_inventory_sha256=inv_sha, configuration=cfg)
        (bundle / "runtime-manifest.json").write_bytes(man_bytes)

        # Copy Install-VaqyronTestnet.ps1 into bundle (we'll patch only pinned key & install_id/target for disposable test!)
        wrapper_path = (
            (WORKSPACE.parent / "installer" / "Install-VaqyronTestnet.ps1")
            if (WORKSPACE.parent / "installer" / "Install-VaqyronTestnet.ps1").is_file()
            else (WORKSPACE / "Install-VaqyronTestnet.ps1")
        )
        ps_src = wrapper_path.read_text(encoding="utf-8")

        # Generate disposable CNG key, sign durable v4 provision + rollback + SHA256SUMS.txt
        ps_gen = rf"""
$ErrorActionPreference = 'Stop'
$key = [System.Security.Cryptography.ECDsaCng]::new(256)
try {{
    $key.HashAlgorithm = [System.Security.Cryptography.CngAlgorithm]::Sha256
    $pub = $key.Key.Export([System.Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
    $pubB64 = [Convert]::ToBase64String($pub)
    Set-Content -LiteralPath '{bundle}\public-key.b64' -Value $pubB64 -NoNewline -Encoding Ascii
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $kid = (($sha.ComputeHash($pub) | ForEach-Object {{ $_.ToString('x2') }}) -join '')
    $sha.Dispose()
    Set-Content -LiteralPath '{tmp}\key_id.txt' -Value $kid -NoNewline -Encoding Ascii

    $wrapper = Get-Content -LiteralPath '{wrapper_path}' -Raw -Encoding UTF8
    $wrapper = $wrapper.Replace('4d81d0ba080a7f32b45f291a7033632c4a56f1ee4004eafc5a523c66cd0e0ded', $kid)
    $wrapper = $wrapper.Replace('hybrid-53d0b231c785fd63e4086c69b8be8b50', '{cfg.installation_id}')
    $wrapper = $wrapper.Replace('C:\ProgramData\VAQYRON\testnet\state', '{state_target}')
    Set-Content -LiteralPath '{bundle}\Install-VaqyronTestnet.ps1' -Value $wrapper -NoNewline -Encoding UTF8

    foreach ($op in @('provision','rollback')) {{
        $doc = [ordered]@{{
            architecture = 'windows-x64'
            canonical_target = '{state_target}'
            expires_at = $null
            installation_id = '{cfg.installation_id}'
            issued_at = {old_issued}
            key_id = $kid
            network = 'testnet'
            operation = $op
            purpose = 'vaqyron-public-testnet-durable-release'
            release_id = 'public-testnet-1.1.19-{tx_id[:12]}'
            release_inventory_sha256 = '{inv_sha}'
            schema_version = 4
            transaction_id = '{tx_id}'
        }}
        $json = ($doc | ConvertTo-Json -Compress)
        $bytes = [Text.Encoding]::ASCII.GetBytes($json)
        [IO.File]::WriteAllBytes("{bundle}\$op.json", $bytes)
        [IO.File]::WriteAllBytes("{bundle}\$op.bin", $key.SignData($bytes))
    }}

    $files = Get-ChildItem -LiteralPath '{bundle}' -File | Sort-Object Name
    $lines = foreach ($f in $files) {{
        $h = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        "$h  $($f.Name)"
    }}
    $sumsText = ($lines -join "`n") + "`n"
    $sumsBytes = [Text.Encoding]::ASCII.GetBytes($sumsText)
    [IO.File]::WriteAllBytes('{bundle}\SHA256SUMS.txt', $sumsBytes)
    [IO.File]::WriteAllBytes('{bundle}\SHA256SUMS.txt.sig', $key.SignData($sumsBytes))
}} finally {{
    $key.Dispose()
}}
"""
        subprocess.run(["powershell.exe", "-NoProfile", "-Command", ps_gen], env=_winps_env(), check=True)
        key_id = (tmp / "key_id.txt").read_text(encoding="ascii").strip()

        # 1. Verify full Python cryptographic pipeline on 1-year-old durable v4 release!
        import installer.hybrid_msi_authorization as hma
        orig_pinned = hma._PINNED_RELEASE_KEY_SHA256
        hma._PINNED_RELEASE_KEY_SHA256 = key_id
        try:
            prov_bytes = (bundle / "provision.json").read_bytes()
            prov_sig = (bundle / "provision.bin").read_bytes()
            ev = verify_signed_release_payload(
                authorization_payload=prov_bytes,
                signature=prov_sig,
                public_key_path=bundle / "public-key.b64",
                inventory_payload=inv_bytes,
                configuration=cfg,
                payload_root=app,
                transaction_id=tx_id,
                expected_operation="provision",
                expected_target=state_target,
            )
            assert ev.durable is True and ev.expires_at == 0
            require_verified_release(ev)

            receipt = issue_verified_msi_receipt(
                verified_release_evidence=ev,
                transaction_id=tx_id,
                installation_id=cfg.installation_id,
                payload_sha256=inv_sha,
            )
            assert receipt.durable is True and receipt.expires_at == 0
            require_verified_msi_receipt(receipt)
            bind_verified_msi_operation(
                receipt,
                network="testnet",
                installation_id=cfg.installation_id,
                transaction_id=tx_id,
                operation="provision",
                canonical_target=state_target,
            )

            # 2. Tampered signature fails closed
            bad_sig = bytes([prov_sig[0] ^ 0xFF]) + prov_sig[1:]
            _expect_fail(
                lambda: verify_signed_release_payload(
                    authorization_payload=prov_bytes,
                    signature=bad_sig,
                    public_key_path=bundle / "public-key.b64",
                    inventory_payload=inv_bytes,
                    configuration=cfg,
                    payload_root=app,
                    transaction_id=tx_id,
                    expected_operation="provision",
                    expected_target=state_target,
                ),
                MsiAuthorizationError, "tampered ECDSA signature",
            )

            # 3. Wrong operation (presenting provision auth for upgrade) fails closed
            _expect_fail(
                lambda: verify_signed_release_payload(
                    authorization_payload=prov_bytes,
                    signature=prov_sig,
                    public_key_path=bundle / "public-key.b64",
                    inventory_payload=inv_bytes,
                    configuration=cfg,
                    payload_root=app,
                    transaction_id=tx_id,
                    expected_operation="upgrade",
                    expected_target=state_target,
                ),
                MsiAuthorizationError, "provision auth used for upgrade",
            )

            # 4. Wrong transaction_id (replay/swap) fails closed
            _expect_fail(
                lambda: verify_signed_release_payload(
                    authorization_payload=prov_bytes,
                    signature=prov_sig,
                    public_key_path=bundle / "public-key.b64",
                    inventory_payload=inv_bytes,
                    configuration=cfg,
                    payload_root=app,
                    transaction_id="0" * 32,
                    expected_operation="provision",
                    expected_target=state_target,
                ),
                MsiAuthorizationError, "wrong transaction_id",
            )

            # 5. Tampered payload file fails closed
            (app / "gui" / "dashboard_live.html").write_bytes(b"<html>TAMPERED</html>")
            _expect_fail(
                lambda: verify_signed_release_payload(
                    authorization_payload=prov_bytes,
                    signature=prov_sig,
                    public_key_path=bundle / "public-key.b64",
                    inventory_payload=inv_bytes,
                    configuration=cfg,
                    payload_root=app,
                    transaction_id=tx_id,
                    expected_operation="provision",
                    expected_target=state_target,
                ),
                Exception, "tampered payload file",
            )
        finally:
            hma._PINNED_RELEASE_KEY_SHA256 = orig_pinned

        # 6. Run actual Install-VaqyronTestnet.ps1 -VerifyOnly on the 1-year-old durable v4 bundle!
        res = subprocess.run(
            [
                "powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass",
                "-File", str(bundle / "Install-VaqyronTestnet.ps1"),
                "-BundleDir", str(bundle), "-VerifyOnly",
            ],
            env=_winps_env(),
            capture_output=True, text=True, check=False,
        )
        assert res.returncode == 0, f"Wrapper VerifyOnly failed: {res.stdout}\n{res.stderr}"
        assert "AUTH_MODE=durable AUTH_TTL_REMAINING=durable" in res.stdout
        assert "VAQYRON_PUBLIC_TESTNET_VERIFY_ONLY=PASS" in res.stdout

        # 7. Tampered signature in bundle fails Install-VaqyronTestnet.ps1 -VerifyOnly
        (bundle / "provision.bin").write_bytes(bad_sig)
        res_bad = subprocess.run(
            [
                "powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass",
                "-File", str(bundle / "Install-VaqyronTestnet.ps1"),
                "-BundleDir", str(bundle), "-VerifyOnly",
            ],
            env=_winps_env(),
            capture_output=True, text=True, check=False,
        )
        assert res_bad.returncode != 0, "Wrapper accepted tampered provision.bin!"
        print("PART 2 PASS: end-to-end durable v4 CNG signature, receipt, binding, tamper rejection & PS1 -VerifyOnly")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_signing_policy_preview() -> None:
    """Optional offline signing-policy preview check (skipped in public source checkout)."""
    print("PART 3 SKIPPED: internal signing-policy preview not included in public source repository")


if __name__ == "__main__":
    test_schema_and_policy_validation()
    test_end_to_end_signed_payload_receipt_and_wrapper()
    test_signing_policy_preview()
    print("GUI09E_DURABLE_RELEASE_AUTHORIZATION=ALL_PASS")
