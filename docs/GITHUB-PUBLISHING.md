# GitHub Repository & Release Publishing Guide (`v1.1.25-testnet-beta`)

> **DO NOT EXECUTE UNTIL FINAL OPERATOR APPROVAL.** No remote push, tag creation, or file upload has been performed.

## 1. Initialize Clean Public Git Repository (No Internal History)

```powershell
cd E:\VAQYRON\PUBLIC-GITHUB-SOURCE-GUI09H
git init -b main
git add .
git status
git commit -m "VAQYRON Public Windows x64 TESTNET Miner Beta (GUI-09H: v1.1.25 / v1.1.26)"
```

## 2. Tag the Verified Release

```powershell
git tag -a v1.1.25-testnet-beta -m "VAQYRON Public Windows x64 TESTNET Miner Beta (GUI-09H: v1.1.25 install / v1.1.26 upgrade)"
```

## 3. Push to Official Public GitHub Repository

```powershell
git remote add origin https://github.com/<ORG>/vaqyron.git
git push -u origin main
git push origin v1.1.25-testnet-beta
```

## 4. Create GitHub Pre-Release (`v1.1.25-testnet-beta`)

Upload **only** the verified public release assets from `PUBLIC-TESTNET-BETA-GUI09H-RELEASE`:
- `VAQYRON-Public-Testnet-x64-1.1.25-install.zip` (`604cf52c97d115dd806967e5b23d36b48e918acdd4b84169618625415b1032b7`)
- `VAQYRON-Public-Testnet-x64-1.1.26-upgrade.zip` (`7d9305ab81cbdfda27a68d3d5926e4bbe1758b9dafb9569ca9417f2dad7dc8e2`)
- `SHA256SUMS.txt`
- `PACKAGE-VERIFICATION-REPORT.json`

Use `PUBLIC-TESTNET-BETA-GUI09H-RELEASE\GITHUB-RELEASE.md` as the release body and mark the release as **Pre-release** (Public TESTNET Beta).
