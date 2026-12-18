# VAQYRON Public TESTNET Specification & Operation

> **TESTNET ONLY — MAINNET IS DISABLED.**

## Network & Consensus Summary

- **Chain ID**: `vaqyron-testnet` (Bitcoin Core-derived codebase in `core/src/kernel/chainparams.cpp` & `core/src/chainparams.cpp`)
- **Proof of Work**: `yespower` (vendored upstream BSD-2-Clause implementation in `core/src/crypto/yespower/`)
- **Difficulty Adjustment**: ASERT difficulty algorithm with presync validation
- **Extended Key / WIF Prefixes (TESTNET)**:
  - Extended private key version: `0x56515451`
  - WIF prefix: `44`
- **Windows Service Isolation**:
  - `VAQYRON-Testnet-Core` (`NT SERVICE\VAQYRON-Testnet-Core`, restricted service SID) — owns `bitcoind.exe` and wallet custody
  - `VAQYRON-Testnet-Miner` (`NT SERVICE\VAQYRON-Testnet-Miner`, restricted service SID) — owns Yespower worker pool and mining lifecycle
  - Authenticated named-pipe broker enforces operator SID verification and strict RPC method whitelists

## Wallet Custody & Safety

- Wallet data is stored locally under `C:\ProgramData\VAQYRON\testnet\wallet` and is preserved across upgrades, uninstalls, and post-uninstall reinstalls.
- Always create an **encrypted offline backup** of your wallet before upgrading.
- After upgrading or reinstalling, verify your active payout address in the dashboard. Creating a new receiving address creates an additional receiving address without modifying your payout address.
- **Note**: Production backup restoration and physical-hardware intentional-failure rollback have **not** yet been live-verified in this Beta release.
