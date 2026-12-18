# Contributing to VAQYRON

Thank you for helping test and improve VAQYRON Public TESTNET Beta!

## Guidelines

1. **TESTNET Only**: Do not submit changes that enable MAINNET or alter TESTNET consensus/genesis parameters without explicit specification review.
2. **No Secrets or Private Material**: Never commit private keys, wallet files (`wallet.dat`), RPC credentials, signing keys, machine-specific logs, or personal paths.
3. **Security Boundaries**: Preserve service isolation (`NT SERVICE\VAQYRON-Testnet-Core` and `NT SERVICE\VAQYRON-Testnet-Miner` restricted SIDs), RPC whitelists, authenticated named-pipe broker checks, and signed release authorization enforcement.
4. **Licensing**: All contributions must be compatible with the repository MIT license and preserve upstream notices in `THIRD_PARTY_NOTICES.txt` and `licenses/`.
5. **Testing**: Run the relevant suites in `tests/` and document exact commands and observed results in your pull request.
