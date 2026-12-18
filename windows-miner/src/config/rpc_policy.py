"""Network-independent RPC method capabilities for hybrid service roles."""

CORE_RPC_ROOT_METHODS = frozenset(
    {
        "getblockchaininfo",
        "getblock",
        "getblockhash",
        "getconnectioncount",
        "stop",
    }
)
CORE_RPC_WALLET_METHODS = frozenset(
    {
        "backupwallet",
        "createwallet",
        "getaddressinfo",
        "getnewaddress",
        "getwalletinfo",
        "getbalances",
        "listreceivedbyaddress",
        "listtransactions",
        "listwalletdir",
        "listwallets",
        "loadwallet",
    }
)
CORE_RPC_METHODS = CORE_RPC_ROOT_METHODS | CORE_RPC_WALLET_METHODS

# Dedicated CoreOwner self-custody & authenticated send RPC methods (reachable ONLY via authenticated custody channel).
CORE_CUSTODY_RPC_ROOT_METHODS = frozenset(
    {
        "createrawtransaction",
        "deriveaddresses",
        "estimatesmartfee",
        "getdescriptorinfo",
        "restorewallet",
        "sendrawtransaction",
        "testmempoolaccept",
        "validateaddress",
    }
)
CORE_CUSTODY_RPC_WALLET_METHODS = frozenset(
    {
        "fundrawtransaction",
        "getaddressinfo",
        "getbalances",
        "getnewaddress",
        "gettransaction",
        "getwalletinfo",
        "importdescriptors",
        "listdescriptors",
        "listreceivedbyaddress",
        "listunspent",
        "signrawtransactionwithwallet",
    }
)
CORE_CUSTODY_RPC_METHODS = CORE_CUSTODY_RPC_ROOT_METHODS | CORE_CUSTODY_RPC_WALLET_METHODS
# Combined bitcoind.exe rpcwhitelist for the CoreOwner service account only.
# HybridWalletRpcTransport enforces CORE_RPC_METHODS on telemetry calls and
# restricts CORE_CUSTODY_RPC_METHODS exclusively to the authenticated custody channel.
CORE_OWNER_BITCOIND_RPC_WHITELIST = CORE_RPC_METHODS | CORE_CUSTODY_RPC_METHODS

MINER_RPC_ROOT_METHODS = frozenset(
    {
        "getblock",
        "getblockchaininfo",
        "getblockhash",
        "getblocktemplate",
        "getmininginfo",
        "submitblock",
    }
)
MINER_RPC_WALLET_METHODS = frozenset(
    {
        "getaddressinfo",
        "getwalletinfo",
    }
)
MINER_RPC_METHODS = MINER_RPC_ROOT_METHODS | MINER_RPC_WALLET_METHODS

if MINER_RPC_METHODS & {
    "backupwallet",
    "createwallet",
    "fundrawtransaction",
    "getnewaddress",
    "importdescriptors",
    "listdescriptors",
    "loadwallet",
    "restorewallet",
    "sendrawtransaction",
    "signrawtransactionwithwallet",
    "stop",
}:
    raise RuntimeError("Miner RPC capabilities exceed the read-only mining role")
