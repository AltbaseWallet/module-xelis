# Xelis wallet module

Altbase 0.1.9 uses the official Xelis wallet 1.25.0 as a local process. The encrypted wallet, decrypted balance, recovery scan, keys, and transaction construction stay on the user's computer. Public daemon requests pass through `https://api.altbase.io/api/v1/xelis/daemon/json_rpc` over HTTPS/WebSocket. A failed node request or incomplete local scan never means a zero balance.

The Altbase BIP39 wallet derives a deterministic Xelis key using HKDF-SHA256, salt `Altbase Wallet`, context `xelis/private-key/v1`, followed by reduction into the nonzero scalar range. The Xelis reference mnemonic uses 25 words and differs from the Altbase recovery phrase. The explicit secret-export action returns the native Xelis recovery words for use in the official wallet; never publish either phrase.

Supported: mainnet XEL, standard addresses, balance, history, fee estimation, MAX, and locally constructed transfers. Integrated addresses, asset tokens, multisig, and contracts are not exposed. Transfers are broadcast only after explicit wallet confirmation; an uncertain broadcast is never retried automatically.

The module preserves its encrypted profiles under the application profile's `local-wallets/xelis` directory. Startup secrets travel through a private OS pipe, not command-line arguments or a plaintext configuration file. Reference binaries and their BSD license are prepared by `scripts/prepare-coin-runtimes.cjs` and verified at packaging time.
