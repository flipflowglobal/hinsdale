# HinsdaleReceiver on Arbitrum One — explorer verification inputs

Everything Arbiscan needs to verify the receiver's source code, for owner
`0x750d4CB51aa2f0642bca974f6AC05f551b5bC618`.

| | |
|---|---|
| Network | Arbitrum One (chain ID 42161) |
| Address | `0x25FF46c8ED710D509B723c0B2a89237668573dCC` (CREATE2) |
| Factory | `0x4e59b44847b379578588920cA78FbF26c0B4956C` (deterministic deployment proxy) |
| Salt | `0xbf75767d38d2b74155a298fcc32d84e78251c0f832cf8ff95376dd8702694f04` = keccak256("hinsdale.receiver.v1") |
| Compiler | v0.8.26+commit.8a97fa7a, optimizer on, 1,000,000 runs, EVM cancun |
| License | BUSL-1.1 |

Deploy first (`scripts/deploy.mjs`; dry-run without `PRIVATE_KEY`). Then, at
arbiscan.io/verifyContract:

- Compiler type **Solidity (Standard-Json-Input)**, upload
  `HinsdaleReceiver.standard-input.json`. It is the exact input
  `scripts/deploy.mjs` compiles, so it reproduces the deployed bytecode.
- Contract name `src/HinsdaleReceiver.sol:HinsdaleReceiver`.
- Constructor arguments: the contents of `constructor-args.txt` (the
  ABI-encoded owner address).

`HinsdaleReceiver.abi.json` is the ABI, for interacting through the explorer.

Address-ownership verification (arbiscan.io/myverify_address) needs the
source verified first and a signature from the contract's creator. With a
CREATE2 deployment through the factory, the explorer may list the factory
rather than the sending wallet as creator; if it rejects the owner's
signature, contact Arbiscan support with a message signed by the owner —
`owner()` on the contract returns that address.

These files are for this owner and salt only: a different owner changes the
constructor arguments and the address. Regenerate them by compiling
`src/HinsdaleReceiver.sol` with the settings above.
