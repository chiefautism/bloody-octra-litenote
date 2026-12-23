# bloody-octra-litenote

An [Octra Network Lite Node](https://github.com/octra-labs/lite_node) implementation written in **[Blood](https://github.com/anomalyco/blood)** — zero external dependencies, single native binary, verified against Octra's golden test vectors.

> **Experimental / Pre-Alpha:** Blood is early pre-alpha (`0.0.20`) and its built-in cryptography is unaudited. Do not use this for mainnet validators or real funds.

## Workspace Layout

| Package | Contents |
|---|---|
| `core/` (`octra_core`) | Base58, `oct...` SHA-256 address derivation, all 45 `OpType` variants, canonical JSON signing & `tx_hash`, Ed25519 sign/verify, envelope checks, OU fee schedule, Circle `sealed_digest` (PBKDF2-HMAC-SHA256 120k), `network.env` parser |
| `net/` (`octra_net`) | Domain-separated SHA-256 (`SHA256(tag \|\| 0x00 \|\| payload)`), big-endian `OCE1` binary codec, 28 P2P wire frame types (`0x01`–`0x41`), live TCP P2P framed transport (`HELLO`/`HELLO_ACK`/`PING`/`PONG`), peer registry & `TxSeen` dedup |
| `consensus/` (`octra_consensus`) | Protocol v3/v4 `EpochHeader` & `proposal_id`, vote/proposal domain hashes, `QuorumPolicy` (`Prior`/`Capped`/`Stake`), `validate_certificate` (`c_qc`), and BFT round engine (`Propose → Prevote → Precommit → Committed`) |
| `storage/` (`octra_storage`) | Account ledger, tx execution, deterministic state root, durable `snapshot.json` + `node.wal` crash recovery (`std.sys.Fs` / `std.sys.MemFs`), and state-sync manifest/chunk SHA-256 verification |
| `node/` (`octra_node`) | Priority mempool, live HTTP/1.1 JSON RPC server, concurrent HTTP + P2P server (`scope` / `fork` / `PoolTasks`), 4-validator live TCP BFT cluster test, and `octra_node` CLI |
| `wasm/` (`octra_wasm`) | WebAssembly light-client C-ABI exports (`@export`) for `wasm32-unknown-unknown` |

## Quick Start

Install [Blood](https://github.com/anomalyco/blood):

```sh
curl -fsSLO https://github.com/anomalyco/blood/raw/HEAD/tools/install/install.sh && sh install.sh
export PATH="$HOME/.blood/bin:$PATH"
```

Run tests, type/ownership checks, lints, and build the native binary:

```sh
blood test
blood check
blood lint
blood build main -o ./octra_node
```

## CLI Usage

```sh
# Generate an Ed25519 keypair + oct... address
./octra_node keygen

# Validate an Octra network.env and cryptographically verify all validator keypairs
./octra_node check-config /path/to/network.env

# Run an end-to-end local epoch + tx execution demo
./octra_node demo

# Start concurrent HTTP RPC (:8080) + TCP P2P (:19000) with durable WAL/snapshot storage
./octra_node serve 8080 /path/to/network.env ./data 19000

# Perform a framed TCP P2P HELLO/HELLO_ACK handshake
./octra_node p2p-ping 127.0.0.1:19000

# Probe a live Octra devnet P2P peer using exact binary OCE1 HELLO/HELLO_ACK/HELLO_FINISH
./octra_node devnet-probe 178.63.189.154:19000 /path/to/network.env

# Build the WebAssembly light-client (requires wasm-ld / lld)
blood build octra_wasm --target wasm32-unknown-unknown --emit cdylib -o ./octra_light.wasm

# Verify a signed transaction JSON envelope
./octra_node verify-tx '<tx-json>'

# Verify a state-sync manifest against network.env checkpoints
./octra_node sync-verify manifest.json /path/to/network.env
```

## HTTP RPC Endpoints

- `GET /health`
- `GET /status`
- `GET /validators`
- `GET /peers`
- `GET /epoch/latest`
- `GET /balance/<addr>`
- `GET /tx/<hash>`
- `POST /send-tx` (wire JSON signed transaction)
- `POST /epoch/produce` (commits mempool batch + writes WAL & snapshot)
- `POST /faucet/<addr>/<amount>` (local devnet testing)
