<p align="center">
  <img src="logo.png" alt="DrandVerifier logo" width="50%" />
</p>

# DrandVerifier

Stateless Solidity drand verification stack for two BLS12-381 networks (**Quicknet** and **Default**), organized into **`v2`** (current) and **`v1`** (legacy).

> **Note:** **v2 is still subject to change.** Pin a specific commit hash when integrating in production.

**DISCLAIMER:** This code has not been professionally audited. It was developed, tested, and self-audited with AI. Include any contracts you integrate within your own audit scope.

---

## v2 vs v1 overview

- **`src/v2/` (recommended for new integrations — still subject to change)**
  - **Zero-dependency core:** `src/v2/verifiers/*`, `src/v2/utils/LibBLSV2.sol`, `src/v2/interfaces/IDrandVerifier*V2.sol`, and `src/v2/testing/DrandQuicknetVectors.sol` have **no external dependencies** (no `bls-solidity`, no `solady`, and no `forge-std` required). Consumers importing only core verifiers, linked libraries, binary interfaces, or test vectors do not need recursive submodules.
  - **Ultra-slim linked facades & import-free binary interfaces:** `DrandVerifierQuicknetLibV2` and `DrandVerifierDefaultLibV2` expose only 4 external functions (`verify`, `verifyCanonical`, `verifyNormalized`, `decompressSignature`) matching `IDrandVerifierQuicknetV2` and `IDrandVerifierDefaultV2`, keeping deployed library bytecode and ABI minimal (~41% smaller for Quicknet [`6,939` vs `11,848` B] and ~31% smaller for Default [`10,587` vs `15,425` B] under default compiler settings; ~46% and ~37% smaller under `--via-ir`). A deployed `DrandVerifier*LibV2` can be linked via `DELEGATECALL` **or** called directly via `STATICCALL` through `IDrandVerifier*V2` with zero Solady dependency. Constants, `PUBLIC_KEY()`, `roundMessageHash()`, `scopedHash()`, and schedule helpers stay `internal`.
  - **Optional API layer separated:** Solady-backed JSON parsing and URL helpers (`decodeAPIResponse`, `decodeAPIResponseForRound`, `deriveDrandRequest`, `DRAND_API_REQUEST`) live in `src/v2/api/` (`DrandAPIQuicknetV2`, `DrandAPIDefaultV2`). The standalone `DrandOracle*V2` contracts expose round-bound `verifyAPI(uint64 expectedRound, string calldata response) -> (bool verified, bytes32 normalizedRoundHash)` (4 KiB payload cap + pre-decode hex length checks), `deriveDrandRequest`, and metadata getters.
  - **Unified non-reverting verification semantics:** `verify`, `verifyCanonical`, and `verifyNormalized` return `false` (and zero/empty outputs) uniformly for unsupported rounds (`0` for Quicknet, `< 2` for Default) and all malformed proof encodings — compressed or uncompressed (wrong length, bad flags, infinity, non-canonical coordinates, or off-curve points). Calldata lengths and round domains are checked at external boundaries before copying into memory or invoking crypto. Pairing results require strict `out[0] == 1`; operational MODEXP/map/add precompile failures revert with `LibBLSV2.PrecompileFailed(uint8 precompile)`. `decompressSignature` stays strict and reverts (`InvalidCompressedG1Signature` / `InvalidCompressedG2Signature`).
  - **Pure round-schedule helpers & metadata constants:** Adds `CHAIN_HASH`, `SCHEME_ID`, `roundAt(uint256)`, `nextRoundAfter(uint256)`, and strict `roundTimestamp(uint64)` (reverts with `InvalidRound` on round `0`; `roundAt` / `nextRoundAfter` revert with `RoundOverflow` instead of truncating `uint64`).
  - **Compiler floor:** `pragma solidity ^0.8.27;` (first compiler supporting `--evm-version prague`; `MCOPY` itself was added in Cancun / `0.8.24`), tested in CI on both `0.8.27` and `0.8.34` (as well as `--via-ir`) while default builds remain pinned to `solc = "0.8.34"` / `evm_version = "prague"`.
  - **Offline consecutive vectors:** `src/v2/testing/DrandQuicknetVectors.sol` ships 5 real consecutive Quicknet beacons (`20791007..20791011`) with zero external dependencies.

- **`src/v1/` (legacy)**
  - Preserves the original pre-v2 interfaces, libraries, contracts, and behavior (including `bls-solidity` `BLS2` point types, combined API/verifier libraries, and `IDrandOracle*.deriveDrandRequest` restored to `external view`).
  - **v1 migration note:** Existing imports from `src/...` must be updated to `src/v1/...`, and any caller typing `IDrandOracle*.deriveDrandRequest` as `pure` against the v1 interface must update to `view` or migrate to `IDrandOracle*V2`.
  - Kept intact for existing integrations and backwards compatibility while v2 stabilizes.

---

## Repository structure

```text
src/
├── v2/
│   ├── utils/
│   │   ├── LibBLSV2.sol                    # Zero-dep BLS12-381 types, codecs, math, hash-to-curve, pairing
│   │   └── LibHexV2.sol                    # Zero-dep ASCII hex decoder (used by optional API layer)
│   ├── verifiers/
│   │   ├── DrandVerifierQuicknetV2.sol     # Zero-dep internal Quicknet verifier + constants + schedule
│   │   ├── DrandVerifierQuicknetLibV2.sol  # Zero-dep 4-function linked/STATICCALL Quicknet facade
│   │   ├── DrandVerifierDefaultV2.sol      # Zero-dep internal Default verifier + constants + schedule
│   │   └── DrandVerifierDefaultLibV2.sol   # Zero-dep 4-function linked/STATICCALL Default facade
│   ├── testing/
│   │   └── DrandQuicknetVectors.sol        # Zero-dep 5 consecutive Quicknet beacons (20791007..20791011)
│   ├── api/
│   │   ├── DrandAPIQuicknetV2.sol          # Optional Solady-backed JSON/URL helpers (Quicknet)
│   │   └── DrandAPIDefaultV2.sol           # Optional Solady-backed JSON/URL helpers (Default)
│   ├── interfaces/
│   │   ├── IDrandVerifierQuicknetV2.sol    # Zero-dep 4-function binary interface (Quicknet)
│   │   ├── IDrandVerifierDefaultV2.sol     # Zero-dep 4-function binary interface (Default)
│   │   ├── IDrandOracleQuicknetV2.sol      # Full oracle interface (inherits IDrandVerifierQuicknetV2)
│   │   └── IDrandOracleDefaultV2.sol       # Full oracle interface (inherits IDrandVerifierDefaultV2)
│   └── oracles/
│       ├── DrandOracleQuicknetV2.sol       # Standalone STATICCALL Quicknet oracle (core + API)
│       └── DrandOracleDefaultV2.sol        # Standalone STATICCALL Default oracle (core + API)
└── v1/                                     # Legacy v1 interfaces, oracles, utils, and verifiers
test/
├── v2/
│   ├── utils/LibBLSV2Harness.sol
│   ├── DrandVerifierQuicknetV2.t.sol
│   ├── DrandVerifierDefaultV2.t.sol
│   └── LibBLSV2.t.sol
└── v1/                                     # Legacy v1 test suites
```

---

## Why verify drand signatures onchain?

For many apps, the value is not just getting a provably random value, but getting randomness that is publicly retrievable and independently verifiable without a privileged oracle callback path.

With drand, beacon data is public (`round`, `signature`) and can be fetched from public endpoints, then submitted onchain by anyone. Integrators are not forced into a provider-managed callback flow with subscription/premium mechanics, and users can still supply signature data directly if a frontend is unavailable.

Security-wise, this only gives the intended external randomness properties if integration is done correctly: commit to a specific future round before reveal, stop accepting user inputs that could be adapted after commitment, and enforce freshness/replay policy in the consuming contract.

---

## Consumption modes (internal library vs linked library vs standalone oracle)

The codebase provides three consumption modes for both Quicknet and Default:

1. **Internal library (`DrandVerifierQuicknetV2` / `DrandVerifierDefaultV2`)**
   - Embedded directly in your contract; `solc` strips unused functions and avoids external library calls (EVM precompile `STATICCALL`s still occur).
   - Best when your contract has EIP-170 bytecode headroom.
2. **Linked library (`DrandVerifierQuicknetLibV2` / `DrandVerifierDefaultLibV2`)**
   - Deployed once and linked via `DELEGATECALL` (keeping BLS verification outside the consuming contract's bytecode while preserving `address(this)` for `verifyNormalized`'s `chainScopedHash`), **or** called directly via `STATICCALL` through the zero-dependency `IDrandVerifierQuicknetV2` / `IDrandVerifierDefaultV2` interface with no library linking and no Solady dependency.
   - Exports only 4 external functions (`verify`, `verifyCanonical`, `verifyNormalized`, `decompressSignature`); all constants, schedule helpers, and `scopedHash` are `internal`.
3. **Standalone oracle (`DrandOracleQuicknetV2` / `DrandOracleDefaultV2`)**
   - Deployable contract implementing `IDrandOracle*V2` (which inherits `IDrandVerifier*V2`), called via `STATICCALL` with no Solidity library linking required.
   - Also exposes `safeVerify`, round-bound `verifyAPI(expectedRound, response)`, `deriveDrandRequest`, and metadata getters.

### `chainScopedHash` address scoping by call pattern

| Call pattern | `address(this)` bound inside `chainScopedHash` |
|---|---|
| Internal library (`DrandVerifier*V2`) or linked `DELEGATECALL` (`DrandVerifier*LibV2`) | Calling contract |
| Direct `STATICCALL` to deployed `DrandVerifier*LibV2` via `IDrandVerifier*V2` | Deployed library address |
| Direct `STATICCALL` to `DrandOracle*V2` via `IDrandOracle*V2` / `IDrandVerifier*V2` | Oracle contract address |

---

## Technical differences at a glance

| Property | Quicknet | Default |
|---|---|---|
| drand scheme | `bls-unchained-g1-rfc9380` | `pedersen-bls-chained` |
| Chain hash | `52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971` | `8990e7a9aaed2ffed73dbd7092123d6f289930540d7651336225dc172e51b2ce` |
| Genesis / Period | `1692803367` / `3s` | `1595431050` / `30s` |
| Message digest | `sha256(uint64(round))` | `sha256(previous_signature \|\| uint64(round))` |
| Signature bytes accepted | `48` (compressed G1) / `96` (uncompressed G1) | `96` (compressed G2) / `192` (uncompressed G2) |
| Signature / Public key group | G1 / G2 | G2 / G1 |
| Round 1 note | Supported | Round 1 exists on the schedule (`roundTimestamp(1) == GENESIS_TIMESTAMP`), but `verify*` explicitly rejects rounds `< 2` (`previousSignature` must be 96 bytes; historical round 1 used a 32-byte genesis seed) |

- Use **Quicknet** for most new integrations (faster 3s cadence, simpler `round + signature` input, cheaper G1 verification).
- Use **Default** only when you specifically need the chained scheme (`previous_signature` linked into the digest).

---

## Offchain fetch & decompression pattern

To save onchain decompression gas (and validate untrusted drand API responses before submitting a transaction), use this offchain flow:

1. Pin the network `/info` metadata (`chain_hash`, `public_key`, `period`, `genesis_time`, `scheme`) and fetch round `r` with multi-endpoint fallback (`api.drand.sh`, `api2.drand.sh`, etc.).
2. Validate the returned `round === expectedRound` (within JS safe-integer range) and hex format.
3. Run a single `eth_call` against your pinned verifier/oracle:
   - Quicknet: `verifyCanonical(round, compressedSig)`
   - Default: `verifyCanonical(round, previousSignature, compressedSig)`
   - Authenticates the beacon against the onchain verifier's pinned public key.
   - If the call reverts or `verified` is `false`, do not use the outputs (a completed call with `verified == false` returns `(false, bytes32(0), "")`). When `verified` is `true`, the call returns `(true, normalizedRoundHash, canonicalUncompressedSig)` — giving both the 96-byte (Quicknet) / 192-byte (Default) uncompressed signature for cheaper onchain submission and the `normalizedRoundHash` for offchain outcome prediction.
4. Keep RPC/deployment errors separate from drand HTTP endpoint fallback errors so a broken RPC doesn't silently loop across drand endpoints.

---

## Security & operational caveats

- **Failure semantics (`false` != proved invalid):** A `false` return from any `verify*`, `verifyAPI`, or `safeVerify` entrypoint — including when `BLS12_PAIRING_CHECK` runs out of gas or a precompile fails inside `safeVerify` — means **this call did not verify the proof**. It is **not** proof that the beacon is invalid. Never slash, forfeit, or settle against a party on `false` alone.
- **Stateless verifiers only:** Neither the libraries nor the oracle contracts track freshness or prevent replay. Consuming contracts must commit to a future round before reveal, freeze outcome-relevant inputs, and enforce replay/expiry policy.
- **Schedule helpers & clock lag (`v2`):** `nextRoundAfter(block.timestamp)` returns the first scheduled round strictly after `block.timestamp`. On chains where `block.timestamp` lags wall-clock UTC (especially on Quicknet's 3-second period), that round may already be published offchain. Choose lookahead against your target chain's timestamp lag and inclusion assumptions, and note that a scheduled publication timestamp does not guarantee drand liveness/availability.
- **`chainScopedHash` is NOT session-scoped:** `verifyNormalized` returns:
  - `normalizedRoundHash = keccak256(canonicalSignaturePoint || round)`
  - `chainScopedHash = keccak256(DOMAIN_SEPARATOR || normalizedRoundHash || address(this) || block.chainid)`
  Two sessions or requests sharing one beacon on the same contract receive the **identical** `chainScopedHash`. Multi-session protocols should derive session/request-bound seeds from `normalizedRoundHash` (binding `block.chainid`, `address(this)`, session/request IDs, and committed terms).
- **`verifyAPI` caveats:**
  - In **v2**, `DrandOracle*V2.verifyAPI(uint64 expectedRound, string calldata response)` binds verification to caller-supplied `expectedRound`, rejects unsupported rounds and responses over 4 KiB (`MAX_API_RESPONSE_BYTES = 4096`) before copying calldata to memory, validates hex string lengths before hex decoding, and returns `(bool verified, bytes32 normalizedRoundHash)`. It inherits Solady `JSONParserLib.at` duplicate-key semantics (for identically spelled raw keys, the last occurrence wins; escaped key spellings are distinct lookup keys). Malformed JSON, non-uint numeric syntax, integers exceeding `type(uint256).max`, or operational precompile failures can revert.
  - In **v1** (legacy), `DrandOracle*.verifyAPI(string calldata)` authenticates only the `round` embedded inside the JSON payload.
- **EIP-2537 non-subgroup gas burn:** Canonical and on-curve pre-checks reject infinity, coordinates `>= p`, and off-curve points cheaply before pairing, but an on-curve point outside the prime-order subgroup still fails inside EIP-2537 `BLS12_PAIRING_CHECK` and consumes all gas forwarded to that precompile call (mapping to `false`). Callers that must continue executing after a failed check should combine an explicit caller-side gas cap **with** caller-side `try/catch` (or a checked low-level call) — since an overly tight gas cap can also exhaust the outer `safeVerify` call frame — and treat any outer revert the same as `false` ("not verified", never "proved invalid").
- **Pectra/Prague precompile requirement:** Both networks require EIP-2537 BLS12-381 precompiles (`0x0b`, `0x0d`, `0x0f`, `0x10`, `0x11`). These verifiers do not implement drand's BN254 `evmnet` scheme.

---

## Consuming zero-dependency v2 core

If your downstream project only imports `src/v2/verifiers/*`, `src/v2/utils/LibBLSV2.sol`, `src/v2/interfaces/IDrandVerifier*V2.sol`, or `src/v2/testing/DrandQuicknetVectors.sol`, you do not need `lib/solady` or `lib/bls-solidity`:

```bash
git clone --no-recurse-submodules https://github.com/Zodomo/DrandVerifier.git lib/DrandVerifier
git -C lib/DrandVerifier checkout <pinned-commit-sha>
```

> Note: `forge install` initializes `.gitmodules` recursively by default, which pulls `lib/solady`, `lib/bls-solidity`, and `lib/forge-std`. Use a non-recursive clone or shallow submodule pinned to an audited commit hash if you want a strictly zero-submodule checkout.

---

## Testing & verification

Install [Foundry](https://getfoundry.sh/introduction/installation), Python 3, and `curl`. From the repository root:

```bash
git submodule update --init --recursive
forge fmt --check
forge build --sizes
forge test -vv
FOUNDRY_VIA_IR=true FOUNDRY_SRC=src/v2 FOUNDRY_TEST=test/v2 forge test --no-match-test "FFI" -vv
```

Run live FFI tests (uses `curl` and pinned `py-ecc==8.0.0`):

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install py-ecc==8.0.0
FOUNDRY_PROFILE=ffi forge test --match-test FFI -vv
```

Run `0.8.27` floor-compiler smoke checks locally (to prove true zero-dependency isolation outside a Git checkout with submodules, follow the isolated non-Git temp-directory procedure in `.github/workflows/test.yml`):

```bash
forge build --skip "test/**" --contracts src/v2/verifiers --use 0.8.27 --evm-version prague
FOUNDRY_SRC=src/v2 FOUNDRY_TEST=test/v2 forge test --no-match-test "FFI" --use 0.8.27 --evm-version prague -vv
```

- `foundry.toml` keeps `ffi = false` in `[profile.default]` (skipping `*FFI*` tests for safe offline runs) and enables `ffi = true` only in `[profile.ffi]` and `[profile.ci]`.
- CI splits deterministic merge checks (`check` + `v2-compat`) from live network integration tests (`live-ffi`).
- `.gas-snapshot` is recorded with `forge snapshot --no-match-test "FFI|Fuzz"` for deterministic baselines.

---

## Dependencies & attribution

- **v2 core (`src/v2/verifiers/*`, `src/v2/utils/*`, `src/v2/interfaces/*`, `src/v2/testing/*`):** Zero external dependencies (`IDrandOracle*V2.sol` interfaces themselves import only `LibBLSV2` and `IDrandVerifier*V2`, with no Solady dependency). `PointG1`, `PointG2`, `g1Marshal`, `g1Unmarshal`, `g2Marshal`, `g2Unmarshal`, and the G1 hash-to-curve / XMD / pairing-packet conventions in `src/v2/utils/LibBLSV2.sol` are adapted from [randa-mu/bls-solidity](https://github.com/randa-mu/bls-solidity) under the MIT License (Copyright (c) 2025 Randamu; full license notice preserved in `src/v2/utils/LibBLSV2.sol`).
- **v2 optional API/oracle implementations (`src/v2/api/*`, `src/v2/oracles/*`):** `lib/solady` (`JSONParserLib`, `LibString`).
- **v1 (`src/v1/*`):** `lib/bls-solidity` and `lib/solady`.
- **Tests:** `lib/forge-std` (and `lib/solady` for JSON/FFI tests).

## References

- [drand developer docs](https://docs.drand.love/developer/)
- [drand security model](https://docs.drand.love/docs/security-model/)
- [drand protocol specification](https://docs.drand.love/docs/specification/)
- [EIP-2537: Precompile for BLS12-381 curve operations](https://eips.ethereum.org/EIPS/eip-2537)
- [randa-mu/bls-solidity](https://github.com/randa-mu/bls-solidity)

## License

[MIT](LICENSE) (with MIT-licensed BLS12-381 point types, codecs, and hash-to-curve/pairing-packet adaptations from `randa-mu/bls-solidity` attributed in `src/v2/utils/LibBLSV2.sol`).
