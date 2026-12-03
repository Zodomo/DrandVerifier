// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {LibBLSV2} from "../utils/LibBLSV2.sol";

/// @title DrandVerifierDefaultV2
/// @notice Zero-dependency internal verifier library for drand default network (pedersen-bls-chained) signatures (v2).
/// @dev Signatures live on G2, public key on G1, and digest is sha256(previous_signature || uint64(round) big-endian).
///      For rounds `>= 2`, `previousSig` must be 96 bytes (supply the preceding beacon's compressed signature; its bytes
///      are hashed verbatim without decoding or independently verifying the predecessor). Historical round 1 used a
///      32-byte genesis seed and is rejected by `verify*` (`round < 2`), though round 1 exists on the schedule.
///      When required precompiles operate normally, malformed signature encodings return `false` uniformly; operational
///      MODEXP/map/add failures revert with `LibBLSV2.PrecompileFailed`, and pairing failure maps to `false`.
///      JSON/URL helpers live separately in `DrandAPIDefaultV2` so core consumers need zero external dependencies.
library DrandVerifierDefaultV2 {
    error InvalidRound();
    error RoundOverflow();

    /// @notice Domain separation tag used by drand default network for hash-to-curve.
    string internal constant DST = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_";

    /// @notice Canonical drand default network chain hash (hex, lowercase, no 0x prefix).
    string internal constant CHAIN_HASH = "8990e7a9aaed2ffed73dbd7092123d6f289930540d7651336225dc172e51b2ce";

    /// @notice drand default network scheme identifier.
    string internal constant SCHEME_ID = "pedersen-bls-chained";

    /// @notice Default network beacon period in seconds.
    uint64 internal constant PERIOD_SECONDS = 30 seconds;

    /// @notice Default network genesis Unix timestamp (scheduled time of round 1).
    uint64 internal constant GENESIS_TIMESTAMP = 1595431050;

    /// @notice Expected compressed G2 signature length in bytes.
    uint256 internal constant COMPRESSED_G2_SIG_LENGTH = 96;

    /// @notice Expected uncompressed G2 signature length in bytes.
    uint256 internal constant UNCOMPRESSED_G2_SIG_LENGTH = 192;

    /// @notice Domain separator for chain-scoped normalized random values.
    bytes32 internal constant DOMAIN_SEPARATOR = keccak256("DRAND_VERIFIER");

    /// @notice Returns drand default network public key in G1 form.
    function PUBLIC_KEY() internal pure returns (LibBLSV2.PointG1 memory) {
        return LibBLSV2.PointG1(
            0x068f005eb8e6e4ca0a47c8a77ceaa530,
            0x9a47978a7c71bc5cce96366b5d7a569937c529eeda66c7293784a9402801af31,
            0x026fa5eef143aaa17c53b3c150d96a18,
            0x051b718531af576803cfb9acf29b8774a8184e63c62da81ddf4d76fb0a65895c
        );
    }

    /// @notice Computes chained drand message digest for default network: sha256(previous_signature || uint64(round)).
    function roundMessageHash(uint64 round, bytes memory previousSignature) internal pure returns (bytes32) {
        return sha256(abi.encodePacked(previousSignature, round));
    }

    /// @notice Returns the latest default-network round scheduled at or before `timestamp`.
    /// @dev Returns `0` (no scheduled round sentinel) when `timestamp < GENESIS_TIMESTAMP`.
    ///      Reverts with `RoundOverflow` if the computed round exceeds `type(uint64).max`.
    function roundAt(uint256 timestamp) internal pure returns (uint64) {
        if (timestamp < GENESIS_TIMESTAMP) return 0;
        uint256 round = (timestamp - GENESIS_TIMESTAMP) / PERIOD_SECONDS + 1;
        if (round > type(uint64).max) revert RoundOverflow();
        return uint64(round);
    }

    /// @notice Returns the first scheduled default-network round strictly after `timestamp`.
    /// @dev Returns `1` when `timestamp < GENESIS_TIMESTAMP` and `2` when `timestamp == GENESIS_TIMESTAMP`.
    ///      Reverts with `RoundOverflow` if the computed round exceeds `type(uint64).max`.
    ///      Security note: on chains where `block.timestamp` lags wall-clock UTC, a round strictly after
    ///      `block.timestamp` may already be published offchain. Applications must freeze outcome-relevant
    ///      inputs and choose lookahead against their chain's clock and inclusion model.
    function nextRoundAfter(uint256 timestamp) internal pure returns (uint64) {
        if (timestamp < GENESIS_TIMESTAMP) return 1;
        uint256 round = (timestamp - GENESIS_TIMESTAMP) / PERIOD_SECONDS + 2;
        if (round > type(uint64).max) revert RoundOverflow();
        return uint64(round);
    }

    /// @notice Returns the scheduled Unix publication timestamp for a 1-indexed default-network round.
    /// @dev Reverts with `InvalidRound` when `round == 0`. Round 1 returns `GENESIS_TIMESTAMP` per the
    ///      drand schedule, even though `verify*` only accepts rounds `>= 2` with a 96-byte `previousSig`.
    function roundTimestamp(uint64 round) internal pure returns (uint256) {
        if (round == 0) revert InvalidRound();
        return uint256(GENESIS_TIMESTAMP) + (uint256(round) - 1) * uint256(PERIOD_SECONDS);
    }

    /// @notice Decompresses a 96-byte compressed BLS12-381 G2 point to 192-byte uncompressed form.
    /// @dev Decodes a finite drand G2 point; checks encoding and curve membership, not prime-order subgroup
    ///      membership or signature validity (checked during pairing). If MODEXP operates normally, invalid
    ///      encodings revert with `LibBLSV2.InvalidCompressedG2Signature`. A MODEXP failure instead reverts with
    ///      `LibBLSV2.PrecompileFailed(0x05)`.
    function decompressSignature(bytes memory compressedSig) internal view returns (bytes memory) {
        return LibBLSV2.decompressG2Signature(compressedSig);
    }

    /// @notice Verifies a drand default network signature for a round (`>= 2`) and 96-byte `previousSig`.
    /// @dev Supply the preceding beacon's compressed signature in `previousSig`; only its 96-byte length is checked
    ///      before its bytes are hashed verbatim into the signed digest.
    ///      When required precompiles operate normally, returns `false` uniformly for unsupported rounds (`round < 2`),
    ///      invalid lengths, flags, infinity, non-canonical coordinates, off-curve points, or failed pairing verification.
    ///      Failure semantics: `false` means this call did not verify the proof; it is NOT proof that the beacon is
    ///      invalid. Do not slash, forfeit, or settle against a party on `false` alone.
    ///      Operational MODEXP/map/add precompile failures revert with `LibBLSV2.PrecompileFailed`.
    function verify(uint64 round, bytes memory previousSig, bytes memory sig) internal view returns (bool) {
        if (round < 2) return false;
        uint256 signatureLength = sig.length;
        if (
            previousSig.length != COMPRESSED_G2_SIG_LENGTH
                || (signatureLength != COMPRESSED_G2_SIG_LENGTH && signatureLength != UNCOMPRESSED_G2_SIG_LENGTH)
        ) {
            return false;
        }

        bytes32 digest = roundMessageHash(round, previousSig);
        return LibBLSV2.verifyDefaultSignature(sig, PUBLIC_KEY(), bytes(DST), digest);
    }

    /// @notice Verifies a signature and returns its normalized round hash and canonical 192-byte encoding.
    /// @dev Decodes the current signature at most once. When required precompiles operate normally, unsupported rounds (`round < 2`),
    ///      invalid signatures, or malformed encodings return `(false, 0, "")` (operational MODEXP/map/add failures
    ///      revert with `LibBLSV2.PrecompileFailed`; pairing failure maps to `false`). `false` means not verified,
    ///      never proved invalid.
    function verifyCanonical(uint64 round, bytes memory previousSig, bytes memory sig)
        internal
        view
        returns (bool, bytes32, bytes memory)
    {
        if (round < 2) return (false, bytes32(0), bytes(""));
        uint256 signatureLength = sig.length;
        if (
            previousSig.length != COMPRESSED_G2_SIG_LENGTH
                || (signatureLength != COMPRESSED_G2_SIG_LENGTH && signatureLength != UNCOMPRESSED_G2_SIG_LENGTH)
        ) {
            return (false, bytes32(0), bytes(""));
        }

        bytes32 digest = roundMessageHash(round, previousSig);
        (bool verified, LibBLSV2.PointG2 memory signaturePoint) =
            LibBLSV2.decodeAndVerifyDefaultSignature(sig, PUBLIC_KEY(), bytes(DST), digest);
        if (!verified) return (false, bytes32(0), bytes(""));

        bytes memory canonicalSignature =
            signatureLength == UNCOMPRESSED_G2_SIG_LENGTH ? sig : LibBLSV2.g2Marshal(signaturePoint);
        bytes32 normalizedRoundHash = keccak256(abi.encodePacked(canonicalSignature, round));
        return (true, normalizedRoundHash, canonicalSignature);
    }

    /// @notice Verifies signature and derives encoding-invariant random outputs.
    /// @dev On success, returns `(true, normalizedRoundHash, chainScopedHash)` where:
    /// - `normalizedRoundHash = keccak256(abi.encodePacked(canonicalSignature, round))` (192 uncompressed bytes followed by the 8-byte big-endian round)
    /// - `chainScopedHash = keccak256(DOMAIN_SEPARATOR || normalizedRoundHash || address(this) || block.chainid)`
    /// If `verifyCanonical` returns `verified == false`, returns `(false, bytes32(0), bytes32(0))` without computing
    /// `scopedHash(0)`. A revert from `verifyCanonical` propagates.
    /// Note: the same beacon produces the same `chainScopedHash` for the same chain ID and execution-context
    /// address (`address(this)`), NOT per-session or per-request. Multi-session applications should derive
    /// session-bound seeds from `normalizedRoundHash`.
    function verifyNormalized(uint64 round, bytes memory previousSig, bytes memory sig)
        internal
        view
        returns (bool, bytes32, bytes32)
    {
        (bool verified, bytes32 normalizedRoundHash,) = verifyCanonical(round, previousSig, sig);
        if (!verified) return (false, bytes32(0), bytes32(0));

        return (true, normalizedRoundHash, scopedHash(normalizedRoundHash));
    }

    /// @notice Scopes an authenticated normalized round hash to the execution-context address (`address(this)`) and chain ID.
    /// @dev Not session-scoped; derive per-session/request seeds in the consuming contract when sharing beacons.
    function scopedHash(bytes32 normalized) internal view returns (bytes32) {
        return keccak256(abi.encodePacked(DOMAIN_SEPARATOR, normalized, address(this), block.chainid));
    }
}
