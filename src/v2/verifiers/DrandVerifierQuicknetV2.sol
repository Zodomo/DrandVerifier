// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {LibBLSV2} from "../utils/LibBLSV2.sol";

/// @title DrandVerifierQuicknetV2
/// @notice Zero-dependency internal verifier library for drand quicknet BLS12-381 signatures (v2).
/// @dev Supports compressed G1 (48 bytes) and uncompressed G1 (96 bytes) signatures.
///      When required precompiles operate normally, verification entrypoints return `false` uniformly for
///      unsupported rounds (`round == 0`) and malformed signature encodings (wrong length, invalid compression flags,
///      infinity, non-canonical coordinates, or off-curve points); operational MODEXP/map/add failures revert with
///      `LibBLSV2.PrecompileFailed`, and pairing failure maps to `false`.
///      JSON/URL helpers live separately in `DrandAPIQuicknetV2` so core consumers need zero external dependencies.
library DrandVerifierQuicknetV2 {
    error InvalidRound();
    error RoundOverflow();

    /// @notice Domain separation tag used by drand quicknet for hash-to-curve.
    string internal constant DST = "BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_";

    /// @notice Canonical drand quicknet chain hash (hex, lowercase, no 0x prefix).
    string internal constant CHAIN_HASH = "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971";

    /// @notice drand quicknet scheme identifier.
    string internal constant SCHEME_ID = "bls-unchained-g1-rfc9380";

    /// @notice Quicknet beacon period in seconds.
    uint64 internal constant PERIOD_SECONDS = 3 seconds;

    /// @notice Quicknet genesis Unix timestamp (scheduled time of round 1).
    uint64 internal constant GENESIS_TIMESTAMP = 1692803367;

    /// @notice Expected compressed G1 signature length in bytes.
    uint256 internal constant COMPRESSED_G1_SIG_LENGTH = 48;

    /// @notice Expected uncompressed G1 signature length in bytes.
    uint256 internal constant UNCOMPRESSED_G1_SIG_LENGTH = 96;

    /// @notice Domain separator for chain-scoped normalized random values.
    bytes32 internal constant DOMAIN_SEPARATOR = keccak256("DRAND_VERIFIER");

    /// @notice Returns drand quicknet public key in G2 form.
    function PUBLIC_KEY() internal pure returns (LibBLSV2.PointG2 memory) {
        return LibBLSV2.PointG2(
            0x03cf0f2896adee7eb8b5f01fcad39122,
            0x12c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d106451,
            0x0d1fec758c921cc22b0e17e63aaf4bcb,
            0x5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a,
            0x01a714f2edb74119a2f2b0d5a7c75ba9,
            0x02d163700a61bc224ededd8e63aef7be1aaf8e93d7a9718b047ccddb3eb5d68b,
            0x0e5db2b6bfbb01c867749cadffca88b3,
            0x6c24f3012ba09fc4d3022c5c37dce0f977d3adb5d183c7477c442b1f04515273
        );
    }

    /// @notice Computes the quicknet round message hash: sha256(uint64(round) big-endian).
    function roundMessageHash(uint64 round) internal pure returns (bytes32) {
        return sha256(abi.encodePacked(round));
    }

    /// @notice Returns the latest quicknet round scheduled at or before `timestamp`.
    /// @dev Returns `0` (no scheduled round sentinel) when `timestamp < GENESIS_TIMESTAMP`.
    ///      Reverts with `RoundOverflow` if the computed round exceeds `type(uint64).max`.
    function roundAt(uint256 timestamp) internal pure returns (uint64) {
        if (timestamp < GENESIS_TIMESTAMP) return 0;
        uint256 round = (timestamp - GENESIS_TIMESTAMP) / PERIOD_SECONDS + 1;
        if (round > type(uint64).max) revert RoundOverflow();
        return uint64(round);
    }

    /// @notice Returns the first scheduled quicknet round strictly after `timestamp`.
    /// @dev Returns `1` when `timestamp < GENESIS_TIMESTAMP` and `2` when `timestamp == GENESIS_TIMESTAMP`.
    ///      Reverts with `RoundOverflow` if the computed round exceeds `type(uint64).max`.
    ///      Security note: on chains where `block.timestamp` lags wall-clock UTC, a round strictly after
    ///      `block.timestamp` may already be published offchain on a 3-second schedule. Applications must
    ///      freeze outcome-relevant inputs and choose lookahead against their chain's clock and inclusion model.
    function nextRoundAfter(uint256 timestamp) internal pure returns (uint64) {
        if (timestamp < GENESIS_TIMESTAMP) return 1;
        uint256 round = (timestamp - GENESIS_TIMESTAMP) / PERIOD_SECONDS + 2;
        if (round > type(uint64).max) revert RoundOverflow();
        return uint64(round);
    }

    /// @notice Returns the scheduled Unix publication timestamp for a 1-indexed quicknet round.
    /// @dev Reverts with `InvalidRound` when `round == 0`. Scheduled time does not guarantee beacon availability.
    function roundTimestamp(uint64 round) internal pure returns (uint256) {
        if (round == 0) revert InvalidRound();
        return uint256(GENESIS_TIMESTAMP) + (uint256(round) - 1) * uint256(PERIOD_SECONDS);
    }

    /// @notice Decompresses a 48-byte compressed BLS12-381 G1 point to 96-byte uncompressed form.
    /// @dev Decodes a finite drand G1 point; checks encoding and curve membership, not prime-order subgroup
    ///      membership or signature validity (checked during pairing). If MODEXP operates normally, invalid
    ///      encodings revert with `LibBLSV2.InvalidCompressedG1Signature`. A MODEXP failure instead reverts with
    ///      `LibBLSV2.PrecompileFailed(0x05)`.
    function decompressSignature(bytes memory compressedSig) internal view returns (bytes memory) {
        return LibBLSV2.decompressG1Signature(compressedSig);
    }

    /// @notice Verifies a drand quicknet signature for a given 1-indexed round.
    /// @dev Returns `false` uniformly for unsupported rounds (`round == 0`), invalid lengths, flags, infinity,
    ///      non-canonical coordinates, off-curve points, or failed pairing verification.
    ///      Failure semantics: `false` means this call did not verify the proof; it is NOT proof that the beacon is
    ///      invalid. Do not slash, forfeit, or settle against a party on `false` alone.
    ///      Operational MODEXP/map/add precompile failures revert with `LibBLSV2.PrecompileFailed`.
    function verify(uint64 round, bytes memory sig) internal view returns (bool) {
        if (round == 0) return false;
        uint256 signatureLength = sig.length;
        if (signatureLength != COMPRESSED_G1_SIG_LENGTH && signatureLength != UNCOMPRESSED_G1_SIG_LENGTH) {
            return false;
        }
        return LibBLSV2.verifyQuicknetSignature(sig, PUBLIC_KEY(), bytes(DST), roundMessageHash(round));
    }

    /// @notice Verifies a signature and returns its normalized round hash and canonical 96-byte encoding.
    /// @dev Decodes the signature at most once. When required precompiles operate normally, unsupported rounds (`round == 0`),
    ///      invalid signatures, or malformed encodings return `(false, 0, "")` (operational MODEXP/map/add failures
    ///      revert with `LibBLSV2.PrecompileFailed`; pairing failure maps to `false`). `false` means not verified,
    ///      never proved invalid.
    function verifyCanonical(uint64 round, bytes memory sig) internal view returns (bool, bytes32, bytes memory) {
        if (round == 0) return (false, bytes32(0), bytes(""));
        uint256 signatureLength = sig.length;
        if (signatureLength != COMPRESSED_G1_SIG_LENGTH && signatureLength != UNCOMPRESSED_G1_SIG_LENGTH) {
            return (false, bytes32(0), bytes(""));
        }

        (bool verified, LibBLSV2.PointG1 memory signaturePoint) =
            LibBLSV2.decodeAndVerifyQuicknetSignature(sig, PUBLIC_KEY(), bytes(DST), roundMessageHash(round));
        if (!verified) return (false, bytes32(0), bytes(""));

        bytes memory canonicalSignature =
            signatureLength == UNCOMPRESSED_G1_SIG_LENGTH ? sig : LibBLSV2.g1Marshal(signaturePoint);
        bytes32 normalizedRoundHash = keccak256(abi.encodePacked(canonicalSignature, round));
        return (true, normalizedRoundHash, canonicalSignature);
    }

    /// @notice Verifies signature and derives encoding-invariant random outputs.
    /// @dev On success, returns `(true, normalizedRoundHash, chainScopedHash)` where:
    /// - `normalizedRoundHash = keccak256(abi.encodePacked(canonicalSignature, round))` (96 uncompressed bytes followed by the 8-byte big-endian round)
    /// - `chainScopedHash = keccak256(DOMAIN_SEPARATOR || normalizedRoundHash || address(this) || block.chainid)`
    /// If `verifyCanonical` returns `verified == false`, returns `(false, bytes32(0), bytes32(0))` without computing
    /// `scopedHash(0)`. A revert from `verifyCanonical` propagates.
    /// Note: the same beacon produces the same `chainScopedHash` for the same chain ID and execution-context
    /// address (`address(this)`), NOT per-session or per-request. Multi-session applications should derive
    /// session-bound seeds from `normalizedRoundHash`.
    function verifyNormalized(uint64 round, bytes memory sig) internal view returns (bool, bytes32, bytes32) {
        (bool verified, bytes32 normalizedRoundHash,) = verifyCanonical(round, sig);
        if (!verified) return (false, bytes32(0), bytes32(0));

        return (true, normalizedRoundHash, scopedHash(normalizedRoundHash));
    }

    /// @notice Scopes an authenticated normalized round hash to the execution-context address (`address(this)`) and chain ID.
    /// @dev Not session-scoped; derive per-session/request seeds in the consuming contract when sharing beacons.
    function scopedHash(bytes32 normalized) internal view returns (bytes32) {
        return keccak256(abi.encodePacked(DOMAIN_SEPARATOR, normalized, address(this), block.chainid));
    }
}
