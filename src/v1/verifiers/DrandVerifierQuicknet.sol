// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import {LibBLS} from "../utils/LibBLS.sol";
import {LibHex} from "../utils/LibHex.sol";
import {LibString} from "../../../lib/solady/src/utils/LibString.sol";
import {BLS2} from "../../../lib/bls-solidity/src/libraries/BLS2.sol";
import {JSONParserLib} from "../../../lib/solady/src/utils/JSONParserLib.sol";

/// @title DrandVerifierQuicknet
/// @notice Internal verifier library for drand quicknet BLS12-381 signatures.
/// @dev Supports drand signatures encoded either as compressed G1 (48 bytes) or uncompressed G1 (96 bytes).
library DrandVerifierQuicknet {
    using LibString for uint256;
    using JSONParserLib for *;

    /// @notice Domain separation tag used by drand quicknet for hash-to-curve.
    string internal constant DST = "BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_";

    /// @notice Quicknet beacon period in seconds.
    uint64 internal constant PERIOD_SECONDS = 3 seconds;

    /// @notice Quicknet genesis Unix timestamp.
    uint64 internal constant GENESIS_TIMESTAMP = 1692803367;

    /// @notice Expected compressed G1 signature length in bytes.
    uint256 internal constant COMPRESSED_G1_SIG_LENGTH = 48;

    /// @notice Expected uncompressed G1 signature length in bytes.
    uint256 internal constant UNCOMPRESSED_G1_SIG_LENGTH = 96;

    /// @notice Base drand API request URL for quicknet rounds.
    string internal constant DRAND_API_REQUEST =
        "https://api.drand.sh/v2/chains/52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971/rounds/";

    /// @notice Domain separator for chain-scoped normalized random values.
    bytes32 internal constant DOMAIN_SEPARATOR = keccak256("DRAND_VERIFIER");

    /// @notice Returns drand quicknet public key in G2 form.
    /// @dev Matches the quicknet key used by bls-solidity's QuicknetRegistry demo.
    function PUBLIC_KEY() internal pure returns (BLS2.PointG2 memory) {
        return BLS2.PointG2(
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

    /// @notice Computes the quicknet round message hash.
    /// @dev Quicknet uses sha256 over uint64 round encoded as 8-byte big-endian via abi.encodePacked.
    function roundMessageHash(uint64 round) internal pure returns (bytes32) {
        return sha256(abi.encodePacked(round));
    }

    /// @notice Derives the drand HTTP API request URL for a specific quicknet round.
    /// @dev Uses explicit quicknet chain-hash addressing on API v2.
    function deriveDrandRequest(uint64 round) internal pure returns (string memory) {
        return string.concat(DRAND_API_REQUEST, uint256(round).toString());
    }

    /// @notice Decompresses a 48-byte compressed BLS12-381 G1 signature to 96-byte uncompressed form.
    /// @dev Intended for offchain eth_call usage so callers can submit uncompressed signatures to avoid onchain
    ///      decompression work (adds 48 raw signature bytes, or 32 bytes in a standard ABI call due to 32-byte word
    ///      padding; compare against the target chain's data fee). Validates compressed representation and curve
    ///      equation only; does not authenticate the signature or check prime-order subgroup membership (use `verify`
    ///      or `verifyCanonical` for that). Reverts for invalid compressed encodings (flags, infinity, non-canonical x,
    ///      or off-curve x).
    /// @param compressedSig The compressed signature bytes.
    /// @return The uncompressed signature bytes.
    function decompressSignature(bytes memory compressedSig) internal view returns (bytes memory) {
        return LibBLS.decompressG1Signature(compressedSig);
    }

    /// @notice Decodes a raw drand quicknet JSON API response.
    /// @dev Expects a JSON object containing `round` and hex `signature` fields.
    ///      Malformed JSON, non-uint syntax (negative, fractional, or scientific notation), an integer greater
    ///      than `type(uint256).max`, or JSON string decoding errors (such as a trailing unpaired high surrogate
    ///      like `\uD800`) can revert inside `JSONParserLib`.
    function decodeAPIResponse(string memory response) internal pure returns (bool, uint64, bytes memory) {
        JSONParserLib.Item memory root = response.parse();
        JSONParserLib.Item memory roundItem = root.at('"round"');
        JSONParserLib.Item memory signatureItem = root.at('"signature"');

        if (roundItem.isUndefined() || signatureItem.isUndefined()) return (false, 0, bytes(""));
        if (!roundItem.isNumber() || !signatureItem.isString()) return (false, 0, bytes(""));

        uint256 parsedRound = JSONParserLib.parseUint(roundItem.value());
        if (parsedRound > type(uint64).max) return (false, 0, bytes(""));
        uint64 round = uint64(parsedRound);
        string memory signatureHex = JSONParserLib.decodeString(signatureItem.value());

        (bool decoded, bytes memory signature) = LibHex._tryDecodeHex(signatureHex);
        if (!decoded) return (false, 0, bytes(""));

        return (true, round, signature);
    }

    /// @notice Verifies a drand quicknet signature for a given round.
    /// @dev Wrong signature lengths and failed pairing checks return `false`; malformed allowed-length compressed
    ///      signatures or MODEXP/map/add precompile failures can revert.
    /// @param round The drand round number.
    /// @param sig The current round signature bytes in compressed (48) or uncompressed (96) G1 form.
    /// @return True when the signature is valid for the provided round and quicknet public key.
    function verify(uint64 round, bytes memory sig) internal view returns (bool) {
        uint256 signatureLength = sig.length;
        if (signatureLength != COMPRESSED_G1_SIG_LENGTH && signatureLength != UNCOMPRESSED_G1_SIG_LENGTH) {
            return false;
        }
        return LibBLS.verifyQuicknetSignature(sig, PUBLIC_KEY(), bytes(DST), roundMessageHash(round));
    }

    /// @notice Verifies a signature and returns its normalized round hash and canonical 96-byte encoding.
    /// @dev Decodes the signature at most once. Wrong signature lengths or failed pairing checks return `(false, 0, "")`;
    ///      malformed allowed-length compressed signatures or MODEXP/map/add precompile failures can revert.
    function verifyCanonical(uint64 round, bytes memory sig) internal view returns (bool, bytes32, bytes memory) {
        uint256 signatureLength = sig.length;
        if (signatureLength != COMPRESSED_G1_SIG_LENGTH && signatureLength != UNCOMPRESSED_G1_SIG_LENGTH) {
            return (false, bytes32(0), bytes(""));
        }

        (bool verified, BLS2.PointG1 memory signaturePoint) =
            LibBLS.decodeAndVerifyQuicknetSignature(sig, PUBLIC_KEY(), bytes(DST), roundMessageHash(round));
        if (!verified) return (false, bytes32(0), bytes(""));

        bytes memory canonicalSignature =
            signatureLength == UNCOMPRESSED_G1_SIG_LENGTH ? sig : BLS2.g1Marshal(signaturePoint);
        bytes32 normalizedRoundHash = keccak256(abi.encodePacked(canonicalSignature, round));
        return (true, normalizedRoundHash, canonicalSignature);
    }

    /// @notice Verifies signature and derives encoding-invariant random outputs.
    /// @dev Same failure behavior as `verifyCanonical`: returns `(false, bytes32(0), bytes32(0))` on wrong length
    ///      or failed pairing, while malformed allowed-length compressed signatures or MODEXP/map/add precompile
    ///      failures can revert. When `verified` is true:
    /// - `normalizedRoundHash = keccak256(canonicalSignature || uint64(round))` (96-byte serialized point + 8-byte big-endian round)
    /// - `chainScopedHash = keccak256(DOMAIN_SEPARATOR || normalizedRoundHash || address(this) || block.chainid)`
    /// Note: the same beacon produces the same `chainScopedHash` for the same chain ID and execution-context
    /// address (`address(this)`), NOT per-session or per-request.
    function verifyNormalized(uint64 round, bytes memory sig) internal view returns (bool, bytes32, bytes32) {
        (bool verified, bytes32 normalizedRoundHash,) = verifyCanonical(round, sig);
        if (!verified) return (false, bytes32(0), bytes32(0));

        return (true, normalizedRoundHash, scopedHash(normalizedRoundHash));
    }

    /// @notice Scopes an authenticated normalized round hash to the execution-context address (`address(this)`) and chain ID.
    function scopedHash(bytes32 normalized) internal view returns (bytes32) {
        return keccak256(abi.encodePacked(DOMAIN_SEPARATOR, normalized, address(this), block.chainid));
    }
}
