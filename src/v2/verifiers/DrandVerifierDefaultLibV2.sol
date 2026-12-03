// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {LibBLSV2} from "../utils/LibBLSV2.sol";
import {DrandVerifierDefaultV2} from "./DrandVerifierDefaultV2.sol";

/// @title DrandVerifierDefaultLibV2
/// @notice Ultra-slim zero-dependency linked facade for drand default network verification (v2).
/// @dev Exposes only the 4 external verification/decompression entrypoints matching `IDrandVerifierDefaultV2`
///      to keep deployed library bytecode and ABI minimal. Consumers can link it via `DELEGATECALL` or call a
///      deployed instance directly via `STATICCALL` through `IDrandVerifierDefaultV2` (when `verified` is true
///      under `STATICCALL`, `verifyNormalized`'s `chainScopedHash` is scoped to the library's address, not the caller).
///      Constants, schedule helpers, and `scopedHash` stay internal: they add no external ABI entrypoint and
///      require no library call; used helper logic is compiled into the consumer.
///      Failure semantics: a `false` return means this call did not verify the proof — it is NOT proof that the
///      beacon is invalid. Do not slash, forfeit, or settle against a party on `false` alone.
library DrandVerifierDefaultLibV2 {
    string internal constant DST = DrandVerifierDefaultV2.DST;
    string internal constant CHAIN_HASH = DrandVerifierDefaultV2.CHAIN_HASH;
    string internal constant SCHEME_ID = DrandVerifierDefaultV2.SCHEME_ID;
    uint64 internal constant PERIOD_SECONDS = DrandVerifierDefaultV2.PERIOD_SECONDS;
    uint64 internal constant GENESIS_TIMESTAMP = DrandVerifierDefaultV2.GENESIS_TIMESTAMP;
    uint256 internal constant COMPRESSED_G2_SIG_LENGTH = DrandVerifierDefaultV2.COMPRESSED_G2_SIG_LENGTH;
    uint256 internal constant UNCOMPRESSED_G2_SIG_LENGTH = DrandVerifierDefaultV2.UNCOMPRESSED_G2_SIG_LENGTH;
    bytes32 internal constant DOMAIN_SEPARATOR = DrandVerifierDefaultV2.DOMAIN_SEPARATOR;

    function verify(uint64 round, bytes calldata previousSignature, bytes calldata signature)
        external
        view
        returns (bool verified)
    {
        if (
            round < 2 || previousSignature.length != COMPRESSED_G2_SIG_LENGTH
                || (signature.length != COMPRESSED_G2_SIG_LENGTH && signature.length != UNCOMPRESSED_G2_SIG_LENGTH)
        ) {
            return false;
        }
        return DrandVerifierDefaultV2.verify(round, previousSignature, signature);
    }

    function verifyCanonical(uint64 round, bytes calldata previousSignature, bytes calldata signature)
        external
        view
        returns (bool verified, bytes32 normalizedRoundHash, bytes memory canonicalSignature)
    {
        if (
            round < 2 || previousSignature.length != COMPRESSED_G2_SIG_LENGTH
                || (signature.length != COMPRESSED_G2_SIG_LENGTH && signature.length != UNCOMPRESSED_G2_SIG_LENGTH)
        ) {
            return (false, bytes32(0), bytes(""));
        }
        return DrandVerifierDefaultV2.verifyCanonical(round, previousSignature, signature);
    }

    function verifyNormalized(uint64 round, bytes calldata previousSignature, bytes calldata signature)
        external
        view
        returns (bool verified, bytes32 normalizedRoundHash, bytes32 chainScopedHash)
    {
        if (
            round < 2 || previousSignature.length != COMPRESSED_G2_SIG_LENGTH
                || (signature.length != COMPRESSED_G2_SIG_LENGTH && signature.length != UNCOMPRESSED_G2_SIG_LENGTH)
        ) {
            return (false, bytes32(0), bytes32(0));
        }
        return DrandVerifierDefaultV2.verifyNormalized(round, previousSignature, signature);
    }

    function decompressSignature(bytes calldata compressedSig)
        external
        view
        returns (bytes memory uncompressedSignature)
    {
        if (compressedSig.length != COMPRESSED_G2_SIG_LENGTH) revert LibBLSV2.InvalidCompressedG2Signature();
        return DrandVerifierDefaultV2.decompressSignature(compressedSig);
    }

    function PUBLIC_KEY() internal pure returns (LibBLSV2.PointG1 memory) {
        return DrandVerifierDefaultV2.PUBLIC_KEY();
    }

    function roundMessageHash(uint64 round, bytes memory previousSignature) internal pure returns (bytes32) {
        return DrandVerifierDefaultV2.roundMessageHash(round, previousSignature);
    }

    function roundAt(uint256 timestamp) internal pure returns (uint64) {
        return DrandVerifierDefaultV2.roundAt(timestamp);
    }

    function nextRoundAfter(uint256 timestamp) internal pure returns (uint64) {
        return DrandVerifierDefaultV2.nextRoundAfter(timestamp);
    }

    function roundTimestamp(uint64 round) internal pure returns (uint256) {
        return DrandVerifierDefaultV2.roundTimestamp(round);
    }

    function scopedHash(bytes32 normalized) internal view returns (bytes32) {
        return DrandVerifierDefaultV2.scopedHash(normalized);
    }
}
