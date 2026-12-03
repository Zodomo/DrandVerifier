// SPDX-License-Identifier: VPL
pragma solidity ^0.8.27;

import {LibBLSV2} from "../utils/LibBLSV2.sol";
import {DrandVerifierQuicknetV2} from "./DrandVerifierQuicknetV2.sol";

/// @title DrandVerifierQuicknetLibV2
/// @notice Ultra-slim zero-dependency linked facade for drand quicknet verification (v2).
/// @dev Exposes only the 4 external verification/decompression entrypoints (`DELEGATECALL`) to keep
///      deployed library bytecode and ABI minimal. Constants, schedule helpers, and `scopedHash` stay
///      internal so consumers incur zero external calls and zero linked bytecode overhead.
library DrandVerifierQuicknetLibV2 {
    string internal constant DST = DrandVerifierQuicknetV2.DST;
    string internal constant CHAIN_HASH = DrandVerifierQuicknetV2.CHAIN_HASH;
    string internal constant SCHEME_ID = DrandVerifierQuicknetV2.SCHEME_ID;
    uint64 internal constant PERIOD_SECONDS = DrandVerifierQuicknetV2.PERIOD_SECONDS;
    uint64 internal constant GENESIS_TIMESTAMP = DrandVerifierQuicknetV2.GENESIS_TIMESTAMP;
    uint256 internal constant COMPRESSED_G1_SIG_LENGTH = DrandVerifierQuicknetV2.COMPRESSED_G1_SIG_LENGTH;
    uint256 internal constant UNCOMPRESSED_G1_SIG_LENGTH = DrandVerifierQuicknetV2.UNCOMPRESSED_G1_SIG_LENGTH;
    bytes32 internal constant DOMAIN_SEPARATOR = DrandVerifierQuicknetV2.DOMAIN_SEPARATOR;

    function verify(uint64 round, bytes calldata sig) external view returns (bool) {
        if (sig.length != COMPRESSED_G1_SIG_LENGTH && sig.length != UNCOMPRESSED_G1_SIG_LENGTH) {
            return false;
        }
        return DrandVerifierQuicknetV2.verify(round, sig);
    }

    function verifyCanonical(uint64 round, bytes calldata sig) external view returns (bool, bytes32, bytes memory) {
        if (sig.length != COMPRESSED_G1_SIG_LENGTH && sig.length != UNCOMPRESSED_G1_SIG_LENGTH) {
            return (false, bytes32(0), bytes(""));
        }
        return DrandVerifierQuicknetV2.verifyCanonical(round, sig);
    }

    function verifyNormalized(uint64 round, bytes calldata sig) external view returns (bool, bytes32, bytes32) {
        if (sig.length != COMPRESSED_G1_SIG_LENGTH && sig.length != UNCOMPRESSED_G1_SIG_LENGTH) {
            return (false, bytes32(0), bytes32(0));
        }
        return DrandVerifierQuicknetV2.verifyNormalized(round, sig);
    }

    function decompressSignature(bytes calldata compressedSig) external view returns (bytes memory) {
        if (compressedSig.length != COMPRESSED_G1_SIG_LENGTH) revert LibBLSV2.InvalidCompressedG1Signature();
        return DrandVerifierQuicknetV2.decompressSignature(compressedSig);
    }

    function PUBLIC_KEY() internal pure returns (LibBLSV2.PointG2 memory) {
        return DrandVerifierQuicknetV2.PUBLIC_KEY();
    }

    function roundMessageHash(uint64 round) internal pure returns (bytes32) {
        return DrandVerifierQuicknetV2.roundMessageHash(round);
    }

    function roundAt(uint256 timestamp) internal pure returns (uint64) {
        return DrandVerifierQuicknetV2.roundAt(timestamp);
    }

    function nextRoundAfter(uint256 timestamp) internal pure returns (uint64) {
        return DrandVerifierQuicknetV2.nextRoundAfter(timestamp);
    }

    function roundTimestamp(uint64 round) internal pure returns (uint256) {
        return DrandVerifierQuicknetV2.roundTimestamp(round);
    }

    function scopedHash(bytes32 normalized) internal view returns (bytes32) {
        return DrandVerifierQuicknetV2.scopedHash(normalized);
    }
}
