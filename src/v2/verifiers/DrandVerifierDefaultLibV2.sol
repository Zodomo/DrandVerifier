// SPDX-License-Identifier: VPL
pragma solidity ^0.8.27;

import {LibBLSV2} from "../utils/LibBLSV2.sol";
import {DrandVerifierDefaultV2} from "./DrandVerifierDefaultV2.sol";

/// @title DrandVerifierDefaultLibV2
/// @notice Ultra-slim zero-dependency linked facade for drand default network verification (v2).
/// @dev Exposes only the 4 external verification/decompression entrypoints (`DELEGATECALL`) to keep
///      deployed library bytecode and ABI minimal. Constants, schedule helpers, and `scopedHash` stay
///      internal so consumers incur zero external calls and zero linked bytecode overhead.
library DrandVerifierDefaultLibV2 {
    string internal constant DST = DrandVerifierDefaultV2.DST;
    string internal constant CHAIN_HASH = DrandVerifierDefaultV2.CHAIN_HASH;
    string internal constant SCHEME_ID = DrandVerifierDefaultV2.SCHEME_ID;
    uint64 internal constant PERIOD_SECONDS = DrandVerifierDefaultV2.PERIOD_SECONDS;
    uint64 internal constant GENESIS_TIMESTAMP = DrandVerifierDefaultV2.GENESIS_TIMESTAMP;
    uint256 internal constant COMPRESSED_G2_SIG_LENGTH = DrandVerifierDefaultV2.COMPRESSED_G2_SIG_LENGTH;
    uint256 internal constant UNCOMPRESSED_G2_SIG_LENGTH = DrandVerifierDefaultV2.UNCOMPRESSED_G2_SIG_LENGTH;
    bytes32 internal constant DOMAIN_SEPARATOR = DrandVerifierDefaultV2.DOMAIN_SEPARATOR;

    function verify(uint64 round, bytes calldata previousSig, bytes calldata sig) external view returns (bool) {
        if (
            previousSig.length != COMPRESSED_G2_SIG_LENGTH
                || (sig.length != COMPRESSED_G2_SIG_LENGTH && sig.length != UNCOMPRESSED_G2_SIG_LENGTH)
        ) {
            return false;
        }
        return DrandVerifierDefaultV2.verify(round, previousSig, sig);
    }

    function verifyCanonical(uint64 round, bytes calldata previousSig, bytes calldata sig)
        external
        view
        returns (bool, bytes32, bytes memory)
    {
        if (
            previousSig.length != COMPRESSED_G2_SIG_LENGTH
                || (sig.length != COMPRESSED_G2_SIG_LENGTH && sig.length != UNCOMPRESSED_G2_SIG_LENGTH)
        ) {
            return (false, bytes32(0), bytes(""));
        }
        return DrandVerifierDefaultV2.verifyCanonical(round, previousSig, sig);
    }

    function verifyNormalized(uint64 round, bytes calldata previousSig, bytes calldata sig)
        external
        view
        returns (bool, bytes32, bytes32)
    {
        if (
            previousSig.length != COMPRESSED_G2_SIG_LENGTH
                || (sig.length != COMPRESSED_G2_SIG_LENGTH && sig.length != UNCOMPRESSED_G2_SIG_LENGTH)
        ) {
            return (false, bytes32(0), bytes32(0));
        }
        return DrandVerifierDefaultV2.verifyNormalized(round, previousSig, sig);
    }

    function decompressSignature(bytes calldata compressedSig) external view returns (bytes memory) {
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
