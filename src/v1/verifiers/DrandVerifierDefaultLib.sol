// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import {BLS2} from "../../../lib/bls-solidity/src/libraries/BLS2.sol";
import {DrandVerifierDefault} from "./DrandVerifierDefault.sol";

/// @title DrandVerifierDefaultLib
/// @notice Linked facade for drand default network verification.
/// @dev Solidity linked calls use DELEGATECALL (so `address(this)` is the consuming contract; direct `STATICCALL`
///      uses this library's address). `scopedHash` stays internal to avoid a linked call for hashing.
library DrandVerifierDefaultLib {
    function verify(uint64 round, bytes memory previousSig, bytes memory sig) external view returns (bool) {
        return DrandVerifierDefault.verify(round, previousSig, sig);
    }

    function verifyCanonical(uint64 round, bytes memory previousSig, bytes memory sig)
        external
        view
        returns (bool, bytes32, bytes memory)
    {
        return DrandVerifierDefault.verifyCanonical(round, previousSig, sig);
    }

    function verifyNormalized(uint64 round, bytes memory previousSig, bytes memory sig)
        external
        view
        returns (bool, bytes32, bytes32)
    {
        return DrandVerifierDefault.verifyNormalized(round, previousSig, sig);
    }

    function scopedHash(bytes32 normalized) internal view returns (bytes32) {
        return DrandVerifierDefault.scopedHash(normalized);
    }

    function decompressSignature(bytes memory compressedSig) external view returns (bytes memory) {
        return DrandVerifierDefault.decompressSignature(compressedSig);
    }

    function decodeAPIResponse(string memory response)
        external
        pure
        returns (bool, uint64, bytes memory, bytes memory)
    {
        return DrandVerifierDefault.decodeAPIResponse(response);
    }

    function roundMessageHash(uint64 round, bytes memory previousSignature) external pure returns (bytes32) {
        return DrandVerifierDefault.roundMessageHash(round, previousSignature);
    }

    function deriveDrandRequest(uint64 round) external pure returns (string memory) {
        return DrandVerifierDefault.deriveDrandRequest(round);
    }

    function PUBLIC_KEY() external pure returns (BLS2.PointG1 memory) {
        return DrandVerifierDefault.PUBLIC_KEY();
    }

    function DST() external pure returns (string memory) {
        return DrandVerifierDefault.DST;
    }

    function DRAND_API_REQUEST() external pure returns (string memory) {
        return DrandVerifierDefault.DRAND_API_REQUEST;
    }

    function PERIOD_SECONDS() external pure returns (uint64) {
        return DrandVerifierDefault.PERIOD_SECONDS;
    }

    function GENESIS_TIMESTAMP() external pure returns (uint64) {
        return DrandVerifierDefault.GENESIS_TIMESTAMP;
    }

    function COMPRESSED_G2_SIG_LENGTH() external pure returns (uint256) {
        return DrandVerifierDefault.COMPRESSED_G2_SIG_LENGTH;
    }

    function UNCOMPRESSED_G2_SIG_LENGTH() external pure returns (uint256) {
        return DrandVerifierDefault.UNCOMPRESSED_G2_SIG_LENGTH;
    }
}
