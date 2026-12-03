// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {LibBLSV2} from "../utils/LibBLSV2.sol";
import {IDrandVerifierQuicknetV2} from "./IDrandVerifierQuicknetV2.sol";

/// @title IDrandOracleQuicknetV2
/// @notice Interface for the deployable drand quicknet oracle contract (v2).
interface IDrandOracleQuicknetV2 is IDrandVerifierQuicknetV2 {
    function DST() external pure returns (string memory);
    function CHAIN_HASH() external pure returns (string memory);
    function SCHEME_ID() external pure returns (string memory);
    function DRAND_API_REQUEST() external pure returns (string memory);
    function DOMAIN_SEPARATOR() external pure returns (bytes32);
    function COMPRESSED_G1_SIG_LENGTH() external pure returns (uint256);
    function UNCOMPRESSED_G1_SIG_LENGTH() external pure returns (uint256);
    function PERIOD_SECONDS() external pure returns (uint64);
    function GENESIS_TIMESTAMP() external pure returns (uint64);
    function PUBLIC_KEY() external pure returns (LibBLSV2.PointG2 memory);

    function roundMessageHash(uint64 round) external pure returns (bytes32);
    function deriveDrandRequest(uint64 round) external pure returns (string memory);

    function safeVerify(uint64 round, bytes calldata sig) external view returns (bool verified);
    function verifyAPI(uint64 expectedRound, string calldata response)
        external
        view
        returns (bool verified, bytes32 normalizedRoundHash);
}
