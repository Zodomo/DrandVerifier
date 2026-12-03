// SPDX-License-Identifier: VPL
pragma solidity ^0.8.27;

import {LibBLSV2} from "../utils/LibBLSV2.sol";

/// @title IDrandOracleDefaultV2
/// @notice Interface for the deployable drand default network oracle contract (v2).
interface IDrandOracleDefaultV2 {
    function DST() external pure returns (string memory);
    function CHAIN_HASH() external pure returns (string memory);
    function SCHEME_ID() external pure returns (string memory);
    function DRAND_API_REQUEST() external pure returns (string memory);
    function DOMAIN_SEPARATOR() external pure returns (bytes32);
    function COMPRESSED_G2_SIG_LENGTH() external pure returns (uint256);
    function UNCOMPRESSED_G2_SIG_LENGTH() external pure returns (uint256);
    function PERIOD_SECONDS() external pure returns (uint64);
    function GENESIS_TIMESTAMP() external pure returns (uint64);
    function PUBLIC_KEY() external pure returns (LibBLSV2.PointG1 memory);

    function roundMessageHash(uint64 round, bytes calldata previousSignature) external pure returns (bytes32);
    function deriveDrandRequest(uint64 round) external pure returns (string memory);
    function decompressSignature(bytes calldata compressedSig) external view returns (bytes memory);

    function verify(uint64 round, bytes calldata previousSignature, bytes calldata signature)
        external
        view
        returns (bool);
    function safeVerify(uint64 round, bytes calldata previousSignature, bytes calldata signature)
        external
        view
        returns (bool);
    function verifyAPI(string calldata response) external view returns (bool);
    function verifyNormalized(uint64 round, bytes calldata previousSignature, bytes calldata signature)
        external
        view
        returns (bool, bytes32, bytes32);
    function verifyCanonical(uint64 round, bytes calldata previousSignature, bytes calldata signature)
        external
        view
        returns (bool, bytes32, bytes memory);
}
