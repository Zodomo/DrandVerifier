// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

/// @title DrandQuicknetVectors
/// @notice Five consecutive real drand Quicknet beacon vectors (rounds 20791007..20791011) for offline testing.
/// @dev Provenance:
///      - Network: drand quicknet (`bls-unchained-g1-rfc9380`)
///      - Chain hash: `52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971`
///      - Source: `https://api.drand.sh/v2/chains/52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971/rounds/{20791007..20791011}`
///      - To reproduce the uncompressed bytes, apply `py_ecc.bls.point_compression.decompress_G1`
///        to the compressed integer and serialize `x` then `y`, 48 bytes each, big-endian.
///      - Checked against the EIP-2537 pairing precompile in
///        `DrandVerifierQuicknetV2Test.testConsecutiveQuicknetVectorsVerifyAcrossCompressedAndUncompressed`.
///      - Zero external dependencies (no `forge-std` import).
library DrandQuicknetVectors {
    struct Vector {
        uint64 round;
        uint256 timestamp;
        bytes compressedSignature;
        bytes uncompressedSignature;
        bytes32 normalizedRoundHash;
    }

    uint256 internal constant COUNT = 5;

    uint64 internal constant FIRST_ROUND = 20791007;
    uint64 internal constant LAST_ROUND = 20791011;

    uint64 internal constant ROUND_0 = 20791007;
    uint256 internal constant TIMESTAMP_0 = 1755176385;
    bytes internal constant COMPRESSED_0 =
        hex"8d2c8bbc37170dbacc5e280a21d4e195cff5f32a19fd6a58633fa4e4670478b5fb39bc13dd8f8c4372c5a76191198ac5";
    bytes internal constant UNCOMPRESSED_0 =
        hex"0d2c8bbc37170dbacc5e280a21d4e195cff5f32a19fd6a58633fa4e4670478b5fb39bc13dd8f8c4372c5a76191198ac50823ff37364b4060af65c7ec4dde05a428e4a444713680d95c34a4b109f112af1792643c742b75d85940c4bdcfdfbfa1";
    bytes32 internal constant NORMALIZED_HASH_0 = 0x0d4ee1dd90e74d0cd7986fbd3a527cc51efd929877a1766628e61fef523b78e5;

    uint64 internal constant ROUND_1 = 20791008;
    uint256 internal constant TIMESTAMP_1 = 1755176388;
    bytes internal constant COMPRESSED_1 =
        hex"ad4587a555dad9a6ef073ab9779540112ab012ef7be2c672d6474fe364c6cf422c5cd3aea175497eccbeef49efb0ec40";
    bytes internal constant UNCOMPRESSED_1 =
        hex"0d4587a555dad9a6ef073ab9779540112ab012ef7be2c672d6474fe364c6cf422c5cd3aea175497eccbeef49efb0ec40126b15d5530a050f82e2821cf637580a916bd2a05b8e5dd6e52038812441adcc0489660e120a31a55584f812f7233062";
    bytes32 internal constant NORMALIZED_HASH_1 = 0x557a3b9286e8b341f34681723ca218148073e067e1d21aec55f9de64df7f61a7;

    uint64 internal constant ROUND_2 = 20791009;
    uint256 internal constant TIMESTAMP_2 = 1755176391;
    bytes internal constant COMPRESSED_2 =
        hex"acd04814abf987fe724e5215b94a3f53a70187d042f491b68fcd62fe1b267fa43d39f11fb291aaf1842b2b415f3fadb7";
    bytes internal constant UNCOMPRESSED_2 =
        hex"0cd04814abf987fe724e5215b94a3f53a70187d042f491b68fcd62fe1b267fa43d39f11fb291aaf1842b2b415f3fadb717a58b2c0bfae1f82e6a35475baa6f792cf814dda25bf5538d51115ab31edb9cb04d423b3d1674e95647bb33fd1029cd";
    bytes32 internal constant NORMALIZED_HASH_2 = 0x2c4710f374c2f658187152fbac756b25fc631427cc86b2c6ae013a167cdb711c;

    uint64 internal constant ROUND_3 = 20791010;
    uint256 internal constant TIMESTAMP_3 = 1755176394;
    bytes internal constant COMPRESSED_3 =
        hex"895eb28f000dab1bccdfc5e5f059759157acaa3f1879936b5aa134ee2af0fd88636dc891eef75753e881ae65dc4d4fd5";
    bytes internal constant UNCOMPRESSED_3 =
        hex"095eb28f000dab1bccdfc5e5f059759157acaa3f1879936b5aa134ee2af0fd88636dc891eef75753e881ae65dc4d4fd50c4eb1efb18ed89bd28976b12422726bf5d053ec1032e88ecf6c301425370a9ccd45362260dc0ba99aa935e019ab4b16";
    bytes32 internal constant NORMALIZED_HASH_3 = 0xe714ec9b9e0d1c24eb1380bb7e099a205b6719cb1b63975dd43819986cebf83e;

    uint64 internal constant ROUND_4 = 20791011;
    uint256 internal constant TIMESTAMP_4 = 1755176397;
    bytes internal constant COMPRESSED_4 =
        hex"a8740b0095759dbfcf3b0a18d97ea82eae7787638f3cf8ae3b3461cd4a54710477b5f2bb8ac1287c7dc4a0992c191430";
    bytes internal constant UNCOMPRESSED_4 =
        hex"08740b0095759dbfcf3b0a18d97ea82eae7787638f3cf8ae3b3461cd4a54710477b5f2bb8ac1287c7dc4a0992c19143011eafa212aa09d1c7b2bcf5453df2f45fdd1bc7c7fb8d0175b0123e2ae0f02c0d8a2b48591833b4e611586ad32821459";
    bytes32 internal constant NORMALIZED_HASH_4 = 0x143036b27b78db90575646c37fffdc814052d3c7f591a8885cdb63f9c8c4ca1a;

    /// @notice Returns the vector at index `0..COUNT - 1`.
    /// @dev Reverts with `"vector out of bounds"` when `index >= COUNT`.
    function get(uint256 index) internal pure returns (Vector memory) {
        if (index == 0) return Vector(ROUND_0, TIMESTAMP_0, COMPRESSED_0, UNCOMPRESSED_0, NORMALIZED_HASH_0);
        if (index == 1) return Vector(ROUND_1, TIMESTAMP_1, COMPRESSED_1, UNCOMPRESSED_1, NORMALIZED_HASH_1);
        if (index == 2) return Vector(ROUND_2, TIMESTAMP_2, COMPRESSED_2, UNCOMPRESSED_2, NORMALIZED_HASH_2);
        if (index == 3) return Vector(ROUND_3, TIMESTAMP_3, COMPRESSED_3, UNCOMPRESSED_3, NORMALIZED_HASH_3);
        if (index == 4) return Vector(ROUND_4, TIMESTAMP_4, COMPRESSED_4, UNCOMPRESSED_4, NORMALIZED_HASH_4);
        revert("vector out of bounds");
    }

    /// @notice Looks up a vector by Quicknet round number (`FIRST_ROUND..LAST_ROUND`).
    /// @dev Reverts with `"vector round out of range"` outside the inclusive range.
    function byRound(uint64 round) internal pure returns (Vector memory) {
        require(round >= FIRST_ROUND && round <= LAST_ROUND, "vector round out of range");
        return get(uint256(round - FIRST_ROUND));
    }
}
