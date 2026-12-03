// SPDX-License-Identifier: VPL
pragma solidity ^0.8.27;

import {Test} from "../../lib/forge-std/src/Test.sol";
import {JSONParserLib} from "../../lib/solady/src/utils/JSONParserLib.sol";
import {LibString} from "../../lib/solady/src/utils/LibString.sol";

import {DrandOracleQuicknetV2} from "../../src/v2/oracles/DrandOracleQuicknetV2.sol";
import {IDrandOracleQuicknetV2} from "../../src/v2/interfaces/IDrandOracleQuicknetV2.sol";
import {DrandVerifierQuicknetV2} from "../../src/v2/verifiers/DrandVerifierQuicknetV2.sol";
import {DrandVerifierQuicknetLibV2} from "../../src/v2/verifiers/DrandVerifierQuicknetLibV2.sol";
import {DrandAPIQuicknetV2} from "../../src/v2/api/DrandAPIQuicknetV2.sol";
import {LibBLSV2} from "../../src/v2/utils/LibBLSV2.sol";
import {DrandQuicknetVectors} from "./vectors/DrandQuicknetVectors.sol";

contract QuicknetLinkedConsumerV2 {
    function verify(uint64 round, bytes calldata sig) external view returns (bool) {
        return DrandVerifierQuicknetLibV2.verify(round, sig);
    }

    function verifyNormalized(uint64 round, bytes calldata sig) external view returns (bool, bytes32, bytes32) {
        return DrandVerifierQuicknetLibV2.verifyNormalized(round, sig);
    }

    function verifyCanonical(uint64 round, bytes calldata sig) external view returns (bool, bytes32, bytes memory) {
        return DrandVerifierQuicknetLibV2.verifyCanonical(round, sig);
    }

    function decompressSignature(bytes calldata compressedSig) external view returns (bytes memory) {
        return DrandVerifierQuicknetLibV2.decompressSignature(compressedSig);
    }

    function scopedHash(bytes32 normalized) external view returns (bytes32) {
        return DrandVerifierQuicknetLibV2.scopedHash(normalized);
    }

    function roundAt(uint256 timestamp) external pure returns (uint64) {
        return DrandVerifierQuicknetLibV2.roundAt(timestamp);
    }

    function nextRoundAfter(uint256 timestamp) external pure returns (uint64) {
        return DrandVerifierQuicknetLibV2.nextRoundAfter(timestamp);
    }

    function roundTimestamp(uint64 round) external pure returns (uint256) {
        return DrandVerifierQuicknetLibV2.roundTimestamp(round);
    }
}

/// @notice Foundry tests for drand quicknet v2 verification, schedule helpers, API layer, and linked facade.
contract DrandVerifierQuicknetV2Test is Test {
    using JSONParserLib for *;

    DrandOracleQuicknetV2 internal verifier;
    QuicknetLinkedConsumerV2 internal linked;

    string internal constant QUICKNET_CHAIN_HASH = "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971";
    string internal constant QUICKNET_SCHEME_ID = "bls-unchained-g1-rfc9380";
    string internal constant QUICKNET_DRAND_API_REQUEST =
        "https://api.drand.sh/v2/chains/52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971/rounds/";
    bytes32 internal constant DOMAIN_SEPARATOR = keccak256("DRAND_VERIFIER");
    uint64 internal constant QUICKNET_PERIOD_SECONDS = 3;
    uint64 internal constant QUICKNET_GENESIS_TIMESTAMP = 1692803367;

    uint64 internal constant ROUND_ONE = DrandQuicknetVectors.ROUND_0;
    bytes internal constant SIG_ONE_UNCOMPRESSED = DrandQuicknetVectors.UNCOMPRESSED_0;
    bytes internal constant SIG_ONE_COMPRESSED = DrandQuicknetVectors.COMPRESSED_0;

    uint64 internal constant ROUND_TWO = 20905307;
    bytes internal constant SIG_TWO_UNCOMPRESSED =
        hex"0a60486975062d9f06633c284cf1a7b46fb343f56f329f180530ca40a9e86320244f4fbfc37ae866cf25ef499665a31f08c61b5471ed86344d6b347d1b0e1a4146877a57c28507448678d8249521d91be74cd5a44fb6fce5f869b235e085ebe6";

    // Independently verified off-curve compressed G1 point: x = 1 -> x^3 + 4 = 5, Legendre(5 / p) = -1.
    bytes internal constant OFF_CURVE_G1_COMPRESSED =
        hex"800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001";

    uint128 internal constant FIELD_P_HI = 0x1a0111ea397fe69a4b1ba7b6434bacd7;
    uint256 internal constant FIELD_P_LO = 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab;

    function setUp() public {
        verifier = new DrandOracleQuicknetV2();
        linked = new QuicknetLinkedConsumerV2();
    }

    function testConsecutiveQuicknetVectorsVerifyAcrossCompressedAndUncompressed() public view {
        for (uint256 i = 0; i < DrandQuicknetVectors.COUNT; i++) {
            DrandQuicknetVectors.Vector memory v = DrandQuicknetVectors.get(i);
            assertEq(DrandQuicknetVectors.byRound(v.round).normalizedRoundHash, v.normalizedRoundHash);
            assertEq(DrandVerifierQuicknetLibV2.roundTimestamp(v.round), v.timestamp);
            assertEq(DrandVerifierQuicknetLibV2.roundAt(v.timestamp), v.round);
            assertEq(DrandVerifierQuicknetLibV2.nextRoundAfter(v.timestamp), v.round + 1);

            (bool okC, bytes32 normC, bytes memory canonC) = linked.verifyCanonical(v.round, v.compressedSignature);
            assertTrue(okC);
            assertEq(normC, v.normalizedRoundHash);
            assertEq(canonC, v.uncompressedSignature);

            (bool okU, bytes32 normU, bytes memory canonU) = linked.verifyCanonical(v.round, v.uncompressedSignature);
            assertTrue(okU);
            assertEq(normU, v.normalizedRoundHash);
            assertEq(canonU, v.uncompressedSignature);
        }
    }

    function testVerifyAcceptsValidCompressedQuicknetSignature() public view {
        assertTrue(verifier.verify(ROUND_ONE, SIG_ONE_COMPRESSED));
        assertTrue(linked.verify(ROUND_ONE, SIG_ONE_COMPRESSED));
    }

    function testVerifyAcceptsValidUncompressedQuicknetSignature() public view {
        assertTrue(verifier.verify(ROUND_ONE, SIG_ONE_UNCOMPRESSED));
        assertTrue(linked.verify(ROUND_ONE, SIG_ONE_UNCOMPRESSED));
    }

    function testSafeVerifyAcceptsValidCompressedQuicknetSignature() public view {
        assertTrue(verifier.safeVerify(ROUND_ONE, SIG_ONE_COMPRESSED));
    }

    function testVerifyRejectsValidSignatureWhenRoundIsWrong() public view {
        assertFalse(verifier.verify(ROUND_ONE + 1, SIG_ONE_COMPRESSED));
        assertFalse(verifier.verify(ROUND_ONE + 1, SIG_ONE_UNCOMPRESSED));
    }

    function testVerifyRejectsDifferentRoundSignature() public view {
        assertFalse(verifier.verify(ROUND_ONE, SIG_TWO_UNCOMPRESSED));
    }

    function testVerifyRejectsInvalidSignatureLength() public view {
        assertFalse(verifier.verify(ROUND_ONE, hex"1234"));
        assertFalse(linked.verify(ROUND_ONE, hex"1234"));
    }

    function testVerifyAndSafeVerifyRejectInfinityUncompressedSignature() public view {
        bytes memory infinityUncompressed = new bytes(96);
        assertFalse(verifier.verify(ROUND_ONE, infinityUncompressed));
        assertFalse(verifier.safeVerify(ROUND_ONE, infinityUncompressed));
    }

    function testVerifyReturnsFalseWithoutRevertingOnAllMalformedCompressedEncodings() public view {
        // 1. Missing compression flag (including 48 zero bytes).
        bytes memory zeros = new bytes(48);
        assertFalse(verifier.verify(ROUND_ONE, zeros));
        assertFalse(linked.verify(ROUND_ONE, zeros));
        {
            (bool ok, bytes32 norm, bytes memory canon) = linked.verifyCanonical(ROUND_ONE, zeros);
            assertFalse(ok);
            assertEq(norm, bytes32(0));
            assertEq(canon, bytes(""));
        }
        {
            (bool ok, bytes32 norm, bytes32 scoped) = linked.verifyNormalized(ROUND_ONE, zeros);
            assertFalse(ok);
            assertEq(norm, bytes32(0));
            assertEq(scoped, bytes32(0));
        }

        // 2. Missing compression flag on valid sig bytes.
        bytes memory missingFlag = bytes(SIG_ONE_COMPRESSED);
        missingFlag[0] = bytes1(uint8(missingFlag[0]) & 0x7f);
        assertFalse(verifier.verify(ROUND_ONE, missingFlag));
        assertFalse(verifier.safeVerify(ROUND_ONE, missingFlag));
        {
            (bool ok, bytes32 norm, bytes32 scoped) = linked.verifyNormalized(ROUND_ONE, missingFlag);
            assertFalse(ok);
            assertEq(norm, bytes32(0));
            assertEq(scoped, bytes32(0));
        }

        // 3. Infinity flag set.
        bytes memory infinityFlag = bytes(SIG_ONE_COMPRESSED);
        infinityFlag[0] = bytes1(uint8(infinityFlag[0]) | 0x40);
        assertFalse(verifier.verify(ROUND_ONE, infinityFlag));
        assertFalse(verifier.safeVerify(ROUND_ONE, infinityFlag));
        {
            (bool ok, bytes32 norm, bytes memory canon) = linked.verifyCanonical(ROUND_ONE, infinityFlag);
            assertFalse(ok);
            assertEq(norm, bytes32(0));
            assertEq(canon, bytes(""));
        }

        // 4. Non-canonical x == p.
        bytes memory nonCanonical = _compressedSignatureWithXEqualFieldPrime();
        uint256 gasBefore = gasleft();
        assertFalse(verifier.verify(ROUND_ONE, nonCanonical));
        assertLt(gasBefore - gasleft(), 50_000, "non-canonical compressed should reject cheaply");
        {
            (bool ok, bytes32 norm, bytes32 scoped) = linked.verifyNormalized(ROUND_ONE, nonCanonical);
            assertFalse(ok);
            assertEq(norm, bytes32(0));
            assertEq(scoped, bytes32(0));
        }

        // 5. Independently verified off-curve compressed x = 1 (x^3 + 4 = 5 is a quadratic non-residue mod p).
        gasBefore = gasleft();
        assertFalse(verifier.verify(ROUND_ONE, OFF_CURVE_G1_COMPRESSED));
        assertLt(gasBefore - gasleft(), 60_000, "off-curve compressed should reject cheaply");
        {
            (bool ok, bytes32 norm, bytes memory canon) = linked.verifyCanonical(ROUND_ONE, OFF_CURVE_G1_COMPRESSED);
            assertFalse(ok);
            assertEq(norm, bytes32(0));
            assertEq(canon, bytes(""));
        }
    }

    function testOversizedWrongLengthCalldataRejectsBeforeMemoryCopy() public {
        bytes memory oversized = new bytes(65_536);

        // Standalone oracle external boundaries reject 64 KiB wrong-length calldata within 8,000 gas
        // (an unguarded calldata-to-memory copy of 64 KiB exhausts 8,000 gas on Prague).
        assertFalse(verifier.verify{gas: 8_000}(ROUND_ONE, oversized));
        assertFalse(verifier.safeVerify{gas: 8_000}(ROUND_ONE, oversized));

        (bool okC, bytes32 normC, bytes memory canonC) = verifier.verifyCanonical{gas: 8_000}(ROUND_ONE, oversized);
        assertFalse(okC);
        assertEq(normC, bytes32(0));
        assertEq(canonC, bytes(""));

        (bool okN, bytes32 normN, bytes32 scopedN) = verifier.verifyNormalized{gas: 8_000}(ROUND_ONE, oversized);
        assertFalse(okN);
        assertEq(normN, bytes32(0));
        assertEq(scopedN, bytes32(0));

        vm.expectRevert(LibBLSV2.InvalidCompressedG1Signature.selector);
        verifier.decompressSignature{gas: 8_000}(oversized);

        // Linked library external boundaries reject 64 KiB wrong-length calldata directly within 8,000 gas.
        address lib = address(DrandVerifierQuicknetLibV2);
        {
            (bool callOk, bytes memory ret) = lib.staticcall{gas: 8_000}(
                abi.encodeWithSelector(DrandVerifierQuicknetLibV2.verify.selector, ROUND_ONE, oversized)
            );
            assertTrue(callOk);
            assertFalse(abi.decode(ret, (bool)));
        }
        {
            (bool callOk, bytes memory ret) = lib.staticcall{gas: 8_000}(
                abi.encodeWithSelector(DrandVerifierQuicknetLibV2.verifyCanonical.selector, ROUND_ONE, oversized)
            );
            assertTrue(callOk);
            (bool ok, bytes32 norm, bytes memory canon) = abi.decode(ret, (bool, bytes32, bytes));
            assertFalse(ok);
            assertEq(norm, bytes32(0));
            assertEq(canon.length, 0);
        }
        {
            (bool callOk, bytes memory ret) = lib.staticcall{gas: 8_000}(
                abi.encodeWithSelector(DrandVerifierQuicknetLibV2.verifyNormalized.selector, ROUND_ONE, oversized)
            );
            assertTrue(callOk);
            (bool ok, bytes32 norm, bytes32 scoped) = abi.decode(ret, (bool, bytes32, bytes32));
            assertFalse(ok);
            assertEq(norm, bytes32(0));
            assertEq(scoped, bytes32(0));
        }
        {
            (bool callOk, bytes memory ret) = lib.staticcall{gas: 8_000}(
                abi.encodeWithSelector(DrandVerifierQuicknetLibV2.decompressSignature.selector, oversized)
            );
            assertFalse(callOk);
            assertEq(ret, abi.encodeWithSelector(LibBLSV2.InvalidCompressedG1Signature.selector));
        }
    }

    function testDecompressSignatureStillRevertsStrictlyOnMalformedCompressedInputs() public {
        vm.expectRevert(LibBLSV2.InvalidCompressedG1Signature.selector);
        verifier.decompressSignature(hex"1234");

        vm.expectRevert(LibBLSV2.InvalidCompressedG1Signature.selector);
        linked.decompressSignature(new bytes(48));

        bytes memory infinityFlag = bytes(SIG_ONE_COMPRESSED);
        infinityFlag[0] = bytes1(uint8(infinityFlag[0]) | 0x40);
        vm.expectRevert(LibBLSV2.InvalidCompressedG1Signature.selector);
        verifier.decompressSignature(infinityFlag);

        bytes memory nonCanonical = _compressedSignatureWithXEqualFieldPrime();
        vm.expectRevert(LibBLSV2.InvalidCompressedG1Signature.selector);
        verifier.decompressSignature(nonCanonical);

        vm.expectRevert(LibBLSV2.InvalidCompressedG1Signature.selector);
        verifier.decompressSignature(OFF_CURVE_G1_COMPRESSED);
    }

    function testDecompressSignatureReturnsExpectedUncompressedBytes() public view {
        assertEq(verifier.decompressSignature(SIG_ONE_COMPRESSED), SIG_ONE_UNCOMPRESSED);
        assertEq(linked.decompressSignature(SIG_ONE_COMPRESSED), SIG_ONE_UNCOMPRESSED);
    }

    function testScheduleHelpersBoundariesAndErrors() public {
        // Before genesis.
        assertEq(linked.roundAt(0), 0);
        assertEq(linked.roundAt(QUICKNET_GENESIS_TIMESTAMP - 1), 0);
        assertEq(linked.nextRoundAfter(0), 1);
        assertEq(linked.nextRoundAfter(QUICKNET_GENESIS_TIMESTAMP - 1), 1);

        // At genesis (round 1 published).
        assertEq(linked.roundAt(QUICKNET_GENESIS_TIMESTAMP), 1);
        assertEq(linked.nextRoundAfter(QUICKNET_GENESIS_TIMESTAMP), 2);
        assertEq(linked.roundTimestamp(1), QUICKNET_GENESIS_TIMESTAMP);

        // Mid-period and next boundary.
        assertEq(linked.roundAt(QUICKNET_GENESIS_TIMESTAMP + 2), 1);
        assertEq(linked.nextRoundAfter(QUICKNET_GENESIS_TIMESTAMP + 2), 2);
        assertEq(linked.roundAt(QUICKNET_GENESIS_TIMESTAMP + 3), 2);
        assertEq(linked.nextRoundAfter(QUICKNET_GENESIS_TIMESTAMP + 3), 3);
        assertEq(linked.roundTimestamp(2), QUICKNET_GENESIS_TIMESTAMP + 3);

        // Round 0 reverts strictly.
        vm.expectRevert(DrandVerifierQuicknetV2.InvalidRound.selector);
        linked.roundTimestamp(0);

        // Max uint64 round timestamp does not overflow uint256.
        uint256 maxRoundTs = linked.roundTimestamp(type(uint64).max);
        assertEq(
            maxRoundTs,
            uint256(QUICKNET_GENESIS_TIMESTAMP) + (uint256(type(uint64).max) - 1) * uint256(QUICKNET_PERIOD_SECONDS)
        );
        assertEq(linked.roundAt(maxRoundTs), type(uint64).max);
        assertEq(linked.roundAt(maxRoundTs + QUICKNET_PERIOD_SECONDS - 1), type(uint64).max);

        // Round overflow reverts instead of silently truncating uint64.
        vm.expectRevert(DrandVerifierQuicknetV2.RoundOverflow.selector);
        linked.roundAt(maxRoundTs + QUICKNET_PERIOD_SECONDS);

        vm.expectRevert(DrandVerifierQuicknetV2.RoundOverflow.selector);
        linked.nextRoundAfter(maxRoundTs);

        vm.expectRevert(DrandVerifierQuicknetV2.RoundOverflow.selector);
        linked.roundAt(type(uint256).max);

        vm.expectRevert(DrandVerifierQuicknetV2.RoundOverflow.selector);
        linked.nextRoundAfter(type(uint256).max);
    }

    function testPublicKeyAndMetadataAndInterfaceConsistency() public view {
        IDrandOracleQuicknetV2 iface = IDrandOracleQuicknetV2(address(verifier));
        LibBLSV2.PointG2 memory publicKey = iface.PUBLIC_KEY();

        assertEq(publicKey.x1_hi, 0x03cf0f2896adee7eb8b5f01fcad39122);
        assertEq(publicKey.x1_lo, 0x12c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d106451);
        assertEq(publicKey.x0_hi, 0x0d1fec758c921cc22b0e17e63aaf4bcb);
        assertEq(publicKey.x0_lo, 0x5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a);
        assertEq(publicKey.y1_hi, 0x01a714f2edb74119a2f2b0d5a7c75ba9);
        assertEq(publicKey.y1_lo, 0x02d163700a61bc224ededd8e63aef7be1aaf8e93d7a9718b047ccddb3eb5d68b);
        assertEq(publicKey.y0_hi, 0x0e5db2b6bfbb01c867749cadffca88b3);
        assertEq(publicKey.y0_lo, 0x6c24f3012ba09fc4d3022c5c37dce0f977d3adb5d183c7477c442b1f04515273);

        assertEq(iface.CHAIN_HASH(), QUICKNET_CHAIN_HASH);
        assertEq(iface.SCHEME_ID(), QUICKNET_SCHEME_ID);
        assertEq(iface.DOMAIN_SEPARATOR(), DOMAIN_SEPARATOR);
        assertEq(iface.DRAND_API_REQUEST(), QUICKNET_DRAND_API_REQUEST);
        assertEq(
            iface.DRAND_API_REQUEST(), string.concat("https://api.drand.sh/v2/chains/", iface.CHAIN_HASH(), "/rounds/")
        );
        assertEq(iface.PERIOD_SECONDS(), QUICKNET_PERIOD_SECONDS);
        assertEq(iface.GENESIS_TIMESTAMP(), QUICKNET_GENESIS_TIMESTAMP);
        assertEq(iface.COMPRESSED_G1_SIG_LENGTH(), 48);
        assertEq(iface.UNCOMPRESSED_G1_SIG_LENGTH(), 96);
        assertEq(iface.roundMessageHash(ROUND_ONE), 0xeb26460c7495053b531c3d007789953c47874f3380635090554e0f68619bbbeb);
        assertEq(iface.deriveDrandRequest(ROUND_ONE), string.concat(QUICKNET_DRAND_API_REQUEST, "20791007"));

        // Verify compile-time internal constants match oracle constants.
        assertEq(DrandVerifierQuicknetLibV2.CHAIN_HASH, QUICKNET_CHAIN_HASH);
        assertEq(DrandVerifierQuicknetLibV2.SCHEME_ID, QUICKNET_SCHEME_ID);
        assertEq(DrandVerifierQuicknetLibV2.PERIOD_SECONDS, QUICKNET_PERIOD_SECONDS);
        assertEq(DrandVerifierQuicknetLibV2.GENESIS_TIMESTAMP, QUICKNET_GENESIS_TIMESTAMP);
        assertEq(DrandVerifierQuicknetLibV2.DOMAIN_SEPARATOR, DOMAIN_SEPARATOR);
    }

    function testLinkedVerificationScopesHashesToEachConsumer() public {
        QuicknetLinkedConsumerV2 first = new QuicknetLinkedConsumerV2();
        QuicknetLinkedConsumerV2 second = new QuicknetLinkedConsumerV2();

        (bool firstVerified, bytes32 firstNormalized, bytes32 firstScoped) =
            first.verifyNormalized(ROUND_ONE, SIG_ONE_COMPRESSED);
        (bool secondVerified, bytes32 secondNormalized, bytes32 secondScoped) =
            second.verifyNormalized(ROUND_ONE, SIG_ONE_UNCOMPRESSED);

        assertTrue(firstVerified);
        assertTrue(secondVerified);
        assertEq(firstNormalized, DrandQuicknetVectors.NORMALIZED_HASH_0);
        assertEq(firstNormalized, secondNormalized);
        assertTrue(firstScoped != secondScoped);
        assertEq(
            firstScoped, keccak256(abi.encodePacked(DOMAIN_SEPARATOR, firstNormalized, address(first), block.chainid))
        );
        assertEq(
            secondScoped,
            keccak256(abi.encodePacked(DOMAIN_SEPARATOR, secondNormalized, address(second), block.chainid))
        );
        assertEq(first.scopedHash(firstNormalized), firstScoped);
        assertEq(second.scopedHash(secondNormalized), secondScoped);
    }

    function testVerifyAPIAndDrandAPIQuicknetV2() public view {
        string memory validJson =
            '{"round":20791007,"signature":"8d2c8bbc37170dbacc5e280a21d4e195cff5f32a19fd6a58633fa4e4670478b5fb39bc13dd8f8c4372c5a76191198ac5"}';
        assertTrue(verifier.verifyAPI(validJson));

        string memory upperJson =
            '{"round":20791007,"signature":"8D2C8BBC37170DBACC5E280A21D4E195CFF5F32A19FD6A58633FA4E4670478B5FB39BC13DD8F8C4372C5A76191198AC5"}';
        assertTrue(verifier.verifyAPI(upperJson));

        (bool decodedMax, uint64 maxRound,) =
            DrandAPIQuicknetV2.decodeAPIResponse('{"round":18446744073709551615,"signature":"00"}');
        assertTrue(decodedMax);
        assertEq(maxRound, type(uint64).max);

        (bool decodedOverflow, uint64 overflowRound, bytes memory overflowSig) =
            DrandAPIQuicknetV2.decodeAPIResponse('{"round":18446744073709551616,"signature":"00"}');
        assertFalse(decodedOverflow);
        assertEq(overflowRound, 0);
        assertEq(overflowSig.length, 0);

        assertFalse(verifier.verifyAPI('{"round":20791007,"signature":"123"}'));
        assertFalse(verifier.verifyAPI('{"round":"20791007","signature":"00"}'));
        assertFalse(verifier.verifyAPI('{"round":20791007}'));
    }

    function testVerifyAndSafeVerifyRejectOffCurveUncompressedPoint() public view {
        bytes memory malformed = new bytes(96);
        malformed[95] = 0x01;

        uint256 gasBefore = gasleft();
        assertFalse(verifier.verify(ROUND_ONE, malformed));
        assertLt(gasBefore - gasleft(), 50_000);
        assertFalse(verifier.safeVerify(ROUND_ONE, malformed));
    }

    function testVerifyAndSafeVerifyRejectOnCurveNonSubgroupPoint() public view {
        bytes memory nonSubgroupCompressed =
            hex"800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000004";
        bytes memory nonSubgroupUncompressed =
            hex"0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000040a989badd40d6212b33cffc3f3763e9bc760f988c9926b26da9dd85e928483446346b8ed00e1de5d5ea93e354abe706c";

        assertEq(verifier.decompressSignature(nonSubgroupCompressed), nonSubgroupUncompressed);
        assertTrue(LibBLSV2._isCanonicalAndOnCurveG1(LibBLSV2.g1Unmarshal(nonSubgroupUncompressed)));

        assertFalse(verifier.verify{gas: 300_000}(ROUND_ONE, nonSubgroupCompressed));
        assertFalse(verifier.verify{gas: 300_000}(ROUND_ONE, nonSubgroupUncompressed));
        assertFalse(verifier.safeVerify{gas: 300_000}(ROUND_ONE, nonSubgroupCompressed));
        assertFalse(verifier.safeVerify{gas: 300_000}(ROUND_ONE, nonSubgroupUncompressed));
        assertFalse(linked.verify{gas: 300_000}(ROUND_ONE, nonSubgroupCompressed));
    }

    function testSafeVerifyReturnsFalseWhenModexpPrecompileCallFails() public {
        vm.mockCallRevert(address(0x05), bytes4(0x00000000), bytes("mocked"));

        vm.expectRevert(bytes("modexp failed"));
        verifier.verify(ROUND_ONE, SIG_ONE_COMPRESSED);
        assertFalse(verifier.safeVerify(ROUND_ONE, SIG_ONE_COMPRESSED));

        vm.clearMockedCalls();
    }

    /// forge-config: default.fuzz.runs = 32
    function testFuzzVerifyReturnsFalseWithoutRevertingOnBitFlippedCompressed(uint8 index, uint8 mask) public view {
        vm.assume(mask != 0);
        bytes memory tampered = bytes(SIG_ONE_COMPRESSED);
        uint256 i = bound(uint256(index), 0, tampered.length - 1);
        tampered[i] = bytes1(uint8(tampered[i]) ^ mask);

        assertFalse(verifier.verify{gas: 400_000}(ROUND_ONE, tampered));
    }

    /// forge-config: default.fuzz.runs = 32
    function testFuzzVerifyReturnsFalseWithoutRevertingOnBitFlippedUncompressed(uint8 index, uint8 mask) public view {
        vm.assume(mask != 0);
        bytes memory tampered = bytes(SIG_ONE_UNCOMPRESSED);
        uint256 i = bound(uint256(index), 0, tampered.length - 1);
        tampered[i] = bytes1(uint8(tampered[i]) ^ mask);

        assertFalse(verifier.verify{gas: 400_000}(ROUND_ONE, tampered));
    }

    /// @dev BLS signatures are unique per (pubkey, round), so for fixed ROUND_ONE every other 48B payload is invalid.
    /// forge-config: default.fuzz.runs = 32
    function testFuzzVerifyReturnsFalseOnRandomCompressedForFixedRound(bytes32 a, bytes32 b) public view {
        bytes memory randomCompressed = abi.encodePacked(a, b);
        assembly {
            mstore(randomCompressed, 48)
        }
        vm.assume(keccak256(randomCompressed) != keccak256(SIG_ONE_COMPRESSED));
        assertFalse(verifier.verify{gas: 400_000}(ROUND_ONE, randomCompressed));
    }

    /// @dev BLS signatures are unique per (pubkey, round), so for fixed ROUND_ONE every other 96B payload is invalid.
    /// forge-config: default.fuzz.runs = 32
    function testFuzzVerifyReturnsFalseOnRandomUncompressedForFixedRound(bytes32 a, bytes32 b, bytes32 c) public view {
        bytes memory randomUncompressed = abi.encodePacked(a, b, c);
        vm.assume(keccak256(randomUncompressed) != keccak256(SIG_ONE_UNCOMPRESSED));
        assertFalse(verifier.verify{gas: 400_000}(ROUND_ONE, randomUncompressed));
    }

    /// @dev For any arbitrary (round, 48B payload), verifyCanonical never reverts and returns self-consistent outputs.
    /// forge-config: default.fuzz.runs = 32
    function testFuzzVerifyCanonicalInvariantOnArbitraryRoundAndPayload(uint64 round, bytes32 a, bytes32 b)
        public
        view
    {
        bytes memory candidate = abi.encodePacked(a, b);
        assembly {
            mstore(candidate, 48)
        }
        (bool ok, bytes32 norm, bytes memory canon) = verifier.verifyCanonical{gas: 400_000}(round, candidate);
        if (ok) {
            assertEq(canon.length, 96);
            assertEq(norm, keccak256(abi.encodePacked(canon, round)));
        } else {
            assertEq(norm, bytes32(0));
            assertEq(canon.length, 0);
        }
    }

    function testVerifyAcceptsLatestLiveDrandRoundViaFFI() public {
        string memory response = _fetchLatestDrandRoundApiResponse();
        (bool decoded, uint64 round, bytes memory signature) = DrandAPIQuicknetV2.decodeAPIResponse(response);
        assertTrue(decoded);
        assertTrue(verifier.verify(round, signature));
        assertTrue(linked.verify(round, signature));
        assertTrue(verifier.verifyAPI(response));
    }

    function _fetchLatestDrandRoundApiResponse() internal returns (string memory) {
        string[] memory command = new string[](3);
        command[0] = "curl";
        command[1] = "-fsSL";
        command[2] = string.concat("https://api.drand.sh/v2/chains/", QUICKNET_CHAIN_HASH, "/rounds/latest");
        return string(vm.ffi(command));
    }

    function _compressedSignatureWithXEqualFieldPrime() internal pure returns (bytes memory signature) {
        signature = new bytes(48);
        uint128 xHiWithCompressedFlag = FIELD_P_HI | 0x80000000000000000000000000000000;
        assembly {
            mstore(add(signature, 0x20), shl(128, xHiWithCompressedFlag))
            mstore(add(signature, 0x30), FIELD_P_LO)
        }
    }
}
