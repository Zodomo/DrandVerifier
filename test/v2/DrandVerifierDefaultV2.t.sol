// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {Test} from "../../lib/forge-std/src/Test.sol";
import {JSONParserLib} from "../../lib/solady/src/utils/JSONParserLib.sol";

import {DrandOracleDefaultV2} from "../../src/v2/oracles/DrandOracleDefaultV2.sol";
import {IDrandOracleDefaultV2} from "../../src/v2/interfaces/IDrandOracleDefaultV2.sol";
import {IDrandVerifierDefaultV2} from "../../src/v2/interfaces/IDrandVerifierDefaultV2.sol";
import {DrandVerifierDefaultV2} from "../../src/v2/verifiers/DrandVerifierDefaultV2.sol";
import {DrandVerifierDefaultLibV2} from "../../src/v2/verifiers/DrandVerifierDefaultLibV2.sol";
import {DrandAPIDefaultV2} from "../../src/v2/api/DrandAPIDefaultV2.sol";
import {LibBLSV2} from "../../src/v2/utils/LibBLSV2.sol";

contract DefaultLinkedConsumerV2 {
    function verify(uint64 round, bytes calldata previousSig, bytes calldata sig) external view returns (bool) {
        return DrandVerifierDefaultLibV2.verify(round, previousSig, sig);
    }

    function verifyNormalized(uint64 round, bytes calldata previousSig, bytes calldata sig)
        external
        view
        returns (bool, bytes32, bytes32)
    {
        return DrandVerifierDefaultLibV2.verifyNormalized(round, previousSig, sig);
    }

    function verifyCanonical(uint64 round, bytes calldata previousSig, bytes calldata sig)
        external
        view
        returns (bool, bytes32, bytes memory)
    {
        return DrandVerifierDefaultLibV2.verifyCanonical(round, previousSig, sig);
    }

    function decompressSignature(bytes calldata compressedSig) external view returns (bytes memory) {
        return DrandVerifierDefaultLibV2.decompressSignature(compressedSig);
    }

    function scopedHash(bytes32 normalized) external view returns (bytes32) {
        return DrandVerifierDefaultLibV2.scopedHash(normalized);
    }

    function roundAt(uint256 timestamp) external pure returns (uint64) {
        return DrandVerifierDefaultLibV2.roundAt(timestamp);
    }

    function nextRoundAfter(uint256 timestamp) external pure returns (uint64) {
        return DrandVerifierDefaultLibV2.nextRoundAfter(timestamp);
    }

    function roundTimestamp(uint64 round) external pure returns (uint256) {
        return DrandVerifierDefaultLibV2.roundTimestamp(round);
    }
}

contract DefaultOracleCallerV2 {
    function callVerifyNormalized(
        IDrandVerifierDefaultV2 target,
        uint64 round,
        bytes calldata previousSignature,
        bytes calldata signature
    ) external view returns (bool, bytes32, bytes32) {
        return target.verifyNormalized(round, previousSignature, signature);
    }
}

/// @notice Foundry tests for drand default network v2 verification, schedule helpers, API layer, and linked facade.
contract DrandVerifierDefaultV2Test is Test {
    using JSONParserLib for *;

    DrandOracleDefaultV2 internal verifier;
    DefaultLinkedConsumerV2 internal linked;

    string internal constant DEFAULT_CHAIN_HASH = "8990e7a9aaed2ffed73dbd7092123d6f289930540d7651336225dc172e51b2ce";
    string internal constant DEFAULT_SCHEME_ID = "pedersen-bls-chained";
    string internal constant DEFAULT_DRAND_API_REQUEST =
        "https://api.drand.sh/v2/chains/8990e7a9aaed2ffed73dbd7092123d6f289930540d7651336225dc172e51b2ce/rounds/";
    bytes32 internal constant DOMAIN_SEPARATOR = keccak256("DRAND_VERIFIER");
    uint64 internal constant DEFAULT_PERIOD_SECONDS = 30;
    uint64 internal constant DEFAULT_GENESIS_TIMESTAMP = 1595431050;

    // Historical drand default network round-1 beacon from
    // `https://api.drand.sh/v2/chains/8990e7a9aaed2ffed73dbd7092123d6f289930540d7651336225dc172e51b2ce/rounds/1`
    // (`previous_signature` and `signature` fields): round 1 used a 32-byte genesis seed rather than a 96-byte compressed G2 predecessor.
    bytes internal constant HISTORICAL_ROUND_1_GENESIS_SEED =
        hex"176f93498eac9ca337150b46d21dd58673ea4e3581185f869672e59fa4cb390a";
    bytes internal constant HISTORICAL_ROUND_1_SIG_COMPRESSED =
        hex"8d61d9100567de44682506aea1a7a6fa6e5491cd27a0a0ed349ef6910ac5ac20ff7bc3e09d7c046566c9f7f3c6f3b10104990e7cb424998203d8f7de586fb7fa5f60045417a432684f85093b06ca91c769f0e7ca19268375e659c2a2352b4655";

    uint64 internal constant ROUND_ONE = 5997160;
    bytes internal constant PREV_SIG_ONE_COMPRESSED =
        hex"8e7aa8858ef2bea93d8ef4070dfe61b812a1f627723774f5516caf2f281039b21f315dedcb949a16ccf02476fc7c0ce909f4d37fbc46736c5ad5c9c2594fa92569ed0b86c9d131e4857f65294b1a7497d00a51eda1f0e83297c162ce642f7409";
    bytes internal constant SIG_ONE_COMPRESSED =
        hex"a10b5b313e7b86a17a7007cb20efd71859f9013dca2103e577e6592f44a2ef99e5911a55c81451713177744273f8ad170b5362d3dc75a50aaf7d93215e370cdf875da83f5aedaf9c2dc0a9492672f7865314df86999deb706ce08a0c5bd63598";
    bytes internal constant SIG_ONE_UNCOMPRESSED =
        hex"010b5b313e7b86a17a7007cb20efd71859f9013dca2103e577e6592f44a2ef99e5911a55c81451713177744273f8ad170b5362d3dc75a50aaf7d93215e370cdf875da83f5aedaf9c2dc0a9492672f7865314df86999deb706ce08a0c5bd635980f9a1d326c1c9c4febdd6c9c0b3c1fa7d76ecdc2ded95077b9c2fe3a39f100860cbd5d9ed9a58fec9653a551bc41c41d08624c6799d867638a3f7418e2119bcd9c68ad3602b85d51f45e9601e8221647d7745dba9528c2caff050ce5557224e1";

    string internal constant PREV_SIG_ONE_HEX =
        "8e7aa8858ef2bea93d8ef4070dfe61b812a1f627723774f5516caf2f281039b21f315dedcb949a16ccf02476fc7c0ce909f4d37fbc46736c5ad5c9c2594fa92569ed0b86c9d131e4857f65294b1a7497d00a51eda1f0e83297c162ce642f7409";
    string internal constant PREV_SIG_ONE_HEX_UPPER =
        "8E7AA8858EF2BEA93D8EF4070DFE61B812A1F627723774F5516CAF2F281039B21F315DEDCB949A16CCF02476FC7C0CE909F4D37FBC46736C5AD5C9C2594FA92569ED0B86C9D131E4857F65294B1A7497D00A51EDA1F0E83297C162CE642F7409";
    string internal constant SIG_ONE_COMPRESSED_HEX =
        "a10b5b313e7b86a17a7007cb20efd71859f9013dca2103e577e6592f44a2ef99e5911a55c81451713177744273f8ad170b5362d3dc75a50aaf7d93215e370cdf875da83f5aedaf9c2dc0a9492672f7865314df86999deb706ce08a0c5bd63598";
    string internal constant SIG_ONE_COMPRESSED_HEX_UPPER =
        "A10B5B313E7B86A17A7007CB20EFD71859F9013DCA2103E577E6592F44A2EF99E5911A55C81451713177744273F8AD170B5362D3DC75A50AAF7D93215E370CDF875DA83F5AEDAF9C2DC0A9492672F7865314DF86999DEB706CE08A0C5BD63598";
    string internal constant SIG_ONE_UNCOMPRESSED_HEX =
        "010b5b313e7b86a17a7007cb20efd71859f9013dca2103e577e6592f44a2ef99e5911a55c81451713177744273f8ad170b5362d3dc75a50aaf7d93215e370cdf875da83f5aedaf9c2dc0a9492672f7865314df86999deb706ce08a0c5bd635980f9a1d326c1c9c4febdd6c9c0b3c1fa7d76ecdc2ded95077b9c2fe3a39f100860cbd5d9ed9a58fec9653a551bc41c41d08624c6799d867638a3f7418e2119bcd9c68ad3602b85d51f45e9601e8221647d7745dba9528c2caff050ce5557224e1";
    string internal constant SIG_TWO_COMPRESSED_HEX =
        "995ea514d3b495c018c66e53f90fbe7f6e5873d0c0c4be20590fe02b607f6613de7f8baaa47681c1bd16715cf1366bad0c1c3519e792767cf83aa2b7dd8d934ed449388e969572e012e7335af08a165080ebbc67449f1e5b9e6afb8f0dfa1045";

    uint64 internal constant ROUND_TWO = 5997161;
    bytes internal constant PREV_SIG_TWO_COMPRESSED =
        hex"a10b5b313e7b86a17a7007cb20efd71859f9013dca2103e577e6592f44a2ef99e5911a55c81451713177744273f8ad170b5362d3dc75a50aaf7d93215e370cdf875da83f5aedaf9c2dc0a9492672f7865314df86999deb706ce08a0c5bd63598";
    bytes internal constant SIG_TWO_COMPRESSED =
        hex"995ea514d3b495c018c66e53f90fbe7f6e5873d0c0c4be20590fe02b607f6613de7f8baaa47681c1bd16715cf1366bad0c1c3519e792767cf83aa2b7dd8d934ed449388e969572e012e7335af08a165080ebbc67449f1e5b9e6afb8f0dfa1045";
    bytes internal constant SIG_TWO_UNCOMPRESSED =
        hex"195ea514d3b495c018c66e53f90fbe7f6e5873d0c0c4be20590fe02b607f6613de7f8baaa47681c1bd16715cf1366bad0c1c3519e792767cf83aa2b7dd8d934ed449388e969572e012e7335af08a165080ebbc67449f1e5b9e6afb8f0dfa1045097e27ed7a8b89e5bf450c1632423d1753d579d5e0ef85b10c2825afafdb589e1b4062fc75dc9c41f8c01932aa5f0bd0154e72d7d619a5318f437ab53604674a478141abf87ff8f0c1aa2c7da4d42a5049cef096a07216713967040a00fd565f";

    // Independently computed negation of SIG_ONE_UNCOMPRESSED: (x1, x0, p - y1, p - y0).
    bytes internal constant SIG_ONE_UNCOMPRESSED_NEGATED =
        hex"010b5b313e7b86a17a7007cb20efd71859f9013dca2103e577e6592f44a2ef99e5911a55c81451713177744273f8ad170b5362d3dc75a50aaf7d93215e370cdf875da83f5aedaf9c2dc0a9492672f7865314df86999deb706ce08a0c5bd635980a66f4b7cd634a4a5f3e3b1a380f8d2f8d087dc214abc247ad6dd466bcbff59e11eea25fd7ae701323ab5aae43bde68e119ec5829fa77f36c0dc339d613a1109c80e9e4ef0ccb56d72d23c9f0e8edfdc4737a2441c2b3d34baf9f31aaa8d85ca";

    // Independently verified invalid compressed G2 encoding: x = 0 + 0i has no corresponding y
    // (x^3 + 4(1+i) = 4 + 4i, norm N(4 + 4i) = 32, Legendre(32 / p) = Legendre(2 / p) = -1 since p == 3 mod 8).
    bytes internal constant OFF_CURVE_G2_COMPRESSED =
        hex"800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

    uint128 internal constant FIELD_P_HI = 0x1a0111ea397fe69a4b1ba7b6434bacd7;
    uint256 internal constant FIELD_P_LO = 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab;

    function setUp() public {
        verifier = new DrandOracleDefaultV2();
        linked = new DefaultLinkedConsumerV2();
    }

    function testVerifyAcceptsKnownDefaultVectorsCompressedAndUncompressed() public view {
        assertTrue(verifier.verify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_UNCOMPRESSED));
        assertTrue(verifier.verify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_COMPRESSED));
        assertTrue(verifier.safeVerify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_COMPRESSED));
        assertTrue(linked.verify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_COMPRESSED));
        assertTrue(linked.verify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_UNCOMPRESSED));
        // Positive gas-budget controls matching the 500k fuzz cap.
        assertTrue(verifier.verify{gas: 500_000}(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_COMPRESSED));
        assertTrue(verifier.verify{gas: 500_000}(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_UNCOMPRESSED));

        assertTrue(verifier.verify(ROUND_TWO, PREV_SIG_TWO_COMPRESSED, SIG_TWO_UNCOMPRESSED));
        assertTrue(verifier.verify(ROUND_TWO, PREV_SIG_TWO_COMPRESSED, SIG_TWO_COMPRESSED));
        assertTrue(linked.verify(ROUND_TWO, PREV_SIG_TWO_COMPRESSED, SIG_TWO_COMPRESSED));
    }

    function testDirectStaticcallToDeployedLibraryViaIDrandVerifierDefaultV2() public view {
        IDrandVerifierDefaultV2 libIface = IDrandVerifierDefaultV2(address(DrandVerifierDefaultLibV2));
        bytes32 expectedNormalized = keccak256(abi.encodePacked(SIG_ONE_UNCOMPRESSED, ROUND_ONE));
        bytes32 expectedScoped =
            keccak256(abi.encodePacked(DOMAIN_SEPARATOR, expectedNormalized, address(libIface), block.chainid));

        assertTrue(libIface.verify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_COMPRESSED));
        assertTrue(libIface.verify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_UNCOMPRESSED));
        assertEq(libIface.decompressSignature(SIG_ONE_COMPRESSED), SIG_ONE_UNCOMPRESSED);

        (bool okC, bytes32 normC, bytes memory canonC) =
            libIface.verifyCanonical(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_COMPRESSED);
        assertTrue(okC);
        assertEq(normC, expectedNormalized);
        assertEq(canonC, SIG_ONE_UNCOMPRESSED);

        (bool okN, bytes32 normN, bytes32 scopedN) =
            libIface.verifyNormalized(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_UNCOMPRESSED);
        assertTrue(okN);
        assertEq(normN, expectedNormalized);
        assertEq(scopedN, expectedScoped);
    }

    function testOracleVerifyNormalizedScopesHashToOracleAcrossCallers() public {
        DefaultOracleCallerV2 callerA = new DefaultOracleCallerV2();
        DefaultOracleCallerV2 callerB = new DefaultOracleCallerV2();
        IDrandVerifierDefaultV2 oracleIface = IDrandVerifierDefaultV2(address(verifier));
        bytes32 expectedNormalized = keccak256(abi.encodePacked(SIG_ONE_UNCOMPRESSED, ROUND_ONE));
        bytes32 expectedOracleScoped =
            keccak256(abi.encodePacked(DOMAIN_SEPARATOR, expectedNormalized, address(verifier), block.chainid));

        (bool okA, bytes32 normA, bytes32 scopedA) =
            callerA.callVerifyNormalized(oracleIface, ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_COMPRESSED);
        (bool okB, bytes32 normB, bytes32 scopedB) =
            callerB.callVerifyNormalized(oracleIface, ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_UNCOMPRESSED);

        assertTrue(okA);
        assertTrue(okB);
        assertEq(normA, expectedNormalized);
        assertEq(normA, normB);
        assertEq(scopedA, expectedOracleScoped);
        assertEq(scopedA, scopedB);
    }

    function testRoundBelowTwoRejectsBeforeCryptoWork() public {
        // Mock SHA-256 (0x02), MODEXP (0x05), G2ADD (0x0d), and MAP (0x11) to revert, and
        // assert zero calls to all five cryptographic precompiles (including PAIRING 0x0f).
        vm.mockCallRevert(address(0x02), bytes(""), bytes("sha256 should not be called"));
        vm.mockCallRevert(address(0x05), bytes(""), bytes("modexp should not be called"));
        vm.mockCallRevert(address(0x0d), bytes(""), bytes("g2add should not be called"));
        vm.mockCallRevert(address(0x11), bytes(""), bytes("map should not be called"));
        vm.expectCall(address(0x02), bytes(""), 0);
        vm.expectCall(address(0x05), bytes(""), 0);
        vm.expectCall(address(0x0d), bytes(""), 0);
        vm.expectCall(address(0x11), bytes(""), 0);
        vm.expectCall(address(0x0f), bytes(""), 0);

        for (uint64 badRound = 0; badRound < 2; badRound++) {
            assertFalse(verifier.verify(badRound, PREV_SIG_ONE_COMPRESSED, SIG_ONE_COMPRESSED));
            assertFalse(verifier.verify(badRound, PREV_SIG_ONE_COMPRESSED, SIG_ONE_UNCOMPRESSED));
            assertFalse(linked.verify(badRound, PREV_SIG_ONE_COMPRESSED, SIG_ONE_COMPRESSED));
            assertFalse(linked.verify(badRound, PREV_SIG_ONE_COMPRESSED, SIG_ONE_UNCOMPRESSED));

            {
                (bool ok, bytes32 norm, bytes memory canon) =
                    verifier.verifyCanonical(badRound, PREV_SIG_ONE_COMPRESSED, SIG_ONE_COMPRESSED);
                assertFalse(ok);
                assertEq(norm, bytes32(0));
                assertEq(canon.length, 0);
            }
            {
                (bool ok, bytes32 norm, bytes32 scoped) =
                    verifier.verifyNormalized(badRound, PREV_SIG_ONE_COMPRESSED, SIG_ONE_UNCOMPRESSED);
                assertFalse(ok);
                assertEq(norm, bytes32(0));
                assertEq(scoped, bytes32(0));
            }
            {
                (bool ok, bytes32 norm, bytes memory canon) =
                    linked.verifyCanonical(badRound, PREV_SIG_ONE_COMPRESSED, SIG_ONE_UNCOMPRESSED);
                assertFalse(ok);
                assertEq(norm, bytes32(0));
                assertEq(canon.length, 0);
            }
            {
                (bool ok, bytes32 norm, bytes32 scoped) =
                    linked.verifyNormalized(badRound, PREV_SIG_ONE_COMPRESSED, SIG_ONE_COMPRESSED);
                assertFalse(ok);
                assertEq(norm, bytes32(0));
                assertEq(scoped, bytes32(0));
            }
        }

        // Prove safeVerify rejects round < 2 before making its external self-call to verify.
        vm.expectCall(address(verifier), abi.encodeWithSelector(DrandOracleDefaultV2.verify.selector), 0);
        assertFalse(verifier.safeVerify(0, PREV_SIG_ONE_COMPRESSED, SIG_ONE_COMPRESSED));
        assertFalse(verifier.safeVerify(1, PREV_SIG_ONE_COMPRESSED, SIG_ONE_COMPRESSED));

        vm.clearMockedCalls();
    }

    function testVerifyRejectsSwappedValidPredecessorWithZeroOutputs() public view {
        assertFalse(verifier.verify(ROUND_ONE, PREV_SIG_TWO_COMPRESSED, SIG_ONE_COMPRESSED));
        assertFalse(verifier.verify(ROUND_ONE, PREV_SIG_TWO_COMPRESSED, SIG_ONE_UNCOMPRESSED));
        assertFalse(linked.verify(ROUND_TWO, PREV_SIG_ONE_COMPRESSED, SIG_TWO_COMPRESSED));
        assertFalse(linked.verify(ROUND_TWO, PREV_SIG_ONE_COMPRESSED, SIG_TWO_UNCOMPRESSED));

        (bool okC, bytes32 normC, bytes memory canonC) =
            linked.verifyCanonical(ROUND_ONE, PREV_SIG_TWO_COMPRESSED, SIG_ONE_COMPRESSED);
        assertFalse(okC);
        assertEq(normC, bytes32(0));
        assertEq(canonC, bytes(""));

        (bool okN, bytes32 normN, bytes32 scopedN) =
            linked.verifyNormalized(ROUND_TWO, PREV_SIG_ONE_COMPRESSED, SIG_TWO_UNCOMPRESSED);
        assertFalse(okN);
        assertEq(normN, bytes32(0));
        assertEq(scopedN, bytes32(0));
    }

    function testPublicFacadesRejectPerCoordinateNonCanonicalSignFlipInfinityAndOffCurve() public {
        // 1. Set x1, x0, y1, or y0 independently to p and p + 1;
        //    each case returns false with MODEXP mocked to revert.
        vm.mockCallRevert(address(0x05), bytes(""), bytes("modexp should not run for >= p"));
        uint256[4] memory offsets = [uint256(0x20), uint256(0x50), uint256(0x80), uint256(0xb0)];
        uint256[2] memory badLos = [FIELD_P_LO, FIELD_P_LO + 1];
        for (uint256 i = 0; i < offsets.length; i++) {
            for (uint256 j = 0; j < badLos.length; j++) {
                bytes memory bad = bytes(SIG_ONE_UNCOMPRESSED);
                uint256 off = offsets[i];
                uint256 badLo = badLos[j];
                assembly {
                    mstore(add(bad, off), shl(128, FIELD_P_HI))
                    mstore(add(bad, add(off, 0x10)), badLo)
                }
                assertFalse(verifier.verify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, bad));
                assertFalse(linked.verify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, bad));

                (bool okC, bytes32 normC, bytes memory canonC) =
                    linked.verifyCanonical(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, bad);
                assertFalse(okC);
                assertEq(normC, bytes32(0));
                assertEq(canonC.length, 0);

                (bool okN, bytes32 normN, bytes32 scopedN) =
                    verifier.verifyNormalized(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, bad);
                assertFalse(okN);
                assertEq(normN, bytes32(0));
                assertEq(scopedN, bytes32(0));
            }
        }
        vm.clearMockedCalls();

        // 2. Compressed sign-bit flip on valid nonzero G2 signature: decompresses to exact independently computed (x, -y), verification returns false.
        bytes memory flippedSign = bytes(SIG_ONE_COMPRESSED);
        flippedSign[0] = bytes1(uint8(flippedSign[0]) ^ 0x20);
        assertEq(verifier.decompressSignature(flippedSign), SIG_ONE_UNCOMPRESSED_NEGATED);
        assertFalse(verifier.verify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, flippedSign));
        assertFalse(linked.verify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, flippedSign));
        {
            (bool ok, bytes32 norm, bytes memory canon) =
                verifier.verifyCanonical(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, flippedSign);
            assertFalse(ok);
            assertEq(norm, bytes32(0));
            assertEq(canon.length, 0);
        }
        {
            (bool ok, bytes32 norm, bytes32 scoped) =
                linked.verifyNormalized(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, flippedSign);
            assertFalse(ok);
            assertEq(norm, bytes32(0));
            assertEq(scoped, bytes32(0));
        }

        // 3. Uncompressed infinity (192 zero bytes) and off-curve uncompressed point through both facades.
        bytes memory infinity = new bytes(192);
        assertFalse(verifier.verify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, infinity));
        assertFalse(linked.verify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, infinity));
        {
            (bool ok, bytes32 norm, bytes memory canon) =
                linked.verifyCanonical(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, infinity);
            assertFalse(ok);
            assertEq(norm, bytes32(0));
            assertEq(canon.length, 0);
        }

        bytes memory offCurve = new bytes(192);
        offCurve[191] = 0x01;
        assertFalse(verifier.verify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, offCurve));
        assertFalse(linked.verify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, offCurve));
        {
            (bool ok, bytes32 norm, bytes32 scoped) =
                linked.verifyNormalized(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, offCurve);
            assertFalse(ok);
            assertEq(norm, bytes32(0));
            assertEq(scoped, bytes32(0));
        }
    }

    function testOversizedArgumentRejectedBeforeFullCopy() public {
        bytes memory oversized = new bytes(65_536);

        // Standalone oracle external boundaries reject a 64 KiB argument with 8,000 gas forwarded
        // for both `previousSignature` and `signature` positions independently.
        assertFalse(verifier.verify{gas: 8_000}(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, oversized));
        assertFalse(verifier.verify{gas: 8_000}(ROUND_ONE, oversized, SIG_ONE_COMPRESSED));
        assertFalse(verifier.safeVerify{gas: 8_000}(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, oversized));
        assertFalse(verifier.safeVerify{gas: 8_000}(ROUND_ONE, oversized, SIG_ONE_COMPRESSED));

        {
            (bool okC, bytes32 normC, bytes memory canonC) =
                verifier.verifyCanonical{gas: 8_000}(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, oversized);
            assertFalse(okC);
            assertEq(normC, bytes32(0));
            assertEq(canonC, bytes(""));
        }
        {
            (bool okC, bytes32 normC, bytes memory canonC) =
                verifier.verifyCanonical{gas: 8_000}(ROUND_ONE, oversized, SIG_ONE_COMPRESSED);
            assertFalse(okC);
            assertEq(normC, bytes32(0));
            assertEq(canonC, bytes(""));
        }
        {
            (bool okN, bytes32 normN, bytes32 scopedN) =
                verifier.verifyNormalized{gas: 8_000}(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, oversized);
            assertFalse(okN);
            assertEq(normN, bytes32(0));
            assertEq(scopedN, bytes32(0));
        }
        {
            (bool okN, bytes32 normN, bytes32 scopedN) =
                verifier.verifyNormalized{gas: 8_000}(ROUND_ONE, oversized, SIG_ONE_COMPRESSED);
            assertFalse(okN);
            assertEq(normN, bytes32(0));
            assertEq(scopedN, bytes32(0));
        }

        vm.expectRevert(LibBLSV2.InvalidCompressedG2Signature.selector);
        verifier.decompressSignature{gas: 8_000}(oversized);

        // Linked library external boundaries reject a 64 KiB argument with 8,000 gas forwarded
        // for both `previousSignature` and `signature` positions independently.
        IDrandVerifierDefaultV2 libIface = IDrandVerifierDefaultV2(address(DrandVerifierDefaultLibV2));
        assertFalse(libIface.verify{gas: 8_000}(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, oversized));
        assertFalse(libIface.verify{gas: 8_000}(ROUND_ONE, oversized, SIG_ONE_COMPRESSED));

        {
            (bool ok, bytes32 norm, bytes memory canon) =
                libIface.verifyCanonical{gas: 8_000}(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, oversized);
            assertFalse(ok);
            assertEq(norm, bytes32(0));
            assertEq(canon.length, 0);
        }
        {
            (bool ok, bytes32 norm, bytes memory canon) =
                libIface.verifyCanonical{gas: 8_000}(ROUND_ONE, oversized, SIG_ONE_COMPRESSED);
            assertFalse(ok);
            assertEq(norm, bytes32(0));
            assertEq(canon.length, 0);
        }
        {
            (bool ok, bytes32 norm, bytes32 scoped) =
                libIface.verifyNormalized{gas: 8_000}(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, oversized);
            assertFalse(ok);
            assertEq(norm, bytes32(0));
            assertEq(scoped, bytes32(0));
        }
        {
            (bool ok, bytes32 norm, bytes32 scoped) =
                libIface.verifyNormalized{gas: 8_000}(ROUND_ONE, oversized, SIG_ONE_COMPRESSED);
            assertFalse(ok);
            assertEq(norm, bytes32(0));
            assertEq(scoped, bytes32(0));
        }
        vm.expectRevert(LibBLSV2.InvalidCompressedG2Signature.selector);
        libIface.decompressSignature{gas: 8_000}(oversized);
    }

    function testVerifyReturnsFalseWithoutRevertingOnRepresentativeInvalidCompressedInputs() public view {
        // 1. 96 zero bytes (missing compression flag).
        bytes memory zeros = new bytes(96);
        assertFalse(verifier.verify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, zeros));
        assertFalse(linked.verify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, zeros));
        {
            (bool ok, bytes32 norm, bytes memory canon) =
                linked.verifyCanonical(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, zeros);
            assertFalse(ok);
            assertEq(norm, bytes32(0));
            assertEq(canon, bytes(""));
        }

        // 2. Missing compression flag on valid sig bytes.
        bytes memory missingFlag = bytes(SIG_ONE_COMPRESSED);
        missingFlag[0] = bytes1(uint8(missingFlag[0]) & 0x7f);
        assertFalse(verifier.verify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, missingFlag));
        assertFalse(verifier.safeVerify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, missingFlag));

        // 3. Infinity flag set.
        bytes memory infinityFlag = bytes(SIG_ONE_COMPRESSED);
        infinityFlag[0] = bytes1(uint8(infinityFlag[0]) | 0x40);
        assertFalse(verifier.verify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, infinityFlag));
        assertFalse(verifier.safeVerify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, infinityFlag));
        {
            (bool ok, bytes32 norm, bytes32 scoped) =
                linked.verifyNormalized(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, infinityFlag);
            assertFalse(ok);
            assertEq(norm, bytes32(0));
            assertEq(scoped, bytes32(0));
        }

        // 4. Non-canonical x1 == p.
        bytes memory nonCanonical = _compressedSignatureWithX1EqualFieldPrime();
        uint256 gasBefore = gasleft();
        assertFalse(verifier.verify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, nonCanonical));
        assertLt(gasBefore - gasleft(), 50_000);

        // 5. Independently verified invalid compressed G2 encoding: x = 0 + 0i has no corresponding y (N(4 + 4i) = 32 is non-square mod p).
        gasBefore = gasleft();
        assertFalse(verifier.verify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, OFF_CURVE_G2_COMPRESSED));
        assertLt(gasBefore - gasleft(), 80_000);
    }

    function testDecompressSignatureStillRevertsStrictlyOnMalformedCompressedInputs() public {
        assertEq(verifier.decompressSignature(SIG_ONE_COMPRESSED), SIG_ONE_UNCOMPRESSED);
        assertEq(linked.decompressSignature(SIG_TWO_COMPRESSED), SIG_TWO_UNCOMPRESSED);

        vm.expectRevert(LibBLSV2.InvalidCompressedG2Signature.selector);
        verifier.decompressSignature(hex"1234");

        vm.expectRevert(LibBLSV2.InvalidCompressedG2Signature.selector);
        linked.decompressSignature(new bytes(96));

        bytes memory infinityFlag = bytes(SIG_ONE_COMPRESSED);
        infinityFlag[0] = bytes1(uint8(infinityFlag[0]) | 0x40);
        vm.expectRevert(LibBLSV2.InvalidCompressedG2Signature.selector);
        verifier.decompressSignature(infinityFlag);

        bytes memory nonCanonical = _compressedSignatureWithX1EqualFieldPrime();
        vm.expectRevert(LibBLSV2.InvalidCompressedG2Signature.selector);
        verifier.decompressSignature(nonCanonical);

        vm.expectRevert(LibBLSV2.InvalidCompressedG2Signature.selector);
        verifier.decompressSignature(OFF_CURVE_G2_COMPRESSED);
    }

    function testScheduleHelpersBoundariesAndRoundOneDistinction() public {
        // Before genesis.
        assertEq(linked.roundAt(0), 0);
        assertEq(linked.roundAt(DEFAULT_GENESIS_TIMESTAMP - 1), 0);
        assertEq(linked.nextRoundAfter(0), 1);
        assertEq(linked.nextRoundAfter(DEFAULT_GENESIS_TIMESTAMP - 1), 1);

        // Round 1 exists on the schedule (GENESIS_TIMESTAMP), though verify* rejects round < 2.
        // Round 1 returns false both with its historical 32-byte genesis seed and with a substituted 96-byte predecessor.
        assertEq(linked.roundTimestamp(1), DEFAULT_GENESIS_TIMESTAMP);
        assertEq(linked.roundAt(DEFAULT_GENESIS_TIMESTAMP), 1);
        assertEq(linked.nextRoundAfter(DEFAULT_GENESIS_TIMESTAMP), 2);
        assertFalse(verifier.verify(1, HISTORICAL_ROUND_1_GENESIS_SEED, HISTORICAL_ROUND_1_SIG_COMPRESSED));
        assertFalse(linked.verify(1, HISTORICAL_ROUND_1_GENESIS_SEED, HISTORICAL_ROUND_1_SIG_COMPRESSED));
        assertFalse(verifier.verify(1, PREV_SIG_ONE_COMPRESSED, HISTORICAL_ROUND_1_SIG_COMPRESSED));
        assertFalse(linked.verify(1, PREV_SIG_ONE_COMPRESSED, HISTORICAL_ROUND_1_SIG_COMPRESSED));

        // Round 2 boundary.
        assertEq(linked.roundTimestamp(2), DEFAULT_GENESIS_TIMESTAMP + DEFAULT_PERIOD_SECONDS);
        assertEq(linked.roundAt(DEFAULT_GENESIS_TIMESTAMP + DEFAULT_PERIOD_SECONDS - 1), 1);
        assertEq(linked.roundAt(DEFAULT_GENESIS_TIMESTAMP + DEFAULT_PERIOD_SECONDS), 2);
        assertEq(linked.nextRoundAfter(DEFAULT_GENESIS_TIMESTAMP + DEFAULT_PERIOD_SECONDS), 3);

        // roundTimestamp(0) reverts with InvalidRound.
        vm.expectRevert(DrandVerifierDefaultV2.InvalidRound.selector);
        linked.roundTimestamp(0);

        // Max uint64 and overflow checks.
        uint256 maxRoundTs = linked.roundTimestamp(type(uint64).max);
        assertEq(linked.roundAt(maxRoundTs), type(uint64).max);

        vm.expectRevert(DrandVerifierDefaultV2.RoundOverflow.selector);
        linked.roundAt(maxRoundTs + DEFAULT_PERIOD_SECONDS);

        vm.expectRevert(DrandVerifierDefaultV2.RoundOverflow.selector);
        linked.nextRoundAfter(maxRoundTs);
    }

    function testPublicKeyAndMetadataAndInterfaceConsistency() public view {
        IDrandOracleDefaultV2 iface = IDrandOracleDefaultV2(address(verifier));
        LibBLSV2.PointG1 memory publicKey = iface.PUBLIC_KEY();

        assertEq(publicKey.x_hi, 0x068f005eb8e6e4ca0a47c8a77ceaa530);
        assertEq(publicKey.x_lo, 0x9a47978a7c71bc5cce96366b5d7a569937c529eeda66c7293784a9402801af31);
        assertEq(publicKey.y_hi, 0x026fa5eef143aaa17c53b3c150d96a18);
        assertEq(publicKey.y_lo, 0x051b718531af576803cfb9acf29b8774a8184e63c62da81ddf4d76fb0a65895c);

        assertEq(iface.CHAIN_HASH(), DEFAULT_CHAIN_HASH);
        assertEq(iface.SCHEME_ID(), DEFAULT_SCHEME_ID);
        assertEq(iface.DOMAIN_SEPARATOR(), DOMAIN_SEPARATOR);
        assertEq(iface.DRAND_API_REQUEST(), DEFAULT_DRAND_API_REQUEST);
        assertEq(
            iface.DRAND_API_REQUEST(), string.concat("https://api.drand.sh/v2/chains/", iface.CHAIN_HASH(), "/rounds/")
        );
        assertEq(iface.PERIOD_SECONDS(), DEFAULT_PERIOD_SECONDS);
        assertEq(iface.GENESIS_TIMESTAMP(), DEFAULT_GENESIS_TIMESTAMP);
        assertEq(iface.COMPRESSED_G2_SIG_LENGTH(), 96);
        assertEq(iface.UNCOMPRESSED_G2_SIG_LENGTH(), 192);
        assertEq(iface.deriveDrandRequest(ROUND_ONE), string.concat(DEFAULT_DRAND_API_REQUEST, "5997160"));
    }

    function testLinkedVerificationSharesNormalizedHashAndScopesChainHashPerConsumer() public {
        DefaultLinkedConsumerV2 first = new DefaultLinkedConsumerV2();
        DefaultLinkedConsumerV2 second = new DefaultLinkedConsumerV2();

        (bool firstVerified, bytes32 firstNormalized, bytes32 firstScoped) =
            first.verifyNormalized(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_COMPRESSED);
        (bool secondVerified, bytes32 secondNormalized, bytes32 secondScoped) =
            second.verifyNormalized(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_UNCOMPRESSED);

        bytes32 expectedNormalized = keccak256(abi.encodePacked(SIG_ONE_UNCOMPRESSED, ROUND_ONE));
        assertTrue(firstVerified);
        assertTrue(secondVerified);
        assertEq(firstNormalized, expectedNormalized);
        assertEq(firstNormalized, secondNormalized);
        assertTrue(firstScoped != secondScoped);
        assertEq(first.scopedHash(firstNormalized), firstScoped);
        assertEq(second.scopedHash(secondNormalized), secondScoped);

        (bool canonOk, bytes32 canonNorm, bytes memory canonBytes) =
            first.verifyCanonical(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_COMPRESSED);
        assertTrue(canonOk);
        assertEq(canonNorm, expectedNormalized);
        assertEq(canonBytes, SIG_ONE_UNCOMPRESSED);
    }

    function testVerifyAPIAndDrandAPIDefaultV2() public {
        bytes32 expectedNormOne = keccak256(abi.encodePacked(SIG_ONE_UNCOMPRESSED, ROUND_ONE));

        string memory validCompressedJson = string.concat(
            '{"round":5997160,"previous_signature":"', PREV_SIG_ONE_HEX, '","signature":"', SIG_ONE_COMPRESSED_HEX, '"}'
        );
        string memory validUpperJson = string.concat(
            '{"round":5997160,"previous_signature":"',
            PREV_SIG_ONE_HEX_UPPER,
            '","signature":"',
            SIG_ONE_COMPRESSED_HEX_UPPER,
            '"}'
        );
        string memory validUncompressedJson = string.concat(
            '{"round":5997160,"previous_signature":"',
            PREV_SIG_ONE_HEX,
            '","signature":"',
            SIG_ONE_UNCOMPRESSED_HEX,
            '"}'
        );
        string memory validRoundTwoJson = string.concat(
            '{"round":5997161,"previous_signature":"',
            SIG_ONE_COMPRESSED_HEX,
            '","signature":"',
            SIG_TWO_COMPRESSED_HEX,
            '"}'
        );

        // Matching round across compressed, uppercase, and uncompressed payloads.
        {
            (bool ok, bytes32 norm) = verifier.verifyAPI(ROUND_ONE, validCompressedJson);
            assertTrue(ok);
            assertEq(norm, expectedNormOne);
        }
        {
            (bool ok, bytes32 norm) = verifier.verifyAPI(ROUND_ONE, validUpperJson);
            assertTrue(ok);
            assertEq(norm, expectedNormOne);
        }
        {
            (bool ok, bytes32 norm) = verifier.verifyAPI(ROUND_ONE, validUncompressedJson);
            assertTrue(ok);
            assertEq(norm, expectedNormOne);
        }

        // Valid beacon for a DIFFERENT round must be rejected when bound to expectedRound.
        {
            (bool ok, bytes32 norm) = verifier.verifyAPI(ROUND_ONE, validRoundTwoJson);
            assertFalse(ok);
            assertEq(norm, bytes32(0));
        }

        // Unsupported expectedRound (< 2) rejected before parsing (even on malformed JSON).
        {
            (bool ok0, bytes32 norm0) = verifier.verifyAPI(0, "{malformed");
            assertFalse(ok0);
            assertEq(norm0, bytes32(0));
            (bool ok1, bytes32 norm1) = verifier.verifyAPI(1, "{malformed");
            assertFalse(ok1);
            assertEq(norm1, bytes32(0));
        }

        // Duplicate JSON keys: Solady JSONParserLib.at uses last identically spelled raw key,
        // while escaped key spellings are distinct lookup keys.
        {
            string memory dupValidLast = string.concat(
                '{"round":5997161,"round":5997160,"previous_signature":"',
                SIG_ONE_COMPRESSED_HEX,
                '","previous_signature":"',
                PREV_SIG_ONE_HEX,
                '","signature":"',
                SIG_TWO_COMPRESSED_HEX,
                '","signature":"',
                SIG_ONE_COMPRESSED_HEX,
                '"}'
            );
            (bool ok, bytes32 norm) = verifier.verifyAPI(ROUND_ONE, dupValidLast);
            assertTrue(ok);
            assertEq(norm, expectedNormOne);
        }
        {
            string memory dupEscapedTrailing = string.concat(
                '{"round":5997160,"\\u0072ound":5997161,"previous_signature":"',
                PREV_SIG_ONE_HEX,
                '","signature":"',
                SIG_ONE_COMPRESSED_HEX,
                '"}'
            );
            (bool ok, bytes32 norm) = verifier.verifyAPI(ROUND_ONE, dupEscapedTrailing);
            assertTrue(ok);
            assertEq(norm, expectedNormOne);
        }
        {
            string memory dupMismatchLast = string.concat(
                '{"round":5997160,"round":5997161,"previous_signature":"',
                PREV_SIG_ONE_HEX,
                '","signature":"',
                SIG_ONE_COMPRESSED_HEX,
                '"}'
            );
            (bool ok, bytes32 norm) = verifier.verifyAPI(ROUND_ONE, dupMismatchLast);
            assertFalse(ok);
            assertEq(norm, bytes32(0));
        }

        // uint64 overflow (2^64 + 5997160 = 18446744073715548776) must not wrap to ROUND_ONE.
        {
            string memory overflowJson = string.concat(
                '{"round":18446744073715548776,"previous_signature":"',
                PREV_SIG_ONE_HEX,
                '","signature":"',
                SIG_ONE_COMPRESSED_HEX,
                '"}'
            );
            (bool ok, bytes32 norm) = verifier.verifyAPI(ROUND_ONE, overflowJson);
            assertFalse(ok);
            assertEq(norm, bytes32(0));
        }

        // decodeAPIResponse rejects rounds 1 and 2^64 and accepts 2^64 - 1.
        {
            string memory maxJson = string.concat(
                '{"round":18446744073709551615,"previous_signature":"',
                PREV_SIG_ONE_HEX,
                '","signature":"',
                SIG_ONE_COMPRESSED_HEX,
                '"}'
            );
            (bool decodedMax, uint64 maxRound,,) = DrandAPIDefaultV2.decodeAPIResponse(maxJson);
            assertTrue(decodedMax);
            assertEq(maxRound, type(uint64).max);
        }
        {
            string memory roundOneJson = string.concat(
                '{"round":1,"previous_signature":"', PREV_SIG_ONE_HEX, '","signature":"', SIG_ONE_COMPRESSED_HEX, '"}'
            );
            (bool decodedOne, uint64 r1,,) = DrandAPIDefaultV2.decodeAPIResponse(roundOneJson);
            assertFalse(decodedOne);
            assertEq(r1, 0);
        }
        {
            string memory overflowDecodeJson = string.concat(
                '{"round":18446744073709551616,"previous_signature":"',
                PREV_SIG_ONE_HEX,
                '","signature":"',
                SIG_ONE_COMPRESSED_HEX,
                '"}'
            );
            (bool decodedOverflow, uint64 overflowRound,,) = DrandAPIDefaultV2.decodeAPIResponse(overflowDecodeJson);
            assertFalse(decodedOverflow);
            assertEq(overflowRound, 0);
        }

        // Direct decoder hex-length guard checks isolating `previous_signature` and `signature` separately.
        {
            string memory shortPrevOnly =
                string.concat('{"round":5997160,"previous_signature":"00","signature":"', SIG_ONE_COMPRESSED_HEX, '"}');
            (bool okShortPrev, bytes memory p1, bytes memory s1) =
                DrandAPIDefaultV2.decodeAPIResponseForRound(ROUND_ONE, shortPrevOnly);
            assertFalse(okShortPrev);
            assertEq(p1.length, 0);
            assertEq(s1.length, 0);

            string memory uncompressedPrevOnly = string.concat(
                '{"round":5997160,"previous_signature":"',
                SIG_ONE_UNCOMPRESSED_HEX,
                '","signature":"',
                SIG_ONE_COMPRESSED_HEX,
                '"}'
            );
            (bool okLongPrev, bytes memory p2, bytes memory s2) =
                DrandAPIDefaultV2.decodeAPIResponseForRound(ROUND_ONE, uncompressedPrevOnly);
            assertFalse(okLongPrev);
            assertEq(p2.length, 0);
            assertEq(s2.length, 0);

            string memory shortSigOnly =
                string.concat('{"round":5997160,"previous_signature":"', PREV_SIG_ONE_HEX, '","signature":"00"}');
            (bool okShortSig, bytes memory p3, bytes memory s3) =
                DrandAPIDefaultV2.decodeAPIResponseForRound(ROUND_ONE, shortSigOnly);
            assertFalse(okShortSig);
            assertEq(p3.length, 0);
            assertEq(s3.length, 0);

            string memory sig386Only = string.concat(
                '{"round":5997160,"previous_signature":"',
                PREV_SIG_ONE_HEX,
                '","signature":"',
                SIG_ONE_UNCOMPRESSED_HEX,
                '00"}'
            );
            (bool okLongSig, bytes memory p4, bytes memory s4) =
                DrandAPIDefaultV2.decodeAPIResponseForRound(ROUND_ONE, sig386Only);
            assertFalse(okLongSig);
            assertEq(p4.length, 0);
            assertEq(s4.length, 0);
        }

        // Missing previous_signature, wrong previous_signature hex-string length, and a non-hex signature character.
        {
            string memory missingPrev = string.concat('{"round":5997160,"signature":"', SIG_ONE_COMPRESSED_HEX, '"}');
            (bool ok, bytes32 norm) = verifier.verifyAPI(ROUND_ONE, missingPrev);
            assertFalse(ok);
            assertEq(norm, bytes32(0));
        }
        {
            string memory badPrevLen = string.concat(
                '{"round":5997160,"previous_signature":"176f93498eac9ca337150b46d21dd58673ea4e3581185f869672e59fa4cb390a","signature":"',
                SIG_ONE_COMPRESSED_HEX,
                '"}'
            );
            (bool ok, bytes32 norm) = verifier.verifyAPI(ROUND_ONE, badPrevLen);
            assertFalse(ok);
            assertEq(norm, bytes32(0));
        }
        {
            bytes memory nonHexSig = bytes(SIG_ONE_COMPRESSED_HEX);
            nonHexSig[191] = "z";
            string memory nonHexJson = string.concat(
                '{"round":5997160,"previous_signature":"', PREV_SIG_ONE_HEX, '","signature":"', string(nonHexSig), '"}'
            );
            (bool ok, bytes32 norm) = verifier.verifyAPI(ROUND_ONE, nonHexJson);
            assertFalse(ok);
            assertEq(norm, bytes32(0));
        }

        // Truncated JSON and a fractional JSON number for round revert with JSONParserLib.ParsingFailed.
        vm.expectRevert(JSONParserLib.ParsingFailed.selector);
        verifier.verifyAPI(ROUND_ONE, '{"round":5997160');

        vm.expectRevert(JSONParserLib.ParsingFailed.selector);
        verifier.verifyAPI(
            ROUND_ONE,
            string.concat(
                '{"round":5997160.5,"previous_signature":"',
                PREV_SIG_ONE_HEX,
                '","signature":"',
                SIG_ONE_COMPRESSED_HEX,
                '"}'
            )
        );

        // Exact 4 KiB adapter boundary: 4096 bytes succeeds, 4097 bytes rejects at the boundary;
        // a 64 KiB argument with 8,000 gas forwarded rejects before full calldata-to-memory copy.
        {
            string memory padded4096 = _padJsonToLength(validCompressedJson, 4096);
            assertEq(bytes(padded4096).length, 4096);
            (bool ok, bytes32 norm) = verifier.verifyAPI(ROUND_ONE, padded4096);
            assertTrue(ok);
            assertEq(norm, expectedNormOne);
        }
        {
            string memory padded4097 = _padJsonToLength(validCompressedJson, 4097);
            assertEq(bytes(padded4097).length, 4097);
            (bool ok, bytes32 norm) = verifier.verifyAPI(ROUND_ONE, padded4097);
            assertFalse(ok);
            assertEq(norm, bytes32(0));
        }
        {
            string memory huge = string(new bytes(65_536));
            (bool ok, bytes32 norm) = verifier.verifyAPI{gas: 8_000}(ROUND_ONE, huge);
            assertFalse(ok);
            assertEq(norm, bytes32(0));
        }
    }

    function testVerifyAndSafeVerifyRejectOnCurveNonSubgroupPoint() public view {
        bytes memory nonSubgroupCompressed =
            hex"800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001";
        bytes memory nonSubgroupUncompressed =
            hex"00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100cc12449be6ac4e7f367e7242250427c4fb4c39325d3164ad397c1837a90f0ea1a534757df374dd6569345eb41ed76e17faa6201231304f270b858dad9462089f2a5b83388e4b10773abc1eef6d193b9fce4e8ea2d9d28e3c3a315aa7de14ca";

        assertEq(verifier.decompressSignature(nonSubgroupCompressed), nonSubgroupUncompressed);
        assertFalse(verifier.verify{gas: 400_000}(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, nonSubgroupCompressed));
        assertFalse(verifier.verify{gas: 400_000}(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, nonSubgroupUncompressed));
        assertFalse(verifier.safeVerify{gas: 400_000}(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, nonSubgroupCompressed));
        assertFalse(linked.verify{gas: 400_000}(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, nonSubgroupCompressed));
    }

    function testSafeVerifyReturnsFalseWhenG2AddPrecompileCallFails() public {
        vm.mockCallRevert(address(0x0d), bytes(""), bytes("mocked"));
        vm.expectRevert(abi.encodeWithSelector(LibBLSV2.PrecompileFailed.selector, uint8(0x0d)));
        verifier.verify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_UNCOMPRESSED);
        assertFalse(verifier.safeVerify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_UNCOMPRESSED));
        vm.clearMockedCalls();
    }

    function testPrecompileFailClosedOnMalformedReturnSizesAndInvalidPairingWord() public {
        // 1. If PAIRING returns the word `2`, `verify` returns `false` and `verifyCanonical` returns `(false, 0, empty bytes)` (strict `out[0] == 1`).
        vm.mockCall(address(0x0f), bytes(""), abi.encode(uint256(2)));
        assertFalse(verifier.verify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_UNCOMPRESSED));
        {
            (bool ok, bytes32 norm, bytes memory canon) =
                linked.verifyCanonical(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_UNCOMPRESSED);
            assertFalse(ok);
            assertEq(norm, bytes32(0));
            assertEq(canon.length, 0);
        }
        vm.clearMockedCalls();

        // 2. `verify` returns `false` for empty or 31-byte output and for a revert carrying the 32-byte word `1`.
        //    For the word `1` plus one extra byte, `verifyNormalized` returns `(false, 0, 0)`.
        vm.mockCall(address(0x0f), bytes(""), bytes(""));
        assertFalse(verifier.verify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_UNCOMPRESSED));
        vm.clearMockedCalls();

        vm.mockCall(address(0x0f), bytes(""), new bytes(31));
        assertFalse(verifier.verify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_UNCOMPRESSED));
        vm.clearMockedCalls();

        vm.mockCall(address(0x0f), bytes(""), abi.encodePacked(uint256(1), uint8(0)));
        {
            (bool ok, bytes32 norm, bytes32 scoped) =
                verifier.verifyNormalized(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_UNCOMPRESSED);
            assertFalse(ok);
            assertEq(norm, bytes32(0));
            assertEq(scoped, bytes32(0));
        }
        vm.clearMockedCalls();

        vm.mockCallRevert(address(0x0f), bytes(""), abi.encode(uint256(1)));
        assertFalse(verifier.verify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_UNCOMPRESSED));
        vm.clearMockedCalls();

        // 3. If MODEXP returns empty, 63B, or 65B data, `verify` reverts with PrecompileFailed(0x05).
        vm.mockCall(address(0x05), bytes(""), bytes(""));
        vm.expectRevert(abi.encodeWithSelector(LibBLSV2.PrecompileFailed.selector, uint8(0x05)));
        verifier.verify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_COMPRESSED);
        assertFalse(verifier.safeVerify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_COMPRESSED));
        vm.clearMockedCalls();

        vm.mockCall(address(0x05), bytes(""), new bytes(63));
        vm.expectRevert(abi.encodeWithSelector(LibBLSV2.PrecompileFailed.selector, uint8(0x05)));
        verifier.verify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_UNCOMPRESSED);
        vm.clearMockedCalls();

        vm.mockCall(address(0x05), bytes(""), new bytes(65));
        vm.expectRevert(abi.encodeWithSelector(LibBLSV2.PrecompileFailed.selector, uint8(0x05)));
        verifier.verify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_UNCOMPRESSED);
        vm.clearMockedCalls();

        // 4. BLS12_MAP_FP2_TO_G2 (0x11): target first map call and second map call independently (leaving the other unmocked).
        bytes memory firstMapInput = _defaultMapInput(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, 0);
        bytes memory secondMapInput = _defaultMapInput(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, 128);

        vm.mockCall(address(0x11), firstMapInput, bytes(""));
        vm.expectRevert(abi.encodeWithSelector(LibBLSV2.PrecompileFailed.selector, uint8(0x11)));
        verifier.verify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_UNCOMPRESSED);
        assertFalse(verifier.safeVerify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_UNCOMPRESSED));
        vm.clearMockedCalls();

        vm.mockCall(address(0x11), firstMapInput, new bytes(255));
        vm.expectRevert(abi.encodeWithSelector(LibBLSV2.PrecompileFailed.selector, uint8(0x11)));
        verifier.verify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_UNCOMPRESSED);
        vm.clearMockedCalls();

        vm.mockCall(address(0x11), firstMapInput, new bytes(257));
        vm.expectRevert(abi.encodeWithSelector(LibBLSV2.PrecompileFailed.selector, uint8(0x11)));
        verifier.verify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_UNCOMPRESSED);
        vm.clearMockedCalls();

        vm.mockCall(address(0x11), secondMapInput, bytes(""));
        vm.expectRevert(abi.encodeWithSelector(LibBLSV2.PrecompileFailed.selector, uint8(0x11)));
        verifier.verify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_UNCOMPRESSED);
        vm.clearMockedCalls();

        vm.mockCall(address(0x11), secondMapInput, new bytes(255));
        vm.expectRevert(abi.encodeWithSelector(LibBLSV2.PrecompileFailed.selector, uint8(0x11)));
        verifier.verify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_UNCOMPRESSED);
        vm.clearMockedCalls();

        vm.mockCall(address(0x11), secondMapInput, new bytes(257));
        vm.expectRevert(abi.encodeWithSelector(LibBLSV2.PrecompileFailed.selector, uint8(0x11)));
        verifier.verify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_UNCOMPRESSED);
        vm.clearMockedCalls();

        // 5. If BLS12_G2ADD (0x0d) returns empty, 255B, or 257B data, `verify` reverts with PrecompileFailed(0x0d).
        vm.mockCall(address(0x0d), bytes(""), bytes(""));
        vm.expectRevert(abi.encodeWithSelector(LibBLSV2.PrecompileFailed.selector, uint8(0x0d)));
        verifier.verify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_UNCOMPRESSED);
        assertFalse(verifier.safeVerify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_UNCOMPRESSED));
        vm.clearMockedCalls();

        vm.mockCall(address(0x0d), bytes(""), new bytes(255));
        vm.expectRevert(abi.encodeWithSelector(LibBLSV2.PrecompileFailed.selector, uint8(0x0d)));
        verifier.verify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_UNCOMPRESSED);
        vm.clearMockedCalls();

        vm.mockCall(address(0x0d), bytes(""), new bytes(257));
        vm.expectRevert(abi.encodeWithSelector(LibBLSV2.PrecompileFailed.selector, uint8(0x0d)));
        verifier.verify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_UNCOMPRESSED);
        vm.clearMockedCalls();
    }

    /// forge-config: default.fuzz.runs = 32
    function testFuzzVerifyReturnsFalseWithoutRevertingOnBitFlippedCompressed(uint8 index, uint8 mask) public view {
        vm.assume(mask != 0);
        bytes memory tampered = bytes(SIG_ONE_COMPRESSED);
        uint256 i = bound(uint256(index), 0, tampered.length - 1);
        tampered[i] = bytes1(uint8(tampered[i]) ^ mask);

        assertFalse(verifier.verify{gas: 500_000}(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, tampered));
    }

    /// forge-config: default.fuzz.runs = 32
    function testFuzzVerifyReturnsFalseWithoutRevertingOnBitFlippedUncompressed(uint8 index, uint8 mask) public view {
        vm.assume(mask != 0);
        bytes memory tampered = bytes(SIG_ONE_UNCOMPRESSED);
        uint256 i = bound(uint256(index), 0, tampered.length - 1);
        tampered[i] = bytes1(uint8(tampered[i]) ^ mask);

        assertFalse(verifier.verify{gas: 500_000}(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, tampered));
    }

    /// forge-config: default.fuzz.runs = 32
    function testFuzzVerifyReturnsFalseWithoutRevertingOnBitFlippedPreviousSignature(uint8 index, uint8 mask)
        public
        view
    {
        vm.assume(mask != 0);
        bytes memory tamperedPrev = bytes(PREV_SIG_ONE_COMPRESSED);
        uint256 i = bound(uint256(index), 0, tamperedPrev.length - 1);
        tamperedPrev[i] = bytes1(uint8(tamperedPrev[i]) ^ mask);

        assertFalse(verifier.verify{gas: 500_000}(ROUND_ONE, tamperedPrev, SIG_ONE_UNCOMPRESSED));
    }

    function testVerifyAcceptsLatestLiveDefaultRoundViaFFI() public {
        string memory response = _fetchLatestDefaultRoundApiResponse();
        (bool decoded, uint64 round, bytes memory previousSig, bytes memory signature) =
            DrandAPIDefaultV2.decodeAPIResponse(response);
        assertTrue(decoded);
        assertTrue(verifier.verify(round, previousSig, signature));
        assertTrue(linked.verify(round, previousSig, signature));

        (bool canonOk, bytes32 expectedNorm,) = verifier.verifyCanonical(round, previousSig, signature);
        assertTrue(canonOk);

        (bool apiOk, bytes32 apiNorm) = verifier.verifyAPI(round, response);
        assertTrue(apiOk);
        assertEq(apiNorm, expectedNorm);

        (bool mismatchOk, bytes32 mismatchNorm) = verifier.verifyAPI(round + 1, response);
        assertFalse(mismatchOk);
        assertEq(mismatchNorm, bytes32(0));
    }

    function _fetchLatestDefaultRoundApiResponse() internal returns (string memory) {
        string[] memory command = new string[](3);
        command[0] = "curl";
        command[1] = "-fsSL";
        command[2] = string.concat("https://api.drand.sh/v2/chains/", DEFAULT_CHAIN_HASH, "/rounds/latest");
        return string(vm.ffi(command));
    }

    function _defaultMapInput(uint64 round, bytes memory previousSig, uint256 offset)
        internal
        view
        returns (bytes memory slice)
    {
        bytes memory uniformBytes = LibBLSV2._expandMsg(
            bytes(DrandVerifierDefaultV2.DST),
            abi.encodePacked(DrandVerifierDefaultV2.roundMessageHash(round, previousSig)),
            256
        );
        LibBLSV2._modPInPlace(uniformBytes, offset);
        LibBLSV2._modPInPlace(uniformBytes, offset + 64);
        slice = new bytes(128);
        for (uint256 i = 0; i < 128; i++) {
            slice[i] = uniformBytes[offset + i];
        }
    }

    function _padJsonToLength(string memory json, uint256 targetLength) internal pure returns (string memory) {
        bytes memory src = bytes(json);
        require(targetLength >= src.length, "target too short");
        bytes memory out = new bytes(targetLength);
        for (uint256 i = 0; i < src.length; i++) {
            out[i] = src[i];
        }
        for (uint256 i = src.length; i < targetLength; i++) {
            out[i] = " ";
        }
        return string(out);
    }

    function _compressedSignatureWithX1EqualFieldPrime() internal pure returns (bytes memory signature) {
        signature = new bytes(96);
        uint128 x1HiWithCompressedFlag = FIELD_P_HI | 0x80000000000000000000000000000000;
        assembly {
            mstore(add(signature, 0x20), shl(128, x1HiWithCompressedFlag))
            mstore(add(signature, 0x30), FIELD_P_LO)
        }
    }
}
