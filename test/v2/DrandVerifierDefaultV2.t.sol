// SPDX-License-Identifier: VPL
pragma solidity ^0.8.27;

import {Test} from "../../lib/forge-std/src/Test.sol";
import {JSONParserLib} from "../../lib/solady/src/utils/JSONParserLib.sol";

import {DrandOracleDefaultV2} from "../../src/v2/oracles/DrandOracleDefaultV2.sol";
import {IDrandOracleDefaultV2} from "../../src/v2/interfaces/IDrandOracleDefaultV2.sol";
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

    uint64 internal constant ROUND_ONE = 5997160;
    bytes internal constant PREV_SIG_ONE_COMPRESSED =
        hex"8e7aa8858ef2bea93d8ef4070dfe61b812a1f627723774f5516caf2f281039b21f315dedcb949a16ccf02476fc7c0ce909f4d37fbc46736c5ad5c9c2594fa92569ed0b86c9d131e4857f65294b1a7497d00a51eda1f0e83297c162ce642f7409";
    bytes internal constant SIG_ONE_COMPRESSED =
        hex"a10b5b313e7b86a17a7007cb20efd71859f9013dca2103e577e6592f44a2ef99e5911a55c81451713177744273f8ad170b5362d3dc75a50aaf7d93215e370cdf875da83f5aedaf9c2dc0a9492672f7865314df86999deb706ce08a0c5bd63598";
    bytes internal constant SIG_ONE_UNCOMPRESSED =
        hex"010b5b313e7b86a17a7007cb20efd71859f9013dca2103e577e6592f44a2ef99e5911a55c81451713177744273f8ad170b5362d3dc75a50aaf7d93215e370cdf875da83f5aedaf9c2dc0a9492672f7865314df86999deb706ce08a0c5bd635980f9a1d326c1c9c4febdd6c9c0b3c1fa7d76ecdc2ded95077b9c2fe3a39f100860cbd5d9ed9a58fec9653a551bc41c41d08624c6799d867638a3f7418e2119bcd9c68ad3602b85d51f45e9601e8221647d7745dba9528c2caff050ce5557224e1";

    uint64 internal constant ROUND_TWO = 5997161;
    bytes internal constant PREV_SIG_TWO_COMPRESSED =
        hex"a10b5b313e7b86a17a7007cb20efd71859f9013dca2103e577e6592f44a2ef99e5911a55c81451713177744273f8ad170b5362d3dc75a50aaf7d93215e370cdf875da83f5aedaf9c2dc0a9492672f7865314df86999deb706ce08a0c5bd63598";
    bytes internal constant SIG_TWO_COMPRESSED =
        hex"995ea514d3b495c018c66e53f90fbe7f6e5873d0c0c4be20590fe02b607f6613de7f8baaa47681c1bd16715cf1366bad0c1c3519e792767cf83aa2b7dd8d934ed449388e969572e012e7335af08a165080ebbc67449f1e5b9e6afb8f0dfa1045";
    bytes internal constant SIG_TWO_UNCOMPRESSED =
        hex"195ea514d3b495c018c66e53f90fbe7f6e5873d0c0c4be20590fe02b607f6613de7f8baaa47681c1bd16715cf1366bad0c1c3519e792767cf83aa2b7dd8d934ed449388e969572e012e7335af08a165080ebbc67449f1e5b9e6afb8f0dfa1045097e27ed7a8b89e5bf450c1632423d1753d579d5e0ef85b10c2825afafdb589e1b4062fc75dc9c41f8c01932aa5f0bd0154e72d7d619a5318f437ab53604674a478141abf87ff8f0c1aa2c7da4d42a5049cef096a07216713967040a00fd565f";

    // Independently verified off-curve compressed G2 point: x = 0 + 0i -> x^3 + 4(1+i) = 4 + 4i,
    // norm N(4 + 4i) = 32, Legendre(32 / p) = Legendre(2 / p) = -1 (p == 3 mod 8), so no Fp2 square root exists.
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

        assertTrue(verifier.verify(ROUND_TWO, PREV_SIG_TWO_COMPRESSED, SIG_TWO_UNCOMPRESSED));
        assertTrue(verifier.verify(ROUND_TWO, PREV_SIG_TWO_COMPRESSED, SIG_TWO_COMPRESSED));
        assertTrue(linked.verify(ROUND_TWO, PREV_SIG_TWO_COMPRESSED, SIG_TWO_COMPRESSED));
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

    function testOversizedWrongLengthCalldataRejectsBeforeMemoryCopy() public {
        bytes memory oversized = new bytes(65_536);

        // Standalone oracle external boundaries reject 64 KiB wrong-length calldata within 8,000 gas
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

        // Linked library external boundaries reject 64 KiB wrong-length calldata directly within 8,000 gas
        // for both `previousSig` and `sig` positions independently.
        address lib = address(DrandVerifierDefaultLibV2);
        {
            (bool callOk, bytes memory ret) = lib.staticcall{gas: 8_000}(
                abi.encodeWithSelector(
                    DrandVerifierDefaultLibV2.verify.selector, ROUND_ONE, PREV_SIG_ONE_COMPRESSED, oversized
                )
            );
            assertTrue(callOk);
            assertFalse(abi.decode(ret, (bool)));
        }
        {
            (bool callOk, bytes memory ret) = lib.staticcall{gas: 8_000}(
                abi.encodeWithSelector(
                    DrandVerifierDefaultLibV2.verify.selector, ROUND_ONE, oversized, SIG_ONE_COMPRESSED
                )
            );
            assertTrue(callOk);
            assertFalse(abi.decode(ret, (bool)));
        }
        {
            (bool callOk, bytes memory ret) = lib.staticcall{gas: 8_000}(
                abi.encodeWithSelector(
                    DrandVerifierDefaultLibV2.verifyCanonical.selector, ROUND_ONE, PREV_SIG_ONE_COMPRESSED, oversized
                )
            );
            assertTrue(callOk);
            (bool ok, bytes32 norm, bytes memory canon) = abi.decode(ret, (bool, bytes32, bytes));
            assertFalse(ok);
            assertEq(norm, bytes32(0));
            assertEq(canon.length, 0);
        }
        {
            (bool callOk, bytes memory ret) = lib.staticcall{gas: 8_000}(
                abi.encodeWithSelector(
                    DrandVerifierDefaultLibV2.verifyCanonical.selector, ROUND_ONE, oversized, SIG_ONE_COMPRESSED
                )
            );
            assertTrue(callOk);
            (bool ok, bytes32 norm, bytes memory canon) = abi.decode(ret, (bool, bytes32, bytes));
            assertFalse(ok);
            assertEq(norm, bytes32(0));
            assertEq(canon.length, 0);
        }
        {
            (bool callOk, bytes memory ret) = lib.staticcall{gas: 8_000}(
                abi.encodeWithSelector(
                    DrandVerifierDefaultLibV2.verifyNormalized.selector, ROUND_ONE, PREV_SIG_ONE_COMPRESSED, oversized
                )
            );
            assertTrue(callOk);
            (bool ok, bytes32 norm, bytes32 scoped) = abi.decode(ret, (bool, bytes32, bytes32));
            assertFalse(ok);
            assertEq(norm, bytes32(0));
            assertEq(scoped, bytes32(0));
        }
        {
            (bool callOk, bytes memory ret) = lib.staticcall{gas: 8_000}(
                abi.encodeWithSelector(
                    DrandVerifierDefaultLibV2.verifyNormalized.selector, ROUND_ONE, oversized, SIG_ONE_COMPRESSED
                )
            );
            assertTrue(callOk);
            (bool ok, bytes32 norm, bytes32 scoped) = abi.decode(ret, (bool, bytes32, bytes32));
            assertFalse(ok);
            assertEq(norm, bytes32(0));
            assertEq(scoped, bytes32(0));
        }
        {
            (bool callOk, bytes memory ret) = lib.staticcall{gas: 8_000}(
                abi.encodeWithSelector(DrandVerifierDefaultLibV2.decompressSignature.selector, oversized)
            );
            assertFalse(callOk);
            assertEq(ret, abi.encodeWithSelector(LibBLSV2.InvalidCompressedG2Signature.selector));
        }
    }

    function testVerifyReturnsFalseWithoutRevertingOnAllMalformedCompressedEncodings() public view {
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

        // 5. Independently verified off-curve compressed G2 point (x = 0 + 0i, N(4 + 4i) = 32 is non-square mod p).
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

        // Round 1 exists on the schedule (GENESIS_TIMESTAMP), though verify requires 96B previousSignature (rounds >= 2).
        assertEq(linked.roundTimestamp(1), DEFAULT_GENESIS_TIMESTAMP);
        assertEq(linked.roundAt(DEFAULT_GENESIS_TIMESTAMP), 1);
        assertEq(linked.nextRoundAfter(DEFAULT_GENESIS_TIMESTAMP), 2);
        assertFalse(verifier.verify(1, new bytes(32), SIG_ONE_COMPRESSED));

        // Round 2 boundary.
        assertEq(linked.roundTimestamp(2), DEFAULT_GENESIS_TIMESTAMP + DEFAULT_PERIOD_SECONDS);
        assertEq(linked.roundAt(DEFAULT_GENESIS_TIMESTAMP + DEFAULT_PERIOD_SECONDS - 1), 1);
        assertEq(linked.roundAt(DEFAULT_GENESIS_TIMESTAMP + DEFAULT_PERIOD_SECONDS), 2);
        assertEq(linked.nextRoundAfter(DEFAULT_GENESIS_TIMESTAMP + DEFAULT_PERIOD_SECONDS), 3);

        // Round 0 reverts strictly.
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

    function testLinkedVerificationScopesHashesToEachConsumer() public {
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

    function testVerifyAPIAndDrandAPIDefaultV2() public view {
        string memory validJson = string.concat(
            '{"round":5997160,"previous_signature":"',
            "8e7aa8858ef2bea93d8ef4070dfe61b812a1f627723774f5516caf2f281039b21f315dedcb949a16ccf02476fc7c0ce909f4d37fbc46736c5ad5c9c2594fa92569ed0b86c9d131e4857f65294b1a7497d00a51eda1f0e83297c162ce642f7409",
            '","signature":"',
            "a10b5b313e7b86a17a7007cb20efd71859f9013dca2103e577e6592f44a2ef99e5911a55c81451713177744273f8ad170b5362d3dc75a50aaf7d93215e370cdf875da83f5aedaf9c2dc0a9492672f7865314df86999deb706ce08a0c5bd63598",
            '"}'
        );
        assertTrue(verifier.verifyAPI(validJson));

        (bool decodedOverflow, uint64 overflowRound,,) = DrandAPIDefaultV2.decodeAPIResponse(
            '{"round":18446744073709551616,"previous_signature":"00","signature":"00"}'
        );
        assertFalse(decodedOverflow);
        assertEq(overflowRound, 0);

        assertFalse(verifier.verifyAPI('{"round":5997160,"signature":"00"}'));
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
        vm.mockCallRevert(address(0x0d), bytes4(0x00000000), bytes("mocked"));
        vm.expectRevert(bytes("g2add failed"));
        verifier.verify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_UNCOMPRESSED);
        assertFalse(verifier.safeVerify(ROUND_ONE, PREV_SIG_ONE_COMPRESSED, SIG_ONE_UNCOMPRESSED));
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

    function testVerifyAcceptsLatestLiveDefaultRoundViaFFI() public {
        string memory response = _fetchLatestDefaultRoundApiResponse();
        (bool decoded, uint64 round, bytes memory previousSig, bytes memory signature) =
            DrandAPIDefaultV2.decodeAPIResponse(response);
        assertTrue(decoded);
        assertTrue(verifier.verify(round, previousSig, signature));
        assertTrue(linked.verify(round, previousSig, signature));
        assertTrue(verifier.verifyAPI(response));
    }

    function _fetchLatestDefaultRoundApiResponse() internal returns (string memory) {
        string[] memory command = new string[](3);
        command[0] = "curl";
        command[1] = "-fsSL";
        command[2] = string.concat("https://api.drand.sh/v2/chains/", DEFAULT_CHAIN_HASH, "/rounds/latest");
        return string(vm.ffi(command));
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
