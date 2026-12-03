// SPDX-License-Identifier: VPL
pragma solidity ^0.8.27;

import {Test} from "../../lib/forge-std/src/Test.sol";

import {DrandVerifierQuicknetV2} from "../../src/v2/verifiers/DrandVerifierQuicknetV2.sol";
import {DrandVerifierDefaultV2} from "../../src/v2/verifiers/DrandVerifierDefaultV2.sol";
import {LibBLSV2} from "../../src/v2/utils/LibBLSV2.sol";
import {LibBLSV2Harness} from "./utils/LibBLSV2Harness.sol";
import {DrandQuicknetVectors} from "./vectors/DrandQuicknetVectors.sol";

contract LibBLSV2Test is Test {
    LibBLSV2Harness internal harness;

    bytes internal constant DST_G1 = bytes("BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_");
    bytes internal constant DST_G2 = bytes("BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_");

    uint64 internal constant QUICKNET_ROUND_ONE = DrandQuicknetVectors.ROUND_0;
    bytes internal constant QUICKNET_SIG_ONE_COMPRESSED = DrandQuicknetVectors.COMPRESSED_0;
    bytes internal constant QUICKNET_SIG_ONE_UNCOMPRESSED = DrandQuicknetVectors.UNCOMPRESSED_0;

    uint64 internal constant DEFAULT_ROUND_ONE = 5997160;
    bytes internal constant PREV_SIG_ONE_COMPRESSED =
        hex"8e7aa8858ef2bea93d8ef4070dfe61b812a1f627723774f5516caf2f281039b21f315dedcb949a16ccf02476fc7c0ce909f4d37fbc46736c5ad5c9c2594fa92569ed0b86c9d131e4857f65294b1a7497d00a51eda1f0e83297c162ce642f7409";
    bytes internal constant DEFAULT_SIG_ONE_COMPRESSED =
        hex"a10b5b313e7b86a17a7007cb20efd71859f9013dca2103e577e6592f44a2ef99e5911a55c81451713177744273f8ad170b5362d3dc75a50aaf7d93215e370cdf875da83f5aedaf9c2dc0a9492672f7865314df86999deb706ce08a0c5bd63598";
    bytes internal constant DEFAULT_SIG_ONE_UNCOMPRESSED =
        hex"010b5b313e7b86a17a7007cb20efd71859f9013dca2103e577e6592f44a2ef99e5911a55c81451713177744273f8ad170b5362d3dc75a50aaf7d93215e370cdf875da83f5aedaf9c2dc0a9492672f7865314df86999deb706ce08a0c5bd635980f9a1d326c1c9c4febdd6c9c0b3c1fa7d76ecdc2ded95077b9c2fe3a39f100860cbd5d9ed9a58fec9653a551bc41c41d08624c6799d867638a3f7418e2119bcd9c68ad3602b85d51f45e9601e8221647d7745dba9528c2caff050ce5557224e1";

    uint128 internal constant P_HI = 0x1a0111ea397fe69a4b1ba7b6434bacd7;
    uint256 internal constant P_LO = 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab;

    function setUp() public {
        harness = new LibBLSV2Harness();
    }

    function testG1AndG2MarshalUnmarshalKnownAnswerVectors() public view {
        // Known-answer G1 limb extraction from QUICKNET_SIG_ONE_UNCOMPRESSED.
        LibBLSV2.PointG1 memory g1 = harness.g1Unmarshal(QUICKNET_SIG_ONE_UNCOMPRESSED);
        assertEq(g1.x_hi, 0x0d2c8bbc37170dbacc5e280a21d4e195);
        assertEq(g1.x_lo, 0xcff5f32a19fd6a58633fa4e4670478b5fb39bc13dd8f8c4372c5a76191198ac5);
        assertEq(g1.y_hi, 0x0823ff37364b4060af65c7ec4dde05a4);
        assertEq(g1.y_lo, 0x28e4a444713680d95c34a4b109f112af1792643c742b75d85940c4bdcfdfbfa1);
        assertEq(harness.g1Marshal(g1), QUICKNET_SIG_ONE_UNCOMPRESSED);

        // Known-answer G2 limb extraction (x1, x0, y1, y0) from DEFAULT_SIG_ONE_UNCOMPRESSED.
        LibBLSV2.PointG2 memory g2 = harness.g2Unmarshal(DEFAULT_SIG_ONE_UNCOMPRESSED);
        assertEq(g2.x1_hi, 0x010b5b313e7b86a17a7007cb20efd718);
        assertEq(g2.x1_lo, 0x59f9013dca2103e577e6592f44a2ef99e5911a55c81451713177744273f8ad17);
        assertEq(g2.x0_hi, 0x0b5362d3dc75a50aaf7d93215e370cdf);
        assertEq(g2.x0_lo, 0x875da83f5aedaf9c2dc0a9492672f7865314df86999deb706ce08a0c5bd63598);
        assertEq(g2.y1_hi, 0x0f9a1d326c1c9c4febdd6c9c0b3c1fa7);
        assertEq(g2.y1_lo, 0xd76ecdc2ded95077b9c2fe3a39f100860cbd5d9ed9a58fec9653a551bc41c41d);
        assertEq(g2.y0_hi, 0x08624c6799d867638a3f7418e2119bcd);
        assertEq(g2.y0_lo, 0x9c68ad3602b85d51f45e9601e8221647d7745dba9528c2caff050ce5557224e1);
        assertEq(harness.g2Marshal(g2), DEFAULT_SIG_ONE_UNCOMPRESSED);

        // Verify EIP-2537 pairing word order is (x0, x1, y0, y1).
        uint256[8] memory words = harness.pointG2ToPairingWords(g2);
        assertEq(words[0], uint256(g2.x0_hi));
        assertEq(words[1], g2.x0_lo);
        assertEq(words[2], uint256(g2.x1_hi));
        assertEq(words[3], g2.x1_lo);
        assertEq(words[4], uint256(g2.y0_hi));
        assertEq(words[5], g2.y0_lo);
        assertEq(words[6], uint256(g2.y1_hi));
        assertEq(words[7], g2.y1_lo);
    }

    function testUnmarshalRevertsOnInvalidUncompressedLength() public {
        vm.expectRevert(LibBLSV2.InvalidUncompressedG1Length.selector);
        harness.g1Unmarshal(hex"1234");

        vm.expectRevert(LibBLSV2.InvalidUncompressedG2Length.selector);
        harness.g2Unmarshal(hex"1234");
    }

    function testTryG1UnmarshalCompressedReturnsFalseAndStrictReverts() public {
        (bool ok, LibBLSV2.PointG1 memory valid) = harness.tryG1UnmarshalCompressed(QUICKNET_SIG_ONE_COMPRESSED);
        assertTrue(ok);
        assertEq(harness.g1Marshal(valid), QUICKNET_SIG_ONE_UNCOMPRESSED);

        // Invalid length.
        (bool okLen,) = harness.tryG1UnmarshalCompressed(hex"1234");
        assertFalse(okLen);
        vm.expectRevert(LibBLSV2.InvalidCompressedG1Signature.selector);
        harness.g1UnmarshalCompressed(hex"1234");

        // Missing compressed flag.
        bytes memory noFlag = bytes(QUICKNET_SIG_ONE_COMPRESSED);
        noFlag[0] = bytes1(uint8(noFlag[0]) & 0x7f);
        (bool okFlag,) = harness.tryG1UnmarshalCompressed(noFlag);
        assertFalse(okFlag);
        vm.expectRevert(LibBLSV2.InvalidCompressedG1Signature.selector);
        harness.g1UnmarshalCompressed(noFlag);

        // Infinity flag.
        bytes memory inf = bytes(QUICKNET_SIG_ONE_COMPRESSED);
        inf[0] = bytes1(uint8(inf[0]) | 0x40);
        (bool okInf,) = harness.tryG1UnmarshalCompressed(inf);
        assertFalse(okInf);
        vm.expectRevert(LibBLSV2.InvalidCompressedG1Signature.selector);
        harness.g1UnmarshalCompressed(inf);

        // Non-canonical x == p.
        bytes memory nonCanon = _compressedG1WithXEqualFieldPrime();
        (bool okCanon,) = harness.tryG1UnmarshalCompressed(nonCanon);
        assertFalse(okCanon);
        vm.expectRevert(LibBLSV2.InvalidCompressedG1Signature.selector);
        harness.g1UnmarshalCompressed(nonCanon);
    }

    function testTryG2UnmarshalCompressedReturnsFalseAndStrictReverts() public {
        (bool ok, LibBLSV2.PointG2 memory valid) = harness.tryG2UnmarshalCompressed(DEFAULT_SIG_ONE_COMPRESSED);
        assertTrue(ok);
        assertEq(harness.g2Marshal(valid), DEFAULT_SIG_ONE_UNCOMPRESSED);

        (bool okLen,) = harness.tryG2UnmarshalCompressed(hex"1234");
        assertFalse(okLen);
        vm.expectRevert(LibBLSV2.InvalidCompressedG2Signature.selector);
        harness.g2UnmarshalCompressed(hex"1234");

        bytes memory noFlag = bytes(DEFAULT_SIG_ONE_COMPRESSED);
        noFlag[0] = bytes1(uint8(noFlag[0]) & 0x7f);
        (bool okFlag,) = harness.tryG2UnmarshalCompressed(noFlag);
        assertFalse(okFlag);
        vm.expectRevert(LibBLSV2.InvalidCompressedG2Signature.selector);
        harness.g2UnmarshalCompressed(noFlag);

        bytes memory inf = bytes(DEFAULT_SIG_ONE_COMPRESSED);
        inf[0] = bytes1(uint8(inf[0]) | 0x40);
        (bool okInf,) = harness.tryG2UnmarshalCompressed(inf);
        assertFalse(okInf);
        vm.expectRevert(LibBLSV2.InvalidCompressedG2Signature.selector);
        harness.g2UnmarshalCompressed(inf);

        bytes memory nonCanonX1 = _compressedG2WithX1EqualFieldPrime();
        (bool okX1,) = harness.tryG2UnmarshalCompressed(nonCanonX1);
        assertFalse(okX1);
        vm.expectRevert(LibBLSV2.InvalidCompressedG2Signature.selector);
        harness.g2UnmarshalCompressed(nonCanonX1);

        bytes memory nonCanonX0 = _compressedG2WithX0EqualFieldPrime();
        (bool okX0,) = harness.tryG2UnmarshalCompressed(nonCanonX0);
        assertFalse(okX0);
        vm.expectRevert(LibBLSV2.InvalidCompressedG2Signature.selector);
        harness.g2UnmarshalCompressed(nonCanonX0);
    }

    function testVerifyQuicknetAndDefaultKnownVectors() public view {
        assertTrue(
            harness.verifyQuicknetSignature(
                QUICKNET_SIG_ONE_COMPRESSED,
                DrandVerifierQuicknetV2.PUBLIC_KEY(),
                DST_G1,
                DrandVerifierQuicknetV2.roundMessageHash(QUICKNET_ROUND_ONE)
            )
        );
        assertTrue(
            harness.verifyQuicknetSignature(
                QUICKNET_SIG_ONE_UNCOMPRESSED,
                DrandVerifierQuicknetV2.PUBLIC_KEY(),
                DST_G1,
                DrandVerifierQuicknetV2.roundMessageHash(QUICKNET_ROUND_ONE)
            )
        );
        assertTrue(
            harness.verifyDefaultSignature(
                DEFAULT_SIG_ONE_COMPRESSED,
                DrandVerifierDefaultV2.PUBLIC_KEY(),
                DST_G2,
                DrandVerifierDefaultV2.roundMessageHash(DEFAULT_ROUND_ONE, PREV_SIG_ONE_COMPRESSED)
            )
        );
        assertTrue(
            harness.verifyDefaultSignature(
                DEFAULT_SIG_ONE_UNCOMPRESSED,
                DrandVerifierDefaultV2.PUBLIC_KEY(),
                DST_G2,
                DrandVerifierDefaultV2.roundMessageHash(DEFAULT_ROUND_ONE, PREV_SIG_ONE_COMPRESSED)
            )
        );
    }

    function testFpAndFp2MathPrimitives() public view {
        (uint128 neg0Hi, uint256 neg0Lo) = harness.fpNeg(0, 0);
        assertEq(neg0Hi, 0);
        assertEq(neg0Lo, 0);

        (uint128 sumHi, uint256 sumLo) = harness.fpAddMod(0, 7, 0, 11);
        assertEq(sumHi, 0);
        assertEq(sumLo, 18);

        (uint128 prodHi, uint256 prodLo) = harness.fpMul(0, 7, 0, 11);
        assertEq(prodHi, 0);
        assertEq(prodLo, 77);

        (uint128 invHi, uint256 invLo) = harness.fpInv(0, 7);
        (uint128 oneHi, uint256 oneLo) = harness.fpMul(0, 7, invHi, invLo);
        assertEq(oneHi, 0);
        assertEq(oneLo, 1);

        // (3 + 2i)^2 = (9 - 4) + 12i = 5 + 12i.
        LibBLSV2.Fp2 memory a = harness.fp2Const(0, 2, 0, 3);
        LibBLSV2.Fp2 memory sq = harness.fp2Square(a);
        assertTrue(harness.fp2Eq(sq, harness.fp2Const(0, 12, 0, 5)));

        // (3 + 2i)^3 = (27 - 36) + (54 - 8)i = (p - 9) + 46i.
        (uint128 neg9Hi, uint256 neg9Lo) = harness.fpNeg(0, 9);
        LibBLSV2.Fp2 memory cb = harness.fp2Cube(a);
        assertTrue(harness.fp2Eq(cb, harness.fp2Const(0, 46, neg9Hi, neg9Lo)));

        (LibBLSV2.Fp2 memory root, bool ok) = harness.fp2Sqrt(sq);
        assertTrue(ok);
        assertTrue(harness.fp2SquareEquals(root, sq.c1_hi, sq.c1_lo, sq.c0_hi, sq.c0_lo));
    }

    function testIsCanonicalAndOnCurveAndInfinityHelpers() public view {
        LibBLSV2.PointG1 memory validG1 = harness.g1Unmarshal(QUICKNET_SIG_ONE_UNCOMPRESSED);
        assertTrue(harness.isCanonicalAndOnCurveG1(validG1));
        assertFalse(harness.isG1Infinity(validG1));
        assertTrue(harness.isG1Infinity(LibBLSV2.PointG1(0, 0, 0, 0)));
        assertFalse(harness.isCanonicalAndOnCurveG1(LibBLSV2.PointG1(P_HI, P_LO, validG1.y_hi, validG1.y_lo)));
        assertFalse(harness.isCanonicalAndOnCurveG1(LibBLSV2.PointG1(0, 0, 0, 1)));

        LibBLSV2.PointG2 memory validG2 = harness.g2Unmarshal(DEFAULT_SIG_ONE_UNCOMPRESSED);
        assertTrue(harness.isCanonicalAndOnCurveG2(validG2));
        assertFalse(harness.isG2Infinity(validG2));
        assertTrue(harness.isG2Infinity(LibBLSV2.PointG2(0, 0, 0, 0, 0, 0, 0, 0)));
        assertFalse(harness.isCanonicalAndOnCurveG2(LibBLSV2.PointG2(0, 0, 0, 0, 0, 0, 0, 1)));
    }

    function _compressedG1WithXEqualFieldPrime() internal pure returns (bytes memory signature) {
        signature = new bytes(48);
        uint128 xHiWithCompressedFlag = P_HI | 0x80000000000000000000000000000000;
        assembly {
            mstore(add(signature, 0x20), shl(128, xHiWithCompressedFlag))
            mstore(add(signature, 0x30), P_LO)
        }
    }

    function _compressedG2WithX1EqualFieldPrime() internal pure returns (bytes memory signature) {
        signature = new bytes(96);
        uint128 x1HiWithCompressedFlag = P_HI | 0x80000000000000000000000000000000;
        assembly {
            mstore(add(signature, 0x20), shl(128, x1HiWithCompressedFlag))
            mstore(add(signature, 0x30), P_LO)
        }
    }

    function _compressedG2WithX0EqualFieldPrime() internal pure returns (bytes memory signature) {
        signature = bytes(DEFAULT_SIG_ONE_COMPRESSED);
        assembly {
            mstore(add(signature, 0x50), shl(128, P_HI))
            mstore(add(signature, 0x60), P_LO)
        }
    }
}
