// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {Test} from "../../lib/forge-std/src/Test.sol";

import {DrandVerifierQuicknetV2} from "../../src/v2/verifiers/DrandVerifierQuicknetV2.sol";
import {DrandVerifierDefaultV2} from "../../src/v2/verifiers/DrandVerifierDefaultV2.sol";
import {LibBLSV2} from "../../src/v2/utils/LibBLSV2.sol";
import {LibBLSV2Harness} from "./utils/LibBLSV2Harness.sol";
import {DrandQuicknetVectors} from "../../src/v2/testing/DrandQuicknetVectors.sol";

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

        // EIP-2537 component order is x0, x1, y0, y1; each component is encoded high word then low word.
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

    function testTryG1UnmarshalCompressedReturnsFalseAndStrictRevertsOnInvalidInputs() public {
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

    function testTryG2UnmarshalCompressedReturnsFalseAndStrictRevertsOnInvalidInputs() public {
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

    function testFp2SqrtAllCanonicalBranches() public view {
        // 1. Zero: 0 + 0i -> 0 + 0i.
        {
            (LibBLSV2.Fp2 memory root, bool ok) = harness.fp2Sqrt(harness.fp2Const(0, 0, 0, 0));
            assertTrue(ok);
            assertTrue(harness.fp2Eq(root, harness.fp2Const(0, 0, 0, 0)));
        }

        // 2. Real QR (c1 == 0, c0 == 9): exact root +3 or -3.
        {
            (uint128 neg3Hi, uint256 neg3Lo) = harness.fpNeg(0, 3);
            (LibBLSV2.Fp2 memory root, bool ok) = harness.fp2Sqrt(harness.fp2Const(0, 0, 0, 9));
            assertTrue(ok);
            assertTrue(
                harness.fp2Eq(root, harness.fp2Const(0, 0, 0, 3))
                    || harness.fp2Eq(root, harness.fp2Const(0, 0, neg3Hi, neg3Lo))
            );
        }

        // 3. Real non-QR (c1 == 0, c0 == p - 9): exact pure-imaginary root +3i or -3i.
        {
            (uint128 neg3Hi, uint256 neg3Lo) = harness.fpNeg(0, 3);
            (uint128 neg9Hi, uint256 neg9Lo) = harness.fpNeg(0, 9);
            (LibBLSV2.Fp2 memory root, bool ok) = harness.fp2Sqrt(harness.fp2Const(0, 0, neg9Hi, neg9Lo));
            assertTrue(ok);
            assertTrue(
                harness.fp2Eq(root, harness.fp2Const(0, 3, 0, 0))
                    || harness.fp2Eq(root, harness.fp2Const(neg3Hi, neg3Lo, 0, 0))
            );
        }

        // 4. Non-zero imaginary, first branch `(a + t)/2` is QR: (3 + 2i)^2 = 5 + 12i -> exact ±(3 + 2i).
        {
            (uint128 tHi, uint256 tLo, bool normOk) = harness.fp2NormSqrt(0, 5, 0, 12);
            assertTrue(normOk);
            (uint128 sumHi, uint256 sumLo) = harness.fpAddMod(0, 5, tHi, tLo);
            (uint128 candHi, uint256 candLo) = harness.fpDiv2Mod(sumHi, sumLo);
            (,, bool firstBranchOk) = harness.fpSqrt(candHi, candLo);
            assertTrue(firstBranchOk);
        }
        {
            (uint128 neg2Hi, uint256 neg2Lo) = harness.fpNeg(0, 2);
            (uint128 neg3Hi, uint256 neg3Lo) = harness.fpNeg(0, 3);
            (LibBLSV2.Fp2 memory root, bool ok) = harness.fp2Sqrt(harness.fp2Const(0, 12, 0, 5));
            assertTrue(ok);
            assertTrue(
                harness.fp2Eq(root, harness.fp2Const(0, 2, 0, 3))
                    || harness.fp2Eq(root, harness.fp2Const(neg2Hi, neg2Lo, neg3Hi, neg3Lo))
            );
        }

        // 5. Non-zero imaginary, fallback branch `(a - t)/2` is QR: (2 + 1i)^2 = 3 + 4i -> exact ±(2 + 1i).
        {
            (uint128 tHi, uint256 tLo, bool normOk) = harness.fp2NormSqrt(0, 3, 0, 4);
            assertTrue(normOk);
            (uint128 sumHi, uint256 sumLo) = harness.fpAddMod(0, 3, tHi, tLo);
            (uint128 candPlusHi, uint256 candPlusLo) = harness.fpDiv2Mod(sumHi, sumLo);
            (,, bool firstBranchOk) = harness.fpSqrt(candPlusHi, candPlusLo);
            assertFalse(firstBranchOk);

            (uint128 diffHi, uint256 diffLo) = harness.fpSubMod(0, 3, tHi, tLo);
            (uint128 candMinusHi, uint256 candMinusLo) = harness.fpDiv2Mod(diffHi, diffLo);
            (,, bool secondBranchOk) = harness.fpSqrt(candMinusHi, candMinusLo);
            assertTrue(secondBranchOk);
        }
        {
            (uint128 neg1Hi, uint256 neg1Lo) = harness.fpNeg(0, 1);
            (uint128 neg2Hi, uint256 neg2Lo) = harness.fpNeg(0, 2);
            (LibBLSV2.Fp2 memory root, bool ok) = harness.fp2Sqrt(harness.fp2Const(0, 4, 0, 3));
            assertTrue(ok);
            assertTrue(
                harness.fp2Eq(root, harness.fp2Const(0, 1, 0, 2))
                    || harness.fp2Eq(root, harness.fp2Const(neg1Hi, neg1Lo, neg2Hi, neg2Lo))
            );
        }

        // 6. Non-square norm: 4 + 4i has norm 32 (Legendre(32/p) = -1), so no Fp2 sqrt exists.
        {
            (, bool ok) = harness.fp2Sqrt(harness.fp2Const(0, 4, 0, 4));
            assertFalse(ok);
        }
    }

    function testExpandMsgKnownAnswerAndBounds() public {
        // Custom known answers for RFC 9380 Section 5.3.1 XMD:SHA-256, message "abc", DST "QUUX-V01-CS02-with-expander".
        bytes memory expected128 =
            hex"fe994ec51bdaa821598047b3121c149b364b178606d5e72bfbb713933acc29c186f316baecf7ea22212f2496ef3f785a27e84a40d8b299cec56032763eceeff4c61bd1fe65ed81decafff4a31d0198619c0aa0c6c51fca15520789925e813dcfd318b542f8799441271f4db9ee3b8092a7a2e8d5b75b73e28fb1ab6b4573c192";
        assertEq(harness.expandMsg(bytes("QUUX-V01-CS02-with-expander"), bytes("abc"), 128), expected128);

        // 48-byte output exercises a partial final block.
        bytes memory expected48 =
            hex"0650f8e8c54f281058ee23ae101a985a6f5cbc1a34d57fd00018dfa3a50beb9454bff2ad603e02929c668358d0e0e63d";
        assertEq(harness.expandMsg(bytes("QUUX-V01-CS02-with-expander"), bytes("abc"), 48), expected48);

        // Precondition bounds.
        vm.expectRevert(bytes("dst empty"));
        harness.expandMsg(bytes(""), bytes("abc"), 32);

        bytes memory dst256 = new bytes(256);
        vm.expectRevert(bytes("dst too long"));
        harness.expandMsg(dst256, bytes("abc"), 32);

        vm.expectRevert(bytes("invalid expand length"));
        harness.expandMsg(bytes("DST"), bytes("abc"), 0);

        vm.expectRevert(bytes("invalid expand length"));
        harness.expandMsg(bytes("DST"), bytes("abc"), 8161);
    }

    function testModPInPlaceExactReductionAdjacentBytesBoundsAndFailure() public {
        // 16-byte canary prefix || 64 bytes of 0xff || 16-byte canary suffix.
        bytes memory buf = new bytes(96);
        for (uint256 i = 0; i < 16; i++) {
            buf[i] = bytes1(uint8(0xa0 + i));
            buf[80 + i] = bytes1(uint8(0xb0 + i));
        }
        for (uint256 i = 16; i < 80; i++) {
            buf[i] = 0xff;
        }

        bytes memory reduced = harness.modPInPlace(buf, 16);
        assertEq(reduced.length, 96);

        // Adjacent prefix and suffix bytes remain untouched.
        for (uint256 i = 0; i < 16; i++) {
            assertEq(reduced[i], bytes1(uint8(0xa0 + i)));
            assertEq(reduced[80 + i], bytes1(uint8(0xb0 + i)));
        }

        // Middle 64 bytes equal exact (2^512 - 1) mod p.
        bytes memory expectedMiddle =
            hex"0000000000000000000000000000000002cb5d3a884e56c4fab7cd07ee4e16bc15efebb5d396d7cf82383087033108464532383fa8eaff4e967d3988a62b6c9c";
        for (uint256 i = 0; i < 64; i++) {
            assertEq(reduced[16 + i], expectedMiddle[i]);
        }

        // Out-of-bounds offset checks.
        bytes memory buf64 = new bytes(64);
        vm.expectRevert(bytes("modp out of bounds"));
        harness.modPInPlace(buf64, 1);

        vm.expectRevert(bytes("modp out of bounds"));
        harness.modPInPlace(buf64, 65);

        vm.expectRevert(bytes("modp out of bounds"));
        harness.modPInPlace(buf64, type(uint256).max);

        // A successful MODEXP call with short return data causes PrecompileFailed(0x05): 63/64 bytes for _modPInPlace, 47/48 for _fpModExp.
        vm.mockCall(address(0x05), bytes(""), new bytes(63));
        vm.expectRevert(abi.encodeWithSelector(LibBLSV2.PrecompileFailed.selector, uint8(0x05)));
        harness.modPInPlace(buf64, 0);
        vm.clearMockedCalls();

        vm.mockCall(address(0x05), bytes(""), new bytes(47));
        vm.expectRevert(abi.encodeWithSelector(LibBLSV2.PrecompileFailed.selector, uint8(0x05)));
        harness.fpModExp(0, 7, 0, 5);
        vm.clearMockedCalls();
    }

    /// forge-config: default.fuzz.runs = 64
    function testFuzzFpMulAndDiv2ModInvariants(uint128 rawAHi, uint256 rawALo, uint128 rawBHi, uint256 rawBLo)
        public
        view
    {
        // Reduction permits the full field range [0, p) and either parity.
        (uint128 aHi, uint256 aLo) = _reduceToFp(rawAHi, rawALo);
        (uint128 bHi, uint256 bLo) = _reduceToFp(rawBHi, rawBLo);

        // Checks double(half(a)) == a for the sampled a.
        {
            (uint128 halfHi, uint256 halfLo) = harness.fpDiv2Mod(aHi, aLo);
            (uint128 doubledHi, uint256 doubledLo) = harness.fpAddMod(halfHi, halfLo, halfHi, halfLo);
            assertEq(doubledHi, aHi);
            assertEq(doubledLo, aLo);
        }

        // Commutativity across full-width Fp elements.
        {
            (uint128 abHi, uint256 abLo) = harness.fpMul(aHi, aLo, bHi, bLo);
            (uint128 baHi, uint256 baLo) = harness.fpMul(bHi, bLo, aHi, aLo);
            assertEq(abHi, baHi);
            assertEq(abLo, baLo);
        }

        // Squaring consistency across full-width Fp elements.
        {
            (uint128 aaHi, uint256 aaLo) = harness.fpMul(aHi, aLo, aHi, aLo);
            (uint128 sqHi, uint256 sqLo) = harness.fpSquare(aHi, aLo);
            assertEq(aaHi, sqHi);
            assertEq(aaLo, sqLo);
        }

        // Multiplication by three agrees with repeated addition.
        {
            (uint128 sumHi, uint256 sumLo) = harness.fpAddMod(aHi, aLo, bHi, bLo);
            (uint128 sum3Hi, uint256 sum3Lo) = harness.fpMul(sumHi, sumLo, 0, 3);
            (uint128 sum2Hi, uint256 sum2Lo) = harness.fpAddMod(sumHi, sumLo, sumHi, sumLo);
            (uint128 ref3Hi, uint256 ref3Lo) = harness.fpAddMod(sum2Hi, sum2Lo, sumHi, sumLo);
            assertEq(sum3Hi, ref3Hi);
            assertEq(sum3Lo, ref3Lo);
        }

        // Independent full-width 381-bit binary double-and-add product reference (zero LibBLSV2 calls).
        {
            (uint128 abHi, uint256 abLo) = harness.fpMul(aHi, aLo, bHi, bLo);
            (uint128 refHi, uint256 refLo) = _refFpMulModP(aHi, aLo, bHi, bLo);
            assertEq(abHi, refHi);
            assertEq(abLo, refLo);
        }

        // Exact native 256-bit product cross-check for 128-bit operands (never overflows uint256 or exceeds p).
        {
            uint256 x = uint256(uint128(rawALo));
            uint256 y = uint256(uint128(rawBLo));
            (uint128 xyHi, uint256 xyLo) = harness.fpMul(0, x, 0, y);
            assertEq(xyHi, 0);
            assertEq(xyLo, x * y);
        }
    }

    function _refAddModP(uint128 xHi, uint256 xLo, uint128 yHi, uint256 yLo)
        internal
        pure
        returns (uint128 rHi, uint256 rLo)
    {
        unchecked {
            rLo = xLo + yLo;
            uint256 carry = rLo < xLo ? 1 : 0;
            rHi = uint128(uint256(xHi) + uint256(yHi) + carry);
            if (rHi > P_HI || (rHi == P_HI && rLo >= P_LO)) {
                uint256 borrow = rLo < P_LO ? 1 : 0;
                rLo = rLo - P_LO;
                rHi = uint128(uint256(rHi) - uint256(P_HI) - borrow);
            }
        }
    }

    function _refFpMulModP(uint128 aHi, uint256 aLo, uint128 bHi, uint256 bLo)
        internal
        pure
        returns (uint128 accHi, uint256 accLo)
    {
        uint128 curHi = aHi;
        uint256 curLo = aLo;
        uint256 bitsLo = bLo;
        uint128 bitsHi = bHi;

        for (uint256 i = 0; i < 256; i++) {
            if (bitsLo == 0 && bitsHi == 0) return (accHi, accLo);
            if ((bitsLo & 1) != 0) {
                (accHi, accLo) = _refAddModP(accHi, accLo, curHi, curLo);
            }
            bitsLo >>= 1;
            (curHi, curLo) = _refAddModP(curHi, curLo, curHi, curLo);
        }

        while (bitsHi != 0) {
            if ((bitsHi & 1) != 0) {
                (accHi, accLo) = _refAddModP(accHi, accLo, curHi, curLo);
            }
            bitsHi >>= 1;
            (curHi, curLo) = _refAddModP(curHi, curLo, curHi, curLo);
        }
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

    function _reduceToFp(uint128 hi, uint256 lo) internal view returns (uint128 outHi, uint256 outLo) {
        bytes memory buf = new bytes(64);
        assembly {
            mstore(add(buf, 32), hi)
            mstore(add(buf, 64), lo)
        }
        bytes memory reduced = harness.modPInPlace(buf, 0);
        assembly {
            outHi := mload(add(reduced, 32))
            outLo := mload(add(reduced, 64))
        }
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
