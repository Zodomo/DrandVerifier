// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

/*
 * PointG1, PointG2, g1Marshal, g1Unmarshal, g2Marshal, g2Unmarshal, as well as
 * the G1 hash-to-curve/reduction, RFC 9380 XMD expansion, and G1 pairing-packet
 * lineage are adapted from randa-mu/bls-solidity (BLS2.sol) under the MIT License:
 *
 * MIT License
 *
 * Copyright (c) 2025 Randamu
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

/// @title LibBLSV2
/// @notice Zero-dependency internal BLS12-381 library for drand Quicknet and Default network verification (v2).
/// @dev Owns G1/G2 point types, uncompressed marshal/unmarshal and compressed decoding, canonical/on-curve checks,
///      Fp/Fp2 arithmetic, RFC 9380 hash-to-curve mapping for G1 and G2, and EIP-2537 pairing-precompile wiring.
///      Verification paths reject malformed signature encodings with `false` when required precompiles operate
///      normally (operational MODEXP/map/add failures revert with `PrecompileFailed`; pairing failure maps to `false`).
///      `decompress*` helpers remain strict on finite point encodings and revert on invalid inputs.
///      Failure semantics: a `false` verification result means this call did not verify the proof (including
///      pairing precompile out-of-gas); it is never proof that a beacon is invalid.
library LibBLSV2 {
    error InvalidCompressedG1Signature();
    error InvalidCompressedG2Signature();
    error InvalidUncompressedG1Length();
    error InvalidUncompressedG2Length();
    error PrecompileFailed(uint8 precompile);

    struct PointG1 {
        uint128 x_hi;
        uint256 x_lo;
        uint128 y_hi;
        uint256 y_lo;
    }

    struct PointG2 {
        uint128 x1_hi;
        uint256 x1_lo;
        uint128 x0_hi;
        uint256 x0_lo;
        uint128 y1_hi;
        uint256 y1_lo;
        uint128 y0_hi;
        uint256 y0_lo;
    }

    uint256 internal constant COMPRESSED_G1_SIG_LENGTH = 48;
    uint256 internal constant UNCOMPRESSED_G1_SIG_LENGTH = 96;
    uint256 internal constant COMPRESSED_G2_SIG_LENGTH = 96;
    uint256 internal constant UNCOMPRESSED_G2_SIG_LENGTH = 192;

    uint128 private constant CLEAR_COMPRESSED_FLAGS_MASK = 0x1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF;

    // Maximum RFC 9380 expand_message_xmd output length for SHA-256 (ell <= 255, 255 * 32 = 8160).
    uint256 private constant MAX_EXPAND_MSG_BYTES = 8160;

    // BLS12-381 field order.
    uint128 private constant P_HI = 0x1a0111ea397fe69a4b1ba7b6434bacd7;
    uint256 private constant P_LO = 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab;

    // (p - 1) / 2.
    uint128 private constant P_MINUS_ONE_DIV_2_HI = 0x0d0088f51cbff34d258dd3db21a5d66b;
    uint256 private constant P_MINUS_ONE_DIV_2_LO = 0xb23ba5c279c2895fb39869507b587b120f55ffff58a9ffffdcff7fffffffd555;

    // (p + 1) / 4 for p % 4 == 3 sqrt algorithm.
    uint128 private constant P_PLUS_ONE_DIV_4_HI = 0x0680447a8e5ff9a692c6e9ed90d2eb35;
    uint256 private constant P_PLUS_ONE_DIV_4_LO = 0xd91dd2e13ce144afd9cc34a83dac3d8907aaffffac54ffffee7fbfffffffeaab;

    // p - 2 for inversion.
    uint128 private constant P_MINUS_2_HI = 0x1a0111ea397fe69a4b1ba7b6434bacd7;
    uint256 private constant P_MINUS_2_LO = 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaa9;

    // EIP-198 / EIP-2537 precompile addresses.
    uint256 private constant MODEXP_ADDRESS = 5;
    uint256 private constant BLS12_G1ADD = 0x0b;
    uint256 private constant BLS12_G2ADD = 0x0d;
    uint256 private constant BLS12_PAIRING_CHECK = 0x0f;
    uint256 private constant BLS12_MAP_FP_TO_G1 = 0x10;
    uint256 private constant BLS12_MAP_FP2_TO_G2 = 0x11;

    // -G1 generator for BLS12-381, represented as (x_hi, x_lo, y_hi, y_lo).
    uint128 private constant NEG_G1_X_HI = 0x17f1d3a73197d7942695638c4fa9ac0f;
    uint256 private constant NEG_G1_X_LO = 0xc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb;
    uint128 private constant NEG_G1_Y_HI = 0x114d1d6855d545a8aa7d76c8cf2e21f2;
    uint256 private constant NEG_G1_Y_LO = 0x67816aef1db507c96655b9d5caac42364e6f38ba0ecb751bad54dcd6b939c2ca;

    // -G2 generator for BLS12-381 in EIP-2537 pairing order (x0, x1, y0, y1).
    uint128 private constant NEG_G2_X0_HI = 0x024aa2b2f08f0a91260805272dc51051;
    uint256 private constant NEG_G2_X0_LO = 0xc6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8;
    uint128 private constant NEG_G2_X1_HI = 0x13e02b6052719f607dacd3a088274f65;
    uint256 private constant NEG_G2_X1_LO = 0x596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e;
    uint128 private constant NEG_G2_Y0_HI = 0x0d1b3cc2c7027888be51d9ef691d77bc;
    uint256 private constant NEG_G2_Y0_LO = 0xb679afda66c73f17f9ee3837a55024f78c71363275a75d75d86bab79f74782aa;
    uint128 private constant NEG_G2_Y1_HI = 0x13fa4d4a0ad8b1ce186ed5061789213d;
    uint256 private constant NEG_G2_Y1_LO = 0x993923066dddaf1040bc3ff59f825c78df74f2d75467e25e0f55f8a00fa030ed;

    struct Fp2 {
        uint128 c1_hi;
        uint256 c1_lo;
        uint128 c0_hi;
        uint256 c0_lo;
    }

    /// @notice Unmarshals an uncompressed 96-byte G1 point into split-limb coordinates.
    /// @dev Checks length only (reverts with `InvalidUncompressedG1Length` otherwise); does not validate coordinates.
    function g1Unmarshal(bytes memory m) internal pure returns (PointG1 memory) {
        if (m.length != UNCOMPRESSED_G1_SIG_LENGTH) revert InvalidUncompressedG1Length();
        return _g1UnmarshalUnchecked(m);
    }

    function _g1UnmarshalUnchecked(bytes memory m) private pure returns (PointG1 memory) {
        uint128 x_hi;
        uint256 x_lo;
        uint128 y_hi;
        uint256 y_lo;

        assembly {
            x_hi := shr(128, mload(add(m, 0x20)))
            x_lo := mload(add(m, 0x30))
            y_hi := shr(128, mload(add(m, 0x50)))
            y_lo := mload(add(m, 0x60))
        }

        return PointG1(x_hi, x_lo, y_hi, y_lo);
    }

    /// @notice Marshals a G1 point into its 96-byte uncompressed representation.
    function g1Marshal(PointG1 memory point) internal pure returns (bytes memory) {
        bytes memory m = new bytes(UNCOMPRESSED_G1_SIG_LENGTH);
        uint256 x_hi = point.x_hi;
        uint256 x_lo = point.x_lo;
        uint256 y_hi = point.y_hi;
        uint256 y_lo = point.y_lo;

        assembly {
            mstore(add(m, 0x20), shl(128, x_hi))
            mstore(add(m, 0x30), x_lo)
            mstore(add(m, 0x50), shl(128, y_hi))
            mstore(add(m, 0x60), y_lo)
        }

        return m;
    }

    /// @notice Unmarshals an uncompressed 192-byte G2 point into split-limb coordinates (x1, x0, y1, y0).
    /// @dev Checks length only (reverts with `InvalidUncompressedG2Length` otherwise); does not validate coordinates.
    function g2Unmarshal(bytes memory m) internal pure returns (PointG2 memory) {
        if (m.length != UNCOMPRESSED_G2_SIG_LENGTH) revert InvalidUncompressedG2Length();
        return _g2UnmarshalUnchecked(m);
    }

    function _g2UnmarshalUnchecked(bytes memory m) private pure returns (PointG2 memory) {
        uint128 x1_hi;
        uint256 x1_lo;
        uint128 x0_hi;
        uint256 x0_lo;
        uint128 y1_hi;
        uint256 y1_lo;
        uint128 y0_hi;
        uint256 y0_lo;

        assembly {
            x1_hi := shr(128, mload(add(m, 0x20)))
            x1_lo := mload(add(m, 0x30))
            x0_hi := shr(128, mload(add(m, 0x50)))
            x0_lo := mload(add(m, 0x60))
            y1_hi := shr(128, mload(add(m, 0x80)))
            y1_lo := mload(add(m, 0x90))
            y0_hi := shr(128, mload(add(m, 0xb0)))
            y0_lo := mload(add(m, 0xc0))
        }

        return PointG2(x1_hi, x1_lo, x0_hi, x0_lo, y1_hi, y1_lo, y0_hi, y0_lo);
    }

    /// @notice Marshals a G2 point into its 192-byte uncompressed representation (x1, x0, y1, y0).
    function g2Marshal(PointG2 memory point) internal pure returns (bytes memory) {
        bytes memory m = new bytes(UNCOMPRESSED_G2_SIG_LENGTH);
        uint256 x1_hi = point.x1_hi;
        uint256 x1_lo = point.x1_lo;
        uint256 x0_hi = point.x0_hi;
        uint256 x0_lo = point.x0_lo;
        uint256 y1_hi = point.y1_hi;
        uint256 y1_lo = point.y1_lo;
        uint256 y0_hi = point.y0_hi;
        uint256 y0_lo = point.y0_lo;

        assembly {
            mstore(add(m, 0x20), shl(128, x1_hi))
            mstore(add(m, 0x30), x1_lo)
            mstore(add(m, 0x50), shl(128, x0_hi))
            mstore(add(m, 0x60), x0_lo)
            mstore(add(m, 0x80), shl(128, y1_hi))
            mstore(add(m, 0x90), y1_lo)
            mstore(add(m, 0xb0), shl(128, y0_hi))
            mstore(add(m, 0xc0), y0_lo)
        }

        return m;
    }

    /// @notice Decompresses a 48-byte compressed BLS12-381 G1 point into uncompressed 96-byte form.
    /// @dev Decodes a finite drand G1 point: enforces length, compression flags, non-infinity, canonical x < p,
    ///      and curve equation y^2 == x^3 + 4 (mod p). If MODEXP operates normally, invalid encodings revert with
    ///      `InvalidCompressedG1Signature`. A MODEXP failure instead reverts with `PrecompileFailed(0x05)`.
    ///      Does NOT check prime-order subgroup membership or signature validity (checked during pairing).
    function decompressG1Signature(bytes memory compressedSig) internal view returns (bytes memory) {
        return g1Marshal(_g1UnmarshalCompressed(compressedSig));
    }

    /// @notice Decompresses a 96-byte compressed BLS12-381 G2 point into uncompressed 192-byte form.
    /// @dev Decodes a finite drand G2 point in Zcash/IETF `(x1, x0)` order: enforces length, compression flags,
    ///      non-infinity, canonical x1/x0 < p, and curve equation y^2 == x^3 + 4(1+i). If MODEXP operates normally,
    ///      invalid encodings revert with `InvalidCompressedG2Signature`. A MODEXP failure instead reverts with
    ///      `PrecompileFailed(0x05)`. Does NOT check prime-order subgroup membership or signature validity
    ///      (checked during pairing, after conversion to EIP-2537 `(x0, x1, y0, y1)` order).
    function decompressG2Signature(bytes memory compressedSig) internal view returns (bytes memory) {
        return g2Marshal(_g2UnmarshalCompressed(compressedSig));
    }

    /// @notice Decodes and verifies a drand quicknet G1 signature against a digest and G2 public key.
    /// @dev Accepts compressed (48-byte) or uncompressed (96-byte) G1 encodings.
    ///      When required precompiles operate normally, invalid lengths, flags, infinity, non-canonical coordinates,
    ///      and off-curve points return `(false, zeroPoint)` without reverting across both formats.
    ///      Operational MODEXP/map/add precompile failures revert with `PrecompileFailed`; pairing failure maps to `false`.
    ///      If hashing is reached, an empty DST reverts with `"dst empty"`; a DST longer than 255 bytes reverts with `"dst too long"`.
    function decodeAndVerifyQuicknetSignature(
        bytes memory signature,
        PointG2 memory pubkey,
        bytes memory dst,
        bytes32 digest
    ) internal view returns (bool verified, PointG1 memory signaturePoint) {
        if (signature.length == UNCOMPRESSED_G1_SIG_LENGTH) {
            signaturePoint = _g1UnmarshalUnchecked(signature);
            if (_isG1Infinity(signaturePoint)) return (false, PointG1(0, 0, 0, 0));
            if (!_isCanonicalAndOnCurveG1(signaturePoint)) return (false, PointG1(0, 0, 0, 0));
        } else if (signature.length == COMPRESSED_G1_SIG_LENGTH) {
            bool ok;
            (ok, signaturePoint) = _tryG1UnmarshalCompressed(signature);
            if (!ok) return (false, PointG1(0, 0, 0, 0));
        } else {
            return (false, PointG1(0, 0, 0, 0));
        }

        PointG1 memory messagePoint = _hashToPointG1(dst, abi.encodePacked(digest));
        (bool pairingSuccess, bool callSuccess) = _verifySingleG1(signaturePoint, pubkey, messagePoint);
        if (!(pairingSuccess && callSuccess)) return (false, PointG1(0, 0, 0, 0));
        return (true, signaturePoint);
    }

    /// @notice Verifies a drand quicknet signature against a digest and G2 public key.
    /// @dev If hashing is reached, an empty DST reverts with `"dst empty"`; a DST longer than 255 bytes reverts with `"dst too long"`.
    function verifyQuicknetSignature(bytes memory signature, PointG2 memory pubkey, bytes memory dst, bytes32 digest)
        internal
        view
        returns (bool)
    {
        (bool verified,) = decodeAndVerifyQuicknetSignature(signature, pubkey, dst, digest);
        return verified;
    }

    /// @notice Decodes and verifies a drand default network G2 signature against a digest and G1 public key.
    /// @dev Accepts compressed (96-byte) or uncompressed (192-byte) G2 encodings.
    ///      When required precompiles operate normally, invalid lengths, flags, infinity, non-canonical coordinates,
    ///      and off-curve points return `(false, zeroPoint)` without reverting across both formats.
    ///      Operational MODEXP/map/add precompile failures revert with `PrecompileFailed`; pairing failure maps to `false`.
    ///      G2 prime-order subgroup membership is enforced by EIP-2537 BLS12_PAIRING_CHECK.
    ///      If hashing is reached, an empty DST reverts with `"dst empty"`; a DST longer than 255 bytes reverts with `"dst too long"`.
    function decodeAndVerifyDefaultSignature(
        bytes memory signature,
        PointG1 memory pubkey,
        bytes memory dst,
        bytes32 digest
    ) internal view returns (bool verified, PointG2 memory signaturePoint) {
        if (signature.length == UNCOMPRESSED_G2_SIG_LENGTH) {
            signaturePoint = _g2UnmarshalUnchecked(signature);
            if (_isG2Infinity(signaturePoint)) return (false, PointG2(0, 0, 0, 0, 0, 0, 0, 0));
            if (!_isCanonicalAndOnCurveG2(signaturePoint)) return (false, PointG2(0, 0, 0, 0, 0, 0, 0, 0));
        } else if (signature.length == COMPRESSED_G2_SIG_LENGTH) {
            bool ok;
            (ok, signaturePoint) = _tryG2UnmarshalCompressed(signature);
            if (!ok) return (false, PointG2(0, 0, 0, 0, 0, 0, 0, 0));
        } else {
            return (false, PointG2(0, 0, 0, 0, 0, 0, 0, 0));
        }

        uint256[8] memory signatureWords = _pointG2ToPairingWords(signaturePoint);
        uint256[8] memory messageWords = _hashToPointG2(dst, abi.encodePacked(digest));

        (bool pairingSuccess, bool callSuccess) = _verifySingleG2(signatureWords, pubkey, messageWords);
        if (!(pairingSuccess && callSuccess)) return (false, PointG2(0, 0, 0, 0, 0, 0, 0, 0));
        return (true, signaturePoint);
    }

    /// @notice Verifies a drand default network signature against a digest and G1 public key.
    /// @dev If hashing is reached, an empty DST reverts with `"dst empty"`; a DST longer than 255 bytes reverts with `"dst too long"`.
    function verifyDefaultSignature(bytes memory signature, PointG1 memory pubkey, bytes memory dst, bytes32 digest)
        internal
        view
        returns (bool)
    {
        (bool verified,) = decodeAndVerifyDefaultSignature(signature, pubkey, dst, digest);
        return verified;
    }

    /// @notice Compressed G1 decoding per Zcash/IETF BLS12-381 finite-point rules.
    /// @dev When MODEXP operates normally, returns `(false, zeroPoint)` for wrong length, missing compression flag,
    ///      infinity flag, non-canonical x >= p, or off-curve x (no square root); operational MODEXP failure reverts
    ///      with `PrecompileFailed`. Checks curve membership only, not prime-order subgroup membership.
    function _tryG1UnmarshalCompressed(bytes memory m) internal view returns (bool ok, PointG1 memory point) {
        if (m.length != COMPRESSED_G1_SIG_LENGTH) return (false, point);

        uint128 x_hi;
        uint256 x_lo;
        uint8 flags;

        assembly {
            x_hi := shr(128, mload(add(m, 0x20)))
            x_lo := mload(add(m, 0x30))
            flags := byte(16, x_hi)
        }

        if (flags & 0x80 == 0) return (false, point);
        if (flags & 0x40 != 0) return (false, point);

        x_hi &= CLEAR_COMPRESSED_FLAGS_MASK;
        if (!_fpLtP(x_hi, x_lo)) return (false, point);

        bool largest = (flags & 0x20) != 0;

        (uint128 x3Hi, uint256 x3Lo) = _fpCube(x_hi, x_lo);
        (uint128 rhsHi, uint256 rhsLo) = _fpAddMod(x3Hi, x3Lo, 0, 4);

        (uint128 yHi, uint256 yLo, bool hasRoot) = _fpSqrt(rhsHi, rhsLo);
        if (!hasRoot) return (false, point);

        bool isLargest = _fpGt(yHi, yLo, P_MINUS_ONE_DIV_2_HI, P_MINUS_ONE_DIV_2_LO);
        if (isLargest != largest) {
            (yHi, yLo) = _fpNeg(yHi, yLo);
        }

        return (true, PointG1(x_hi, x_lo, yHi, yLo));
    }

    /// @notice Strict compressed G1 decoding that reverts on invalid finite-point encodings.
    /// @dev Checks encoding and curve membership, not prime-order subgroup membership.
    function _g1UnmarshalCompressed(bytes memory m) internal view returns (PointG1 memory point) {
        bool ok;
        (ok, point) = _tryG1UnmarshalCompressed(m);
        if (!ok) revert InvalidCompressedG1Signature();
    }

    /// @notice Compressed G2 decoding per Zcash/IETF/drand `(x1, x0)` finite-point rules.
    /// @dev When MODEXP operates normally, returns `(false, zeroPoint)` for wrong length, missing compression flag,
    ///      infinity flag, non-canonical x1/x0 >= p, or off-curve x (no Fp2 square root); operational MODEXP failure
    ///      reverts with `PrecompileFailed`. Checks curve membership only, not prime-order subgroup membership;
    ///      conversion to EIP-2537's 256-byte G2 operand `(x0, x1, y0, y1)` within the pairing input occurs separately in `_pointG2ToPairingWords`.
    function _tryG2UnmarshalCompressed(bytes memory m) internal view returns (bool ok, PointG2 memory point) {
        if (m.length != COMPRESSED_G2_SIG_LENGTH) return (false, point);

        uint128 x1_hi;
        uint256 x1_lo;
        uint128 x0_hi;
        uint256 x0_lo;
        uint8 flags;

        assembly {
            x1_hi := shr(128, mload(add(m, 0x20)))
            x1_lo := mload(add(m, 0x30))
            x0_hi := shr(128, mload(add(m, 0x50)))
            x0_lo := mload(add(m, 0x60))
            flags := byte(16, x1_hi)
        }

        if (flags & 0x80 == 0) return (false, point);
        if (flags & 0x40 != 0) return (false, point);

        x1_hi &= CLEAR_COMPRESSED_FLAGS_MASK;
        if (!_fpLtP(x1_hi, x1_lo) || !_fpLtP(x0_hi, x0_lo)) return (false, point);

        bool largest = (flags & 0x20) != 0;

        Fp2 memory x = Fp2({c1_hi: x1_hi, c1_lo: x1_lo, c0_hi: x0_hi, c0_lo: x0_lo});
        Fp2 memory x3 = _fp2Cube(x);
        Fp2 memory rhs = _fp2Add(x3, _fp2Const(0, 4, 0, 4));

        (Fp2 memory y, bool hasRoot) = _fp2Sqrt(rhs);
        if (!hasRoot) return (false, point);

        bool isLargest = _isLexicographicallyLargest(y.c1_hi, y.c1_lo, y.c0_hi, y.c0_lo);
        if (isLargest != largest) {
            (y.c1_hi, y.c1_lo) = _fpNeg(y.c1_hi, y.c1_lo);
            (y.c0_hi, y.c0_lo) = _fpNeg(y.c0_hi, y.c0_lo);
        }

        return (true, PointG2(x1_hi, x1_lo, x0_hi, x0_lo, y.c1_hi, y.c1_lo, y.c0_hi, y.c0_lo));
    }

    /// @notice Strict compressed G2 decoding that reverts on invalid finite-point encodings.
    /// @dev Checks encoding and curve membership, not prime-order subgroup membership.
    function _g2UnmarshalCompressed(bytes memory m) internal view returns (PointG2 memory point) {
        bool ok;
        (ok, point) = _tryG2UnmarshalCompressed(m);
        if (!ok) revert InvalidCompressedG2Signature();
    }

    /// @notice Checks that a non-infinity G1 point has canonical coordinates (< p) and lies on E1: y^2 == x^3 + 4.
    function _isCanonicalAndOnCurveG1(PointG1 memory point) internal view returns (bool) {
        if (!_fpLtP(point.x_hi, point.x_lo) || !_fpLtP(point.y_hi, point.y_lo)) {
            return false;
        }

        (uint128 y2Hi, uint256 y2Lo) = _fpSquare(point.y_hi, point.y_lo);
        (uint128 x3Hi, uint256 x3Lo) = _fpCube(point.x_hi, point.x_lo);
        (uint128 rhsHi, uint256 rhsLo) = _fpAddMod(x3Hi, x3Lo, 0, 4);

        return _fpEq(y2Hi, y2Lo, rhsHi, rhsLo);
    }

    /// @notice Checks that a non-infinity G2 point has canonical coordinates (< p) and lies on E2: y^2 == x^3 + 4(1+i).
    function _isCanonicalAndOnCurveG2(PointG2 memory point) internal view returns (bool) {
        if (
            !_fpLtP(point.x1_hi, point.x1_lo) || !_fpLtP(point.x0_hi, point.x0_lo) || !_fpLtP(point.y1_hi, point.y1_lo)
                || !_fpLtP(point.y0_hi, point.y0_lo)
        ) {
            return false;
        }

        Fp2 memory x = Fp2({c1_hi: point.x1_hi, c1_lo: point.x1_lo, c0_hi: point.x0_hi, c0_lo: point.x0_lo});
        Fp2 memory y = Fp2({c1_hi: point.y1_hi, c1_lo: point.y1_lo, c0_hi: point.y0_hi, c0_lo: point.y0_lo});

        Fp2 memory y2 = _fp2Square(y);
        Fp2 memory rhs = _fp2Add(_fp2Cube(x), _fp2Const(0, 4, 0, 4));
        return _fp2Eq(y2, rhs);
    }

    /// @notice Computes a square root in Fp2.
    /// @dev Use the returned coordinates only when `ok` is true.
    function _fp2Sqrt(Fp2 memory z) internal view returns (Fp2 memory y, bool ok) {
        if (_fpIsZero(z.c1_hi, z.c1_lo)) {
            (uint128 y0Hi, uint256 y0Lo, bool hasRoot) = _fpSqrt(z.c0_hi, z.c0_lo);
            if (hasRoot) {
                return (_fp2Const(0, 0, y0Hi, y0Lo), true);
            }

            (uint128 nyHi, uint256 nyLo) = _fpNeg(z.c0_hi, z.c0_lo);
            (uint128 y1Hi, uint256 y1Lo, bool hasImagRoot) = _fpSqrt(nyHi, nyLo);
            if (hasImagRoot) {
                return (_fp2Const(y1Hi, y1Lo, 0, 0), true);
            }
            return (_fp2Const(0, 0, 0, 0), false);
        }

        return _fp2SqrtImaginaryNonZero(z.c1_hi, z.c1_lo, z.c0_hi, z.c0_lo);
    }

    /// @notice Computes sqrt(a + i*b) in Fp2 for the branch where b != 0.
    /// @dev Use the returned coordinates only when `ok` is true.
    function _fp2SqrtImaginaryNonZero(uint128 bHi, uint256 bLo, uint128 aHi, uint256 aLo)
        internal
        view
        returns (Fp2 memory y, bool ok)
    {
        (uint128 tHi, uint256 tLo, bool hasTSqrt) = _fp2NormSqrt(aHi, aLo, bHi, bLo);
        if (!hasTSqrt) {
            return (_fp2Const(0, 0, 0, 0), false);
        }

        (uint128 y0Hi, uint256 y0Lo, bool hasY0) = _fp2SqrtRealComponent(aHi, aLo, tHi, tLo);
        if (!hasY0) {
            return (_fp2Const(0, 0, 0, 0), false);
        }

        (uint128 y1Hi, uint256 y1Lo) = _fp2RecoverImaginaryPart(bHi, bLo, y0Hi, y0Lo);

        y = _fp2Const(y1Hi, y1Lo, y0Hi, y0Lo);
        ok = _fp2SquareEquals(y, bHi, bLo, aHi, aLo);
    }

    /// @notice Checks whether y^2 equals the target Fp2 value (a + i*b).
    function _fp2SquareEquals(Fp2 memory y, uint128 bHi, uint256 bLo, uint128 aHi, uint256 aLo)
        internal
        view
        returns (bool)
    {
        return _fp2Eq(_fp2Square(y), _fp2Const(bHi, bLo, aHi, aLo));
    }

    /// @notice Computes sqrt(a^2 + b^2) in Fp, used as intermediate norm term for Fp2 sqrt.
    /// @dev Use the returned root candidate only when `ok` is true.
    function _fp2NormSqrt(uint128 aHi, uint256 aLo, uint128 bHi, uint256 bLo)
        internal
        view
        returns (uint128 tHi, uint256 tLo, bool ok)
    {
        (uint128 a2Hi, uint256 a2Lo) = _fpSquare(aHi, aLo);
        (uint128 b2Hi, uint256 b2Lo) = _fpSquare(bHi, bLo);
        (uint128 sumHi, uint256 sumLo) = _fpAddMod(a2Hi, a2Lo, b2Hi, b2Lo);
        return _fpSqrt(sumHi, sumLo);
    }

    /// @notice Recovers imaginary component y1 from b and nonzero y0 using y1 = b / (2*y0).
    /// @dev Requires `y0 != 0`; otherwise `_fpInv` reverts with `"inverse of zero"`.
    function _fp2RecoverImaginaryPart(uint128 bHi, uint256 bLo, uint128 y0Hi, uint256 y0Lo)
        internal
        view
        returns (uint128 y1Hi, uint256 y1Lo)
    {
        (uint128 twoY0Hi, uint256 twoY0Lo) = _fpAddMod(y0Hi, y0Lo, y0Hi, y0Lo);
        (uint128 invTwoY0Hi, uint256 invTwoY0Lo) = _fpInv(twoY0Hi, twoY0Lo);
        return _fpMul(bHi, bLo, invTwoY0Hi, invTwoY0Lo);
    }

    /// @notice Finds y0 satisfying y0^2 = (a ± t)/2 for Fp2 sqrt reconstruction.
    /// @dev Use the returned root candidate only when `hasY0` is true.
    function _fp2SqrtRealComponent(uint128 aHi, uint256 aLo, uint128 tHi, uint256 tLo)
        internal
        view
        returns (uint128 y0Hi, uint256 y0Lo, bool hasY0)
    {
        (uint128 candHi, uint256 candLo) = _fpAddMod(aHi, aLo, tHi, tLo);
        (candHi, candLo) = _fpDiv2Mod(candHi, candLo);

        (y0Hi, y0Lo, hasY0) = _fpSqrt(candHi, candLo);
        if (hasY0) {
            return (y0Hi, y0Lo, true);
        }

        (candHi, candLo) = _fpSubMod(aHi, aLo, tHi, tLo);
        (candHi, candLo) = _fpDiv2Mod(candHi, candLo);
        return _fpSqrt(candHi, candLo);
    }

    /// @notice Returns whether an Fp2 element `y` is lexicographically greater than `-y`, comparing imaginary `c1` first.
    /// @dev Tests `c1 > (p - 1) / 2` when `c1 != 0`, otherwise `c0 > (p - 1) / 2`.
    function _isLexicographicallyLargest(uint128 c1Hi, uint256 c1Lo, uint128 c0Hi, uint256 c0Lo)
        internal
        pure
        returns (bool)
    {
        if (!_fpIsZero(c1Hi, c1Lo)) {
            return _fpGt(c1Hi, c1Lo, P_MINUS_ONE_DIV_2_HI, P_MINUS_ONE_DIV_2_LO);
        }
        return _fpGt(c0Hi, c0Lo, P_MINUS_ONE_DIV_2_HI, P_MINUS_ONE_DIV_2_LO);
    }

    /// @notice Computes a candidate square root in Fp (`a^((p+1)/4) mod p`) for p % 4 == 3.
    /// @dev Returns `(0, 0, true)` for zero. Use the returned root candidate only when `hasRoot` is true:
    ///      for nonzero quadratic residues, returns one reduced (mod `p`) square-root candidate without sign
    ///      normalization (callers that require a particular sign must select between `y` and `p - y`); for
    ///      nonsquares, `hasRoot` is false and the exponentiation candidate is not cleared.
    function _fpSqrt(uint128 aHi, uint256 aLo) internal view returns (uint128 rootHi, uint256 rootLo, bool hasRoot) {
        if (_fpIsZero(aHi, aLo)) {
            return (0, 0, true);
        }

        (rootHi, rootLo) = _fpModExp(aHi, aLo, P_PLUS_ONE_DIV_4_HI, P_PLUS_ONE_DIV_4_LO);
        (uint128 sqHi, uint256 sqLo) = _fpSquare(rootHi, rootLo);
        hasRoot = _fpEq(sqHi, sqLo, aHi, aLo);
    }

    /// @notice Computes multiplicative inverse in Fp via exponentiation to p-2.
    /// @dev Reverts with `"inverse of zero"` when the input is `0`.
    function _fpInv(uint128 aHi, uint256 aLo) internal view returns (uint128 outHi, uint256 outLo) {
        require(!_fpIsZero(aHi, aLo), "inverse of zero");
        return _fpModExp(aHi, aLo, P_MINUS_2_HI, P_MINUS_2_LO);
    }

    /// @notice Multiplies two Fp elements modulo p via fast 1-byte-exponent MODEXP squares.
    function _fpMul(uint128 aHi, uint256 aLo, uint128 bHi, uint256 bLo)
        internal
        view
        returns (uint128 outHi, uint256 outLo)
    {
        (outHi, outLo) = _fpAddMod(aHi, aLo, bHi, bLo);
        (outHi, outLo) = _fpSquare(outHi, outLo);
        (uint128 a2Hi, uint256 a2Lo) = _fpSquare(aHi, aLo);
        (outHi, outLo) = _fpSubMod(outHi, outLo, a2Hi, a2Lo);
        (uint128 b2Hi, uint256 b2Lo) = _fpSquare(bHi, bLo);
        (outHi, outLo) = _fpSubMod(outHi, outLo, b2Hi, b2Lo);
        return _fpDiv2Mod(outHi, outLo);
    }

    /// @notice Squares an Fp element modulo p using a 1-byte MODEXP exponent.
    function _fpSquare(uint128 aHi, uint256 aLo) internal view returns (uint128 outHi, uint256 outLo) {
        return _fpPowSmall(aHi, aLo, 2);
    }

    /// @notice Cubes an Fp element modulo p using a 1-byte MODEXP exponent.
    function _fpCube(uint128 aHi, uint256 aLo) internal view returns (uint128 outHi, uint256 outLo) {
        return _fpPowSmall(aHi, aLo, 3);
    }

    /// @notice Raises an Fp element to a 1-byte exponent modulo p via MODEXP (0x05).
    function _fpPowSmall(uint128 baseHi, uint256 baseLo, uint8 exponent)
        private
        view
        returns (uint128 outHi, uint256 outLo)
    {
        bytes memory buf = new bytes(225);
        bool ok;

        assembly {
            let start := add(buf, 32)
            let p := start
            mstore(p, 64)
            p := add(p, 32)
            mstore(p, 1)
            p := add(p, 32)
            mstore(p, 64)
            p := add(p, 32)

            mstore(p, and(baseHi, 0xffffffffffffffffffffffffffffffff))
            p := add(p, 32)
            mstore(p, baseLo)
            p := add(p, 32)

            mstore8(p, exponent)
            p := add(p, 1)

            mstore(p, P_HI)
            p := add(p, 32)
            mstore(p, P_LO)

            let callOk := staticcall(gas(), MODEXP_ADDRESS, start, 225, start, 64)
            ok := and(callOk, eq(returndatasize(), 64))

            outHi := mload(start)
            outLo := mload(add(start, 32))
        }

        if (!ok) revert PrecompileFailed(uint8(MODEXP_ADDRESS));
    }

    /// @notice Computes modular exponentiation in Fp using MODEXP precompile (0x05) with 48-byte packed operands.
    function _fpModExp(uint128 baseHi, uint256 baseLo, uint128 expHi, uint256 expLo)
        internal
        view
        returns (uint128 outHi, uint256 outLo)
    {
        bytes memory buf = new bytes(240);
        bool ok;

        assembly {
            let start := add(buf, 32)
            let p := start
            mstore(p, 48)
            p := add(p, 32)
            mstore(p, 48)
            p := add(p, 32)
            mstore(p, 48)
            p := add(p, 32)

            mstore(p, shl(128, baseHi))
            p := add(p, 16)
            mstore(p, baseLo)
            p := add(p, 32)

            mstore(p, shl(128, expHi))
            p := add(p, 16)
            mstore(p, expLo)
            p := add(p, 32)

            mstore(p, shl(128, P_HI))
            p := add(p, 16)
            mstore(p, P_LO)

            let callOk := staticcall(gas(), MODEXP_ADDRESS, start, 240, start, 48)
            ok := and(callOk, eq(returndatasize(), 48))

            outHi := shr(128, mload(start))
            outLo := mload(add(start, 16))
        }

        if (!ok) revert PrecompileFailed(uint8(MODEXP_ADDRESS));
    }

    /// @notice Adds two Fp elements modulo p.
    function _fpAddMod(uint128 aHi, uint256 aLo, uint128 bHi, uint256 bLo)
        internal
        pure
        returns (uint128 outHi, uint256 outLo)
    {
        unchecked {
            outLo = aLo + bLo;
            uint256 carry = outLo < aLo ? 1 : 0;
            outHi = uint128(uint256(aHi) + uint256(bHi) + carry);
        }

        if (!_fpLtP(outHi, outLo)) {
            (outHi, outLo) = _fpSubRaw(outHi, outLo, P_HI, P_LO);
        }
    }

    /// @notice Subtracts two Fp elements modulo p.
    function _fpSubMod(uint128 aHi, uint256 aLo, uint128 bHi, uint256 bLo)
        internal
        pure
        returns (uint128 outHi, uint256 outLo)
    {
        if (_fpGte(aHi, aLo, bHi, bLo)) {
            return _fpSubRaw(aHi, aLo, bHi, bLo);
        }

        (uint128 tHi, uint256 tLo) = _fpSubRaw(bHi, bLo, aHi, aLo);
        return _fpSubRaw(P_HI, P_LO, tHi, tLo);
    }

    /// @notice Divides an Fp element by 2 modulo p.
    function _fpDiv2Mod(uint128 aHi, uint256 aLo) internal pure returns (uint128 outHi, uint256 outLo) {
        if (aLo & 1 == 1) {
            (aHi, aLo) = _fpAddRaw(aHi, aLo, P_HI, P_LO);
        }

        outLo = (aLo >> 1) | (uint256(aHi & 1) << 255);
        outHi = aHi >> 1;
    }

    /// @notice Negates an Fp element modulo p.
    function _fpNeg(uint128 aHi, uint256 aLo) internal pure returns (uint128 outHi, uint256 outLo) {
        if (_fpIsZero(aHi, aLo)) {
            return (0, 0);
        }
        return _fpSubRaw(P_HI, P_LO, aHi, aLo);
    }

    /// @notice Adds two split-limb integers modulo 2^384 without reduction modulo p.
    function _fpAddRaw(uint128 aHi, uint256 aLo, uint128 bHi, uint256 bLo)
        internal
        pure
        returns (uint128 outHi, uint256 outLo)
    {
        unchecked {
            outLo = aLo + bLo;
            uint256 carry = outLo < aLo ? 1 : 0;
            outHi = uint128(uint256(aHi) + uint256(bHi) + carry);
        }
    }

    /// @notice Subtracts two split-limb integers modulo 2^384 without reduction modulo p.
    function _fpSubRaw(uint128 aHi, uint256 aLo, uint128 bHi, uint256 bLo)
        internal
        pure
        returns (uint128 outHi, uint256 outLo)
    {
        unchecked {
            uint256 borrow = aLo < bLo ? 1 : 0;
            outLo = aLo - bLo;
            outHi = uint128(uint256(aHi) - uint256(bHi) - borrow);
        }
    }

    /// @notice Checks whether a split-limb value is strictly less than field modulus p.
    function _fpLtP(uint128 aHi, uint256 aLo) internal pure returns (bool) {
        return _fpLt(aHi, aLo, P_HI, P_LO);
    }

    /// @notice Compares two split-limb values for strict less-than.
    function _fpLt(uint128 aHi, uint256 aLo, uint128 bHi, uint256 bLo) internal pure returns (bool) {
        if (aHi < bHi) return true;
        if (aHi > bHi) return false;
        return aLo < bLo;
    }

    /// @notice Compares two split-limb values for strict greater-than.
    function _fpGt(uint128 aHi, uint256 aLo, uint128 bHi, uint256 bLo) internal pure returns (bool) {
        if (aHi > bHi) return true;
        if (aHi < bHi) return false;
        return aLo > bLo;
    }

    /// @notice Compares two split-limb values for greater-than-or-equal.
    function _fpGte(uint128 aHi, uint256 aLo, uint128 bHi, uint256 bLo) internal pure returns (bool) {
        if (aHi > bHi) return true;
        if (aHi < bHi) return false;
        return aLo >= bLo;
    }

    /// @notice Compares two split-limb values for equality.
    function _fpEq(uint128 aHi, uint256 aLo, uint128 bHi, uint256 bLo) internal pure returns (bool) {
        return aHi == bHi && aLo == bLo;
    }

    /// @notice Checks whether a split-limb value is zero.
    function _fpIsZero(uint128 aHi, uint256 aLo) internal pure returns (bool) {
        return aHi == 0 && aLo == 0;
    }

    /// @notice Squares an Fp2 element using 3 Fp squares.
    function _fp2Square(Fp2 memory a) internal view returns (Fp2 memory out) {
        (uint128 c0SqHi, uint256 c0SqLo) = _fpSquare(a.c0_hi, a.c0_lo);
        (uint128 c1SqHi, uint256 c1SqLo) = _fpSquare(a.c1_hi, a.c1_lo);
        (out.c0_hi, out.c0_lo) = _fpSubMod(c0SqHi, c0SqLo, c1SqHi, c1SqLo);

        (out.c1_hi, out.c1_lo) = _fpAddMod(a.c0_hi, a.c0_lo, a.c1_hi, a.c1_lo);
        (out.c1_hi, out.c1_lo) = _fpSquare(out.c1_hi, out.c1_lo);
        (out.c1_hi, out.c1_lo) = _fpSubMod(out.c1_hi, out.c1_lo, c0SqHi, c0SqLo);
        (out.c1_hi, out.c1_lo) = _fpSubMod(out.c1_hi, out.c1_lo, c1SqHi, c1SqLo);
    }

    /// @notice Cubes an Fp2 element using 4 short Fp cubes.
    function _fp2Cube(Fp2 memory a) internal view returns (Fp2 memory out) {
        (uint128 a3Hi, uint256 a3Lo) = _fpCube(a.c0_hi, a.c0_lo);
        (out.c0_hi, out.c0_lo) = _fpAddMod(a3Hi, a3Lo, a3Hi, a3Lo);

        (uint128 b3Hi, uint256 b3Lo) = _fpCube(a.c1_hi, a.c1_lo);
        (out.c1_hi, out.c1_lo) = _fpAddMod(b3Hi, b3Lo, b3Hi, b3Lo);

        (uint128 s3Hi, uint256 s3Lo) = _fpAddMod(a.c0_hi, a.c0_lo, a.c1_hi, a.c1_lo);
        (s3Hi, s3Lo) = _fpCube(s3Hi, s3Lo);

        (uint128 d3Hi, uint256 d3Lo) = _fpSubMod(a.c0_hi, a.c0_lo, a.c1_hi, a.c1_lo);
        (d3Hi, d3Lo) = _fpCube(d3Hi, d3Lo);

        (uint128 halfHi, uint256 halfLo) = _fpAddMod(s3Hi, s3Lo, d3Hi, d3Lo);
        (halfHi, halfLo) = _fpDiv2Mod(halfHi, halfLo);
        (out.c0_hi, out.c0_lo) = _fpSubMod(out.c0_hi, out.c0_lo, halfHi, halfLo);

        (halfHi, halfLo) = _fpSubMod(s3Hi, s3Lo, d3Hi, d3Lo);
        (halfHi, halfLo) = _fpDiv2Mod(halfHi, halfLo);
        (out.c1_hi, out.c1_lo) = _fpSubMod(halfHi, halfLo, out.c1_hi, out.c1_lo);
    }

    /// @notice Adds two Fp2 elements.
    function _fp2Add(Fp2 memory a, Fp2 memory b) internal pure returns (Fp2 memory out) {
        (uint128 c1Hi, uint256 c1Lo) = _fpAddMod(a.c1_hi, a.c1_lo, b.c1_hi, b.c1_lo);
        (uint128 c0Hi, uint256 c0Lo) = _fpAddMod(a.c0_hi, a.c0_lo, b.c0_hi, b.c0_lo);
        out = _fp2Const(c1Hi, c1Lo, c0Hi, c0Lo);
    }

    /// @notice Compares two Fp2 elements for equality.
    function _fp2Eq(Fp2 memory a, Fp2 memory b) internal pure returns (bool) {
        return _fpEq(a.c1_hi, a.c1_lo, b.c1_hi, b.c1_lo) && _fpEq(a.c0_hi, a.c0_lo, b.c0_hi, b.c0_lo);
    }

    /// @notice Constructs an Fp2 element from split limbs.
    function _fp2Const(uint128 c1Hi, uint256 c1Lo, uint128 c0Hi, uint256 c0Lo) internal pure returns (Fp2 memory out) {
        out = Fp2({c1_hi: c1Hi, c1_lo: c1Lo, c0_hi: c0Hi, c0_lo: c0Lo});
    }

    /// @notice Verifies e(sig, -g2) * e(H(m), pk) == 1 using the EIP-2537 pairing precompile.
    function _verifySingleG1(PointG1 memory signature, PointG2 memory pubkey, PointG1 memory message)
        internal
        view
        returns (bool pairingSuccess, bool callSuccess)
    {
        uint256[24] memory input = [
            uint256(signature.x_hi),
            signature.x_lo,
            uint256(signature.y_hi),
            signature.y_lo,
            uint256(NEG_G2_X0_HI),
            NEG_G2_X0_LO,
            uint256(NEG_G2_X1_HI),
            NEG_G2_X1_LO,
            uint256(NEG_G2_Y0_HI),
            NEG_G2_Y0_LO,
            uint256(NEG_G2_Y1_HI),
            NEG_G2_Y1_LO,
            uint256(message.x_hi),
            message.x_lo,
            uint256(message.y_hi),
            message.y_lo,
            uint256(pubkey.x0_hi),
            pubkey.x0_lo,
            uint256(pubkey.x1_hi),
            pubkey.x1_lo,
            uint256(pubkey.y0_hi),
            pubkey.y0_lo,
            uint256(pubkey.y1_hi),
            pubkey.y1_lo
        ];

        uint256[1] memory out;
        assembly {
            let callOk := staticcall(gas(), BLS12_PAIRING_CHECK, input, 768, out, 0x20)
            callSuccess := and(callOk, eq(returndatasize(), 0x20))
        }
        return (out[0] == 1, callSuccess);
    }

    /// @notice Verifies e(-g1, sig) * e(pk, H(m)) == 1 using the EIP-2537 pairing precompile.
    function _verifySingleG2(uint256[8] memory signature, PointG1 memory pubkey, uint256[8] memory message)
        internal
        view
        returns (bool pairingSuccess, bool callSuccess)
    {
        uint256[24] memory input = [
            uint256(NEG_G1_X_HI),
            NEG_G1_X_LO,
            uint256(NEG_G1_Y_HI),
            NEG_G1_Y_LO,
            signature[0],
            signature[1],
            signature[2],
            signature[3],
            signature[4],
            signature[5],
            signature[6],
            signature[7],
            uint256(pubkey.x_hi),
            pubkey.x_lo,
            uint256(pubkey.y_hi),
            pubkey.y_lo,
            message[0],
            message[1],
            message[2],
            message[3],
            message[4],
            message[5],
            message[6],
            message[7]
        ];

        uint256[1] memory out;
        assembly {
            let callOk := staticcall(gas(), BLS12_PAIRING_CHECK, input, 768, out, 0x20)
            callSuccess := and(callOk, eq(returndatasize(), 0x20))
        }
        return (out[0] == 1, callSuccess);
    }

    /// @notice Hashes a message to a G1 point following RFC 9380 and EIP-2537.
    /// @dev An empty DST reverts with `"dst empty"`; a DST longer than 255 bytes reverts with `"dst too long"`.
    function _hashToPointG1(bytes memory dst, bytes memory message) internal view returns (PointG1 memory out) {
        bytes memory uniformBytes = _expandMsg(dst, message, 128);
        _modPInPlace(uniformBytes, 0);
        _modPInPlace(uniformBytes, 64);

        uint256[8] memory parts;
        bool ok;

        assembly {
            let callOk := staticcall(gas(), BLS12_MAP_FP_TO_G1, add(uniformBytes, 32), 64, parts, 128)
            ok := and(callOk, eq(returndatasize(), 128))
        }
        if (!ok) revert PrecompileFailed(uint8(BLS12_MAP_FP_TO_G1));

        assembly {
            let callOk :=
                staticcall(gas(), BLS12_MAP_FP_TO_G1, add(add(uniformBytes, 32), 64), 64, add(parts, 128), 128)
            ok := and(callOk, eq(returndatasize(), 128))
        }
        if (!ok) revert PrecompileFailed(uint8(BLS12_MAP_FP_TO_G1));

        assembly {
            let callOk := staticcall(gas(), BLS12_G1ADD, parts, 256, out, 128)
            ok := and(callOk, eq(returndatasize(), 128))
        }
        if (!ok) revert PrecompileFailed(uint8(BLS12_G1ADD));
    }

    /// @notice Hashes a message to a G2 point following RFC 9380 and EIP-2537.
    /// @dev An empty DST reverts with `"dst empty"`; a DST longer than 255 bytes reverts with `"dst too long"`.
    function _hashToPointG2(bytes memory dst, bytes memory message) internal view returns (uint256[8] memory out) {
        bytes memory uniformBytes = _expandMsg(dst, message, 256);

        for (uint256 i = 0; i < 4; i++) {
            _modPInPlace(uniformBytes, i * 64);
        }

        uint256[16] memory parts;
        bool ok;

        assembly {
            let callOk := staticcall(gas(), BLS12_MAP_FP2_TO_G2, add(uniformBytes, 32), 128, parts, 256)
            ok := and(callOk, eq(returndatasize(), 256))
        }
        if (!ok) revert PrecompileFailed(uint8(BLS12_MAP_FP2_TO_G2));

        assembly {
            let callOk :=
                staticcall(gas(), BLS12_MAP_FP2_TO_G2, add(add(uniformBytes, 32), 128), 128, add(parts, 256), 256)
            ok := and(callOk, eq(returndatasize(), 256))
        }
        if (!ok) revert PrecompileFailed(uint8(BLS12_MAP_FP2_TO_G2));

        assembly {
            let callOk := staticcall(gas(), BLS12_G2ADD, parts, 512, out, 256)
            ok := and(callOk, eq(returndatasize(), 256))
        }
        if (!ok) revert PrecompileFailed(uint8(BLS12_G2ADD));
    }

    /// @notice Converts a G2 point struct into the word ordering required by pairing precompile inputs (x0, x1, y0, y1).
    function _pointG2ToPairingWords(PointG2 memory point) internal pure returns (uint256[8] memory out) {
        out[0] = uint256(point.x0_hi);
        out[1] = point.x0_lo;
        out[2] = uint256(point.x1_hi);
        out[3] = point.x1_lo;
        out[4] = uint256(point.y0_hi);
        out[5] = point.y0_lo;
        out[6] = uint256(point.y1_hi);
        out[7] = point.y1_lo;
    }

    /// @notice Checks whether a G1 point struct encodes the point at infinity.
    function _isG1Infinity(PointG1 memory point) internal pure returns (bool) {
        return point.x_hi == 0 && point.x_lo == 0 && point.y_hi == 0 && point.y_lo == 0;
    }

    /// @notice Checks whether a G2 point struct encodes the point at infinity.
    function _isG2Infinity(PointG2 memory point) internal pure returns (bool) {
        return point.x1_hi == 0 && point.x1_lo == 0 && point.x0_hi == 0 && point.x0_lo == 0 && point.y1_hi == 0
            && point.y1_lo == 0 && point.y0_hi == 0 && point.y0_lo == 0;
    }

    /// @notice Reduces a 64-byte limb chunk inside a byte buffer modulo p in-place.
    /// @dev Requires at least 64 bytes starting at `offset` (reverts with `"modp out of bounds"` otherwise).
    ///      Reverts with `PrecompileFailed(0x05)` on MODEXP precompile failure.
    function _modPInPlace(bytes memory input, uint256 offset) internal view {
        require(offset <= input.length && input.length - offset >= 64, "modp out of bounds");

        bytes memory buf = new bytes(225);
        bool ok;

        assembly {
            let p := add(buf, 32)
            mstore(p, 64)
            p := add(p, 32)
            mstore(p, 1)
            p := add(p, 32)
            mstore(p, 64)
            p := add(p, 32)

            let src := add(add(input, 32), offset)
            mcopy(p, src, 64)
            p := add(p, 64)

            mstore8(p, 1)
            p := add(p, 1)
            mstore(p, P_HI)
            p := add(p, 32)
            mstore(p, P_LO)

            let callOk := staticcall(gas(), MODEXP_ADDRESS, add(buf, 32), 225, src, 64)
            ok := and(callOk, eq(returndatasize(), 64))
        }

        if (!ok) revert PrecompileFailed(uint8(MODEXP_ADDRESS));
    }

    /// @notice Expands a message into pseudo-random bytes using SHA-256 XMD (RFC 9380 Section 5.3.1).
    /// @dev Accepts DST lengths in `1..255` (reverts with `"dst empty"` or `"dst too long"`; does not perform
    ///      RFC 9380 Section 5.3.3 hashing for oversized DSTs) and `nBytes` in `1..8160` (`"invalid expand length"`).
    function _expandMsg(bytes memory dst, bytes memory message, uint16 nBytes) internal pure returns (bytes memory) {
        uint256 domainLen = dst.length;
        require(domainLen > 0, "dst empty");
        require(domainLen <= 255, "dst too long");
        require(nBytes > 0 && nBytes <= MAX_EXPAND_MSG_BYTES, "invalid expand length");

        bytes memory zpad = new bytes(64);
        bytes32 b0 = sha256(abi.encodePacked(zpad, message, bytes2(nBytes), uint8(0), dst, uint8(domainLen)));
        bytes32 bi = sha256(abi.encodePacked(b0, uint8(1), dst, uint8(domainLen)));

        bytes memory out = new bytes(nBytes);
        uint256 ell = (uint256(nBytes) + 31) >> 5;

        for (uint256 i = 1; i < ell; i++) {
            bytes32 tmp = bi;
            assembly {
                let p := add(add(out, 32), mul(32, sub(i, 1)))
                mstore(p, tmp)
            }
            bi = sha256(abi.encodePacked(b0 ^ bi, uint8(1 + i), dst, uint8(domainLen)));
        }

        assembly {
            let p := add(add(out, 32), mul(32, sub(ell, 1)))
            mstore(p, bi)
        }

        return out;
    }
}
