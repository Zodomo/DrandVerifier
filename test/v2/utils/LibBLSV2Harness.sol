// SPDX-License-Identifier: VPL
pragma solidity ^0.8.27;

import {LibBLSV2} from "../../../src/v2/utils/LibBLSV2.sol";

contract LibBLSV2Harness {
    function g1Marshal(LibBLSV2.PointG1 calldata point) external pure returns (bytes memory) {
        return LibBLSV2.g1Marshal(point);
    }

    function g1Unmarshal(bytes calldata raw) external pure returns (LibBLSV2.PointG1 memory) {
        return LibBLSV2.g1Unmarshal(raw);
    }

    function g2Marshal(LibBLSV2.PointG2 calldata point) external pure returns (bytes memory) {
        return LibBLSV2.g2Marshal(point);
    }

    function g2Unmarshal(bytes calldata raw) external pure returns (LibBLSV2.PointG2 memory) {
        return LibBLSV2.g2Unmarshal(raw);
    }

    function decompressG1Signature(bytes calldata compressedSig) external view returns (bytes memory) {
        return LibBLSV2.decompressG1Signature(compressedSig);
    }

    function decompressG2Signature(bytes calldata compressedSig) external view returns (bytes memory) {
        return LibBLSV2.decompressG2Signature(compressedSig);
    }

    function verifyQuicknetSignature(
        bytes calldata signature,
        LibBLSV2.PointG2 calldata pubkey,
        bytes calldata dst,
        bytes32 digest
    ) external view returns (bool) {
        return LibBLSV2.verifyQuicknetSignature(signature, pubkey, dst, digest);
    }

    function verifyDefaultSignature(
        bytes calldata signature,
        LibBLSV2.PointG1 calldata pubkey,
        bytes calldata dst,
        bytes32 digest
    ) external view returns (bool) {
        return LibBLSV2.verifyDefaultSignature(signature, pubkey, dst, digest);
    }

    function tryG1UnmarshalCompressed(bytes calldata sig) external view returns (bool, LibBLSV2.PointG1 memory) {
        return LibBLSV2._tryG1UnmarshalCompressed(sig);
    }

    function tryG2UnmarshalCompressed(bytes calldata sig) external view returns (bool, LibBLSV2.PointG2 memory) {
        return LibBLSV2._tryG2UnmarshalCompressed(sig);
    }

    function g1UnmarshalCompressed(bytes calldata sig) external view returns (LibBLSV2.PointG1 memory) {
        return LibBLSV2._g1UnmarshalCompressed(sig);
    }

    function g2UnmarshalCompressed(bytes calldata sig) external view returns (LibBLSV2.PointG2 memory) {
        return LibBLSV2._g2UnmarshalCompressed(sig);
    }

    function isCanonicalAndOnCurveG1(LibBLSV2.PointG1 calldata point) external view returns (bool) {
        return LibBLSV2._isCanonicalAndOnCurveG1(point);
    }

    function isCanonicalAndOnCurveG2(LibBLSV2.PointG2 calldata point) external view returns (bool) {
        return LibBLSV2._isCanonicalAndOnCurveG2(point);
    }

    function isG1Infinity(LibBLSV2.PointG1 calldata point) external pure returns (bool) {
        return LibBLSV2._isG1Infinity(point);
    }

    function isG2Infinity(LibBLSV2.PointG2 calldata point) external pure returns (bool) {
        return LibBLSV2._isG2Infinity(point);
    }

    function fp2Sqrt(LibBLSV2.Fp2 calldata z) external view returns (LibBLSV2.Fp2 memory, bool) {
        return LibBLSV2._fp2Sqrt(z);
    }

    function fp2SqrtImaginaryNonZero(uint128 bHi, uint256 bLo, uint128 aHi, uint256 aLo)
        external
        view
        returns (LibBLSV2.Fp2 memory, bool)
    {
        return LibBLSV2._fp2SqrtImaginaryNonZero(bHi, bLo, aHi, aLo);
    }

    function fp2SquareEquals(LibBLSV2.Fp2 calldata y, uint128 bHi, uint256 bLo, uint128 aHi, uint256 aLo)
        external
        view
        returns (bool)
    {
        return LibBLSV2._fp2SquareEquals(y, bHi, bLo, aHi, aLo);
    }

    function fp2NormSqrt(uint128 aHi, uint256 aLo, uint128 bHi, uint256 bLo)
        external
        view
        returns (uint128, uint256, bool)
    {
        return LibBLSV2._fp2NormSqrt(aHi, aLo, bHi, bLo);
    }

    function fp2RecoverImaginaryPart(uint128 bHi, uint256 bLo, uint128 y0Hi, uint256 y0Lo)
        external
        view
        returns (uint128, uint256)
    {
        return LibBLSV2._fp2RecoverImaginaryPart(bHi, bLo, y0Hi, y0Lo);
    }

    function fp2SqrtRealComponent(uint128 aHi, uint256 aLo, uint128 tHi, uint256 tLo)
        external
        view
        returns (uint128, uint256, bool)
    {
        return LibBLSV2._fp2SqrtRealComponent(aHi, aLo, tHi, tLo);
    }

    function isLexicographicallyLargest(uint128 c1Hi, uint256 c1Lo, uint128 c0Hi, uint256 c0Lo)
        external
        pure
        returns (bool)
    {
        return LibBLSV2._isLexicographicallyLargest(c1Hi, c1Lo, c0Hi, c0Lo);
    }

    function fpSqrt(uint128 aHi, uint256 aLo) external view returns (uint128, uint256, bool) {
        return LibBLSV2._fpSqrt(aHi, aLo);
    }

    function fpInv(uint128 aHi, uint256 aLo) external view returns (uint128, uint256) {
        return LibBLSV2._fpInv(aHi, aLo);
    }

    function fpMul(uint128 aHi, uint256 aLo, uint128 bHi, uint256 bLo) external view returns (uint128, uint256) {
        return LibBLSV2._fpMul(aHi, aLo, bHi, bLo);
    }

    function fpSquare(uint128 aHi, uint256 aLo) external view returns (uint128, uint256) {
        return LibBLSV2._fpSquare(aHi, aLo);
    }

    function fpCube(uint128 aHi, uint256 aLo) external view returns (uint128, uint256) {
        return LibBLSV2._fpCube(aHi, aLo);
    }

    function fpModExp(uint128 baseHi, uint256 baseLo, uint128 expHi, uint256 expLo)
        external
        view
        returns (uint128, uint256)
    {
        return LibBLSV2._fpModExp(baseHi, baseLo, expHi, expLo);
    }

    function fpAddMod(uint128 aHi, uint256 aLo, uint128 bHi, uint256 bLo) external pure returns (uint128, uint256) {
        return LibBLSV2._fpAddMod(aHi, aLo, bHi, bLo);
    }

    function fpSubMod(uint128 aHi, uint256 aLo, uint128 bHi, uint256 bLo) external pure returns (uint128, uint256) {
        return LibBLSV2._fpSubMod(aHi, aLo, bHi, bLo);
    }

    function fpDiv2Mod(uint128 aHi, uint256 aLo) external pure returns (uint128, uint256) {
        return LibBLSV2._fpDiv2Mod(aHi, aLo);
    }

    function fpNeg(uint128 aHi, uint256 aLo) external pure returns (uint128, uint256) {
        return LibBLSV2._fpNeg(aHi, aLo);
    }

    function fpAddRaw(uint128 aHi, uint256 aLo, uint128 bHi, uint256 bLo) external pure returns (uint128, uint256) {
        return LibBLSV2._fpAddRaw(aHi, aLo, bHi, bLo);
    }

    function fpSubRaw(uint128 aHi, uint256 aLo, uint128 bHi, uint256 bLo) external pure returns (uint128, uint256) {
        return LibBLSV2._fpSubRaw(aHi, aLo, bHi, bLo);
    }

    function fpLtP(uint128 aHi, uint256 aLo) external pure returns (bool) {
        return LibBLSV2._fpLtP(aHi, aLo);
    }

    function fpLt(uint128 aHi, uint256 aLo, uint128 bHi, uint256 bLo) external pure returns (bool) {
        return LibBLSV2._fpLt(aHi, aLo, bHi, bLo);
    }

    function fpGt(uint128 aHi, uint256 aLo, uint128 bHi, uint256 bLo) external pure returns (bool) {
        return LibBLSV2._fpGt(aHi, aLo, bHi, bLo);
    }

    function fpGte(uint128 aHi, uint256 aLo, uint128 bHi, uint256 bLo) external pure returns (bool) {
        return LibBLSV2._fpGte(aHi, aLo, bHi, bLo);
    }

    function fpEq(uint128 aHi, uint256 aLo, uint128 bHi, uint256 bLo) external pure returns (bool) {
        return LibBLSV2._fpEq(aHi, aLo, bHi, bLo);
    }

    function fpIsZero(uint128 aHi, uint256 aLo) external pure returns (bool) {
        return LibBLSV2._fpIsZero(aHi, aLo);
    }

    function fp2Square(LibBLSV2.Fp2 calldata a) external view returns (LibBLSV2.Fp2 memory) {
        return LibBLSV2._fp2Square(a);
    }

    function fp2Cube(LibBLSV2.Fp2 calldata a) external view returns (LibBLSV2.Fp2 memory) {
        return LibBLSV2._fp2Cube(a);
    }

    function fp2Add(LibBLSV2.Fp2 calldata a, LibBLSV2.Fp2 calldata b) external pure returns (LibBLSV2.Fp2 memory) {
        return LibBLSV2._fp2Add(a, b);
    }

    function fp2Eq(LibBLSV2.Fp2 calldata a, LibBLSV2.Fp2 calldata b) external pure returns (bool) {
        return LibBLSV2._fp2Eq(a, b);
    }

    function fp2Const(uint128 c1Hi, uint256 c1Lo, uint128 c0Hi, uint256 c0Lo)
        external
        pure
        returns (LibBLSV2.Fp2 memory)
    {
        return LibBLSV2._fp2Const(c1Hi, c1Lo, c0Hi, c0Lo);
    }

    function verifySingleG1(
        LibBLSV2.PointG1 calldata signature,
        LibBLSV2.PointG2 calldata pubkey,
        LibBLSV2.PointG1 calldata message
    ) external view returns (bool, bool) {
        return LibBLSV2._verifySingleG1(signature, pubkey, message);
    }

    function verifySingleG2(
        uint256[8] calldata signature,
        LibBLSV2.PointG1 calldata pubkey,
        uint256[8] calldata message
    ) external view returns (bool, bool) {
        return LibBLSV2._verifySingleG2(signature, pubkey, message);
    }

    function hashToPointG1(bytes calldata dst, bytes calldata message)
        external
        view
        returns (LibBLSV2.PointG1 memory out)
    {
        return LibBLSV2._hashToPointG1(dst, message);
    }

    function hashToPointG2(bytes calldata dst, bytes calldata message) external view returns (uint256[8] memory out) {
        return LibBLSV2._hashToPointG2(dst, message);
    }

    function pointG2ToPairingWords(LibBLSV2.PointG2 calldata point) external pure returns (uint256[8] memory out) {
        return LibBLSV2._pointG2ToPairingWords(point);
    }

    function modPInPlace(bytes memory input, uint256 offset) external view returns (bytes memory) {
        LibBLSV2._modPInPlace(input, offset);
        return input;
    }

    function expandMsg(bytes calldata dst, bytes calldata message, uint16 nBytes) external pure returns (bytes memory) {
        return LibBLSV2._expandMsg(dst, message, nBytes);
    }
}
