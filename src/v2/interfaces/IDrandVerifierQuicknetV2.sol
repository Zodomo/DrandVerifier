// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

/// @title IDrandVerifierQuicknetV2
/// @notice Zero-dependency binary verification interface for drand quicknet (v2).
/// @dev Matches the 4 external entrypoints of `DrandVerifierQuicknetLibV2` and is inherited by
///      `IDrandOracleQuicknetV2`. Callers can invoke a deployed `DrandVerifierQuicknetLibV2`
///      directly via `STATICCALL` through this interface without linking or importing Solady.
///      When `verified` is true: under `STATICCALL` on a deployed library or oracle, `verifyNormalized`'s
///      `chainScopedHash` is scoped to the callee's address (`address(this)` in the callee), not the
///      caller; when linked via `DELEGATECALL`, it is scoped to the calling contract.
///      Failure semantics: a `false` return means this call did not verify the proof — it is NOT
///      proof that the beacon is invalid. Do not slash, forfeit, or settle against a party on `false` alone.
interface IDrandVerifierQuicknetV2 {
    function verify(uint64 round, bytes calldata sig) external view returns (bool verified);

    function verifyCanonical(uint64 round, bytes calldata sig)
        external
        view
        returns (bool verified, bytes32 normalizedRoundHash, bytes memory canonicalSignature);

    function verifyNormalized(uint64 round, bytes calldata sig)
        external
        view
        returns (bool verified, bytes32 normalizedRoundHash, bytes32 chainScopedHash);

    function decompressSignature(bytes calldata compressedSig)
        external
        view
        returns (bytes memory uncompressedSignature);
}
