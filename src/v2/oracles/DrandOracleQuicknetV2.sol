// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {LibBLSV2} from "../utils/LibBLSV2.sol";
import {IDrandOracleQuicknetV2} from "../interfaces/IDrandOracleQuicknetV2.sol";
import {DrandVerifierQuicknetV2} from "../verifiers/DrandVerifierQuicknetV2.sol";
import {DrandAPIQuicknetV2} from "../api/DrandAPIQuicknetV2.sol";

/// @title DrandOracleQuicknetV2
/// @notice Deployable standalone oracle contract for drand quicknet verification (v2).
/// @dev Combines core verification from `DrandVerifierQuicknetV2` with optional JSON/URL helpers
///      from `DrandAPIQuicknetV2`. Callers wanting read-only `STATICCALL` isolation and `normalizedRoundHash`
///      can call this contract directly; when `verified` is true, `verifyNormalized`'s `chainScopedHash` is
///      scoped to this oracle's address, not the caller.
///      Failure semantics: a `false` return from any `verify*` or `safeVerify` entrypoint means this call
///      did not verify the proof — it is NOT proof that the beacon is invalid. Do not slash, forfeit, or
///      settle against a party on `false` alone.
contract DrandOracleQuicknetV2 is IDrandOracleQuicknetV2 {
    string public constant DST = DrandVerifierQuicknetV2.DST;
    string public constant CHAIN_HASH = DrandVerifierQuicknetV2.CHAIN_HASH;
    string public constant SCHEME_ID = DrandVerifierQuicknetV2.SCHEME_ID;
    string public constant DRAND_API_REQUEST = DrandAPIQuicknetV2.DRAND_API_REQUEST;
    bytes32 public constant DOMAIN_SEPARATOR = DrandVerifierQuicknetV2.DOMAIN_SEPARATOR;
    uint64 public constant PERIOD_SECONDS = DrandVerifierQuicknetV2.PERIOD_SECONDS;
    uint64 public constant GENESIS_TIMESTAMP = DrandVerifierQuicknetV2.GENESIS_TIMESTAMP;
    uint256 public constant COMPRESSED_G1_SIG_LENGTH = DrandVerifierQuicknetV2.COMPRESSED_G1_SIG_LENGTH;
    uint256 public constant UNCOMPRESSED_G1_SIG_LENGTH = DrandVerifierQuicknetV2.UNCOMPRESSED_G1_SIG_LENGTH;

    function PUBLIC_KEY() public pure override returns (LibBLSV2.PointG2 memory) {
        return DrandVerifierQuicknetV2.PUBLIC_KEY();
    }

    function roundMessageHash(uint64 round) public pure override returns (bytes32) {
        return DrandVerifierQuicknetV2.roundMessageHash(round);
    }

    function deriveDrandRequest(uint64 round) public pure override returns (string memory) {
        return DrandAPIQuicknetV2.deriveDrandRequest(round);
    }

    function decompressSignature(bytes calldata compressedSig)
        external
        view
        override
        returns (bytes memory uncompressedSignature)
    {
        if (compressedSig.length != COMPRESSED_G1_SIG_LENGTH) revert LibBLSV2.InvalidCompressedG1Signature();
        return DrandVerifierQuicknetV2.decompressSignature(compressedSig);
    }

    function verify(uint64 round, bytes calldata sig) public view override returns (bool verified) {
        if (round == 0 || (sig.length != COMPRESSED_G1_SIG_LENGTH && sig.length != UNCOMPRESSED_G1_SIG_LENGTH)) {
            return false;
        }
        return DrandVerifierQuicknetV2.verify(round, sig);
    }

    /// @notice Returns `false` if the external self-call to `verify` fails and this wrapper has enough gas to return.
    /// @dev Invalid proof encodings (compressed or uncompressed) already return `false` in `verify` when precompiles
    ///      operate normally. On-curve points outside the prime-order G1 subgroup still reach `BLS12_PAIRING_CHECK`,
    ///      which consumes all forwarded gas on error per EIP-2537. Callers that must continue executing after
    ///      failure should combine an explicit caller-side gas cap with a caller-side `try/catch` (or checked
    ///      low-level call) and treat any revert the same as `false` ("not verified", never "proved invalid").
    function safeVerify(uint64 round, bytes calldata sig) external view override returns (bool verified) {
        if (round == 0 || (sig.length != COMPRESSED_G1_SIG_LENGTH && sig.length != UNCOMPRESSED_G1_SIG_LENGTH)) {
            return false;
        }
        try this.verify(round, sig) returns (bool ok) {
            return ok;
        } catch {
            return false;
        }
    }

    /// @notice Decodes and verifies a raw drand quicknet JSON API payload for `expectedRound`.
    /// @dev Rejects unsupported `expectedRound` (`0`) and responses exceeding 4 KiB (`MAX_API_RESPONSE_BYTES`)
    ///      before copying calldata to memory or invoking `JSONParserLib`. Requires the parsed JSON `round`
    ///      to match `expectedRound` and validates hex-string lengths before decoding hex.
    ///      Follows Solady `JSONParserLib.at` duplicate-key semantics (for identically spelled raw keys, the
    ///      last occurrence wins). Malformed JSON, failed unsigned-integer conversion (non-uint syntax or
    ///      integers exceeding `type(uint256).max`), string unescaping errors (for example, `\uD800` at the end
    ///      of a signature string), or operational precompile failures can revert.
    ///      `false` means not verified, never proved invalid.
    function verifyAPI(uint64 expectedRound, string calldata response)
        public
        view
        override
        returns (bool verified, bytes32 normalizedRoundHash)
    {
        if (expectedRound == 0 || bytes(response).length > DrandAPIQuicknetV2.MAX_API_RESPONSE_BYTES) {
            return (false, bytes32(0));
        }
        (bool decoded, bytes memory signature) = DrandAPIQuicknetV2.decodeAPIResponseForRound(expectedRound, response);
        if (!decoded) return (false, bytes32(0));
        (verified, normalizedRoundHash,) = DrandVerifierQuicknetV2.verifyCanonical(expectedRound, signature);
    }

    /// @notice Verifies signature and derives encoding-invariant random outputs.
    /// @dev On success, `chainScopedHash` binds `block.chainid` and `address(this)`: this oracle on a direct call,
    ///      or the delegating contract on a `DELEGATECALL`. It does not bind a session or request.
    function verifyNormalized(uint64 round, bytes calldata sig)
        public
        view
        override
        returns (bool verified, bytes32 normalizedRoundHash, bytes32 chainScopedHash)
    {
        if (round == 0 || (sig.length != COMPRESSED_G1_SIG_LENGTH && sig.length != UNCOMPRESSED_G1_SIG_LENGTH)) {
            return (false, bytes32(0), bytes32(0));
        }
        return DrandVerifierQuicknetV2.verifyNormalized(round, sig);
    }

    function verifyCanonical(uint64 round, bytes calldata sig)
        public
        view
        override
        returns (bool verified, bytes32 normalizedRoundHash, bytes memory canonicalSignature)
    {
        if (round == 0 || (sig.length != COMPRESSED_G1_SIG_LENGTH && sig.length != UNCOMPRESSED_G1_SIG_LENGTH)) {
            return (false, bytes32(0), bytes(""));
        }
        return DrandVerifierQuicknetV2.verifyCanonical(round, sig);
    }
}
