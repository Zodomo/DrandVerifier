// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {LibBLSV2} from "../utils/LibBLSV2.sol";
import {IDrandOracleDefaultV2} from "../interfaces/IDrandOracleDefaultV2.sol";
import {DrandVerifierDefaultV2} from "../verifiers/DrandVerifierDefaultV2.sol";
import {DrandAPIDefaultV2} from "../api/DrandAPIDefaultV2.sol";

/// @title DrandOracleDefaultV2
/// @notice Deployable standalone oracle contract for drand default network verification (v2).
/// @dev Combines core verification from `DrandVerifierDefaultV2` with optional JSON/URL helpers
///      from `DrandAPIDefaultV2`. Callers wanting read-only `STATICCALL` isolation and `normalizedRoundHash`
///      can call this contract directly; when `verified` is true, `verifyNormalized`'s `chainScopedHash` is
///      scoped to this oracle's address, not the caller.
///      Failure semantics: a `false` return from any `verify*` or `safeVerify` entrypoint means this call
///      did not verify the proof — it is NOT proof that the beacon is invalid. Do not slash, forfeit, or
///      settle against a party on `false` alone.
contract DrandOracleDefaultV2 is IDrandOracleDefaultV2 {
    string public constant DST = DrandVerifierDefaultV2.DST;
    string public constant CHAIN_HASH = DrandVerifierDefaultV2.CHAIN_HASH;
    string public constant SCHEME_ID = DrandVerifierDefaultV2.SCHEME_ID;
    string public constant DRAND_API_REQUEST = DrandAPIDefaultV2.DRAND_API_REQUEST;
    bytes32 public constant DOMAIN_SEPARATOR = DrandVerifierDefaultV2.DOMAIN_SEPARATOR;
    uint64 public constant PERIOD_SECONDS = DrandVerifierDefaultV2.PERIOD_SECONDS;
    uint64 public constant GENESIS_TIMESTAMP = DrandVerifierDefaultV2.GENESIS_TIMESTAMP;
    uint256 public constant COMPRESSED_G2_SIG_LENGTH = DrandVerifierDefaultV2.COMPRESSED_G2_SIG_LENGTH;
    uint256 public constant UNCOMPRESSED_G2_SIG_LENGTH = DrandVerifierDefaultV2.UNCOMPRESSED_G2_SIG_LENGTH;

    function PUBLIC_KEY() public pure override returns (LibBLSV2.PointG1 memory) {
        return DrandVerifierDefaultV2.PUBLIC_KEY();
    }

    function roundMessageHash(uint64 round, bytes calldata previousSignature) public pure override returns (bytes32) {
        return DrandVerifierDefaultV2.roundMessageHash(round, previousSignature);
    }

    function deriveDrandRequest(uint64 round) public pure override returns (string memory) {
        return DrandAPIDefaultV2.deriveDrandRequest(round);
    }

    function decompressSignature(bytes calldata compressedSig)
        external
        view
        override
        returns (bytes memory uncompressedSignature)
    {
        if (compressedSig.length != COMPRESSED_G2_SIG_LENGTH) revert LibBLSV2.InvalidCompressedG2Signature();
        return DrandVerifierDefaultV2.decompressSignature(compressedSig);
    }

    function verify(uint64 round, bytes calldata previousSignature, bytes calldata signature)
        public
        view
        override
        returns (bool verified)
    {
        if (
            round < 2 || previousSignature.length != COMPRESSED_G2_SIG_LENGTH
                || (signature.length != COMPRESSED_G2_SIG_LENGTH && signature.length != UNCOMPRESSED_G2_SIG_LENGTH)
        ) {
            return false;
        }
        return DrandVerifierDefaultV2.verify(round, previousSignature, signature);
    }

    /// @notice Returns `false` if the external self-call to `verify` fails and this wrapper has enough gas to return.
    /// @dev When precompiles operate normally, `verify` returns `false` for malformed current-signature encodings
    ///      or a predecessor of the wrong length. It does not decode the predecessor. On-curve points outside the
    ///      prime-order G2 subgroup still reach `BLS12_PAIRING_CHECK`, which consumes all forwarded gas on error
    ///      per EIP-2537. Callers that must continue executing after failure should combine an explicit caller-side
    ///      gas cap with a caller-side `try/catch` (or checked low-level call) and treat any revert the same as
    ///      `false` ("not verified", never "proved invalid").
    function safeVerify(uint64 round, bytes calldata previousSignature, bytes calldata signature)
        external
        view
        override
        returns (bool verified)
    {
        if (
            round < 2 || previousSignature.length != COMPRESSED_G2_SIG_LENGTH
                || (signature.length != COMPRESSED_G2_SIG_LENGTH && signature.length != UNCOMPRESSED_G2_SIG_LENGTH)
        ) {
            return false;
        }
        try this.verify(round, previousSignature, signature) returns (bool ok) {
            return ok;
        } catch {
            return false;
        }
    }

    /// @notice Decodes and verifies a raw drand default network JSON API payload for `expectedRound`.
    /// @dev Rejects unsupported `expectedRound` (`< 2`) and responses exceeding 4 KiB (`MAX_API_RESPONSE_BYTES`)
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
        if (expectedRound < 2 || bytes(response).length > DrandAPIDefaultV2.MAX_API_RESPONSE_BYTES) {
            return (false, bytes32(0));
        }
        (bool decoded, bytes memory previousSignature, bytes memory signature) =
            DrandAPIDefaultV2.decodeAPIResponseForRound(expectedRound, response);
        if (!decoded) return (false, bytes32(0));
        (verified, normalizedRoundHash,) =
            DrandVerifierDefaultV2.verifyCanonical(expectedRound, previousSignature, signature);
    }

    /// @notice Verifies signature and derives encoding-invariant random outputs.
    /// @dev On success, `chainScopedHash` binds `block.chainid` and `address(this)`: this oracle on a direct call,
    ///      or the delegating contract on a `DELEGATECALL`. It does not bind a session or request.
    function verifyNormalized(uint64 round, bytes calldata previousSignature, bytes calldata signature)
        public
        view
        override
        returns (bool verified, bytes32 normalizedRoundHash, bytes32 chainScopedHash)
    {
        if (
            round < 2 || previousSignature.length != COMPRESSED_G2_SIG_LENGTH
                || (signature.length != COMPRESSED_G2_SIG_LENGTH && signature.length != UNCOMPRESSED_G2_SIG_LENGTH)
        ) {
            return (false, bytes32(0), bytes32(0));
        }
        return DrandVerifierDefaultV2.verifyNormalized(round, previousSignature, signature);
    }

    function verifyCanonical(uint64 round, bytes calldata previousSignature, bytes calldata signature)
        public
        view
        override
        returns (bool verified, bytes32 normalizedRoundHash, bytes memory canonicalSignature)
    {
        if (
            round < 2 || previousSignature.length != COMPRESSED_G2_SIG_LENGTH
                || (signature.length != COMPRESSED_G2_SIG_LENGTH && signature.length != UNCOMPRESSED_G2_SIG_LENGTH)
        ) {
            return (false, bytes32(0), bytes(""));
        }
        return DrandVerifierDefaultV2.verifyCanonical(round, previousSignature, signature);
    }
}
