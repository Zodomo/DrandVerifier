// SPDX-License-Identifier: VPL
pragma solidity ^0.8.27;

import {LibBLSV2} from "../utils/LibBLSV2.sol";
import {IDrandOracleDefaultV2} from "../interfaces/IDrandOracleDefaultV2.sol";
import {DrandVerifierDefaultV2} from "../verifiers/DrandVerifierDefaultV2.sol";
import {DrandAPIDefaultV2} from "../api/DrandAPIDefaultV2.sol";

/// @title DrandOracleDefaultV2
/// @notice Deployable standalone oracle contract for drand default network verification (v2).
/// @dev Combines core verification from `DrandVerifierDefaultV2` with optional JSON/URL helpers
///      from `DrandAPIDefaultV2`. Callers wanting read-only `STATICCALL` isolation and `normalizedRoundHash`
///      can call this contract directly; note that `verifyNormalized`'s `chainScopedHash` is scoped to this
///      oracle's address, not the caller.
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

    function decompressSignature(bytes calldata compressedSig) external view override returns (bytes memory) {
        if (compressedSig.length != COMPRESSED_G2_SIG_LENGTH) revert LibBLSV2.InvalidCompressedG2Signature();
        return DrandVerifierDefaultV2.decompressSignature(compressedSig);
    }

    function verify(uint64 round, bytes calldata previousSignature, bytes calldata signature)
        public
        view
        override
        returns (bool)
    {
        if (
            previousSignature.length != COMPRESSED_G2_SIG_LENGTH
                || (signature.length != COMPRESSED_G2_SIG_LENGTH && signature.length != UNCOMPRESSED_G2_SIG_LENGTH)
        ) {
            return false;
        }
        return DrandVerifierDefaultV2.verify(round, previousSignature, signature);
    }

    /// @notice Non-reverting wrapper around `verify` that also catches precompile failures.
    /// @dev Invalid proof encodings (compressed or uncompressed) already return `false` in `verify`.
    ///      On-curve points outside the prime-order G2 subgroup still reach `BLS12_PAIRING_CHECK`, which
    ///      consumes all forwarded gas on error per EIP-2537; callers that must continue after failure
    ///      should pass an explicit gas limit (e.g., `oracle.safeVerify{gas: ...}(...)`).
    function safeVerify(uint64 round, bytes calldata previousSignature, bytes calldata signature)
        external
        view
        override
        returns (bool)
    {
        if (
            previousSignature.length != COMPRESSED_G2_SIG_LENGTH
                || (signature.length != COMPRESSED_G2_SIG_LENGTH && signature.length != UNCOMPRESSED_G2_SIG_LENGTH)
        ) {
            return false;
        }
        try this.verify(round, previousSignature, signature) returns (bool verified) {
            return verified;
        } catch {
            return false;
        }
    }

    /// @notice Decodes and verifies a raw drand default network JSON API payload.
    /// @dev Authenticates the `round` embedded inside `response`, not a caller-supplied expected round.
    ///      Malformed JSON or invalid numeric fields can revert inside `JSONParserLib` before proof verification.
    function verifyAPI(string calldata response) public view override returns (bool) {
        (bool decoded, uint64 round, bytes memory previousSignature, bytes memory signature) =
            DrandAPIDefaultV2.decodeAPIResponse(response);
        if (!decoded) return false;
        return _safeVerifyMemory(round, previousSignature, signature);
    }

    /// @notice Verifies signature and derives encoding-invariant random outputs.
    /// @dev `chainScopedHash` is scoped to this oracle contract (`address(this)`) and `block.chainid`,
    ///      not to an external caller or application session/request.
    function verifyNormalized(uint64 round, bytes calldata previousSignature, bytes calldata signature)
        public
        view
        override
        returns (bool, bytes32, bytes32)
    {
        if (
            previousSignature.length != COMPRESSED_G2_SIG_LENGTH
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
        returns (bool, bytes32, bytes memory)
    {
        if (
            previousSignature.length != COMPRESSED_G2_SIG_LENGTH
                || (signature.length != COMPRESSED_G2_SIG_LENGTH && signature.length != UNCOMPRESSED_G2_SIG_LENGTH)
        ) {
            return (false, bytes32(0), bytes(""));
        }
        return DrandVerifierDefaultV2.verifyCanonical(round, previousSignature, signature);
    }

    function _safeVerifyMemory(uint64 round, bytes memory previousSignature, bytes memory signature)
        private
        view
        returns (bool)
    {
        if (
            previousSignature.length != COMPRESSED_G2_SIG_LENGTH
                || (signature.length != COMPRESSED_G2_SIG_LENGTH && signature.length != UNCOMPRESSED_G2_SIG_LENGTH)
        ) {
            return false;
        }
        try this.verify(round, previousSignature, signature) returns (bool verified) {
            return verified;
        } catch {
            return false;
        }
    }
}
