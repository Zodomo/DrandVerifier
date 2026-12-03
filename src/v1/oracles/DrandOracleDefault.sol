// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import {BLS2} from "../../../lib/bls-solidity/src/libraries/BLS2.sol";
import {IDrandOracleDefault} from "../interfaces/IDrandOracleDefault.sol";
import {DrandVerifierDefault} from "../verifiers/DrandVerifierDefault.sol";

/// @title DrandOracleDefault
/// @notice Deployable oracle contract for drand default network verification.
contract DrandOracleDefault is IDrandOracleDefault {
    string public constant DST = DrandVerifierDefault.DST;
    string public constant DRAND_API_REQUEST = DrandVerifierDefault.DRAND_API_REQUEST;
    uint64 public constant PERIOD_SECONDS = DrandVerifierDefault.PERIOD_SECONDS;
    uint64 public constant GENESIS_TIMESTAMP = DrandVerifierDefault.GENESIS_TIMESTAMP;
    uint256 public constant COMPRESSED_G2_SIG_LENGTH = DrandVerifierDefault.COMPRESSED_G2_SIG_LENGTH;
    uint256 public constant UNCOMPRESSED_G2_SIG_LENGTH = DrandVerifierDefault.UNCOMPRESSED_G2_SIG_LENGTH;

    function PUBLIC_KEY() public pure override returns (BLS2.PointG1 memory) {
        return DrandVerifierDefault.PUBLIC_KEY();
    }

    function roundMessageHash(uint64 round, bytes calldata previousSignature) public pure override returns (bytes32) {
        return DrandVerifierDefault.roundMessageHash(round, previousSignature);
    }

    function deriveDrandRequest(uint64 round) public pure override returns (string memory) {
        return DrandVerifierDefault.deriveDrandRequest(round);
    }

    function decompressSignature(bytes calldata compressedSig) external view override returns (bytes memory) {
        return DrandVerifierDefault.decompressSignature(compressedSig);
    }

    function verify(uint64 round, bytes calldata previousSignature, bytes calldata signature)
        public
        view
        override
        returns (bool)
    {
        return DrandVerifierDefault.verify(round, previousSignature, signature);
    }

    /// @notice Wrapper around `verify` that catches inner verification failures and returns `false`.
    /// @dev Catches failures of the external `this.verify` self-call, but cannot catch out-of-gas exhaustion
    ///      of this wrapper's own frame (including argument handling). Infinity, non-canonical coordinates, and
    ///      off-curve uncompressed points are rejected before pairing; on-curve points outside the prime-order
    ///      G2 subgroup still reach `BLS12_PAIRING_CHECK`, which consumes all forwarded gas on error per EIP-2537.
    ///      If the caller must continue after failure, reserve gas and handle failure of the outer call with
    ///      `try/catch` or a checked `staticcall`.
    function safeVerify(uint64 round, bytes memory previousSignature, bytes memory signature)
        public
        view
        override
        returns (bool)
    {
        try this.verify(round, previousSignature, signature) returns (bool verified) {
            return verified;
        } catch {
            return false;
        }
    }

    /// @notice Decodes and verifies a raw drand default network JSON API payload.
    /// @dev Verifies the signature against the `round` and `previous_signature` embedded inside `response`
    ///      without binding a caller-supplied expected round. Malformed JSON, non-uint syntax (negative,
    ///      fractional, or scientific notation), an integer greater than `type(uint256).max`, or JSON string
    ///      decoding errors (such as a trailing unpaired high surrogate like `\uD800`) can revert inside
    ///      `JSONParserLib` before `safeVerify` is reached.
    function verifyAPI(string calldata response) public view override returns (bool) {
        (bool decoded, uint64 round, bytes memory previousSignature, bytes memory signature) =
            DrandVerifierDefault.decodeAPIResponse(response);
        if (!decoded) return false;
        return safeVerify(round, previousSignature, signature);
    }

    /// @notice Verifies signature and derives encoding-invariant random outputs.
    /// @dev On success, `chainScopedHash` binds `block.chainid` and `address(this)`: this oracle on a direct call,
    ///      or the delegating contract on a `DELEGATECALL`. It does not bind a session or request.
    function verifyNormalized(uint64 round, bytes calldata previousSignature, bytes calldata signature)
        public
        view
        override
        returns (bool, bytes32, bytes32)
    {
        return DrandVerifierDefault.verifyNormalized(round, previousSignature, signature);
    }

    function verifyCanonical(uint64 round, bytes calldata previousSignature, bytes calldata signature)
        public
        view
        override
        returns (bool, bytes32, bytes memory)
    {
        return DrandVerifierDefault.verifyCanonical(round, previousSignature, signature);
    }
}
