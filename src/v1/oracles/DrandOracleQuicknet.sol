// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import {BLS2} from "../../../lib/bls-solidity/src/libraries/BLS2.sol";
import {IDrandOracleQuicknet} from "../interfaces/IDrandOracleQuicknet.sol";
import {DrandVerifierQuicknet} from "../verifiers/DrandVerifierQuicknet.sol";

/// @title DrandOracleQuicknet
/// @notice Deployable oracle contract for drand quicknet verification.
contract DrandOracleQuicknet is IDrandOracleQuicknet {
    string public constant DST = DrandVerifierQuicknet.DST;
    string public constant DRAND_API_REQUEST = DrandVerifierQuicknet.DRAND_API_REQUEST;
    uint64 public constant PERIOD_SECONDS = DrandVerifierQuicknet.PERIOD_SECONDS;
    uint64 public constant GENESIS_TIMESTAMP = DrandVerifierQuicknet.GENESIS_TIMESTAMP;
    uint256 public constant COMPRESSED_G1_SIG_LENGTH = DrandVerifierQuicknet.COMPRESSED_G1_SIG_LENGTH;
    uint256 public constant UNCOMPRESSED_G1_SIG_LENGTH = DrandVerifierQuicknet.UNCOMPRESSED_G1_SIG_LENGTH;

    function PUBLIC_KEY() public pure override returns (BLS2.PointG2 memory) {
        return DrandVerifierQuicknet.PUBLIC_KEY();
    }

    function roundMessageHash(uint64 round) public pure override returns (bytes32) {
        return DrandVerifierQuicknet.roundMessageHash(round);
    }

    function deriveDrandRequest(uint64 round) public pure override returns (string memory) {
        return DrandVerifierQuicknet.deriveDrandRequest(round);
    }

    function decompressSignature(bytes calldata compressedSig) external view override returns (bytes memory) {
        return DrandVerifierQuicknet.decompressSignature(compressedSig);
    }

    function verify(uint64 round, bytes calldata sig) public view override returns (bool) {
        return DrandVerifierQuicknet.verify(round, sig);
    }

    /// @notice Wrapper around `verify` that catches inner verification failures and returns `false`.
    /// @dev Catches failures of the external `this.verify` self-call, but cannot catch out-of-gas exhaustion
    ///      of this wrapper's own frame (including argument handling). Infinity, non-canonical coordinates, and
    ///      off-curve uncompressed points are rejected before pairing; on-curve points outside the prime-order
    ///      G1 subgroup still reach `BLS12_PAIRING_CHECK`, which consumes all forwarded gas on error per EIP-2537.
    ///      If the caller must continue after failure, reserve gas and handle failure of the outer call with
    ///      `try/catch` or a checked `staticcall`.
    function safeVerify(uint64 round, bytes memory sig) public view override returns (bool) {
        try this.verify(round, sig) returns (bool verified) {
            return verified;
        } catch {
            return false;
        }
    }

    /// @notice Decodes and verifies a raw drand quicknet JSON API payload.
    /// @dev Verifies the signature against the `round` embedded inside `response` without binding a
    ///      caller-supplied expected round. Malformed JSON, non-uint syntax (negative, fractional, or
    ///      scientific notation), an integer greater than `type(uint256).max`, or JSON string decoding
    ///      errors (such as a trailing unpaired high surrogate like `\uD800`) can revert inside
    ///      `JSONParserLib` before `safeVerify` is reached.
    function verifyAPI(string calldata response) public view override returns (bool) {
        (bool decoded, uint64 round, bytes memory signature) = DrandVerifierQuicknet.decodeAPIResponse(response);
        if (!decoded) return false;
        return safeVerify(round, signature);
    }

    /// @notice Verifies signature and derives encoding-invariant random outputs.
    /// @dev On success, `chainScopedHash` binds `block.chainid` and `address(this)`: this oracle on a direct call,
    ///      or the delegating contract on a `DELEGATECALL`. It does not bind a session or request.
    function verifyNormalized(uint64 round, bytes calldata sig) public view override returns (bool, bytes32, bytes32) {
        return DrandVerifierQuicknet.verifyNormalized(round, sig);
    }

    function verifyCanonical(uint64 round, bytes calldata sig)
        public
        view
        override
        returns (bool, bytes32, bytes memory)
    {
        return DrandVerifierQuicknet.verifyCanonical(round, sig);
    }
}
