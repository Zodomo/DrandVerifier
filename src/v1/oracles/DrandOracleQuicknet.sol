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

    /// @notice Non-reverting wrapper around `verify`.
    /// @dev Infinity, non-canonical coordinates, and off-curve points are rejected cheaply before pairing.
    ///      On-curve points outside the prime-order G1 subgroup still reach `BLS12_PAIRING_CHECK`, which
    ///      consumes all forwarded gas on error per EIP-2537; callers that must continue after failure
    ///      should pass an explicit gas limit (e.g., `oracle.safeVerify{gas: ...}(...)`).
    function safeVerify(uint64 round, bytes memory sig) public view override returns (bool) {
        try this.verify(round, sig) returns (bool verified) {
            return verified;
        } catch {
            return false;
        }
    }

    /// @notice Decodes and verifies a raw drand quicknet JSON API payload.
    /// @dev Authenticates the `round` embedded inside `response`, not a caller-supplied expected round.
    ///      Malformed JSON can revert inside `JSONParserLib.parse()` before `safeVerify` is reached.
    function verifyAPI(string calldata response) public view override returns (bool) {
        (bool decoded, uint64 round, bytes memory signature) = DrandVerifierQuicknet.decodeAPIResponse(response);
        if (!decoded) return false;
        return safeVerify(round, signature);
    }

    /// @notice Verifies signature and derives encoding-invariant random outputs.
    /// @dev `chainScopedHash` is scoped to this oracle contract (`address(this)`) and `block.chainid`,
    ///      not to an external caller or application session/request.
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
