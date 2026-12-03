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

    /// @notice Non-reverting wrapper around `verify`.
    /// @dev Infinity, non-canonical coordinates, and off-curve points are rejected cheaply before pairing.
    ///      On-curve points outside the prime-order G2 subgroup still reach `BLS12_PAIRING_CHECK`, which
    ///      consumes all forwarded gas on error per EIP-2537; callers that must continue after failure
    ///      should pass an explicit gas limit (e.g., `oracle.safeVerify{gas: ...}(...)`).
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
    /// @dev Authenticates the `round` embedded inside `response`, not a caller-supplied expected round.
    ///      Malformed JSON can revert inside `JSONParserLib.parse()` before `safeVerify` is reached.
    function verifyAPI(string calldata response) public view override returns (bool) {
        (bool decoded, uint64 round, bytes memory previousSignature, bytes memory signature) =
            DrandVerifierDefault.decodeAPIResponse(response);
        if (!decoded) return false;
        return safeVerify(round, previousSignature, signature);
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
