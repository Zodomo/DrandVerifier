// SPDX-License-Identifier: VPL
pragma solidity ^0.8.27;

import {LibBLSV2} from "../utils/LibBLSV2.sol";
import {IDrandOracleQuicknetV2} from "../interfaces/IDrandOracleQuicknetV2.sol";
import {DrandVerifierQuicknetV2} from "../verifiers/DrandVerifierQuicknetV2.sol";
import {DrandAPIQuicknetV2} from "../api/DrandAPIQuicknetV2.sol";

/// @title DrandOracleQuicknetV2
/// @notice Deployable standalone oracle contract for drand quicknet verification (v2).
/// @dev Combines core verification from `DrandVerifierQuicknetV2` with optional JSON/URL helpers
///      from `DrandAPIQuicknetV2`. Callers wanting read-only `STATICCALL` isolation and `normalizedRoundHash`
///      can call this contract directly; note that `verifyNormalized`'s `chainScopedHash` is scoped to this
///      oracle's address, not the caller.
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

    function decompressSignature(bytes calldata compressedSig) external view override returns (bytes memory) {
        if (compressedSig.length != COMPRESSED_G1_SIG_LENGTH) revert LibBLSV2.InvalidCompressedG1Signature();
        return DrandVerifierQuicknetV2.decompressSignature(compressedSig);
    }

    function verify(uint64 round, bytes calldata sig) public view override returns (bool) {
        if (sig.length != COMPRESSED_G1_SIG_LENGTH && sig.length != UNCOMPRESSED_G1_SIG_LENGTH) {
            return false;
        }
        return DrandVerifierQuicknetV2.verify(round, sig);
    }

    /// @notice Non-reverting wrapper around `verify` that also catches precompile failures.
    /// @dev Invalid proof encodings (compressed or uncompressed) already return `false` in `verify`.
    ///      On-curve points outside the prime-order G1 subgroup still reach `BLS12_PAIRING_CHECK`, which
    ///      consumes all forwarded gas on error per EIP-2537; callers that must continue after failure
    ///      should pass an explicit gas limit (e.g., `oracle.safeVerify{gas: ...}(...)`).
    function safeVerify(uint64 round, bytes calldata sig) external view override returns (bool) {
        if (sig.length != COMPRESSED_G1_SIG_LENGTH && sig.length != UNCOMPRESSED_G1_SIG_LENGTH) {
            return false;
        }
        try this.verify(round, sig) returns (bool verified) {
            return verified;
        } catch {
            return false;
        }
    }

    /// @notice Decodes and verifies a raw drand quicknet JSON API payload.
    /// @dev Authenticates the `round` embedded inside `response`, not a caller-supplied expected round.
    ///      Malformed JSON or invalid numeric fields can revert inside `JSONParserLib` before proof verification.
    function verifyAPI(string calldata response) public view override returns (bool) {
        (bool decoded, uint64 round, bytes memory signature) = DrandAPIQuicknetV2.decodeAPIResponse(response);
        if (!decoded) return false;
        return _safeVerifyMemory(round, signature);
    }

    /// @notice Verifies signature and derives encoding-invariant random outputs.
    /// @dev `chainScopedHash` is scoped to this oracle contract (`address(this)`) and `block.chainid`,
    ///      not to an external caller or application session/request.
    function verifyNormalized(uint64 round, bytes calldata sig) public view override returns (bool, bytes32, bytes32) {
        if (sig.length != COMPRESSED_G1_SIG_LENGTH && sig.length != UNCOMPRESSED_G1_SIG_LENGTH) {
            return (false, bytes32(0), bytes32(0));
        }
        return DrandVerifierQuicknetV2.verifyNormalized(round, sig);
    }

    function verifyCanonical(uint64 round, bytes calldata sig)
        public
        view
        override
        returns (bool, bytes32, bytes memory)
    {
        if (sig.length != COMPRESSED_G1_SIG_LENGTH && sig.length != UNCOMPRESSED_G1_SIG_LENGTH) {
            return (false, bytes32(0), bytes(""));
        }
        return DrandVerifierQuicknetV2.verifyCanonical(round, sig);
    }

    function _safeVerifyMemory(uint64 round, bytes memory sig) private view returns (bool) {
        if (sig.length != COMPRESSED_G1_SIG_LENGTH && sig.length != UNCOMPRESSED_G1_SIG_LENGTH) {
            return false;
        }
        try this.verify(round, sig) returns (bool verified) {
            return verified;
        } catch {
            return false;
        }
    }
}
