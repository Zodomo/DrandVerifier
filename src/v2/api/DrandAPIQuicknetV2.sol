// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {LibHexV2} from "../utils/LibHexV2.sol";
import {LibString} from "../../../lib/solady/src/utils/LibString.sol";
import {JSONParserLib} from "../../../lib/solady/src/utils/JSONParserLib.sol";

/// @title DrandAPIQuicknetV2
/// @notice Optional Solady-backed JSON and HTTP URL helpers for drand quicknet beacons (v2).
/// @dev Separated from `DrandVerifierQuicknetV2` and `DrandVerifierQuicknetLibV2` so core verification
///      consumers remain zero-dependency and avoid deploying onchain JSON-parsing bytecode.
library DrandAPIQuicknetV2 {
    using LibString for uint256;
    using JSONParserLib for *;

    /// @notice Base drand API v2 request URL for quicknet rounds.
    string internal constant DRAND_API_REQUEST =
        "https://api.drand.sh/v2/chains/52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971/rounds/";

    /// @notice Maximum accepted JSON API payload length in bytes (4 KiB).
    uint256 internal constant MAX_API_RESPONSE_BYTES = 4096;

    /// @notice Expected hex character length for a 48-byte compressed G1 signature.
    uint256 internal constant COMPRESSED_G1_SIG_HEX_LENGTH = 96;

    /// @notice Expected hex character length for a 96-byte uncompressed G1 signature.
    uint256 internal constant UNCOMPRESSED_G1_SIG_HEX_LENGTH = 192;

    /// @notice Derives the drand HTTP API v2 request URL for a specific quicknet round.
    function deriveDrandRequest(uint64 round) internal pure returns (string memory) {
        return string.concat(DRAND_API_REQUEST, uint256(round).toString());
    }

    /// @notice Decodes a raw drand quicknet JSON API response.
    /// @dev Expects a JSON object (<= `MAX_API_RESPONSE_BYTES`) containing `round` (`1..type(uint64).max`) and hex
    ///      `signature` (96 or 192 hex chars) fields. Parsed `uint256` rounds equal to `0` or exceeding `type(uint64).max`,
    ///      or wrong length / non-hex bytes in a successfully decoded string, return `false`. Malformed JSON, failed
    ///      unsigned-integer conversion (non-uint syntax or integers exceeding `type(uint256).max`), or string unescaping
    ///      errors (for example, `\uD800` at the end of a signature string) can revert inside `JSONParserLib`.
    ///      Follows Solady `JSONParserLib.at` duplicate-key semantics: for identically spelled raw keys,
    ///      the last occurrence wins, and escaped key spellings are distinct lookup keys.
    ///      Callers must still validate the decoded `round` against their expected target round.
    function decodeAPIResponse(string memory response) internal pure returns (bool, uint64, bytes memory) {
        if (bytes(response).length > MAX_API_RESPONSE_BYTES) return (false, 0, bytes(""));

        JSONParserLib.Item memory root = response.parse();
        JSONParserLib.Item memory roundItem = root.at('"round"');
        JSONParserLib.Item memory signatureItem = root.at('"signature"');

        if (roundItem.isUndefined() || signatureItem.isUndefined()) return (false, 0, bytes(""));
        if (!roundItem.isNumber() || !signatureItem.isString()) return (false, 0, bytes(""));

        uint256 parsedRound = JSONParserLib.parseUint(roundItem.value());
        if (parsedRound == 0 || parsedRound > type(uint64).max) return (false, 0, bytes(""));
        uint64 round = uint64(parsedRound);

        string memory signatureHex = JSONParserLib.decodeString(signatureItem.value());
        uint256 sigHexLen = bytes(signatureHex).length;
        if (sigHexLen != COMPRESSED_G1_SIG_HEX_LENGTH && sigHexLen != UNCOMPRESSED_G1_SIG_HEX_LENGTH) {
            return (false, 0, bytes(""));
        }

        (bool decoded, bytes memory signature) = LibHexV2._tryDecodeHex(signatureHex);
        if (!decoded) return (false, 0, bytes(""));

        return (true, round, signature);
    }

    /// @notice Decodes a raw drand quicknet JSON API response bound to `expectedRound`.
    /// @dev Rejects `expectedRound == 0`, payloads exceeding `MAX_API_RESPONSE_BYTES`, parsed `uint256` rounds
    ///      unequal to `expectedRound` (including `uint64` overflows up to `type(uint256).max`), and wrong length or
    ///      non-hex bytes in a successfully decoded string without reverting.
    ///      Follows Solady `JSONParserLib.at` duplicate-key semantics: for identically spelled raw keys,
    ///      the last occurrence wins, and escaped key spellings are distinct lookup keys.
    ///      Malformed JSON, failed unsigned-integer conversion (non-uint syntax or integers exceeding
    ///      `type(uint256).max`), or string unescaping errors (for example, `\uD800` at the end of a signature
    ///      string) can revert inside `JSONParserLib`.
    function decodeAPIResponseForRound(uint64 expectedRound, string memory response)
        internal
        pure
        returns (bool, bytes memory)
    {
        if (expectedRound == 0 || bytes(response).length > MAX_API_RESPONSE_BYTES) return (false, bytes(""));

        JSONParserLib.Item memory root = response.parse();
        JSONParserLib.Item memory roundItem = root.at('"round"');
        JSONParserLib.Item memory signatureItem = root.at('"signature"');

        if (roundItem.isUndefined() || signatureItem.isUndefined()) return (false, bytes(""));
        if (!roundItem.isNumber() || !signatureItem.isString()) return (false, bytes(""));

        uint256 parsedRound = JSONParserLib.parseUint(roundItem.value());
        if (parsedRound != uint256(expectedRound)) return (false, bytes(""));

        string memory signatureHex = JSONParserLib.decodeString(signatureItem.value());
        uint256 sigHexLen = bytes(signatureHex).length;
        if (sigHexLen != COMPRESSED_G1_SIG_HEX_LENGTH && sigHexLen != UNCOMPRESSED_G1_SIG_HEX_LENGTH) {
            return (false, bytes(""));
        }

        (bool decoded, bytes memory signature) = LibHexV2._tryDecodeHex(signatureHex);
        if (!decoded) return (false, bytes(""));

        return (true, signature);
    }
}
