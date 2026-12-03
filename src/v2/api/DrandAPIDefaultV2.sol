// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {LibHexV2} from "../utils/LibHexV2.sol";
import {LibString} from "../../../lib/solady/src/utils/LibString.sol";
import {JSONParserLib} from "../../../lib/solady/src/utils/JSONParserLib.sol";

/// @title DrandAPIDefaultV2
/// @notice Optional Solady-backed JSON and HTTP URL helpers for drand default-network beacons (v2).
/// @dev Separated from `DrandVerifierDefaultV2` and `DrandVerifierDefaultLibV2` so core verification
///      consumers remain zero-dependency and avoid deploying onchain JSON-parsing bytecode.
library DrandAPIDefaultV2 {
    using LibString for uint256;
    using JSONParserLib for *;

    /// @notice Base drand API v2 request URL for default-network rounds.
    string internal constant DRAND_API_REQUEST =
        "https://api.drand.sh/v2/chains/8990e7a9aaed2ffed73dbd7092123d6f289930540d7651336225dc172e51b2ce/rounds/";

    /// @notice Maximum accepted JSON API payload length in bytes (4 KiB).
    uint256 internal constant MAX_API_RESPONSE_BYTES = 4096;

    /// @notice Expected hex character length for a 96-byte compressed G2 signature.
    uint256 internal constant COMPRESSED_G2_SIG_HEX_LENGTH = 192;

    /// @notice Expected hex character length for a 192-byte uncompressed G2 signature.
    uint256 internal constant UNCOMPRESSED_G2_SIG_HEX_LENGTH = 384;

    /// @notice Derives the drand HTTP API v2 request URL for a specific default-network round.
    function deriveDrandRequest(uint64 round) internal pure returns (string memory) {
        return string.concat(DRAND_API_REQUEST, uint256(round).toString());
    }

    /// @notice Decodes a raw drand default-network JSON API response.
    /// @dev Expects a JSON object (<= `MAX_API_RESPONSE_BYTES`) containing `round` (`2..type(uint64).max`),
    ///      `previous_signature` (192 hex chars), and `signature` (192 or 384 hex chars) fields. Parsed `uint256`
    ///      rounds below `2` or exceeding `type(uint64).max`, or wrong length / non-hex bytes in a successfully decoded
    ///      string, return `false`. Malformed JSON, failed unsigned-integer conversion (non-uint syntax or
    ///      integers exceeding `type(uint256).max`), or string unescaping errors (for example, `\uD800` at the
    ///      end of a signature string) can revert inside `JSONParserLib`.
    ///      Follows Solady `JSONParserLib.at` duplicate-key semantics: for identically spelled raw keys,
    ///      the last occurrence wins, and escaped key spellings are distinct lookup keys.
    ///      Callers must still validate the decoded `round` against their expected target round.
    function decodeAPIResponse(string memory response)
        internal
        pure
        returns (bool, uint64, bytes memory, bytes memory)
    {
        if (bytes(response).length > MAX_API_RESPONSE_BYTES) {
            return (false, 0, bytes(""), bytes(""));
        }

        JSONParserLib.Item memory root = response.parse();
        JSONParserLib.Item memory roundItem = root.at('"round"');
        JSONParserLib.Item memory previousItem = root.at('"previous_signature"');
        JSONParserLib.Item memory signatureItem = root.at('"signature"');

        if (roundItem.isUndefined() || previousItem.isUndefined() || signatureItem.isUndefined()) {
            return (false, 0, bytes(""), bytes(""));
        }
        if (!roundItem.isNumber() || !previousItem.isString() || !signatureItem.isString()) {
            return (false, 0, bytes(""), bytes(""));
        }

        uint256 parsedRound = JSONParserLib.parseUint(roundItem.value());
        if (parsedRound < 2 || parsedRound > type(uint64).max) return (false, 0, bytes(""), bytes(""));

        (bool prevOk, bytes memory previousSignature) =
            _decodeHexField(previousItem, COMPRESSED_G2_SIG_HEX_LENGTH, COMPRESSED_G2_SIG_HEX_LENGTH);
        if (!prevOk) return (false, 0, bytes(""), bytes(""));

        (bool sigOk, bytes memory signature) =
            _decodeHexField(signatureItem, COMPRESSED_G2_SIG_HEX_LENGTH, UNCOMPRESSED_G2_SIG_HEX_LENGTH);
        if (!sigOk) return (false, 0, bytes(""), bytes(""));

        return (true, uint64(parsedRound), previousSignature, signature);
    }

    /// @notice Decodes a raw drand default-network JSON API response bound to `expectedRound`.
    /// @dev Rejects `expectedRound < 2`, payloads exceeding `MAX_API_RESPONSE_BYTES`, parsed `uint256` rounds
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
        returns (bool, bytes memory, bytes memory)
    {
        if (expectedRound < 2 || bytes(response).length > MAX_API_RESPONSE_BYTES) {
            return (false, bytes(""), bytes(""));
        }

        JSONParserLib.Item memory root = response.parse();
        JSONParserLib.Item memory roundItem = root.at('"round"');
        JSONParserLib.Item memory previousItem = root.at('"previous_signature"');
        JSONParserLib.Item memory signatureItem = root.at('"signature"');

        if (roundItem.isUndefined() || previousItem.isUndefined() || signatureItem.isUndefined()) {
            return (false, bytes(""), bytes(""));
        }
        if (!roundItem.isNumber() || !previousItem.isString() || !signatureItem.isString()) {
            return (false, bytes(""), bytes(""));
        }

        if (JSONParserLib.parseUint(roundItem.value()) != uint256(expectedRound)) {
            return (false, bytes(""), bytes(""));
        }

        (bool prevOk, bytes memory previousSignature) =
            _decodeHexField(previousItem, COMPRESSED_G2_SIG_HEX_LENGTH, COMPRESSED_G2_SIG_HEX_LENGTH);
        if (!prevOk) return (false, bytes(""), bytes(""));

        (bool sigOk, bytes memory signature) =
            _decodeHexField(signatureItem, COMPRESSED_G2_SIG_HEX_LENGTH, UNCOMPRESSED_G2_SIG_HEX_LENGTH);
        if (!sigOk) return (false, bytes(""), bytes(""));

        return (true, previousSignature, signature);
    }

    function _decodeHexField(JSONParserLib.Item memory item, uint256 allowedLenA, uint256 allowedLenB)
        private
        pure
        returns (bool, bytes memory)
    {
        string memory hexStr = JSONParserLib.decodeString(item.value());
        uint256 hexLen = bytes(hexStr).length;
        if (hexLen != allowedLenA && hexLen != allowedLenB) return (false, bytes(""));
        return LibHexV2._tryDecodeHex(hexStr);
    }
}
