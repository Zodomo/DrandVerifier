// SPDX-License-Identifier: VPL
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

    /// @notice Derives the drand HTTP API v2 request URL for a specific quicknet round.
    function deriveDrandRequest(uint64 round) internal pure returns (string memory) {
        return string.concat(DRAND_API_REQUEST, uint256(round).toString());
    }

    /// @notice Decodes a raw drand quicknet JSON API response.
    /// @dev Expects a JSON object containing `round` (uint64) and hex `signature` fields.
    ///      Malformed JSON or non-uint numeric strings can revert inside `JSONParserLib`.
    ///      Callers must still validate the decoded `round` against their expected target round.
    function decodeAPIResponse(string memory response) internal pure returns (bool, uint64, bytes memory) {
        JSONParserLib.Item memory root = response.parse();
        JSONParserLib.Item memory roundItem = root.at('"round"');
        JSONParserLib.Item memory signatureItem = root.at('"signature"');

        if (roundItem.isUndefined() || signatureItem.isUndefined()) return (false, 0, bytes(""));
        if (!roundItem.isNumber() || !signatureItem.isString()) return (false, 0, bytes(""));

        uint256 parsedRound = JSONParserLib.parseUint(roundItem.value());
        if (parsedRound > type(uint64).max) return (false, 0, bytes(""));
        uint64 round = uint64(parsedRound);
        string memory signatureHex = JSONParserLib.decodeString(signatureItem.value());

        (bool decoded, bytes memory signature) = LibHexV2._tryDecodeHex(signatureHex);
        if (!decoded) return (false, 0, bytes(""));

        return (true, round, signature);
    }
}
