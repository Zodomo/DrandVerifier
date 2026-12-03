// SPDX-License-Identifier: VPL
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

    /// @notice Derives the drand HTTP API v2 request URL for a specific default-network round.
    function deriveDrandRequest(uint64 round) internal pure returns (string memory) {
        return string.concat(DRAND_API_REQUEST, uint256(round).toString());
    }

    /// @notice Decodes a raw drand default-network JSON API response.
    /// @dev Expects a JSON object containing `round` (uint64), `previous_signature`, and hex `signature` fields.
    ///      Malformed JSON or non-uint numeric strings can revert inside `JSONParserLib`.
    ///      Callers must still validate the decoded `round` against their expected target round.
    function decodeAPIResponse(string memory response)
        internal
        pure
        returns (bool, uint64, bytes memory, bytes memory)
    {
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
        if (parsedRound > type(uint64).max) return (false, 0, bytes(""), bytes(""));
        uint64 round = uint64(parsedRound);
        string memory previousHex = JSONParserLib.decodeString(previousItem.value());
        string memory signatureHex = JSONParserLib.decodeString(signatureItem.value());

        (bool previousDecoded, bytes memory previousSignature) = LibHexV2._tryDecodeHex(previousHex);
        if (!previousDecoded) return (false, 0, bytes(""), bytes(""));
        (bool signatureDecoded, bytes memory signature) = LibHexV2._tryDecodeHex(signatureHex);
        if (!signatureDecoded) return (false, 0, bytes(""), bytes(""));

        return (true, round, previousSignature, signature);
    }
}
