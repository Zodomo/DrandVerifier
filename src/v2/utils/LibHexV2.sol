// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

/// @title LibHexV2
/// @notice Internal library for decoding ASCII hex strings into raw bytes (v2).
library LibHexV2 {
    /// @notice Decodes an ASCII hex string into raw bytes.
    /// @dev Returns `(false, "")` if the byte length is odd or any input byte is not an ASCII hex digit (`[0-9a-fA-F]`).
    ///      The input is expected without a `0x` prefix.
    function _tryDecodeHex(string memory hexString) internal pure returns (bool, bytes memory) {
        bytes memory chars = bytes(hexString);
        uint256 charsLen = chars.length;
        if (charsLen & 1 != 0) return (false, bytes(""));

        uint256 outLen = charsLen >> 1;
        bytes memory out = new bytes(outLen);
        unchecked {
            for (uint256 i = 0; i < outLen; ++i) {
                uint256 j = i << 1;
                (bool okHi, uint8 hi) = _hexNibble(chars[j]);
                if (!okHi) return (false, bytes(""));
                (bool okLo, uint8 lo) = _hexNibble(chars[j + 1]);
                if (!okLo) return (false, bytes(""));
                out[i] = bytes1((hi << 4) | lo);
            }
        }

        return (true, out);
    }

    /// @notice Converts a single ASCII hex character into its 4-bit value.
    function _hexNibble(bytes1 c) internal pure returns (bool, uint8) {
        unchecked {
            uint8 v = uint8(c);
            if (v >= 48 && v <= 57) return (true, v - 48);
            if (v >= 65 && v <= 70) return (true, v - 55);
            if (v >= 97 && v <= 102) return (true, v - 87);
            return (false, 0);
        }
    }
}
