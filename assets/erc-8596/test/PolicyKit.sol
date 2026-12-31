// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.28;

/// @notice Builds policy bytes as specified, and evaluates and compares policies by brute force, one coalition at a
/// time. Written from the specification text only, without reusing the reference verifier's bit tricks.
library PolicyKit {
    bytes32 internal constant ROSTER = keccak256("roster");

    function encode(bytes memory seats, bytes memory program) internal pure returns (bytes memory) {
        bytes32 control = keccak256(abi.encode(seats));
        bytes32 execution = keccak256(abi.encode(ROSTER, seats.length, seats, program));
        return bytes.concat(execution, control, ROSTER, bytes1(uint8(seats.length)), seats, program);
    }

    /// @dev One threshold node over all seats: program `01 03 k m`.
    function threshold(bytes memory seats, uint8 k) internal pure returns (bytes memory) {
        return encode(seats, abi.encodePacked(uint8(1), uint8(3), k, uint8(seats.length)));
    }

    /// @dev Output of the program for coalition `c`, following the node table of the specification.
    function wins(bytes memory policy, uint256 c) internal pure returns (bool) {
        uint256 seatCount = uint8(policy[96]);
        uint256 at = 97 + seatCount; // program start
        uint256 count = uint8(policy[at++]);
        uint256 value; // bit i holds the output of node i
        uint256 seat;
        for (uint256 i; i < count; ++i) {
            uint8 op = uint8(policy[at++]);
            if (op == 0) {
                if ((c >> uint8(policy[97 + seat++])) & 1 == 1) value |= 1 << i;
            } else if (op == 1 || op == 2) {
                bool a = (value >> uint8(policy[at++])) & 1 == 1;
                bool b = (value >> uint8(policy[at++])) & 1 == 1;
                if (op == 1 ? (a && b) : (a || b)) value |= 1 << i;
            } else {
                uint256 k = uint8(policy[at++]);
                uint256 m = uint8(policy[at++]);
                uint256 votes;
                for (uint256 j; j < m; ++j) {
                    if ((c >> uint8(policy[97 + seat++])) & 1 == 1) ++votes;
                }
                if (votes >= k) value |= 1 << i;
            }
        }
        return (value >> (count - 1)) & 1 == 1;
    }

    function size(uint256 mask) internal pure returns (uint256 s) {
        for (; mask != 0; mask >>= 1) {
            s += mask & 1;
        }
    }

    /// @dev True if the ascending list of `a` sorts before that of `b`: walks both lists element by element.
    function before(uint256 a, uint256 b, uint256 n) internal pure returns (bool) {
        uint256 da;
        uint256 db;
        while (true) {
            while (da < n && (a >> da) & 1 == 0) ++da;
            while (db < n && (b >> db) & 1 == 0) ++db;
            if (da == n || db == n) return da == n && db != n; // the shorter list is a prefix
            if (da != db) return da < db;
            ++da;
            ++db;
        }
    }

    /// @dev The section "Conservation and witnesses", read literally.
    function compare(uint256 n, bytes memory oldP, bytes memory newP, uint256 floor, bool exact)
        internal
        pure
        returns (bool, uint8, uint16)
    {
        uint256 total = 1 << n;
        bool[] memory w0 = new bool[](total);
        bool[] memory w1 = new bool[](total);
        for (uint256 c; c < total; ++c) {
            w0[c] = wins(oldP, c);
            w1[c] = wins(newP, c);
        }
        (bool found, uint256 best) = _best(w1, w0, n, false);
        if (found) return (false, 1, uint16(best));
        if (exact) {
            (found, best) = _best(w0, w1, n, false);
            if (found) return (false, 3, uint16(best));
        }
        if (floor != 0) {
            (found, best) = _best(w1, w1, n, true);
            if (found && size(best) < floor) return (false, 2, uint16(best));
        }
        return (true, 0, 0);
    }

    /// @dev Smallest candidate, ties by ascending list. Normal: coalitions in `inA` and not in `inB`.
    /// Blocking: failure sets F whose survivors lose under `inA`.
    function _best(bool[] memory inA, bool[] memory inB, uint256 n, bool blocking)
        private
        pure
        returns (bool found, uint256 best)
    {
        uint256 total = 1 << n;
        for (uint256 c; c < total; ++c) {
            bool candidate = blocking ? !inA[(total - 1) ^ c] : (inA[c] && !inB[c]);
            if (!candidate) continue;
            if (!found || size(c) < size(best) || (size(c) == size(best) && before(c, best, n))) {
                found = true;
                best = c;
            }
        }
    }
}
