// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {CoaPolicyVerifierReference} from "../CoaRotationGateReference.sol";
import {PolicyKit} from "./PolicyKit.sol";

/// Random policy pairs over 1 to 12 domains, checked against a brute-force reading of the specification.
contract VerifierDifferentialTest is Test {
    CoaPolicyVerifierReference v;

    function setUp() public {
        v = new CoaPolicyVerifierReference();
    }

    struct Gen {
        uint256 seed;
    }

    function _rand(Gen memory g, uint256 bound) private pure returns (uint256) {
        g.seed = uint256(keccak256(abi.encode(g.seed)));
        return g.seed % bound;
    }

    /// @dev Seat and threshold nodes first, then AND/OR nodes that join two unreferenced nodes until one is left.
    function _program(Gen memory g, uint256 n) private pure returns (bytes memory seats, bytes memory program) {
        uint256 units = 1 + _rand(g, 10);
        bytes memory nodes;
        uint256[] memory pool = new uint256[](units);
        for (uint256 i; i < units; ++i) {
            pool[i] = i;
            if (_rand(g, 3) == 0) {
                uint256 m = 1 + _rand(g, 5);
                uint256 k = 1 + _rand(g, m);
                nodes = bytes.concat(nodes, abi.encodePacked(uint8(3), uint8(k), uint8(m)));
                for (uint256 j; j < m; ++j) {
                    seats = bytes.concat(seats, bytes1(uint8(_rand(g, n))));
                }
            } else {
                nodes = bytes.concat(nodes, bytes1(0));
                seats = bytes.concat(seats, bytes1(uint8(_rand(g, n))));
            }
        }
        uint256 count = units;
        uint256 open = units;
        while (open > 1) {
            uint256 x = _rand(g, open);
            uint256 a = pool[x];
            pool[x] = pool[--open];
            uint256 y = _rand(g, open);
            uint256 b = pool[y];
            pool[y] = count;
            nodes = bytes.concat(nodes, abi.encodePacked(uint8(1 + _rand(g, 2)), uint8(a), uint8(b)));
            ++count;
        }
        program = bytes.concat(bytes1(uint8(count)), nodes);
    }

    /// @dev A small edit of a program: one seat moves to another domain, or one threshold changes k within 1..m.
    function _mutate(Gen memory g, uint256 n, bytes memory seats, bytes memory program)
        private
        pure
        returns (bytes memory, bytes memory)
    {
        seats = bytes.concat(seats); // copies
        program = bytes.concat(program);
        if (_rand(g, 2) == 0) {
            seats[_rand(g, seats.length)] = bytes1(uint8(_rand(g, n)));
        } else {
            for (uint256 at = 1; at < program.length;) {
                uint8 op = uint8(program[at]);
                if (op == 3) {
                    uint8 m = uint8(program[at + 2]);
                    program[at + 1] = bytes1(uint8(1 + _rand(g, m)));
                    break;
                }
                at += op == 0 ? 1 : 3;
            }
        }
        return (seats, program);
    }

    function _pair(uint256 seed) private pure returns (uint256 n, bytes memory oldP, bytes memory newP) {
        Gen memory g = Gen(seed);
        n = 1 + _rand(g, 12);
        (bytes memory s0, bytes memory p0) = _program(g, n);
        oldP = PolicyKit.encode(s0, p0);
        if (_rand(g, 2) == 0) {
            (bytes memory s1, bytes memory p1) = _mutate(g, n, s0, p0);
            newP = PolicyKit.encode(s1, p1);
        } else if (_rand(g, 4) == 0) {
            newP = oldP;
        } else {
            (bytes memory s1, bytes memory p1) = _program(g, n);
            newP = PolicyKit.encode(s1, p1);
        }
    }

    function _check(uint256 seed, uint8 floor) private view {
        (uint256 n, bytes memory oldP, bytes memory newP) = _pair(seed);
        (bool a, uint8 r, uint16 w) = v.checkSmallPolicy(uint8(n), oldP, newP, floor);
        (bool ea, uint8 er, uint16 ew) = PolicyKit.compare(n, oldP, newP, floor, false);
        assertEq(abi.encode(a, r, w), abi.encode(ea, er, ew), "safety");
        (a, r, w) = v.checkSmallPolicyExact(uint8(n), oldP, newP, floor);
        (ea, er, ew) = PolicyKit.compare(n, oldP, newP, floor, true);
        assertEq(abi.encode(a, r, w), abi.encode(ea, er, ew), "exact");
    }

    function testFuzz_MatchesBruteForce(uint256 seed, uint8 floor) public view {
        _check(seed, floor % 5);
    }

    /// Same, over fixed seeds, so a run without fuzzing still covers every domain count.
    function testFixedSeedsCoverEveryDomainCount() public view {
        uint256 covered;
        for (uint256 seed; seed < 120; ++seed) {
            Gen memory g = Gen(seed);
            covered |= 1 << (1 + _rand(g, 12));
            _check(seed, uint8(seed % 4));
        }
        assertEq(covered, 0x1ffe, "every n from 1 to 12");
    }
}
