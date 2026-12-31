// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {CoaPolicyVerifierReference} from "../CoaRotationGateReference.sol";
import {PolicyKit} from "./PolicyKit.sol";

/// The "Test Cases" table of the specification, and the examples of the forum post.
contract SpecCasesTest is Test {
    CoaPolicyVerifierReference v;
    bytes constant THREE = hex"000102";

    function setUp() public {
        v = new CoaPolicyVerifierReference();
    }

    function _both(uint8 n, bytes memory oldP, bytes memory newP, uint8 floor, bytes memory safety, bytes memory exact)
        private
        view
    {
        (bool a, uint8 r, uint16 w) = v.checkSmallPolicy(n, oldP, newP, floor);
        assertEq(abi.encode(a, r, w), safety, "safety");
        (a, r, w) = v.checkSmallPolicyExact(n, oldP, newP, floor);
        assertEq(abi.encode(a, r, w), exact, "exact");
    }

    function _r(bool a, uint8 r, uint16 w) private pure returns (bytes memory) {
        return abi.encode(a, r, w);
    }

    function testSpecTable() public view {
        bytes memory k2 = PolicyKit.threshold(THREE, 2);
        _both(3, k2, PolicyKit.threshold(THREE, 1), 0, _r(false, 1, 0x0001), _r(false, 1, 0x0001));
        _both(3, k2, PolicyKit.threshold(THREE, 3), 0, _r(true, 0, 0), _r(false, 3, 0x0003));
        _both(3, k2, k2, 0, _r(true, 0, 0), _r(true, 0, 0));
        // with floor 2, 2 -> 3 is blocked by any one failure in Safety and still a loss in Exact
        _both(3, k2, PolicyKit.threshold(THREE, 3), 2, _r(false, 2, 0x0001), _r(false, 3, 0x0003));
    }

    /// "A rotation replaces one key with a fresh one that happens to sit with an operator who already holds a seat."
    function testRotationIntoAnOccupiedDomainLetsThatDomainActAlone() public view {
        bytes memory oldP = PolicyKit.threshold(THREE, 2);
        bytes memory newP = PolicyKit.threshold(hex"000101", 2);
        _both(3, oldP, newP, 0, _r(false, 1, 0x0002), _r(false, 1, 0x0002));
    }

    /// 2-of-3 to 2-of-4 reports "the first original signer's domain together with the new signer's domain";
    /// 3-of-4 passes Safety; 3-of-3 gives no one new power but one lost key blocks it.
    function testPostExamplesOverFourDomains() public view {
        bytes memory oldP = PolicyKit.threshold(THREE, 2);
        _both(4, oldP, PolicyKit.threshold(hex"00010203", 2), 0, _r(false, 1, 0x0009), _r(false, 1, 0x0009));
        _both(4, oldP, PolicyKit.threshold(hex"00010203", 3), 0, _r(true, 0, 0), _r(false, 3, 0x0003));
        _both(4, oldP, PolicyKit.threshold(THREE, 3), 2, _r(false, 2, 0x0001), _r(false, 3, 0x0003));
    }
}
