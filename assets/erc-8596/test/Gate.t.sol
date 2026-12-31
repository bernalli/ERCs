// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {ICoaRotationGate} from "../ICoaRotationGate.sol";
import {
    CoaRotationGateReference,
    CoaPolicyVerifierReference,
    ICoaPolicyVerifier
} from "../CoaRotationGateReference.sol";
import {PolicyKit} from "./PolicyKit.sol";

/// An account that approves exactly the digests it was told to.
contract ApprovingAccount {
    mapping(bytes32 => bool) public approved;

    function approve(bytes32 digest) external {
        approved[digest] = true;
    }

    function isValidSignature(bytes32 digest, bytes calldata) external view returns (bytes4) {
        return approved[digest] ? bytes4(0x1626ba7e) : bytes4(0xffffffff);
    }
}

/// A verifier that returns a set triple, or reverts like the reference on a bad policy.
contract InjectedVerifier {
    bytes public answer;
    bool public revertInvalid;

    function set(bytes calldata a, bool r) external {
        answer = a;
        revertInvalid = r;
    }

    function _reply() private view returns (bool, uint8, uint16) {
        if (revertInvalid) revert ICoaPolicyVerifier.InvalidPolicy();
        if (answer.length == 0) return (true, 0, 0);
        return abi.decode(answer, (bool, uint8, uint16));
    }

    function checkSmallPolicy(uint8, bytes calldata, bytes calldata, uint8)
        external
        view
        returns (bool, uint8, uint16)
    {
        return _reply();
    }

    function checkSmallPolicyExact(uint8, bytes calldata, bytes calldata, uint8)
        external
        view
        returns (bool, uint8, uint16)
    {
        return _reply();
    }
}

contract GateTest is Test {
    bytes32 constant UNIVERSE = keccak256("domains");
    bytes constant THREE = hex"000102";
    ApprovingAccount acct;
    CoaPolicyVerifierReference verifier;
    bytes k2;

    function setUp() public {
        acct = new ApprovingAccount();
        verifier = new CoaPolicyVerifierReference();
        k2 = PolicyKit.threshold(THREE, 2);
    }

    function _gate(address v, uint8 mode, uint8 floor) private returns (CoaRotationGateReference) {
        return new CoaRotationGateReference(address(acct), v, UNIVERSE, 3, floor, mode, k2);
    }

    function _witness(CoaRotationGateReference g, bytes memory newP, uint64 until) private returns (bytes memory) {
        acct.approve(g.migrationDigest(keccak256(newP), until));
        return abi.encodePacked(until);
    }

    /// "For a valid identity migration at the signed deadline, epoch 0 becomes 1. Replaying a signature valid only
    /// for epoch 0 then fails authorization."
    function testIdentityMigrationAtDeadlineThenReplayFails() public {
        CoaRotationGateReference g = _gate(address(verifier), 1, 0);
        uint64 until = uint64(block.timestamp);
        bytes memory w = _witness(g, k2, until);
        g.migrate(k2, k2, w);
        assertEq(g.epoch(), 1);
        vm.expectRevert(ICoaRotationGate.Unauthorized.selector);
        g.migrate(k2, k2, w);
        assertEq(g.epoch(), 1);
    }

    function testExpiredAndIncumbentMismatch() public {
        CoaRotationGateReference g = _gate(address(verifier), 1, 0);
        uint64 until = uint64(block.timestamp);
        bytes memory w = _witness(g, k2, until);
        vm.warp(block.timestamp + 1);
        vm.expectRevert(ICoaRotationGate.Expired.selector);
        g.migrate(k2, k2, w);
        vm.expectRevert(ICoaRotationGate.IncumbentMismatch.selector);
        g.migrate(PolicyKit.threshold(THREE, 3), k2, w);
    }

    /// The injected-verifier table of the specification. The epoch stays at zero.
    function testInjectedVerdicts() public {
        InjectedVerifier iv = new InjectedVerifier();
        CoaRotationGateReference safety = _gate(address(iv), 1, 0);
        CoaRotationGateReference exact = _gate(address(iv), 2, 0);
        bytes[3] memory triples = [
            abi.encode(false, uint8(3), uint16(3)),
            abi.encode(true, uint8(0), uint16(1)),
            abi.encode(false, uint8(0), uint16(1))
        ];
        bytes[3] memory safetyErr = [
            abi.encodeWithSelector(ICoaRotationGate.AuthorityConcentrationDetected.selector, uint8(255), uint16(0)),
            abi.encodeWithSelector(ICoaRotationGate.AuthorityConcentrationDetected.selector, uint8(255), uint16(0)),
            abi.encodeWithSelector(ICoaRotationGate.AuthorityConcentrationDetected.selector, uint8(255), uint16(0))
        ];
        bytes[3] memory exactErr = [
            abi.encodeWithSelector(ICoaRotationGate.AuthorityConcentrationDetected.selector, uint8(3), uint16(3)),
            abi.encodeWithSelector(ICoaRotationGate.AuthorityConcentrationDetected.selector, uint8(255), uint16(0)),
            abi.encodeWithSelector(ICoaRotationGate.AuthorityConcentrationDetected.selector, uint8(255), uint16(0))
        ];
        uint64 until = uint64(block.timestamp);
        bytes memory ws = _witness(safety, k2, until);
        bytes memory we = _witness(exact, k2, until);
        for (uint256 i; i < 3; ++i) {
            iv.set(triples[i], false);
            vm.expectRevert(safetyErr[i]);
            safety.migrate(k2, k2, ws);
            vm.expectRevert(exactErr[i]);
            exact.migrate(k2, k2, we);
        }
        iv.set("", true);
        vm.expectRevert(ICoaPolicyVerifier.InvalidPolicy.selector);
        safety.migrate(k2, k2, ws);
        vm.expectRevert(ICoaPolicyVerifier.InvalidPolicy.selector);
        exact.migrate(k2, k2, we);
        assertEq(safety.epoch() + exact.epoch(), 0);
    }

    /// The account must have code that does not start with 0xef, so an EIP-7702 delegated EOA is refused.
    function testDelegatedEoaCannotBeTheAccount() public {
        address eoa = makeAddr("eoa");
        vm.etch(eoa, abi.encodePacked(hex"ef0100", address(acct)));
        vm.expectRevert(ICoaRotationGate.Unauthorized.selector);
        new CoaRotationGateReference(eoa, address(verifier), UNIVERSE, 3, 0, 1, k2);
        vm.expectRevert(ICoaRotationGate.Unauthorized.selector);
        new CoaRotationGateReference(makeAddr("plain"), address(verifier), UNIVERSE, 3, 0, 1, k2);
    }
}
