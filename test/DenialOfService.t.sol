// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test, console2} from "forge-std/Test.sol";
import {VulnerableAuction} from "../src/vulnerable/VulnerableAuction.sol";
import {SafeAuction} from "../src/fixed/SafeAuction.sol";
import {RevertingBidder, IAuction} from "../src/attackers/RevertingBidder.sol";
import {VulnerableDistributor} from "../src/vulnerable/VulnerableDistributor.sol";
import {SafeDistributor} from "../src/fixed/SafeDistributor.sol";

/// ES-03  Denial of Service.
contract DenialOfServiceTest is Test {
    address alice = makeAddr("alice");
    address bob = makeAddr("bob");
    uint256 constant BLOCK_GAS_LIMIT = 30_000_000; // Ethereum mainnet target gas limit

    function setUp() public {
        vm.deal(alice, 100 ether);
        vm.deal(bob, 100 ether);
    }

    // ================== A. Auction frozen by a failing refund ==================

    function test_exploit_auctionFrozenForever() public {
        VulnerableAuction a = new VulnerableAuction();
        RevertingBidder attacker = new RevertingBidder();

        vm.prank(alice);
        a.bid{value: 1 ether}();
        attacker.attack{value: 2 ether}(IAuction(address(a))); // attacker becomes highest bidder

        vm.prank(bob);
        vm.expectRevert("refund failed"); // Bob's 3 ether bid can never go through
        a.bid{value: 3 ether}();

        vm.deal(bob, 1000 ether);
        vm.prank(bob);
        vm.expectRevert("refund failed"); // even 1000 ether: still impossible
        a.bid{value: 1000 ether}();

        assertEq(a.highestBidder(), address(attacker), "attacker wins at 2 ether, forever");
    }

    function test_fixed_auctionCannotBeBlocked() public {
        SafeAuction a = new SafeAuction();
        RevertingBidder attacker = new RevertingBidder();

        vm.prank(alice);
        a.bid{value: 1 ether}();
        attacker.attack{value: 2 ether}(IAuction(address(a)));

        vm.prank(bob);
        a.bid{value: 3 ether}(); // works: no external call in bid()
        assertEq(a.highestBidder(), bob);

        // The attacker's refund is stuck, but that only hurts the attacker himself.
        assertEq(a.pendingReturns(address(attacker)), 2 ether);

        // Alice (honest) pulls her refund without any problem.
        uint256 before = alice.balance;
        vm.prank(alice);
        a.withdraw();
        assertEq(alice.balance - before, 1 ether);
    }

    function test_fixed_withdrawTwiceFails() public {
        SafeAuction a = new SafeAuction();
        vm.prank(alice);
        a.bid{value: 1 ether}();
        vm.prank(bob);
        a.bid{value: 2 ether}();
        vm.startPrank(alice);
        a.withdraw();
        vm.expectRevert("nothing to withdraw");
        a.withdraw();
        vm.stopPrank();
    }

    /// Fuzz: whatever mix of honest / hostile bidders came before, a higher bid is ALWAYS accepted.
    function testFuzz_fixed_higherBidAlwaysAccepted(uint8 rounds, uint256 pattern) public {
        rounds = uint8(bound(rounds, 1, 12));
        SafeAuction a = new SafeAuction();
        uint256 amount;
        for (uint256 i; i < rounds; i++) {
            amount += 1 ether;
            if ((pattern >> i) & 1 == 1) {
                new RevertingBidder().attack{value: amount}(IAuction(address(a)));
            } else {
                address honest = address(uint160(0x1000 + i));
                vm.deal(honest, amount);
                vm.prank(honest);
                a.bid{value: amount}();
            }
        }
        vm.prank(bob);
        a.bid{value: amount + 1}(); // must never revert
        assertEq(a.highestBidder(), bob);
    }

    // ================== B. Unbounded loop / gas exhaustion ==================

    function _addr(uint256 i) internal pure returns (address) {
        return address(uint160(0x100000 + i)); // far from precompiles
    }

    function test_exploit_unboundedLoopExceedsBlockGasLimit() public {
        VulnerableDistributor d = new VulnerableDistributor{value: 100 ether}(1 wei);

        uint256 n = 1500; // an attacker can register as many entries as he can pay gas for
        for (uint256 i; i < n; i++) {
            d.register(_addr(i));
        }

        // Try distribute() with the whole block gas limit available:
        (bool ok,) = address(d).call{gas: BLOCK_GAS_LIMIT}(abi.encodeCall(VulnerableDistributor.distribute, ()));
        assertFalse(ok, "distribute() runs out of gas: DoS");

        // For the report: how much gas WOULD it need?
        uint256 g = gasleft();
        (bool ok2,) = address(d).call{gas: 200_000_000}(abi.encodeCall(VulnerableDistributor.distribute, ()));
        uint256 needed = g - gasleft();
        assertTrue(ok2);
        console2.log("recipients       :", n);
        console2.log("gas really needed:", needed);
        console2.log("block gas limit  :", BLOCK_GAS_LIMIT);
        assertGt(needed, BLOCK_GAS_LIMIT);
    }

    function test_exploit_oneRevertingRecipientBlocksEveryone() public {
        VulnerableDistributor d = new VulnerableDistributor{value: 1 ether}(1 wei);
        d.register(alice);
        d.register(address(new RevertingBidder())); // hostile recipient (receive() reverts)
        d.register(bob);

        vm.expectRevert("payment failed");
        d.distribute();
        assertEq(alice.balance, 100 ether, "nobody was paid");
    }

    function test_fixed_batchesStayUnderGasBound() public {
        SafeDistributor d = new SafeDistributor{value: 100 ether}(1 wei);
        uint256 n = 1500;
        for (uint256 i; i < n; i++) {
            d.register(_addr(i));
        }
        d.register(address(new RevertingBidder())); // hostile recipient does not matter any more

        uint256 maxGasUsed;
        while (d.nextIndex() < d.recipientCount()) {
            uint256 g = gasleft();
            d.distribute(type(uint256).max); // capped by MAX_BATCH internally
            uint256 used = g - gasleft();
            if (used > maxGasUsed) maxGasUsed = used;
        }
        console2.log("max gas of one batch:", maxGasUsed);
        assertLt(maxGasUsed, 10_000_000, "each batch is far below the block gas limit");
        assertEq(d.credits(_addr(0)), 1 wei);
        assertEq(d.nextIndex(), n + 1);
    }

    function test_fixed_claimOnlyFailsForHostileRecipient() public {
        SafeDistributor d = new SafeDistributor{value: 1 ether}(1 wei);
        RevertingBidder hostile = new RevertingBidder();
        d.register(alice);
        d.register(address(hostile));
        d.distribute(10);

        uint256 before = alice.balance;
        vm.prank(alice);
        d.claim();
        assertEq(alice.balance - before, 1 wei, "honest recipient is paid");

        vm.prank(address(hostile));
        vm.expectRevert("send failed"); // only the hostile one fails, and only for himself
        d.claim();
    }

    /// Fuzz: for any list size, a single batch costs less than a fixed bound.
    function testFuzz_fixed_batchGasBounded(uint16 size) public {
        size = uint16(bound(size, 1, 600));
        SafeDistributor d = new SafeDistributor{value: 10 ether}(1 wei);
        for (uint256 i; i < size; i++) {
            d.register(_addr(i));
        }
        uint256 g = gasleft();
        d.distribute(type(uint256).max);
        assertLt(g - gasleft(), 8_000_000);
    }
}
