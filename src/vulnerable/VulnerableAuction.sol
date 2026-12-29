// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title VulnerableAuction (LAB ONLY) - "push payment" refunds
/// FLAW: bid() refunds the previous bidder with an external call and `require`s it to succeed.
/// The previous bidder is attacker-controlled: if he is a contract whose receive() reverts,
/// NO ONE can ever outbid him -> the auction is frozen with the attacker as winner (DoS by failed external call).
contract VulnerableAuction {
    address public highestBidder;
    uint256 public highestBid;

    function bid() external payable {
        require(msg.value > highestBid, "too low");
        if (highestBidder != address(0)) {
            (bool ok,) = highestBidder.call{value: highestBid}("");
            require(ok, "refund failed"); // <-- the attacker decides whether this succeeds
        }
        highestBidder = msg.sender;
        highestBid = msg.value;
    }
}
