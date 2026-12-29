// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

/// @title SafeAuction - pull-payment ("withdraw pattern")
/// bid() never calls an external address: it only records what is owed in `pendingReturns`.
/// Each user pulls his own refund with withdraw(); a hostile receiver can only break HIS OWN withdrawal.
contract SafeAuction is ReentrancyGuard {
    address public highestBidder;
    uint256 public highestBid;
    mapping(address => uint256) public pendingReturns;

    function bid() external payable {
        require(msg.value > highestBid, "too low");
        if (highestBidder != address(0)) {
            pendingReturns[highestBidder] += highestBid; // effect only, no external call
        }
        highestBidder = msg.sender;
        highestBid = msg.value;
    }

    function withdraw() external nonReentrant {
        uint256 amount = pendingReturns[msg.sender];
        require(amount > 0, "nothing to withdraw");
        pendingReturns[msg.sender] = 0; // effects before interaction
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok, "send failed"); // reverts only this user's own withdrawal
    }
}
