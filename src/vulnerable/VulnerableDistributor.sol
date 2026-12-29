// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title VulnerableDistributor (LAB ONLY) - unbounded loop + push payments
/// FLAWS:
///  A. `recipients` grows forever (register() is permissionless) and distribute() loops over ALL of it in one
///     transaction -> once the loop costs more than the block gas limit, distribute() can NEVER succeed again.
///  B. every payment is `require`d to succeed -> ONE reverting recipient blocks everybody.
contract VulnerableDistributor {
    uint256 public immutable PAYOUT; // wei per recipient
    address[] public recipients;

    constructor(uint256 payout) payable {
        PAYOUT = payout;
    }

    function register(address r) external {
        recipients.push(r);
    }

    function recipientCount() external view returns (uint256) {
        return recipients.length;
    }

    function distribute() external {
        uint256 n = recipients.length;
        for (uint256 i; i < n; i++) {
            (bool ok,) = recipients[i].call{value: PAYOUT}("");
            require(ok, "payment failed");
        }
    }
}
