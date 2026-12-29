// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title SafeDistributor - bounded batches + pull claims
/// Fixes:
///  A. distribute(maxCount) processes AT MOST MAX_BATCH recipients per call and remembers where it stopped
///     (`nextIndex`): the work per transaction is bounded, whatever the size of the list.
///  B. distribute() only CREDITS balances (no external call). Recipients pull their money with claim(),
///     so a hostile recipient can only fail his own claim.
contract SafeDistributor {
    uint256 public constant MAX_BATCH = 200;

    uint256 public immutable PAYOUT;
    address[] public recipients;
    uint256 public nextIndex;
    uint256 public totalOwed;
    mapping(address => uint256) public credits;

    constructor(uint256 payout) payable {
        PAYOUT = payout;
    }

    function register(address r) external {
        recipients.push(r);
    }

    function recipientCount() external view returns (uint256) {
        return recipients.length;
    }

    function distribute(uint256 maxCount) external returns (uint256 processed) {
        uint256 count = maxCount > MAX_BATCH ? MAX_BATCH : maxCount;
        uint256 end = nextIndex + count;
        if (end > recipients.length) end = recipients.length;
        uint256 start = nextIndex;
        require(address(this).balance >= totalOwed + (end - start) * PAYOUT, "underfunded");
        for (uint256 i = start; i < end; i++) {
            credits[recipients[i]] += PAYOUT;
        }
        totalOwed += (end - start) * PAYOUT;
        nextIndex = end;
        return end - start;
    }

    function claim() external {
        uint256 amount = credits[msg.sender];
        require(amount > 0, "nothing to claim");
        credits[msg.sender] = 0;
        totalOwed -= amount;
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
    }
}
