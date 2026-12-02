// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

/// @title IComplianceHook
/// @notice Pluggable compliance/KYC gate (ERC-3643, EAS, Sonar, Paxos/Robinhood attestations).
/// @dev Bid prices remain FO-IBE encrypted; the hook only authorizes bidder eligibility and escrow cap.
interface IComplianceHook {
    function isEligible(
        uint256 auctionId,
        address bidder,
        uint256 escrowAmount
    )
        external
        view
        returns (bool);
}
