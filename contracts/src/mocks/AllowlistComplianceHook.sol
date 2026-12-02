// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import { IComplianceHook } from "../interfaces/IComplianceHook.sol";

/// @title AllowlistComplianceHook
/// @notice Example KYC / accredited-investor allowlist hook for regulated RWA auctions.
contract AllowlistComplianceHook is IComplianceHook {
    error OnlyAdmin();
    error ZeroAddress();

    address public immutable ADMIN;
    mapping(address => bool) public allowed;
    mapping(address => uint256) public maxEscrowPerBidder;

    event BidderComplianceUpdated(
        address indexed bidder,
        bool isAllowed,
        uint256 maxEscrow
    );

    constructor(address admin_) {
        if (admin_ == address(0)) {
            revert ZeroAddress();
        }
        ADMIN = admin_;
    }

    function setBidderCompliance(
        address bidder,
        bool isAllowed,
        uint256 maxEscrow
    )
        external
    {
        if (msg.sender != ADMIN) {
            revert OnlyAdmin();
        }
        allowed[bidder] = isAllowed;
        maxEscrowPerBidder[bidder] = maxEscrow;
        emit BidderComplianceUpdated(bidder, isAllowed, maxEscrow);
    }

    /// @inheritdoc IComplianceHook
    function isEligible(
        uint256,
        address bidder,
        uint256 escrowAmount
    )
        external
        view
        override
        returns (bool)
    {
        if (!allowed[bidder]) {
            return false;
        }
        uint256 cap = maxEscrowPerBidder[bidder];
        return cap == 0 || escrowAmount <= cap;
    }
}
