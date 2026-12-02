// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {
    IERC20Minimal,
    SafeERC20Minimal
} from "../interfaces/IERC20Minimal.sol";

/// @title Bas3dMarginVault
/// @notice Reusable native USDG/USDC margin escrow decoupled from individual auction timing.
/// @dev Institutional funds pre-fund native USDG ahead of time so submitting a sealed bid
///      does not broadcast a matching ERC-20 deposit transfer during the bidding window.
///      Non-custodial: only the immutable `CLEARING` contract may pull funds when a user
///      explicitly submits a margin-backed bid, and users may withdraw unlocked funds anytime.
contract Bas3dMarginVault {
    using SafeERC20Minimal for IERC20Minimal;

    error OnlyClearing();
    error ZeroAmount();
    error ZeroAddress();
    error InsufficientMarginBalance();

    event MarginDeposited(
        address indexed user,
        address indexed token,
        uint256 amount
    );
    event MarginWithdrawn(
        address indexed user,
        address indexed token,
        uint256 amount
    );
    event MarginLockedForAuction(
        address indexed user,
        address indexed token,
        uint256 amount
    );
    event MarginRefundedFromClearing(
        address indexed user,
        address indexed token,
        uint256 amount
    );

    address public immutable CLEARING;

    /// @notice Unlocked reusable balance: availableBalance[user][token].
    mapping(address => mapping(address => uint256)) public availableBalance;

    modifier onlyClearing() {
        if (msg.sender != CLEARING) {
            revert OnlyClearing();
        }
        _;
    }

    constructor(address clearing_) {
        if (clearing_ == address(0)) {
            revert ZeroAddress();
        }
        CLEARING = clearing_;
    }

    /// @notice Pre-fund native USDG/USDC into reusable margin balance.
    function deposit(address token, uint256 amount) external {
        if (token == address(0)) {
            revert ZeroAddress();
        }
        if (amount == 0) {
            revert ZeroAmount();
        }

        availableBalance[msg.sender][token] += amount;
        IERC20Minimal(token).safeTransferFrom(msg.sender, address(this), amount);

        emit MarginDeposited(msg.sender, token, amount);
    }

    /// @notice Withdraw unlocked native USDG/USDC at any time.
    function withdraw(address token, uint256 amount) external {
        if (amount == 0) {
            revert ZeroAmount();
        }
        uint256 bal = availableBalance[msg.sender][token];
        if (bal < amount) {
            revert InsufficientMarginBalance();
        }

        unchecked {
            availableBalance[msg.sender][token] = bal - amount;
        }
        IERC20Minimal(token).safeTransfer(msg.sender, amount);

        emit MarginWithdrawn(msg.sender, token, amount);
    }

    /// @notice Called exclusively by `CLEARING` when `user` submits a margin-backed bid.
    function lockForAuction(
        address user,
        address token,
        uint256 amount
    )
        external
        onlyClearing
    {
        if (amount == 0) {
            revert ZeroAmount();
        }
        uint256 bal = availableBalance[user][token];
        if (bal < amount) {
            revert InsufficientMarginBalance();
        }

        unchecked {
            availableBalance[user][token] = bal - amount;
        }
        IERC20Minimal(token).safeTransfer(CLEARING, amount);

        emit MarginLockedForAuction(user, token, amount);
    }

    /// @notice Called exclusively by `CLEARING` immediately after transferring refund tokens to this vault.
    function creditFromClearing(
        address user,
        address token,
        uint256 amount
    )
        external
        onlyClearing
    {
        if (amount == 0) {
            revert ZeroAmount();
        }

        availableBalance[user][token] += amount;

        emit MarginRefundedFromClearing(user, token, amount);
    }
}
