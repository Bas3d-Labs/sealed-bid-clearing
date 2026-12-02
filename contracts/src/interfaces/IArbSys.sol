// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

/// @title IArbSys
/// @notice Minimal interface to the Arbitrum Nitro ArbSys precompile at 0x64.
interface IArbSys {
    /// @notice Returns the current L2 Nitro block number (not the L1 block number).
    function arbBlockNumber() external view returns (uint256);
}
