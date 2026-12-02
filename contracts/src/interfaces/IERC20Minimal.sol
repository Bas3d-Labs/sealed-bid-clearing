// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

interface IERC20Minimal {
    function balanceOf(address account) external view returns (uint256);
    function allowance(address owner, address spender) external view returns (uint256);
    function approve(address spender, uint256 value) external returns (bool);
    function transfer(address to, uint256 value) external returns (bool);
    function transferFrom(address from, address to, uint256 value) external returns (bool);
    function decimals() external view returns (uint8);
}

library SafeERC20Minimal {
    error TransferFailed();
    error TransferFromFailed();

    function safeTransfer(IERC20Minimal token, address to, uint256 value) internal {
        (bool ok, bytes memory data) = address(token).call(
            abi.encodeWithSelector(IERC20Minimal.transfer.selector, to, value)
        );
        if (!ok || (data.length != 0 && !abi.decode(data, (bool)))) {
            revert TransferFailed();
        }
    }

    function safeTransferFrom(
        IERC20Minimal token,
        address from,
        address to,
        uint256 value
    )
        internal
    {
        (bool ok, bytes memory data) = address(token).call(
            abi.encodeWithSelector(
                IERC20Minimal.transferFrom.selector,
                from,
                to,
                value
            )
        );
        if (!ok || (data.length != 0 && !abi.decode(data, (bool)))) {
            revert TransferFromFailed();
        }
    }
}
