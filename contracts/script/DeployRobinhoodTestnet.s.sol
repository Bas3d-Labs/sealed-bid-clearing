// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import { Script, console2 } from "forge-std/Script.sol";
import { stdJson } from "forge-std/StdJson.sol";

import { IThresholdKeyVerifier } from "../src/interfaces/IThresholdKeyVerifier.sol";
import { ThresholdKeyVerifier } from "../src/verifiers/ThresholdKeyVerifier.sol";
import { SealedBidClearing } from "../src/clearing/SealedBidClearing.sol";
import { MockUSDG } from "../src/mocks/MockUSDG.sol";
import { MockRWAToken } from "../src/mocks/MockRWAToken.sol";
import { AllowlistComplianceHook } from "../src/mocks/AllowlistComplianceHook.sol";

/// @title DeployRobinhoodTestnet
/// @notice Deploys the Bas3d Sealed-Bid FO-IBE Clearing stack on Robinhood Chain Testnet (46630)
///         or local Anvil. Reads the 3-of-5 pilot committee master public key PK2 and genesis
///         self-test vector from `test/fixtures/clearing-kat.json`.
///
/// @dev Usage (Robinhood Chain Testnet 46630):
///      ROBINHOOD_TESTNET_RPC_URL=<rpc> PRIVATE_KEY=<key> \
///      forge script script/DeployRobinhoodTestnet.s.sol:DeployRobinhoodTestnet \
///        --rpc-url robinhood_testnet --broadcast -vvvv
contract DeployRobinhoodTestnet is Script {
    using stdJson for string;

    function run() external {
        string memory fixture = vm.readFile("test/fixtures/clearing-kat.json");

        IThresholdKeyVerifier.PublicKeyG2 memory pk = IThresholdKeyVerifier
            .PublicKeyG2({
                x0Hi: uint128(fixture.readUint(".committee.pkLimbs.x0Hi")),
                x0Lo: fixture.readUint(".committee.pkLimbs.x0Lo"),
                x1Hi: uint128(fixture.readUint(".committee.pkLimbs.x1Hi")),
                x1Lo: fixture.readUint(".committee.pkLimbs.x1Lo"),
                y0Hi: uint128(fixture.readUint(".committee.pkLimbs.y0Hi")),
                y0Lo: fixture.readUint(".committee.pkLimbs.y0Lo"),
                y1Hi: uint128(fixture.readUint(".committee.pkLimbs.y1Hi")),
                y1Lo: fixture.readUint(".committee.pkLimbs.y1Lo")
            });

        uint256 deployerKey = vm.envUint("PRIVATE_KEY");
        address deployer = vm.addr(deployerKey);
        address feeRecipient =
            vm.envOr("PROTOCOL_FEE_RECIPIENT", deployer);
        address disputeGuardian =
            vm.envOr("DISPUTE_GUARDIAN", deployer);

        // Enable ArbSys(0x64) on Robinhood Chain (4663 / 46630) and Arbitrum (42161 / 421614).
        bool useArbSys = block.chainid == 4663 || block.chainid == 46630
            || block.chainid == 42161 || block.chainid == 421614;

        vm.startBroadcast(deployerKey);

        ThresholdKeyVerifier verifier = new ThresholdKeyVerifier(
            pk,
            fixture.readBytes32(".selfTest.identity"),
            fixture.readBytes(".selfTest.signature"),
            uint128(fixture.readUint(".selfTest.yHi")),
            fixture.readUint(".selfTest.yLo")
        );

        SealedBidClearing clearing = new SealedBidClearing(
            address(verifier),
            feeRecipient,
            disputeGuardian,
            useArbSys
        );

        MockUSDG tUsdg = new MockUSDG();
        MockRWAToken sampleRwa = new MockRWAToken(
            "Bas3d Pre-IPO Tranche A",
            "bPREIPO",
            10_000_000 * 1e18,
            deployer
        );
        AllowlistComplianceHook complianceHook =
            new AllowlistComplianceHook(deployer);

        vm.stopBroadcast();

        console2.log("=== Bas3d Sealed-Bid Clearing Deployment ===");
        console2.log("Chain ID:               ", block.chainid);
        console2.log("USE_ARBSYS (0x64):      ", useArbSys);
        console2.log("ThresholdKeyVerifier:   ", address(verifier));
        console2.log("SealedBidClearing:      ", address(clearing));
        console2.log("Bas3dMarginVault:       ", address(clearing.MARGIN_VAULT()));
        console2.log("MockUSDG (tUSDG):       ", address(tUsdg));
        console2.log("MockRWAToken (bPREIPO): ", address(sampleRwa));
        console2.log("AllowlistComplianceHook:", address(complianceHook));
    }
}
