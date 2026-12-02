// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import { Test, console2 } from "forge-std/Test.sol";
import { stdJson } from "forge-std/StdJson.sol";

import { IArbSys } from "../src/interfaces/IArbSys.sol";
import { IThresholdKeyVerifier } from "../src/interfaces/IThresholdKeyVerifier.sol";
import { ThresholdKeyVerifier } from "../src/verifiers/ThresholdKeyVerifier.sol";
import { Bas3dMarginVault } from "../src/clearing/Bas3dMarginVault.sol";
import { SealedBidClearing } from "../src/clearing/SealedBidClearing.sol";
import { MockUSDG } from "../src/mocks/MockUSDG.sol";
import { MockRWAToken } from "../src/mocks/MockRWAToken.sol";
import { AllowlistComplianceHook } from "../src/mocks/AllowlistComplianceHook.sol";

contract SealedBidClearingTest is Test {
    using stdJson for string;

    uint256 internal constant USDG = 1e6;
    uint256 internal constant TOKEN = 1e18;

    string internal fixture;
    address internal deployer;
    address internal issuer = address(0x1550);
    address internal protocolFeeRecipient = address(0xFEe0);
    address internal disputeGuardian = address(0x60A2);
    address internal autoLpVault = address(0x1000);
    address internal honestKeeper = address(0x7001);
    address internal dishonestKeeper = address(0x7002);

    ThresholdKeyVerifier internal verifier;
    SealedBidClearing internal clearing;
    Bas3dMarginVault internal marginVault;
    MockUSDG internal usdg;
    MockRWAToken internal rwaToken;
    AllowlistComplianceHook internal complianceHook;

    uint64 internal closeBlock;

    function _mockArbBlock(uint256 l2Block) internal {
        vm.mockCall(
            address(0x0000000000000000000000000000000000000064),
            abi.encodeWithSelector(IArbSys.arbBlockNumber.selector),
            abi.encode(l2Block)
        );
    }

    function setUp() public {
        fixture = vm.readFile("test/fixtures/clearing-kat.json");

        // Simulate Robinhood Chain Testnet (Chain ID 46630) + ArbSys(0x64)
        vm.chainId(fixture.readUint(".chainId"));
        closeBlock = uint64(fixture.readUint(".closeBlock"));
        _mockArbBlock(closeBlock - 10_000);

        deployer = fixture.readAddress(".deployer");
        vm.setNonce(deployer, 0);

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

        // Deterministic nonce 0 -> verifier, nonce 1 -> clearing (matches clearing-kat.json!)
        vm.startPrank(deployer);
        verifier = new ThresholdKeyVerifier(
            pk,
            fixture.readBytes32(".selfTest.identity"),
            fixture.readBytes(".selfTest.signature"),
            uint128(fixture.readUint(".selfTest.yHi")),
            fixture.readUint(".selfTest.yLo")
        );

        clearing = new SealedBidClearing(
            address(verifier),
            protocolFeeRecipient,
            disputeGuardian,
            true // USE_ARBSYS = true (Robinhood Chain Nitro!)
        );
        vm.stopPrank();

        assertEq(
            address(clearing),
            fixture.readAddress(".clearingAddress"),
            "deterministic clearing address mismatch"
        );
        marginVault = clearing.MARGIN_VAULT();

        usdg = new MockUSDG();
        rwaToken = new MockRWAToken(
            "Bas3d Pre-IPO Tranche A",
            "bPREIPO",
            20_000_000 * TOKEN,
            issuer
        );
        complianceHook = new AllowlistComplianceHook(issuer);
    }

    function _createStandardAuction(
        address hook,
        uint32 challengePeriod,
        uint16 autoLpBps
    )
        internal
        returns (uint256 auctionId)
    {
        vm.startPrank(issuer);
        rwaToken.approve(address(clearing), 10_000_000 * TOKEN);
        auctionId = clearing.createAuction(
            SealedBidClearing.CreateAuctionParams({
                saleToken: address(rwaToken),
                paymentToken: address(usdg),
                saleSupply: uint128(10_000_000 * TOKEN),
                floorPrice: uint128(1 * USDG),
                minEscrow: uint128(1_000 * USDG),
                keeperBond: uint128(50_000 * USDG),
                openBlock: closeBlock - 10_000,
                closeBlock: closeBlock,
                unsealTimeoutBlocks: 100_000,
                challengePeriod: challengePeriod,
                bondBps: 200, // 2% earnest bond
                feeBps: 75, // 75 bps protocol clearing fee
                autoLpBps: autoLpBps,
                autoLpRecipient: autoLpBps > 0 ? autoLpVault : address(0),
                complianceHook: hook
            })
        );
        vm.stopPrank();
    }

    function _submitFixtureBids(uint256 auctionId) internal {
        for (uint32 i = 0; i < 6; ++i) {
            string memory base =
                string.concat(".auction.bids[", vm.toString(i), "]");
            address bidder = fixture.readAddress(string.concat(base, ".bidder"));
            uint128 escrow = uint128(
                vm.parseUint(
                    fixture.readString(string.concat(base, ".escrowAmount"))
                )
            );
            bool fromMargin =
                fixture.readBool(string.concat(base, ".fromMargin"));
            bytes memory ct =
                fixture.readBytes(string.concat(base, ".ciphertext"));

            usdg.mint(bidder, escrow);
            vm.startPrank(bidder);
            if (fromMargin) {
                usdg.approve(address(marginVault), escrow);
                marginVault.deposit(address(usdg), escrow);
                uint32 bidId =
                    clearing.submitSealedBidFromMargin(auctionId, escrow, ct);
                assertEq(bidId, i);
                assertEq(marginVault.availableBalance(bidder, address(usdg)), 0);
            } else {
                usdg.approve(address(clearing), escrow);
                uint32 bidId = clearing.submitSealedBid(auctionId, escrow, ct);
                assertEq(bidId, i);
            }
            vm.stopPrank();
        }
    }

    function _claimFixtureAllocations(uint256 auctionId) internal {
        for (uint32 i = 0; i < 6; ++i) {
            string memory base =
                string.concat(".auction.bids[", vm.toString(i), "]");
            address bidder = fixture.readAddress(string.concat(base, ".bidder"));
            bool fromMargin =
                fixture.readBool(string.concat(base, ".fromMargin"));
            bytes32[] memory proof =
                fixture.readBytes32Array(string.concat(base, ".merkleProof"));

            SealedBidClearing.AllocationClaimInput memory claim =
                SealedBidClearing.AllocationClaimInput({
                    auctionId: auctionId,
                    bidId: i,
                    tokensAllocated: uint128(
                        vm.parseUint(
                            fixture.readString(
                                string.concat(base, ".tokensAllocated")
                            )
                        )
                    ),
                    paymentSpent: uint128(
                        vm.parseUint(
                            fixture.readString(
                                string.concat(base, ".paymentSpent")
                            )
                        )
                    ),
                    bondSlashed: uint128(
                        vm.parseUint(
                            fixture.readString(
                                string.concat(base, ".bondSlashed")
                            )
                        )
                    ),
                    refundAmount: uint128(
                        vm.parseUint(
                            fixture.readString(
                                string.concat(base, ".refundAmount")
                            )
                        )
                    )
                });

            clearing.claimAllocation(claim, proof);

            assertEq(rwaToken.balanceOf(bidder), claim.tokensAllocated);
            if (fromMargin) {
                // Fund A's $7M excess USDG returns directly into Bas3dMarginVault!
                assertEq(
                    marginVault.availableBalance(bidder, address(usdg)),
                    claim.refundAmount
                );
            } else {
                assertEq(usdg.balanceOf(bidder), claim.refundAmount);
            }
        }
    }

    function test_endToEnd20MNativeUsdgSealedBidAuctionWithRealEip2537() public {
        uint256 auctionId = _createStandardAuction(address(0), 600, 2_500);
        assertEq(auctionId, 1);

        // Verify cross-language domain-separated identity parity!
        assertEq(
            clearing.computeAuctionIdentity(auctionId),
            fixture.readBytes32(".auction.identity"),
            "auctionIdentity parity mismatch between TS and Solidity"
        );

        // Submit all 6 FO-IBE encrypted bids (Bid #0 via Bas3dMarginVault, Bids #1..5 direct)
        _submitFixtureBids(auctionId);

        // Unsealing BEFORE closeBlock must revert!
        bytes memory sig = fixture.readBytes(".auction.decryptionKey");
        uint128 yHi = uint128(fixture.readUint(".auction.yHi"));
        uint256 yLo = fixture.readUint(".auction.yLo");

        vm.expectRevert(SealedBidClearing.AuctionNotClosed.selector);
        clearing.unsealAuctionWithWitness(auctionId, sig, yHi, yLo);

        // Advance ArbSys(0x64) to closeBlock
        _mockArbBlock(closeBlock);

        // Late bid at closeBlock must revert!
        vm.expectRevert(SealedBidClearing.BiddingNotOpen.selector);
        clearing.submitSealedBid(auctionId, uint128(1_000 * USDG), new bytes(224));

        // Unseal on-chain using REAL EIP-2537 0x0f pairing check!
        uint256 g0 = gasleft();
        clearing.unsealAuctionWithWitness(auctionId, sig, yHi, yLo);
        uint256 unsealGas = g0 - gasleft();
        console2.log("SealedBidClearing.unsealAuctionWithWitness gas:", unsealGas);

        SealedBidClearing.Auction memory a = clearing.getAuction(auctionId);
        assertEq(uint8(a.state), uint8(SealedBidClearing.AuctionState.Unsealed));
        assertEq(a.tieBreakSeed, fixture.readBytes32(".auction.tieBreakSeed"));

        // 1) Dishonest keeper proposes bogus root -> Dispute guardian rejects & slashes bond
        usdg.mint(dishonestKeeper, 50_000 * USDG);
        vm.startPrank(dishonestKeeper);
        usdg.approve(address(clearing), 50_000 * USDG);
        clearing.proposeClearing(
            auctionId,
            SealedBidClearing.ClearingProposalInput({
                clearingPrice: uint128(2 * USDG),
                totalTokensAllocated: uint128(10_000_000 * TOKEN),
                totalPaymentCollected: uint128(20_000_000 * USDG),
                totalSlashedBonds: 0,
                allocationsRoot: keccak256("FRAUDULENT_ROOT")
            })
        );
        vm.stopPrank();

        vm.prank(disputeGuardian);
        clearing.rejectClearingProposal(auctionId, "invalid-merkle-root");
        assertEq(
            clearing.protocolFeesAccrued(address(usdg)),
            50_000 * USDG,
            "dishonest keeper bond should be slashed"
        );

        // 2) Honest keeper posts the exact TS-solved ClearingSolution
        usdg.mint(honestKeeper, 50_000 * USDG);
        vm.startPrank(honestKeeper);
        usdg.approve(address(clearing), 50_000 * USDG);
        clearing.proposeClearing(
            auctionId,
            SealedBidClearing.ClearingProposalInput({
                clearingPrice: uint128(
                    vm.parseUint(fixture.readString(".auction.clearingPrice"))
                ),
                totalTokensAllocated: uint128(
                    vm.parseUint(
                        fixture.readString(".auction.totalTokensAllocated")
                    )
                ),
                totalPaymentCollected: uint128(
                    vm.parseUint(
                        fixture.readString(".auction.totalPaymentCollected")
                    )
                ),
                totalSlashedBonds: uint128(
                    vm.parseUint(
                        fixture.readString(".auction.totalSlashedBonds")
                    )
                ),
                allocationsRoot: fixture.readBytes32(".auction.allocationsRoot")
            })
        );
        vm.stopPrank();

        // Finalize reverts during 600s challenge window
        vm.expectRevert(SealedBidClearing.ChallengeWindowActive.selector);
        clearing.finalizeClearing(auctionId);

        // Warp past challenge period and finalize
        vm.warp(block.timestamp + 600);
        clearing.finalizeClearing(auctionId);

        // Verify settlement math:
        // Total raised: $20,000,000 | Protocol fee (75 bps): $150,000
        // Griefer slash: $20,000 -> Keeper bounty (25%): $5,000 | Issuer share (75%): $15,000
        // Net issuer pool: $20,000,000 - $150,000 + $15,000 = $19,865,000
        // Auto-LP (25%): $4,966,250 | Issuer cash (75%): $14,898,750
        assertEq(usdg.balanceOf(honestKeeper), 55_000 * USDG);
        assertEq(usdg.balanceOf(autoLpVault), 4_966_250 * USDG);
        assertEq(usdg.balanceOf(issuer), 14_898_750 * USDG);
        assertEq(
            clearing.protocolFeesAccrued(address(usdg)),
            200_000 * USDG // $50k dishonest keeper slash + $150k clearing fee
        );

        // All 6 bidders claim with TS-generated Merkle proofs!
        _claimFixtureAllocations(auctionId);

        // Sweep protocol fees and confirm ZERO leftover dust trapped in SealedBidClearing!
        clearing.withdrawProtocolFees(address(usdg));
        assertEq(usdg.balanceOf(protocolFeeRecipient), 200_000 * USDG);
        assertEq(usdg.balanceOf(address(clearing)), 0, "USDG dust trapped!");
        assertEq(rwaToken.balanceOf(address(clearing)), 0, "RWA token dust trapped!");

        // Fund A withdraws unlocked $7M margin back to wallet anytime
        address fundA = fixture.readAddress(".auction.bids[0].bidder");
        vm.prank(fundA);
        marginVault.withdraw(address(usdg), 7_000_000 * USDG);
        assertEq(usdg.balanceOf(fundA), 7_000_000 * USDG);
    }

    function test_complianceHookGatesRegulatedRwaAuctions() public {
        uint256 auctionId =
            _createStandardAuction(address(complianceHook), 0, 0);

        address alice = address(0xA11CE);
        usdg.mint(alice, 500_000 * USDG);
        vm.prank(alice);
        usdg.approve(address(clearing), type(uint256).max);

        bytes memory dummyCt = new bytes(224);

        // Unapproved bidder reverts
        vm.prank(alice);
        vm.expectRevert(SealedBidClearing.ComplianceRejected.selector);
        clearing.submitSealedBid(auctionId, uint128(100_000 * USDG), dummyCt);

        // Issuer KYC-approves Alice up to $200k USDG
        vm.prank(issuer);
        complianceHook.setBidderCompliance(alice, true, 200_000 * USDG);

        // Exceeding KYC escrow cap reverts
        vm.prank(alice);
        vm.expectRevert(SealedBidClearing.ComplianceRejected.selector);
        clearing.submitSealedBid(auctionId, uint128(250_000 * USDG), dummyCt);

        // Within KYC cap succeeds
        vm.prank(alice);
        uint32 bidId =
            clearing.submitSealedBid(auctionId, uint128(150_000 * USDG), dummyCt);
        assertEq(bidId, 0);
    }

    function test_emergencyCancelEscapeHatchRefunds100PercentIfCommitteeStalls()
        public
    {
        uint256 auctionId = _createStandardAuction(address(0), 0, 0);

        address bob = address(0xB0B);
        usdg.mint(bob, 1_000_000 * USDG);
        vm.startPrank(bob);
        usdg.approve(address(marginVault), 1_000_000 * USDG);
        marginVault.deposit(address(usdg), 1_000_000 * USDG);
        uint32 bidId = clearing.submitSealedBidFromMargin(
            auctionId,
            uint128(1_000_000 * USDG),
            new bytes(224)
        );
        vm.stopPrank();

        // Cannot cancel before closeBlock + unsealTimeoutBlocks
        _mockArbBlock(closeBlock + 99_999);
        vm.expectRevert(SealedBidClearing.TimeoutNotReached.selector);
        clearing.emergencyCancelIfUnsealed(auctionId);

        // Past timeout: permissionless cancel returns 100% supply & refunds 100% USDG
        _mockArbBlock(closeBlock + 100_000);
        clearing.emergencyCancelIfUnsealed(auctionId);
        assertEq(rwaToken.balanceOf(issuer), 20_000_000 * TOKEN);

        clearing.claimCancelledRefund(auctionId, bidId);
        assertEq(
            marginVault.availableBalance(bob, address(usdg)),
            1_000_000 * USDG
        );
    }
}
