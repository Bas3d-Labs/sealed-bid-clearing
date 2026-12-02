// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import { IArbSys } from "../interfaces/IArbSys.sol";
import { IThresholdKeyVerifier } from "../interfaces/IThresholdKeyVerifier.sol";
import { IComplianceHook } from "../interfaces/IComplianceHook.sol";
import {
    IERC20Minimal,
    SafeERC20Minimal
} from "../interfaces/IERC20Minimal.sol";
import { Bas3dMarginVault } from "./Bas3dMarginVault.sol";

/// @title SealedBidClearing
/// @notice Native USDG/USDC sealed-bid uniform-price clearing house for primary RWA,
///         Pre-IPO, DAO treasury, and token launches on Robinhood Chain & Arbitrum.
///
/// @dev Cryptographic & economic guarantees:
///      1. PRE-CLOSE CONFIDENTIALITY (FO-IBE over BLS12-381):
///         Bidders submit 224-byte Boneh-Franklin Fujisaki-Okamoto ciphertexts bound to
///         a domain-separated auction identity. No RPC, sequencer, or auctioneer can
///         read bids before `closeBlock` (`ArbSys(0x64).arbBlockNumber()`).
///      2. SINGLE-PAIRING CONSTANT-GAS UNSEALING (EIP-2537 0x0f):
///         At `closeBlock`, the threshold committee publishes one 48-byte G1 signature
///         `sigma_id`, verified in a single pairing check (~102,900 gas) regardless of
///         whether the auction has 10 or 10,000 bids.
///      3. NO KEY SUBSTITUTION:
///         Each auction is immutably bound to one `closeBlock` and one `auctionIdentity`.
///         If the committee fails to unseal past `unsealTimeoutBlocks`, anyone can cancel
///         and return 100% of escrowed native USDG and sale tokens.
///      4. ZERO FREE-OPTION / ANTI-GRIEFING:
///         Once committed, bids are forcibly decrypted by `sigma_id`. Malformed or
///         over-escrowed ciphertexts forfeit a capped earnest bond (`bondBps`).
///      5. NATIVE USDG/USDC & OPTIONAL AUTO-LP ROUTING:
///         Zero wrapped confidential tokens (`ERC-7984`). Supports direct padded escrow
///         or pre-funded `Bas3dMarginVault` deposits and optional post-clear LP routing.
contract SealedBidClearing {
    using SafeERC20Minimal for IERC20Minimal;

    error ZeroAddress();
    error InvalidVerifier();
    error InvalidAuctionParams();
    error InvalidState();
    error BiddingNotOpen();
    error AuctionNotClosed();
    error ComplianceRejected();
    error EscrowBelowMinimum();
    error InvalidCiphertextLength();
    error InvalidDecryptionKey();
    error InvalidClearingMath();
    error OnlyDisputeGuardian();
    error ChallengeWindowActive();
    error ChallengeWindowElapsed();
    error TimeoutNotReached();
    error InvalidBidId();
    error AlreadyClaimed();
    error InvalidAllocationAccounting();
    error BondSlashExceedsCap();
    error InvalidMerkleProof();
    error ReentrancyDetected();
    error NothingToWithdraw();

    enum AuctionState {
        None,
        Open,
        Unsealed,
        Proposed,
        Finalized,
        Cancelled
    }

    struct CreateAuctionParams {
        address saleToken;
        address paymentToken;
        uint128 saleSupply;
        uint128 floorPrice;
        uint128 minEscrow;
        uint128 keeperBond;
        uint64 openBlock;
        uint64 closeBlock;
        uint64 unsealTimeoutBlocks;
        uint32 challengePeriod;
        uint16 bondBps;
        uint16 feeBps;
        uint16 autoLpBps;
        address autoLpRecipient;
        address complianceHook;
    }

    struct Auction {
        address issuer;
        address saleToken;
        address paymentToken;
        address complianceHook;
        address autoLpRecipient;
        uint128 saleSupply;
        uint128 floorPrice;
        uint128 minEscrow;
        uint128 keeperBond;
        uint128 totalEscrowed;
        uint64 openBlock;
        uint64 closeBlock;
        uint64 unsealTimeoutBlocks;
        uint32 challengePeriod;
        uint32 bidCount;
        uint16 bondBps;
        uint16 feeBps;
        uint16 autoLpBps;
        AuctionState state;
        bytes32 bidsRoot;
        bytes32 tieBreakSeed;
        bytes decryptionKey;
    }

    struct BidRecord {
        address bidder;
        uint128 escrowAmount;
        bool fromMargin;
        bool claimed;
        bytes32 ciphertextHash;
    }

    struct ClearingProposal {
        address keeper;
        uint64 proposedAt;
        uint128 clearingPrice;
        uint128 totalTokensAllocated;
        uint128 totalPaymentCollected;
        uint128 totalSlashedBonds;
        bytes32 allocationsRoot;
    }

    struct ClearingProposalInput {
        uint128 clearingPrice;
        uint128 totalTokensAllocated;
        uint128 totalPaymentCollected;
        uint128 totalSlashedBonds;
        bytes32 allocationsRoot;
    }

    struct AllocationClaimInput {
        uint256 auctionId;
        uint32 bidId;
        uint128 tokensAllocated;
        uint128 paymentSpent;
        uint128 bondSlashed;
        uint128 refundAmount;
    }

    event AuctionCreated(
        uint256 indexed auctionId,
        address indexed issuer,
        address indexed saleToken,
        address paymentToken,
        uint128 saleSupply,
        uint128 floorPrice,
        uint64 openBlock,
        uint64 closeBlock,
        bytes32 auctionIdentity
    );

    event SealedBidSubmitted(
        uint256 indexed auctionId,
        uint32 indexed bidId,
        address indexed bidder,
        uint128 escrowAmount,
        bool fromMargin,
        bytes32 ciphertextHash,
        bytes ciphertext
    );

    event AuctionUnsealed(
        uint256 indexed auctionId,
        bytes32 indexed auctionIdentity,
        bytes decryptionKey,
        bytes32 tieBreakSeed
    );

    event ClearingProposed(
        uint256 indexed auctionId,
        address indexed keeper,
        uint128 clearingPrice,
        uint128 totalTokensAllocated,
        uint128 totalPaymentCollected,
        uint128 totalSlashedBonds,
        bytes32 allocationsRoot
    );

    event ClearingRejected(
        uint256 indexed auctionId,
        address indexed dishonestKeeper,
        uint128 bondSlashed,
        string reason
    );

    event AuctionFinalized(
        uint256 indexed auctionId,
        uint128 clearingPrice,
        uint128 totalTokensAllocated,
        uint128 totalPaymentCollected,
        uint128 protocolFee,
        uint128 lpRoutedPayment,
        uint128 issuerNetPayment
    );

    event AllocationClaimed(
        uint256 indexed auctionId,
        uint32 indexed bidId,
        address indexed bidder,
        uint128 tokensAllocated,
        uint128 paymentSpent,
        uint128 bondSlashed,
        uint128 refundAmount,
        bool refundedToMargin
    );

    event AuctionCancelled(uint256 indexed auctionId, uint128 supplyReturned);

    event CancelledBidRefunded(
        uint256 indexed auctionId,
        uint32 indexed bidId,
        address indexed bidder,
        uint128 refundAmount,
        bool refundedToMargin
    );

    event ProtocolFeesWithdrawn(
        address indexed token,
        address indexed recipient,
        uint256 amount
    );

    IArbSys internal constant ARBSYS =
        IArbSys(0x0000000000000000000000000000000000000064);

    /// @notice Fixed-point denominator for `price` (payment base units per 1e18 sale units).
    uint256 public constant PRICE_PRECISION = 1e18;

    /// @notice Canonical FO-IBE ciphertext length: U (96B G2) || V (32B) || W (96B bid).
    uint256 public constant CIPHERTEXT_LENGTH = 224;

    uint16 public constant MAX_BPS = 10_000;
    uint16 public constant MAX_BOND_BPS = 2_000; // Max 20% earnest bond cap
    uint16 public constant MAX_FEE_BPS = 500; // Max 5% protocol clearing fee cap
    uint16 public constant KEEPER_SLASH_SHARE_BPS = 2_500; // 25% of slashed bonds to keeper

    IThresholdKeyVerifier public immutable KEY_VERIFIER;
    bytes32 public immutable KEY_VERIFIER_CODEHASH;
    Bas3dMarginVault public immutable MARGIN_VAULT;
    address public immutable PROTOCOL_FEE_RECIPIENT;
    address public immutable DISPUTE_GUARDIAN;
    bool public immutable USE_ARBSYS;

    uint256 public nextAuctionId;

    mapping(uint256 => Auction) internal _auctions;
    mapping(uint256 => ClearingProposal) public proposals;
    mapping(uint256 => mapping(uint32 => BidRecord)) public bids;
    mapping(address => uint256) public protocolFeesAccrued;

    /// @notice Returns the full Auction struct (avoids stack limits on tuple getters).
    function getAuction(
        uint256 auctionId
    )
        external
        view
        returns (Auction memory)
    {
        return _auctions[auctionId];
    }

    uint256 private _reentrancyLock = 1;

    modifier nonReentrant() {
        if (_reentrancyLock != 1) {
            revert ReentrancyDetected();
        }
        _reentrancyLock = 2;
        _;
        _reentrancyLock = 1;
    }

    constructor(
        address keyVerifier_,
        address protocolFeeRecipient_,
        address disputeGuardian_,
        bool useArbSys_
    ) {
        if (
            keyVerifier_ == address(0) || protocolFeeRecipient_ == address(0)
                || disputeGuardian_ == address(0)
        ) {
            revert ZeroAddress();
        }
        bytes32 codehash = keyVerifier_.codehash;
        if (codehash == bytes32(0) || codehash == keccak256("")) {
            revert InvalidVerifier();
        }

        KEY_VERIFIER = IThresholdKeyVerifier(keyVerifier_);
        KEY_VERIFIER_CODEHASH = codehash;
        PROTOCOL_FEE_RECIPIENT = protocolFeeRecipient_;
        DISPUTE_GUARDIAN = disputeGuardian_;
        USE_ARBSYS = useArbSys_;
        MARGIN_VAULT = new Bas3dMarginVault(address(this));
    }

    /// @notice Returns the authoritative block number (`ArbSys(0x64)` on Nitro/Robinhood Chain).
    function currentBlockNumber() public view returns (uint256) {
        if (USE_ARBSYS) {
            return ARBSYS.arbBlockNumber();
        }
        return block.number;
    }

    /// @notice Computes the immutable, domain-separated FO-IBE identity for an auction.
    function computeAuctionIdentity(
        uint256 auctionId
    )
        public
        view
        returns (bytes32)
    {
        Auction storage a = _auctions[auctionId];
        if (a.state == AuctionState.None) {
            revert InvalidState();
        }
        return keccak256(
            abi.encode(
                "BAS3D_CLEAR_V1",
                block.chainid,
                address(this),
                auctionId,
                a.closeBlock
            )
        );
    }

    /// @notice Creates a new native-USDG/USDC sealed-bid auction and escrows `saleSupply`.
    function createAuction(
        CreateAuctionParams calldata params
    )
        external
        nonReentrant
        returns (uint256 auctionId)
    {
        uint256 nowBlock = currentBlockNumber();
        if (
            params.saleToken == address(0) || params.paymentToken == address(0)
                || params.saleToken == params.paymentToken
                || params.saleSupply == 0 || params.floorPrice == 0
                || params.closeBlock <= params.openBlock
                || params.closeBlock <= nowBlock
                || params.unsealTimeoutBlocks == 0
                || params.bondBps > MAX_BOND_BPS
                || params.feeBps > MAX_FEE_BPS
                || params.autoLpBps > MAX_BPS
                || (params.autoLpBps > 0 && params.autoLpRecipient == address(0))
        ) {
            revert InvalidAuctionParams();
        }

        auctionId = ++nextAuctionId;
        Auction storage a = _auctions[auctionId];
        a.issuer = msg.sender;
        a.saleToken = params.saleToken;
        a.paymentToken = params.paymentToken;
        a.complianceHook = params.complianceHook;
        a.autoLpRecipient = params.autoLpRecipient;
        a.saleSupply = params.saleSupply;
        a.floorPrice = params.floorPrice;
        a.minEscrow = params.minEscrow;
        a.keeperBond = params.keeperBond;
        a.openBlock = params.openBlock;
        a.closeBlock = params.closeBlock;
        a.unsealTimeoutBlocks = params.unsealTimeoutBlocks;
        a.challengePeriod = params.challengePeriod;
        a.bondBps = params.bondBps;
        a.feeBps = params.feeBps;
        a.autoLpBps = params.autoLpBps;
        a.state = AuctionState.Open;

        IERC20Minimal(params.saleToken).safeTransferFrom(
            msg.sender,
            address(this),
            params.saleSupply
        );

        bytes32 identity = computeAuctionIdentity(auctionId);

        emit AuctionCreated(
            auctionId,
            msg.sender,
            params.saleToken,
            params.paymentToken,
            params.saleSupply,
            params.floorPrice,
            params.openBlock,
            params.closeBlock,
            identity
        );
    }

    /// @notice Submits a FO-IBE encrypted bid with direct native USDG/USDC escrow.
    function submitSealedBid(
        uint256 auctionId,
        uint128 escrowAmount,
        bytes calldata ciphertext
    )
        external
        nonReentrant
        returns (uint32 bidId)
    {
        return _submitBid(auctionId, escrowAmount, ciphertext, false);
    }

    /// @notice Submits a FO-IBE encrypted bid backed by pre-funded `Bas3dMarginVault` USDG.
    function submitSealedBidFromMargin(
        uint256 auctionId,
        uint128 escrowAmount,
        bytes calldata ciphertext
    )
        external
        nonReentrant
        returns (uint32 bidId)
    {
        return _submitBid(auctionId, escrowAmount, ciphertext, true);
    }

    function _submitBid(
        uint256 auctionId,
        uint128 escrowAmount,
        bytes calldata ciphertext,
        bool fromMargin
    )
        internal
        returns (uint32 bidId)
    {
        Auction storage a = _auctions[auctionId];
        if (a.state != AuctionState.Open) {
            revert InvalidState();
        }
        uint256 nowBlock = currentBlockNumber();
        if (nowBlock < a.openBlock || nowBlock >= a.closeBlock) {
            revert BiddingNotOpen();
        }
        if (escrowAmount == 0 || escrowAmount < a.minEscrow) {
            revert EscrowBelowMinimum();
        }
        if (ciphertext.length != CIPHERTEXT_LENGTH) {
            revert InvalidCiphertextLength();
        }
        if (a.complianceHook != address(0)) {
            if (
                !IComplianceHook(a.complianceHook).isEligible(
                    auctionId,
                    msg.sender,
                    escrowAmount
                )
            ) {
                revert ComplianceRejected();
            }
        }

        bidId = a.bidCount;
        a.bidCount = bidId + 1;
        a.totalEscrowed += escrowAmount;

        bytes32 ctHash = keccak256(ciphertext);
        bids[auctionId][bidId] = BidRecord({
            bidder: msg.sender,
            escrowAmount: escrowAmount,
            fromMargin: fromMargin,
            claimed: false,
            ciphertextHash: ctHash
        });

        a.bidsRoot = keccak256(
            abi.encode(a.bidsRoot, bidId, msg.sender, escrowAmount, ctHash)
        );

        emit SealedBidSubmitted(
            auctionId,
            bidId,
            msg.sender,
            escrowAmount,
            fromMargin,
            ctHash,
            ciphertext
        );

        if (fromMargin) {
            MARGIN_VAULT.lockForAuction(msg.sender, a.paymentToken, escrowAmount);
        } else {
            IERC20Minimal(a.paymentToken).safeTransferFrom(
                msg.sender,
                address(this),
                escrowAmount
            );
        }
    }

    /// @notice Permissionlessly unseals an auction after `closeBlock` via EIP-2537 0x0f.
    function unsealAuction(
        uint256 auctionId,
        bytes calldata signature
    )
        external
    {
        Auction storage a = _auctions[auctionId];
        if (a.state != AuctionState.Open) {
            revert InvalidState();
        }
        if (currentBlockNumber() < a.closeBlock) {
            revert AuctionNotClosed();
        }

        bytes32 identity = computeAuctionIdentity(auctionId);
        (bool verified, bytes32 tieBreakSeed) =
            KEY_VERIFIER.verifyIdentityKey(identity, signature);
        if (!verified) {
            revert InvalidDecryptionKey();
        }

        a.state = AuctionState.Unsealed;
        a.decryptionKey = signature;
        a.tieBreakSeed = tieBreakSeed;

        emit AuctionUnsealed(auctionId, identity, signature, tieBreakSeed);
    }

    /// @notice Gas-optimized witness unsealing path (~102.9k gas pairing check).
    function unsealAuctionWithWitness(
        uint256 auctionId,
        bytes calldata signature,
        uint128 yHi,
        uint256 yLo
    )
        external
    {
        Auction storage a = _auctions[auctionId];
        if (a.state != AuctionState.Open) {
            revert InvalidState();
        }
        if (currentBlockNumber() < a.closeBlock) {
            revert AuctionNotClosed();
        }

        bytes32 identity = computeAuctionIdentity(auctionId);
        (bool verified, bytes32 tieBreakSeed) = KEY_VERIFIER
            .verifyIdentityKeyWithWitness(identity, signature, yHi, yLo);
        if (!verified) {
            revert InvalidDecryptionKey();
        }

        a.state = AuctionState.Unsealed;
        a.decryptionKey = signature;
        a.tieBreakSeed = tieBreakSeed;

        emit AuctionUnsealed(auctionId, identity, signature, tieBreakSeed);
    }

    /// @notice Submits a bonded uniform-price clearing result for an unsealed auction.
    function proposeClearing(
        uint256 auctionId,
        ClearingProposalInput calldata input
    )
        external
        nonReentrant
    {
        Auction storage a = _auctions[auctionId];
        if (a.state != AuctionState.Unsealed) {
            revert InvalidState();
        }

        if (input.totalTokensAllocated > a.saleSupply) {
            revert InvalidClearingMath();
        }
        if (
            uint256(input.totalPaymentCollected) + uint256(input.totalSlashedBonds)
                > uint256(a.totalEscrowed)
        ) {
            revert InvalidClearingMath();
        }
        uint256 maxSlashable =
            (uint256(a.totalEscrowed) * uint256(a.bondBps)) / MAX_BPS;
        if (input.totalSlashedBonds > maxSlashable) {
            revert InvalidClearingMath();
        }
        if (a.bidCount > 0 && input.allocationsRoot == bytes32(0)) {
            revert InvalidClearingMath();
        }

        if (input.totalTokensAllocated == 0) {
            if (input.clearingPrice != 0 || input.totalPaymentCollected != 0) {
                revert InvalidClearingMath();
            }
        } else {
            if (input.clearingPrice < a.floorPrice) {
                revert InvalidClearingMath();
            }
            uint256 expectedPayment = (
                uint256(input.totalTokensAllocated)
                    * uint256(input.clearingPrice)
            ) / PRICE_PRECISION;
            if (
                input.totalPaymentCollected > expectedPayment
                    || expectedPayment - input.totalPaymentCollected > a.bidCount
            ) {
                revert InvalidClearingMath();
            }
        }

        a.state = AuctionState.Proposed;
        proposals[auctionId] = ClearingProposal({
            keeper: msg.sender,
            proposedAt: uint64(block.timestamp),
            clearingPrice: input.clearingPrice,
            totalTokensAllocated: input.totalTokensAllocated,
            totalPaymentCollected: input.totalPaymentCollected,
            totalSlashedBonds: input.totalSlashedBonds,
            allocationsRoot: input.allocationsRoot
        });

        if (a.keeperBond > 0) {
            IERC20Minimal(a.paymentToken).safeTransferFrom(
                msg.sender,
                address(this),
                a.keeperBond
            );
        }

        emit ClearingProposed(
            auctionId,
            msg.sender,
            input.clearingPrice,
            input.totalTokensAllocated,
            input.totalPaymentCollected,
            input.totalSlashedBonds,
            input.allocationsRoot
        );
    }

    /// @notice Phase-1 optimistic safeguard: slashes a fraudulent clearing proposal during challenge window.
    /// @dev Replaced by succinct ZK clearing proof verification (SP1/RISC0) in Phase 2.
    function rejectClearingProposal(
        uint256 auctionId,
        string calldata reason
    )
        external
        nonReentrant
    {
        if (msg.sender != DISPUTE_GUARDIAN) {
            revert OnlyDisputeGuardian();
        }
        Auction storage a = _auctions[auctionId];
        if (a.state != AuctionState.Proposed) {
            revert InvalidState();
        }

        ClearingProposal storage p = proposals[auctionId];
        if (block.timestamp >= uint256(p.proposedAt) + uint256(a.challengePeriod))
        {
            revert ChallengeWindowElapsed();
        }

        address dishonestKeeper = p.keeper;
        uint128 slashedKeeperBond = a.keeperBond;

        delete proposals[auctionId];
        a.state = AuctionState.Unsealed;

        if (slashedKeeperBond > 0) {
            protocolFeesAccrued[a.paymentToken] += slashedKeeperBond;
        }

        emit ClearingRejected(auctionId, dishonestKeeper, slashedKeeperBond, reason);
    }

    /// @notice Finalizes an unchallenged clearing proposal and settles issuer/LP/protocol flows.
    function finalizeClearing(uint256 auctionId) external nonReentrant {
        Auction storage a = _auctions[auctionId];
        if (a.state != AuctionState.Proposed) {
            revert InvalidState();
        }

        ClearingProposal storage p = proposals[auctionId];
        if (block.timestamp < uint256(p.proposedAt) + uint256(a.challengePeriod))
        {
            revert ChallengeWindowActive();
        }

        a.state = AuctionState.Finalized;

        uint128 protocolFee = uint128(
            (uint256(p.totalPaymentCollected) * uint256(a.feeBps)) / MAX_BPS
        );
        uint128 keeperSlashReward = uint128(
            (uint256(p.totalSlashedBonds) * KEEPER_SLASH_SHARE_BPS) / MAX_BPS
        );

        if (protocolFee > 0) {
            protocolFeesAccrued[a.paymentToken] += protocolFee;
        }

        uint256 keeperPayout =
            uint256(a.keeperBond) + uint256(keeperSlashReward);
        if (keeperPayout > 0) {
            IERC20Minimal(a.paymentToken).safeTransfer(p.keeper, keeperPayout);
        }

        uint128 netIssuerPool = (p.totalPaymentCollected - protocolFee)
            + (p.totalSlashedBonds - keeperSlashReward);
        uint128 lpRoutedPayment = uint128(
            (uint256(netIssuerPool) * uint256(a.autoLpBps)) / MAX_BPS
        );
        uint128 issuerCash = netIssuerPool - lpRoutedPayment;

        if (lpRoutedPayment > 0) {
            IERC20Minimal(a.paymentToken).safeTransfer(
                a.autoLpRecipient,
                lpRoutedPayment
            );
        }
        if (issuerCash > 0) {
            IERC20Minimal(a.paymentToken).safeTransfer(a.issuer, issuerCash);
        }
        if (a.saleSupply > p.totalTokensAllocated) {
            IERC20Minimal(a.saleToken).safeTransfer(
                a.issuer,
                a.saleSupply - p.totalTokensAllocated
            );
        }

        emit AuctionFinalized(
            auctionId,
            p.clearingPrice,
            p.totalTokensAllocated,
            p.totalPaymentCollected,
            protocolFee,
            lpRoutedPayment,
            issuerCash
        );
    }

    /// @notice Permissionlessly claims allocated sale tokens and excess USDG refund for `claim.bidId`.
    function claimAllocation(
        AllocationClaimInput calldata claim,
        bytes32[] calldata merkleProof
    )
        external
        nonReentrant
    {
        Auction storage a = _auctions[claim.auctionId];
        if (a.state != AuctionState.Finalized) {
            revert InvalidState();
        }
        if (claim.bidId >= a.bidCount) {
            revert InvalidBidId();
        }

        BidRecord storage bid = bids[claim.auctionId][claim.bidId];
        if (bid.claimed) {
            revert AlreadyClaimed();
        }

        // Strict conservation of every wei of escrowed USDG/USDC.
        if (
            uint256(claim.paymentSpent) + uint256(claim.bondSlashed)
                + uint256(claim.refundAmount) != uint256(bid.escrowAmount)
        ) {
            revert InvalidAllocationAccounting();
        }

        if (
            claim.bondSlashed
                > (uint256(bid.escrowAmount) * uint256(a.bondBps)) / MAX_BPS
        ) {
            revert BondSlashExceedsCap();
        }

        bytes32 leaf = computeAllocationLeaf(
            claim.auctionId,
            claim.bidId,
            bid.bidder,
            claim.tokensAllocated,
            claim.paymentSpent,
            claim.bondSlashed,
            claim.refundAmount
        );
        if (
            !_verifyMerkleProof(
                merkleProof,
                proposals[claim.auctionId].allocationsRoot,
                leaf
            )
        ) {
            revert InvalidMerkleProof();
        }

        bid.claimed = true;

        emit AllocationClaimed(
            claim.auctionId,
            claim.bidId,
            bid.bidder,
            claim.tokensAllocated,
            claim.paymentSpent,
            claim.bondSlashed,
            claim.refundAmount,
            bid.fromMargin
        );

        if (claim.tokensAllocated > 0) {
            IERC20Minimal(a.saleToken).safeTransfer(
                bid.bidder,
                claim.tokensAllocated
            );
        }

        if (claim.refundAmount > 0) {
            if (bid.fromMargin) {
                IERC20Minimal(a.paymentToken).safeTransfer(
                    address(MARGIN_VAULT),
                    claim.refundAmount
                );
                MARGIN_VAULT.creditFromClearing(
                    bid.bidder,
                    a.paymentToken,
                    claim.refundAmount
                );
            } else {
                IERC20Minimal(a.paymentToken).safeTransfer(
                    bid.bidder,
                    claim.refundAmount
                );
            }
        }
    }

    /// @notice Liveness escape hatch: cancels an unsealed auction after timeout without substituting keys.
    function emergencyCancelIfUnsealed(uint256 auctionId) external nonReentrant {
        Auction storage a = _auctions[auctionId];
        if (a.state != AuctionState.Open) {
            revert InvalidState();
        }
        if (
            currentBlockNumber()
                < uint256(a.closeBlock) + uint256(a.unsealTimeoutBlocks)
        ) {
            revert TimeoutNotReached();
        }

        a.state = AuctionState.Cancelled;
        emit AuctionCancelled(auctionId, a.saleSupply);

        IERC20Minimal(a.saleToken).safeTransfer(a.issuer, a.saleSupply);
    }

    /// @notice Refunds 100% of escrowed native USDG/USDC for a bid in a cancelled auction.
    function claimCancelledRefund(
        uint256 auctionId,
        uint32 bidId
    )
        external
        nonReentrant
    {
        Auction storage a = _auctions[auctionId];
        if (a.state != AuctionState.Cancelled) {
            revert InvalidState();
        }
        if (bidId >= a.bidCount) {
            revert InvalidBidId();
        }

        BidRecord storage bid = bids[auctionId][bidId];
        if (bid.claimed) {
            revert AlreadyClaimed();
        }

        bid.claimed = true;
        uint128 refund = bid.escrowAmount;

        emit CancelledBidRefunded(
            auctionId,
            bidId,
            bid.bidder,
            refund,
            bid.fromMargin
        );

        if (bid.fromMargin) {
            IERC20Minimal(a.paymentToken).safeTransfer(
                address(MARGIN_VAULT),
                refund
            );
            MARGIN_VAULT.creditFromClearing(bid.bidder, a.paymentToken, refund);
        } else {
            IERC20Minimal(a.paymentToken).safeTransfer(bid.bidder, refund);
        }
    }

    /// @notice Sweeps accrued protocol clearing fees to the immutable `PROTOCOL_FEE_RECIPIENT`.
    function withdrawProtocolFees(address token) external nonReentrant {
        uint256 amount = protocolFeesAccrued[token];
        if (amount == 0) {
            revert NothingToWithdraw();
        }
        protocolFeesAccrued[token] = 0;

        emit ProtocolFeesWithdrawn(token, PROTOCOL_FEE_RECIPIENT, amount);
        IERC20Minimal(token).safeTransfer(PROTOCOL_FEE_RECIPIENT, amount);
    }

    /// @notice Double-hashed Merkle leaf preventing second-preimage attacks.
    function computeAllocationLeaf(
        uint256 auctionId,
        uint32 bidId,
        address bidder,
        uint128 tokensAllocated,
        uint128 paymentSpent,
        uint128 bondSlashed,
        uint128 refundAmount
    )
        public
        pure
        returns (bytes32)
    {
        return keccak256(
            bytes.concat(
                keccak256(
                    abi.encode(
                        auctionId,
                        bidId,
                        bidder,
                        tokensAllocated,
                        paymentSpent,
                        bondSlashed,
                        refundAmount
                    )
                )
            )
        );
    }

    function _verifyMerkleProof(
        bytes32[] calldata proof,
        bytes32 root,
        bytes32 leaf
    )
        internal
        pure
        returns (bool)
    {
        bytes32 computedHash = leaf;
        for (uint256 i = 0; i < proof.length; ++i) {
            bytes32 proofElement = proof[i];
            computedHash = computedHash <= proofElement
                ? keccak256(abi.encodePacked(computedHash, proofElement))
                : keccak256(abi.encodePacked(proofElement, computedHash));
        }
        return computedHash == root;
    }
}
