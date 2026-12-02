import {
  concatHex,
  encodeAbiParameters,
  keccak256,
  type Address,
  type Hex,
} from 'viem';

import { decryptBid } from './fo-ibe.js';

export const PRICE_PRECISION = 10n ** 18n;
export const MAX_BPS = 10_000n;

export interface AuctionClearingConfig {
  readonly auctionId: bigint;
  readonly saleSupply: bigint;
  readonly floorPrice: bigint;
  readonly bondBps: number;
}

export interface CommittedSealedBid {
  readonly bidId: number;
  readonly bidder: Address;
  readonly escrowAmount: bigint;
  readonly fromMargin: boolean;
  readonly ciphertext: Hex;
}

export type BidClearingStatus =
  | 'FILLED_FULL'
  | 'FILLED_PRO_RATA'
  | 'UNFILLED'
  | 'SLASHED';

export interface BidAllocationOutcome {
  readonly auctionId: bigint;
  readonly bidId: number;
  readonly bidder: Address;
  readonly escrowAmount: bigint;
  readonly fromMargin: boolean;
  readonly status: BidClearingStatus;
  readonly reason?: string;
  readonly decryptedMaxPrice?: bigint;
  readonly decryptedQuantity?: bigint;
  readonly tokensAllocated: bigint;
  readonly paymentSpent: bigint;
  readonly bondSlashed: bigint;
  readonly refundAmount: bigint;
  readonly leaf: Hex;
  readonly merkleProof: readonly Hex[];
}

export interface ClearingSolution {
  readonly auctionId: bigint;
  readonly clearingPrice: bigint;
  readonly totalTokensAllocated: bigint;
  readonly totalPaymentCollected: bigint;
  readonly totalSlashedBonds: bigint;
  readonly totalRefunded: bigint;
  readonly validDemandAtOrAboveFloor: bigint;
  readonly allocationsRoot: Hex;
  readonly outcomes: readonly BidAllocationOutcome[];
}

/**
 * Computes the exact double-hashed Merkle leaf matching
 * `SealedBidClearing.computeAllocationLeaf`.
 */
export function computeAllocationLeaf(params: {
  readonly auctionId: bigint;
  readonly bidId: number;
  readonly bidder: Address;
  readonly tokensAllocated: bigint;
  readonly paymentSpent: bigint;
  readonly bondSlashed: bigint;
  readonly refundAmount: bigint;
}): Hex {
  const inner = keccak256(
    encodeAbiParameters(
      [
        { type: 'uint256' },
        { type: 'uint32' },
        { type: 'address' },
        { type: 'uint128' },
        { type: 'uint128' },
        { type: 'uint128' },
        { type: 'uint128' },
      ],
      [
        params.auctionId,
        params.bidId,
        params.bidder,
        params.tokensAllocated,
        params.paymentSpent,
        params.bondSlashed,
        params.refundAmount,
      ],
    ),
  );
  return keccak256(inner);
}

function hashSortedPair(a: Hex, b: Hex): Hex {
  return a.toLowerCase() <= b.toLowerCase()
    ? keccak256(concatHex([a, b]))
    : keccak256(concatHex([b, a]));
}

export function buildMerkleTree(leaves: readonly Hex[]): {
  readonly root: Hex;
  readonly proofs: readonly (readonly Hex[])[];
} {
  if (leaves.length === 0) {
    return {
      root: '0x0000000000000000000000000000000000000000000000000000000000000000',
      proofs: [],
    };
  }

  const layers: Hex[][] = [[...leaves]];
  while (layers[layers.length - 1].length > 1) {
    const prev = layers[layers.length - 1];
    const next: Hex[] = [];
    for (let i = 0; i < prev.length; i += 2) {
      if (i + 1 < prev.length) {
        next.push(hashSortedPair(prev[i], prev[i + 1]));
      } else {
        next.push(prev[i]);
      }
    }
    layers.push(next);
  }

  const root = layers[layers.length - 1][0];
  const proofs: Hex[][] = [];

  for (let leafIdx = 0; leafIdx < leaves.length; leafIdx++) {
    const proof: Hex[] = [];
    let idx = leafIdx;
    for (let level = 0; level < layers.length - 1; level++) {
      const layer = layers[level];
      const isRight = idx % 2 === 1;
      const siblingIdx = isRight ? idx - 1 : idx + 1;
      if (siblingIdx < layer.length) {
        proof.push(layer[siblingIdx]);
      }
      idx = Math.floor(idx / 2);
    }
    proofs.push(proof);
  }

  return { root, proofs };
}

export function verifyAllocationMerkleProof(
  proof: readonly Hex[],
  root: Hex,
  leaf: Hex,
): boolean {
  let computed = leaf;
  for (const elem of proof) {
    computed = hashSortedPair(computed, elem);
  }
  return computed.toLowerCase() === root.toLowerCase();
}

interface ParsedBid {
  readonly committed: CommittedSealedBid;
  readonly valid: boolean;
  readonly slashReason?: string;
  readonly maxPrice?: bigint;
  readonly quantity?: bigint;
  readonly tieRank: bigint;
}

function computeTieRank(tieBreakSeed: Hex, bidId: number): bigint {
  const hash = keccak256(
    encodeAbiParameters(
      [{ type: 'bytes32' }, { type: 'uint32' }],
      [tieBreakSeed, bidId],
    ),
  );
  return BigInt(hash);
}

/**
 * Deterministic uniform-price clearing solver.
 *
 * Anyone holding the on-chain verified threshold key `decryptionKey` and event logs
 * computes the exact same clearing price, griefer slashes, pro-rata fills, tie breaks,
 * and Merkle root.
 */
export function solveUniformClearing(params: {
  readonly config: AuctionClearingConfig;
  readonly bids: readonly CommittedSealedBid[];
  readonly decryptionKey: Hex;
  readonly tieBreakSeed: Hex;
}): ClearingSolution {
  const { config, bids, decryptionKey, tieBreakSeed } = params;

  const parsed: ParsedBid[] = bids.map((committed) => {
    const dec = decryptBid({ decryptionKey, ciphertext: committed.ciphertext });
    const tieRank = computeTieRank(tieBreakSeed, committed.bidId);

    if (!dec.ok) {
      return { committed, valid: false, slashReason: dec.reason, tieRank };
    }

    const { maxPrice, quantity } = dec.bid;
    if (quantity === 0n) {
      return { committed, valid: false, slashReason: 'zero-quantity', tieRank };
    }

    // Required worst-case USDG escrow if filled at bidder's own maxPrice (ceiling division).
    const maxRequiredEscrow =
      (quantity * maxPrice + PRICE_PRECISION - 1n) / PRICE_PRECISION;
    if (maxRequiredEscrow > committed.escrowAmount) {
      return {
        committed,
        valid: false,
        slashReason: 'under-escrowed-bid',
        maxPrice,
        quantity,
        tieRank,
      };
    }

    return { committed, valid: true, maxPrice, quantity, tieRank };
  });

  // Eligible bids meeting reserve floor price
  const eligible = parsed.filter(
    (b) => b.valid && b.maxPrice !== undefined && b.maxPrice >= config.floorPrice,
  );

  // Sort descending by maxPrice, breaking ties deterministically via sha256(sigma_id)
  eligible.sort((a, b) => {
    if (b.maxPrice! !== a.maxPrice!) {
      return b.maxPrice! > a.maxPrice! ? 1 : -1;
    }
    return a.tieRank < b.tieRank ? -1 : a.tieRank > b.tieRank ? 1 : 0;
  });

  const validDemandAtOrAboveFloor = eligible.reduce(
    (sum, b) => sum + b.quantity!,
    0n,
  );

  // Group into descending price ticks
  const ticks: Array<{ price: bigint; bids: ParsedBid[]; totalQty: bigint }> = [];
  for (const b of eligible) {
    const last = ticks[ticks.length - 1];
    if (last && last.price === b.maxPrice!) {
      last.bids.push(b);
      last.totalQty += b.quantity!;
    } else {
      ticks.push({ price: b.maxPrice!, bids: [b], totalQty: b.quantity! });
    }
  }

  let clearingPrice = 0n;
  const allocatedByBidId = new Map<
    number,
    { tokens: bigint; status: BidClearingStatus }
  >();

  if (eligible.length > 0) {
    if (validDemandAtOrAboveFloor <= config.saleSupply) {
      // Undersubscribed (or exact match): everyone at or above floor fills 100% at floorPrice.
      clearingPrice = config.floorPrice;
      for (const b of eligible) {
        allocatedByBidId.set(b.committed.bidId, {
          tokens: b.quantity!,
          status: 'FILLED_FULL',
        });
      }
    } else {
      // Oversubscribed: walk descending ticks until cumulative demand meets saleSupply.
      let filledSoFar = 0n;
      for (const tick of ticks) {
        if (filledSoFar + tick.totalQty < config.saleSupply) {
          for (const b of tick.bids) {
            allocatedByBidId.set(b.committed.bidId, {
              tokens: b.quantity!,
              status: 'FILLED_FULL',
            });
          }
          filledSoFar += tick.totalQty;
        } else {
          clearingPrice = tick.price;
          const remaining = config.saleSupply - filledSoFar;

          // Pro-rata allocation at marginal clearing tick
          let assignedInTick = 0n;
          const marginalAlloc = tick.bids.map((b) => {
            const base = (remaining * b.quantity!) / tick.totalQty;
            assignedInTick += base;
            return { bid: b, tokens: base };
          });

          // Distribute indivisible rounding dust deterministically by tieRank
          let dust = remaining - assignedInTick;
          for (const entry of marginalAlloc) {
            if (dust === 0n) break;
            if (entry.tokens < entry.bid.quantity!) {
              entry.tokens += 1n;
              dust -= 1n;
            }
          }

          for (const entry of marginalAlloc) {
            allocatedByBidId.set(entry.bid.committed.bidId, {
              tokens: entry.tokens,
              status:
                entry.tokens === entry.bid.quantity!
                  ? 'FILLED_FULL'
                  : 'FILLED_PRO_RATA',
            });
          }
          break;
        }
      }
    }
  }

  // Build outcomes & leaves in bidId order
  let totalTokensAllocated = 0n;
  let totalPaymentCollected = 0n;
  let totalSlashedBonds = 0n;
  let totalRefunded = 0n;

  const rawOutcomes = parsed.map((p) => {
    const { bidId, bidder, escrowAmount, fromMargin } = p.committed;

    if (!p.valid) {
      const bondSlashed = (escrowAmount * BigInt(config.bondBps)) / MAX_BPS;
      const refundAmount = escrowAmount - bondSlashed;
      totalSlashedBonds += bondSlashed;
      totalRefunded += refundAmount;

      const leaf = computeAllocationLeaf({
        auctionId: config.auctionId,
        bidId,
        bidder,
        tokensAllocated: 0n,
        paymentSpent: 0n,
        bondSlashed,
        refundAmount,
      });

      return {
        auctionId: config.auctionId,
        bidId,
        bidder,
        escrowAmount,
        fromMargin,
        status: 'SLASHED' as BidClearingStatus,
        reason: p.slashReason,
        decryptedMaxPrice: p.maxPrice,
        decryptedQuantity: p.quantity,
        tokensAllocated: 0n,
        paymentSpent: 0n,
        bondSlashed,
        refundAmount,
        leaf,
      };
    }

    const alloc = allocatedByBidId.get(bidId);
    const tokensAllocated = alloc?.tokens ?? 0n;
    const status: BidClearingStatus = alloc?.status ?? 'UNFILLED';
    const paymentSpent =
      tokensAllocated > 0n
        ? (tokensAllocated * clearingPrice) / PRICE_PRECISION
        : 0n;
    const refundAmount = escrowAmount - paymentSpent;

    totalTokensAllocated += tokensAllocated;
    totalPaymentCollected += paymentSpent;
    totalRefunded += refundAmount;

    const leaf = computeAllocationLeaf({
      auctionId: config.auctionId,
      bidId,
      bidder,
      tokensAllocated,
      paymentSpent,
      bondSlashed: 0n,
      refundAmount,
    });

    return {
      auctionId: config.auctionId,
      bidId,
      bidder,
      escrowAmount,
      fromMargin,
      status,
      decryptedMaxPrice: p.maxPrice,
      decryptedQuantity: p.quantity,
      tokensAllocated,
      paymentSpent,
      bondSlashed: 0n,
      refundAmount,
      leaf,
    };
  });

  const { root, proofs } = buildMerkleTree(rawOutcomes.map((o) => o.leaf));

  const outcomes: BidAllocationOutcome[] = rawOutcomes.map((o, idx) => ({
    ...o,
    merkleProof: proofs[idx],
  }));

  return {
    auctionId: config.auctionId,
    clearingPrice,
    totalTokensAllocated,
    totalPaymentCollected,
    totalSlashedBonds,
    totalRefunded,
    validDemandAtOrAboveFloor,
    allocationsRoot: root,
    outcomes,
  };
}
