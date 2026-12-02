import { describe, expect, it } from 'vitest';
import { bytesToHex, hexToBytes, padHex, type Address, type Hex } from 'viem';

import {
  aggregateDecryptionKey,
  computeAuctionIdentity,
  createThresholdCommittee,
  encryptBid,
  producePartialDecryptionKey,
  solveUniformClearing,
  verifyAllocationMerkleProof,
  type CommittedSealedBid,
} from '../src/index.js';

const USDG = 10n ** 6n;
const TOKEN = 10n ** 18n;

describe('Uniform-Price Sealed-Bid Clearing Engine', () => {
  const committee = createThresholdCommittee({
    threshold: 3,
    totalNodes: 5,
    seed: new TextEncoder().encode('CLEARING_ENGINE_TEST_V1'),
  });

  const identity = computeAuctionIdentity({
    chainId: 46630n,
    clearingAddress: '0x2222222222222222222222222222222222222222',
    auctionId: 1n,
    closeBlock: 123_500_000n,
  });

  const { decryptionKey, tieBreakSeed } = aggregateDecryptionKey({
    identity,
    partials: [committee.shares[0], committee.shares[2], committee.shares[4]].map(
      (s) => producePartialDecryptionKey(s, identity),
    ),
    threshold: 3,
    masterPublicKey: committee.masterPublicKey,
  });

  it('clears an oversubscribed $20M USDG launch with exact pro-rata fills and griefer slashing', () => {
    const specs: Array<{
      addr: Address;
      escrow: bigint;
      maxPrice: bigint;
      qty: bigint;
      tamper?: boolean;
    }> = [
      { addr: '0x00000000000000000000000000000000000000a1', escrow: 15_000_000n * USDG, maxPrice: 3n * USDG, qty: 4_000_000n * TOKEN },
      { addr: '0x00000000000000000000000000000000000000b2', escrow: 10_000_000n * USDG, maxPrice: 2_500_000n, qty: 3_000_000n * TOKEN },
      { addr: '0x00000000000000000000000000000000000000c3', escrow: 10_000_000n * USDG, maxPrice: 2n * USDG, qty: 4_000_000n * TOKEN },
      { addr: '0x00000000000000000000000000000000000000d4', escrow: 5_000_000n * USDG, maxPrice: 2n * USDG, qty: 2_000_000n * TOKEN },
      { addr: '0x00000000000000000000000000000000000000e5', escrow: 5_000_000n * USDG, maxPrice: 1_500_000n, qty: 3_000_000n * TOKEN },
      { addr: '0x00000000000000000000000000000000000000f6', escrow: 1_000_000n * USDG, maxPrice: 5n * USDG, qty: 200_000n * TOKEN, tamper: true },
    ];

    const bids: CommittedSealedBid[] = specs.map((s, idx) => {
      let ct: Hex = encryptBid({
        masterPublicKey: committee.masterPublicKey,
        auctionIdentity: identity,
        bid: { maxPrice: s.maxPrice, quantity: s.qty, salt: padHex(`0x${idx + 1}`, { size: 32 }) },
      }).ciphertext;
      if (s.tamper) {
        const raw = hexToBytes(ct);
        raw[raw.length - 1] ^= 0xff;
        ct = bytesToHex(raw);
      }
      return { bidId: idx, bidder: s.addr, escrowAmount: s.escrow, fromMargin: idx === 0, ciphertext: ct };
    });

    const sol = solveUniformClearing({
      config: { auctionId: 1n, saleSupply: 10_000_000n * TOKEN, floorPrice: 1n * USDG, bondBps: 200 },
      bids,
      decryptionKey,
      tieBreakSeed,
    });

    expect(sol.clearingPrice).toBe(2n * USDG);
    expect(sol.totalTokensAllocated).toBe(10_000_000n * TOKEN);
    expect(sol.totalPaymentCollected).toBe(20_000_000n * USDG);
    expect(sol.totalSlashedBonds).toBe(20_000n * USDG);
    expect(sol.totalRefunded).toBe(25_980_000n * USDG);

    // Check individual outcomes & Merkle proofs
    expect(sol.outcomes[0].tokensAllocated).toBe(4_000_000n * TOKEN);
    expect(sol.outcomes[0].refundAmount).toBe(7_000_000n * USDG);
    expect(sol.outcomes[1].tokensAllocated).toBe(3_000_000n * TOKEN);
    expect(sol.outcomes[2].tokensAllocated).toBe(2_000_000n * TOKEN);
    expect(sol.outcomes[3].tokensAllocated).toBe(1_000_000n * TOKEN);
    expect(sol.outcomes[4].tokensAllocated).toBe(0n);
    expect(sol.outcomes[4].refundAmount).toBe(5_000_000n * USDG);
    expect(sol.outcomes[5].status).toBe('SLASHED');
    expect(sol.outcomes[5].bondSlashed).toBe(20_000n * USDG);

    for (const o of sol.outcomes) {
      expect(o.paymentSpent + o.bondSlashed + o.refundAmount).toBe(o.escrowAmount);
      expect(verifyAllocationMerkleProof(o.merkleProof, sol.allocationsRoot, o.leaf)).toBe(true);
    }
  });

  it('slashes under-escrowed bids that promise more USDG than deposited', () => {
    const underEscrowed = encryptBid({
      masterPublicKey: committee.masterPublicKey,
      auctionIdentity: identity,
      bid: { maxPrice: 10n * USDG, quantity: 1_000_000n * TOKEN, salt: padHex('0x01', { size: 32 }) },
    });
    const honest = encryptBid({
      masterPublicKey: committee.masterPublicKey,
      auctionIdentity: identity,
      bid: { maxPrice: 2n * USDG, quantity: 100_000n * TOKEN, salt: padHex('0x02', { size: 32 }) },
    });

    const sol = solveUniformClearing({
      config: { auctionId: 1n, saleSupply: 500_000n * TOKEN, floorPrice: 1n * USDG, bondBps: 200 },
      bids: [
        { bidId: 0, bidder: '0x00000000000000000000000000000000000000a1', escrowAmount: 500_000n * USDG, fromMargin: false, ciphertext: underEscrowed.ciphertext },
        { bidId: 1, bidder: '0x00000000000000000000000000000000000000b2', escrowAmount: 250_000n * USDG, fromMargin: false, ciphertext: honest.ciphertext },
      ],
      decryptionKey,
      tieBreakSeed,
    });

    expect(sol.outcomes[0].status).toBe('SLASHED');
    expect(sol.outcomes[0].reason).toBe('under-escrowed-bid');
    expect(sol.outcomes[0].bondSlashed).toBe(10_000n * USDG);
    // Undersubscribed honest bid fills 100% at floorPrice ($1.00)
    expect(sol.clearingPrice).toBe(1n * USDG);
    expect(sol.outcomes[1].tokensAllocated).toBe(100_000n * TOKEN);
    expect(sol.outcomes[1].paymentSpent).toBe(100_000n * USDG);
    expect(sol.outcomes[1].refundAmount).toBe(150_000n * USDG);
  });
});
