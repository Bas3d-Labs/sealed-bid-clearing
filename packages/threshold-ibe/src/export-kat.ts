import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  bytesToHex,
  getContractAddress,
  hexToBytes,
  keccak256,
  padHex,
  stringToHex,
  type Address,
  type Hex,
} from 'viem';

import {
  aggregateDecryptionKey,
  computeAuctionIdentity,
  createThresholdCommittee,
  encryptBid,
  producePartialDecryptionKey,
  solveUniformClearing,
  type CommittedSealedBid,
} from './index.js';

const USDG = 10n ** 6n;
const TOKEN = 10n ** 18n;

const CHAIN_ID = 46630n; // Robinhood Chain Testnet
const DEPLOYER: Address = '0x000000000000000000000000000000000000ba53';
const CLOSE_BLOCK = 123_500_000n;
const AUCTION_ID = 1n;

function toHexUint(v: bigint): Hex {
  return `0x${v.toString(16)}`;
}

function main() {
  const committee = createThresholdCommittee({
    threshold: 3,
    totalNodes: 5,
    seed: new TextEncoder().encode('BAS3D_ROBINHOOD_TESTNET_PILOT_V1'),
  });

  // Genesis self-test identity for ThresholdKeyVerifier constructor
  const selfTestIdentity = keccak256(stringToHex('BAS3D_KEY_VERIFIER_GENESIS_V1'));
  const selfTestPartials = [
    committee.shares[0],
    committee.shares[1],
    committee.shares[2],
  ].map((s) => producePartialDecryptionKey(s, selfTestIdentity));
  const selfTestKey = aggregateDecryptionKey({
    identity: selfTestIdentity,
    partials: selfTestPartials,
    threshold: 3,
    masterPublicKey: committee.masterPublicKey,
  });

  // Deterministic SealedBidClearing deployment address (DEPLOYER nonce 1; nonce 0 = verifier)
  const clearingAddress = getContractAddress({
    from: DEPLOYER,
    nonce: 1n,
  });

  const auctionIdentity = computeAuctionIdentity({
    chainId: CHAIN_ID,
    clearingAddress,
    auctionId: AUCTION_ID,
    closeBlock: CLOSE_BLOCK,
  });

  // Unseal with a DIFFERENT 3-of-5 subset {1, 3, 5}
  const auctionPartials = [
    committee.shares[0],
    committee.shares[2],
    committee.shares[4],
  ].map((s) => producePartialDecryptionKey(s, auctionIdentity));
  const auctionKey = aggregateDecryptionKey({
    identity: auctionIdentity,
    partials: auctionPartials,
    threshold: 3,
    masterPublicKey: committee.masterPublicKey,
  });

  const bidderSpecs: Array<{
    name: string;
    addr: Address;
    escrow: bigint;
    fromMargin: boolean;
    maxPrice: bigint;
    qty: bigint;
    tamper?: boolean;
  }> = [
    {
      name: 'FundA',
      addr: '0x00000000000000000000000000000000000000a1',
      escrow: 15_000_000n * USDG,
      fromMargin: true,
      maxPrice: 3n * USDG,
      qty: 4_000_000n * TOKEN,
    },
    {
      name: 'DaoVaultB',
      addr: '0x00000000000000000000000000000000000000b2',
      escrow: 10_000_000n * USDG,
      fromMargin: false,
      maxPrice: 2_500_000n,
      qty: 3_000_000n * TOKEN,
    },
    {
      name: 'RetailPoolC',
      addr: '0x00000000000000000000000000000000000000c3',
      escrow: 10_000_000n * USDG,
      fromMargin: false,
      maxPrice: 2n * USDG,
      qty: 4_000_000n * TOKEN,
    },
    {
      name: 'BidderD',
      addr: '0x00000000000000000000000000000000000000d4',
      escrow: 5_000_000n * USDG,
      fromMargin: false,
      maxPrice: 2n * USDG,
      qty: 2_000_000n * TOKEN,
    },
    {
      name: 'LowballE',
      addr: '0x00000000000000000000000000000000000000e5',
      escrow: 5_000_000n * USDG,
      fromMargin: false,
      maxPrice: 1_500_000n,
      qty: 3_000_000n * TOKEN,
    },
    {
      name: 'GrieferF',
      addr: '0x00000000000000000000000000000000000000f6',
      escrow: 1_000_000n * USDG,
      fromMargin: false,
      maxPrice: 5n * USDG,
      qty: 200_000n * TOKEN,
      tamper: true,
    },
  ];

  const committedBids: CommittedSealedBid[] = bidderSpecs.map((spec, idx) => {
    const foSeed = new Uint8Array(32).fill(idx + 11);
    const enc = encryptBid({
      masterPublicKey: committee.masterPublicKey,
      auctionIdentity,
      bid: {
        maxPrice: spec.maxPrice,
        quantity: spec.qty,
        salt: padHex(`0x${(idx + 1).toString(16)}`, { size: 32 }),
      },
      foSeed,
    });
    let ct: Hex = enc.ciphertext;
    if (spec.tamper) {
      const raw = hexToBytes(ct);
      raw[raw.length - 1] ^= 0xff;
      ct = bytesToHex(raw);
    }
    return {
      bidId: idx,
      bidder: spec.addr,
      escrowAmount: spec.escrow,
      fromMargin: spec.fromMargin,
      ciphertext: ct,
    };
  });

  const solution = solveUniformClearing({
    config: {
      auctionId: AUCTION_ID,
      saleSupply: 10_000_000n * TOKEN,
      floorPrice: 1n * USDG,
      bondBps: 200,
    },
    bids: committedBids,
    decryptionKey: auctionKey.decryptionKey,
    tieBreakSeed: auctionKey.tieBreakSeed,
  });

  const fixture = {
    chainId: Number(CHAIN_ID),
    deployer: DEPLOYER,
    clearingAddress,
    closeBlock: Number(CLOSE_BLOCK),
    committee: {
      threshold: committee.threshold,
      totalNodes: committee.totalNodes,
      masterPublicKey: committee.masterPublicKey,
      pkLimbs: {
        x0Hi: toHexUint(committee.masterPublicKeyLimbs.x0Hi),
        x0Lo: toHexUint(committee.masterPublicKeyLimbs.x0Lo),
        x1Hi: toHexUint(committee.masterPublicKeyLimbs.x1Hi),
        x1Lo: toHexUint(committee.masterPublicKeyLimbs.x1Lo),
        y0Hi: toHexUint(committee.masterPublicKeyLimbs.y0Hi),
        y0Lo: toHexUint(committee.masterPublicKeyLimbs.y0Lo),
        y1Hi: toHexUint(committee.masterPublicKeyLimbs.y1Hi),
        y1Lo: toHexUint(committee.masterPublicKeyLimbs.y1Lo),
      },
    },
    selfTest: {
      identity: selfTestIdentity,
      signature: selfTestKey.decryptionKey,
      yHi: toHexUint(selfTestKey.witness.yHi),
      yLo: toHexUint(selfTestKey.witness.yLo),
      tieBreakSeed: selfTestKey.tieBreakSeed,
    },
    auction: {
      auctionId: Number(AUCTION_ID),
      identity: auctionIdentity,
      decryptionKey: auctionKey.decryptionKey,
      yHi: toHexUint(auctionKey.witness.yHi),
      yLo: toHexUint(auctionKey.witness.yLo),
      tieBreakSeed: auctionKey.tieBreakSeed,
      clearingPrice: solution.clearingPrice.toString(),
      totalTokensAllocated: solution.totalTokensAllocated.toString(),
      totalPaymentCollected: solution.totalPaymentCollected.toString(),
      totalSlashedBonds: solution.totalSlashedBonds.toString(),
      allocationsRoot: solution.allocationsRoot,
      bids: solution.outcomes.map((o, i) => ({
        bidId: o.bidId,
        bidder: o.bidder,
        escrowAmount: o.escrowAmount.toString(),
        fromMargin: o.fromMargin,
        ciphertext: committedBids[i].ciphertext,
        tokensAllocated: o.tokensAllocated.toString(),
        paymentSpent: o.paymentSpent.toString(),
        bondSlashed: o.bondSlashed.toString(),
        refundAmount: o.refundAmount.toString(),
        merkleProof: o.merkleProof,
      })),
    },
  };

  const outPath = resolve(
    dirname(fileURLToPath(import.meta.url)),
    '../../../contracts/test/fixtures/clearing-kat.json',
  );
  mkdirSync(dirname(outPath), { recursive: true });
  writeFileSync(outPath, `${JSON.stringify(fixture, null, 2)}\n`);
  console.log(`Wrote real cross-language EIP-2537 FO-IBE KAT fixture to ${outPath}`);
}

main();
