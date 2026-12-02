import { performance } from 'node:perf_hooks';
import { bytesToHex, hexToBytes, padHex, type Address, type Hex } from 'viem';

import {
  aggregateDecryptionKey,
  computeAuctionIdentity,
  createThresholdCommittee,
  encryptBid,
  producePartialDecryptionKey,
  solveUniformClearing,
  verifyAllocationMerkleProof,
  verifyPartialDecryptionKey,
  type CommittedSealedBid,
} from './index.js';

const USDG = 10n ** 6n;
const TOKEN = 10n ** 18n;

function fmtUsdg(v: bigint): string {
  const whole = v / USDG;
  const frac = (v % USDG).toString().padStart(6, '0').slice(0, 2);
  return `$${whole.toLocaleString('en-US')}.${frac}`;
}

function fmtTokens(v: bigint): string {
  const whole = v / TOKEN;
  return `${whole.toLocaleString('en-US')} bPREIPO`;
}

function main() {
  console.log('====================================================================');
  console.log('  Bas3d Labs — Native USDG Sealed-Bid Clearing Demo (EIP-2537 FO-IBE)');
  console.log('  Target Network: Robinhood Chain Testnet (Chain ID 46630)');
  console.log('====================================================================\n');

  // 1. Bootstrap a deterministic 3-of-5 pilot threshold-BLS12-381 committee
  const dkgSeed = new TextEncoder().encode('BAS3D_ROBINHOOD_TESTNET_PILOT_V1');
  const committee = createThresholdCommittee({
    threshold: 3,
    totalNodes: 5,
    seed: dkgSeed,
  });

  console.log(`[1] 3-of-5 Threshold-BLS12-381 Committee Ready`);
  console.log(`    Master PK2 (96B compressed): ${committee.masterPublicKey.slice(0, 42)}...`);

  // 2. Define the $20M Pre-IPO / RWA Tranche Auction on Robinhood Chain Testnet
  const clearingAddress: Address = '0x1111111111111111111111111111111111111111';
  const auctionId = 1n;
  const closeBlock = 123_500_000n; // ArbSys(0x64) L2 close block
  const auctionIdentity = computeAuctionIdentity({
    chainId: 46630n,
    clearingAddress,
    auctionId,
    closeBlock,
  });

  console.log(`\n[2] Auction #1 Created (10,000,000 bPREIPO | Floor: $1.00 USDG | Bond: 2%)`);
  console.log(`    Close Block (ArbSys 0x64): ${closeBlock}`);
  console.log(`    Domain-Separated Identity: ${auctionIdentity}`);

  // 3. Six bidders encrypt bids locally using Boneh-Franklin FO-IBE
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
      name: 'Fund A (Omnibus Margin)',
      addr: '0x00000000000000000000000000000000000000a1',
      escrow: 15_000_000n * USDG,
      fromMargin: true,
      maxPrice: 3n * USDG,
      qty: 4_000_000n * TOKEN,
    },
    {
      name: 'DAO Treasury Vault B',
      addr: '0x00000000000000000000000000000000000000b2',
      escrow: 10_000_000n * USDG,
      fromMargin: false,
      maxPrice: 2_500_000n, // $2.50
      qty: 3_000_000n * TOKEN,
    },
    {
      name: 'Retail Pool C',
      addr: '0x00000000000000000000000000000000000000c3',
      escrow: 10_000_000n * USDG,
      fromMargin: false,
      maxPrice: 2n * USDG,
      qty: 4_000_000n * TOKEN,
    },
    {
      name: 'Bidder D',
      addr: '0x00000000000000000000000000000000000000d4',
      escrow: 5_000_000n * USDG,
      fromMargin: false,
      maxPrice: 2n * USDG,
      qty: 2_000_000n * TOKEN,
    },
    {
      name: 'Lowball E',
      addr: '0x00000000000000000000000000000000000000e5',
      escrow: 5_000_000n * USDG,
      fromMargin: false,
      maxPrice: 1_500_000n, // $1.50
      qty: 3_000_000n * TOKEN,
    },
    {
      name: 'Griefer F (Junk CT)',
      addr: '0x00000000000000000000000000000000000000f6',
      escrow: 1_000_000n * USDG,
      fromMargin: false,
      maxPrice: 5n * USDG,
      qty: 200_000n * TOKEN,
      tamper: true,
    },
  ];

  const tEnc0 = performance.now();
  const committedBids: CommittedSealedBid[] = bidderSpecs.map((spec, idx) => {
    const salt = padHex(`0x${(idx + 1).toString(16)}`, { size: 32 });
    const enc = encryptBid({
      masterPublicKey: committee.masterPublicKey,
      auctionIdentity,
      bid: { maxPrice: spec.maxPrice, quantity: spec.qty, salt },
    });

    let ct: Hex = enc.ciphertext;
    if (spec.tamper) {
      const raw = hexToBytes(ct);
      raw[raw.length - 1] ^= 0xff; // Flip a bit to simulate malformed/griefer ciphertext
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
  const tEncMs = (performance.now() - tEnc0).toFixed(1);

  console.log(`\n[3] 6 FO-IBE Encrypted Bids Committed (224B each, total encrypted in ${tEncMs}ms)`);
  console.log(`    Total Native USDG Escrowed: ${fmtUsdg(committedBids.reduce((s, b) => s + b.escrowAmount, 0n))}`);

  // 4. Block close reached -> 3 of 5 committee nodes release partial BLS12-381 shares
  const tUnseal0 = performance.now();
  const partials = [committee.shares[0], committee.shares[2], committee.shares[4]].map((s) =>
    producePartialDecryptionKey(s, auctionIdentity),
  );
  for (const p of partials) {
    const node = committee.shares[p.index - 1];
    if (!verifyPartialDecryptionKey(p, auctionIdentity, node.publicKey)) {
      throw new Error(`Partial share ${p.index} failed verification`);
    }
  }
  const aggregated = aggregateDecryptionKey({
    identity: auctionIdentity,
    partials,
    threshold: committee.threshold,
    masterPublicKey: committee.masterPublicKey,
  });
  const tUnsealMs = (performance.now() - tUnseal0).toFixed(1);

  console.log(`\n[4] Auction Unsealed by Nodes {1, 3, 5} in ${tUnsealMs}ms (1 EIP-2537 0x0f Pairing = 102.9k gas)`);
  console.log(`    Decryption Key sigma_id (48B): ${aggregated.decryptionKey}`);
  console.log(`    Tie-Break Seed sha256(sigma):  ${aggregated.tieBreakSeed}`);

  // 5. Permissionless off-chain FO-IBE decryption + uniform-price clearing + Merkle proofs
  const tClear0 = performance.now();
  const solution = solveUniformClearing({
    config: {
      auctionId,
      saleSupply: 10_000_000n * TOKEN,
      floorPrice: 1n * USDG,
      bondBps: 200, // 2% earnest bond
    },
    bids: committedBids,
    decryptionKey: aggregated.decryptionKey,
    tieBreakSeed: aggregated.tieBreakSeed,
  });
  const tClearMs = (performance.now() - tClear0).toFixed(1);

  console.log(`\n[5] Uniform-Price Clearing Solved in ${tClearMs}ms`);
  console.log(`    Uniform Clearing Price P*:  ${fmtUsdg(solution.clearingPrice)} / bPREIPO`);
  console.log(`    Total Tokens Allocated:     ${fmtTokens(solution.totalTokensAllocated)}`);
  console.log(`    Total Native USDG Raised:   ${fmtUsdg(solution.totalPaymentCollected)}`);
  console.log(`    Griefer Bonds Slashed:      ${fmtUsdg(solution.totalSlashedBonds)}`);
  console.log(`    Protocol Fee (75 bps):      ${fmtUsdg((solution.totalPaymentCollected * 75n) / 10_000n)}`);
  console.log(`    Allocations Merkle Root:    ${solution.allocationsRoot}\n`);

  for (const outcome of solution.outcomes) {
    const label = bidderSpecs[outcome.bidId].name.padEnd(24);
    const verified = verifyAllocationMerkleProof(
      outcome.merkleProof,
      solution.allocationsRoot,
      outcome.leaf,
    );
    console.log(
      `    Bid #${outcome.bidId} | ${label} | ${outcome.status.padEnd(15)} | ` +
        `Tokens: ${fmtTokens(outcome.tokensAllocated).padStart(18)} | ` +
        `Paid: ${fmtUsdg(outcome.paymentSpent).padStart(14)} | ` +
        `Slash: ${fmtUsdg(outcome.bondSlashed).padStart(10)} | ` +
        `Refund: ${fmtUsdg(outcome.refundAmount).padStart(14)} | Proof: ${verified ? 'OK' : 'FAIL'}`,
    );
  }
  console.log('\n====================================================================');
}

main();
