import { describe, expect, it } from 'vitest';
import { bytesToHex, hexToBytes, padHex, type Hex } from 'viem';

import {
  aggregateDecryptionKey,
  computeAuctionIdentity,
  createThresholdCommittee,
  decryptBid,
  encryptBid,
  FO_IBE_CIPHERTEXT_BYTES,
  producePartialDecryptionKey,
  verifyPartialDecryptionKey,
} from '../src/index.js';

describe('Boneh-Franklin FO-IBE + Threshold BLS12-381 Committee', () => {
  const committee = createThresholdCommittee({
    threshold: 3,
    totalNodes: 5,
    seed: new TextEncoder().encode('TEST_COMMITTEE_SEED_V1'),
  });

  const identity = computeAuctionIdentity({
    chainId: 46630n,
    clearingAddress: '0x1111111111111111111111111111111111111111',
    auctionId: 1n,
    closeBlock: 123_500_000n,
  });

  it('reconstructs the exact same unique decryption key from any 3-of-5 subset', () => {
    const allPartials = committee.shares.map((s) =>
      producePartialDecryptionKey(s, identity),
    );

    for (const p of allPartials) {
      expect(
        verifyPartialDecryptionKey(
          p,
          identity,
          committee.shares[p.index - 1].publicKey,
        ),
      ).toBe(true);
    }

    const keyA = aggregateDecryptionKey({
      identity,
      partials: [allPartials[0], allPartials[1], allPartials[2]],
      threshold: 3,
      masterPublicKey: committee.masterPublicKey,
    });
    const keyB = aggregateDecryptionKey({
      identity,
      partials: [allPartials[0], allPartials[2], allPartials[4]],
      threshold: 3,
      masterPublicKey: committee.masterPublicKey,
    });
    const keyC = aggregateDecryptionKey({
      identity,
      partials: [allPartials[2], allPartials[3], allPartials[4]],
      threshold: 3,
      masterPublicKey: committee.masterPublicKey,
    });

    expect(keyA.decryptionKey).toBe(keyB.decryptionKey);
    expect(keyB.decryptionKey).toBe(keyC.decryptionKey);
    expect(keyA.tieBreakSeed).toBe(keyC.tieBreakSeed);
    expect(keyA.witness.yHi).toBe(keyB.witness.yHi);
    expect(keyA.witness.yLo).toBe(keyB.witness.yLo);
  });

  it('encrypts and decrypts bids cleanly with CCA2 FO-IBE verification', () => {
    const bid = {
      maxPrice: 2_500_000n,
      quantity: 3_000_000n * 10n ** 18n,
      salt: padHex('0xdeadbeef', { size: 32 }),
    };

    const enc = encryptBid({
      masterPublicKey: committee.masterPublicKey,
      auctionIdentity: identity,
      bid,
    });

    expect(hexToBytes(enc.ciphertext).length).toBe(FO_IBE_CIPHERTEXT_BYTES);

    const partials = [committee.shares[0], committee.shares[1], committee.shares[4]].map(
      (s) => producePartialDecryptionKey(s, identity),
    );
    const { decryptionKey } = aggregateDecryptionKey({
      identity,
      partials,
      threshold: 3,
      masterPublicKey: committee.masterPublicKey,
    });

    const dec = decryptBid({ decryptionKey, ciphertext: enc.ciphertext });
    expect(dec.ok).toBe(true);
    if (dec.ok) {
      expect(dec.bid.maxPrice).toBe(bid.maxPrice);
      expect(dec.bid.quantity).toBe(bid.quantity);
      expect(dec.bid.salt).toBe(bid.salt);
    }
  });

  it('rejects tampered ciphertexts (CCA2 check catches griefer bit-flips)', () => {
    const enc = encryptBid({
      masterPublicKey: committee.masterPublicKey,
      auctionIdentity: identity,
      bid: {
        maxPrice: 3_000_000n,
        quantity: 1_000_000n * 10n ** 18n,
        salt: padHex('0x42', { size: 32 }),
      },
    });

    const partials = [committee.shares[0], committee.shares[2], committee.shares[3]].map(
      (s) => producePartialDecryptionKey(s, identity),
    );
    const { decryptionKey } = aggregateDecryptionKey({
      identity,
      partials,
      threshold: 3,
      masterPublicKey: committee.masterPublicKey,
    });

    // Flip a bit in W
    const rawW = hexToBytes(enc.ciphertext);
    rawW[rawW.length - 1] ^= 0x01;
    const decW = decryptBid({ decryptionKey, ciphertext: bytesToHex(rawW) });
    expect(decW.ok).toBe(false);

    // Flip a bit in V
    const rawV = hexToBytes(enc.ciphertext);
    rawV[100] ^= 0x80;
    const decV = decryptBid({ decryptionKey, ciphertext: bytesToHex(rawV) });
    expect(decV.ok).toBe(false);
  });

  it('cannot decrypt a ciphertext using a decryption key from a different auction identity', () => {
    const otherIdentity = computeAuctionIdentity({
      chainId: 46630n,
      clearingAddress: '0x1111111111111111111111111111111111111111',
      auctionId: 2n,
      closeBlock: 123_500_000n,
    });

    const enc = encryptBid({
      masterPublicKey: committee.masterPublicKey,
      auctionIdentity: identity,
      bid: {
        maxPrice: 2_000_000n,
        quantity: 500_000n * 10n ** 18n,
        salt: padHex('0x99', { size: 32 }),
      },
    });

    const wrongPartials = [
      committee.shares[0],
      committee.shares[1],
      committee.shares[2],
    ].map((s) => producePartialDecryptionKey(s, otherIdentity));
    const wrongKey = aggregateDecryptionKey({
      identity: otherIdentity,
      partials: wrongPartials,
      threshold: 3,
      masterPublicKey: committee.masterPublicKey,
    });

    const dec = decryptBid({
      decryptionKey: wrongKey.decryptionKey,
      ciphertext: enc.ciphertext,
    });
    expect(dec.ok).toBe(false);
  });

  it('rejects insufficient partial shares (< threshold)', () => {
    const twoPartials = [committee.shares[0], committee.shares[1]].map((s) =>
      producePartialDecryptionKey(s, identity),
    );
    expect(() =>
      aggregateDecryptionKey({
        identity,
        partials: twoPartials,
        threshold: 3,
        masterPublicKey: committee.masterPublicKey,
      }),
    ).toThrow(/Insufficient partial shares/);
  });

  it('rejects malformed length ciphertext cleanly without throwing', () => {
    const partials = [committee.shares[0], committee.shares[1], committee.shares[2]].map(
      (s) => producePartialDecryptionKey(s, identity),
    );
    const { decryptionKey } = aggregateDecryptionKey({
      identity,
      partials,
      threshold: 3,
      masterPublicKey: committee.masterPublicKey,
    });
    const res = decryptBid({
      decryptionKey,
      ciphertext: '0x1234' as Hex,
    });
    expect(res.ok).toBe(false);
  });
});
