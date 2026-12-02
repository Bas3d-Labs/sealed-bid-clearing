import { bls12_381 } from '@noble/curves/bls12-381.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { randomBytes } from '@noble/hashes/utils.js';
import { bytesToHex, hexToBytes, keccak256, type Hex } from 'viem';

import {
  BID_PLAINTEXT_BYTES,
  COMPRESSED_G1_BYTES,
  COMPRESSED_G2_BYTES,
  decodeBidPlaintext,
  encodeBidPlaintext,
  type BidPlaintext,
} from './bid-codec.js';
import { hashIdentityToG1 } from './identity.js';

const FR_ORDER = bls12_381.fields.Fr.ORDER;
const FO_SEED_BYTES = 32;

/** 96B compressed G2 U || 32B V || 96B W = 224 bytes (matches SealedBidClearing.CIPHERTEXT_LENGTH). */
export const FO_IBE_CIPHERTEXT_BYTES =
  COMPRESSED_G2_BYTES + FO_SEED_BYTES + BID_PLAINTEXT_BYTES;

const TAG_HR = new TextEncoder().encode('BAS3D_FOIBE_HR_V1');
const TAG_H2 = new TextEncoder().encode('BAS3D_FOIBE_H2_V1');
const TAG_H3 = new TextEncoder().encode('BAS3D_FOIBE_H3_V1');

export interface EncryptedBidResult {
  readonly ciphertext: Hex;
  readonly ciphertextHash: Hex;
}

export type DecryptedBidResult =
  | { readonly ok: true; readonly bid: BidPlaintext }
  | { readonly ok: false; readonly reason: string };

function concatBytes(...chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((sum, c) => sum + c.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

function xorBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  if (a.length !== b.length) {
    throw new Error('XOR length mismatch');
  }
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) {
    out[i] = a[i] ^ b[i];
  }
  return out;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/**
 * Deterministic Fujisaki-Okamoto scalar derivation: r = H_r(sigma || plaintext) mod Fr.
 * Uses 64 bytes of SHA-256 expansion to eliminate modular reduction bias.
 */
function hashToScalarHr(seed: Uint8Array, plaintext: Uint8Array): bigint {
  const d0 = sha256(concatBytes(TAG_HR, new Uint8Array([0]), seed, plaintext));
  const d1 = sha256(concatBytes(TAG_HR, new Uint8Array([1]), seed, plaintext));
  const wide = concatBytes(d0, d1);
  let acc = 0n;
  for (const byte of wide) {
    acc = (acc << 8n) | BigInt(byte);
  }
  const r = acc % FR_ORDER;
  return r === 0n ? 1n : r;
}

/** H_2(Fp12.toBytes(gt)) -> 32-byte mask for FO seed V. */
function hashGtH2(gtBytes: Uint8Array): Uint8Array {
  return sha256(concatBytes(TAG_H2, gtBytes));
}

/** H_3(sigma) -> counter-mode SHA-256 stream matching plaintext length (96 bytes). */
function hashSeedMaskH3(seed: Uint8Array, length: number): Uint8Array {
  const out = new Uint8Array(length);
  let offset = 0;
  let counter = 0;
  while (offset < length) {
    const ctr = new Uint8Array(4);
    new DataView(ctr.buffer).setUint32(0, counter, false);
    const block = sha256(concatBytes(TAG_H3, ctr, seed));
    const take = Math.min(block.length, length - offset);
    out.set(block.subarray(0, take), offset);
    offset += take;
    counter += 1;
  }
  return out;
}

/**
 * Encrypts a sealed bid client-side using Boneh-Franklin Identity-Based Encryption
 * hardened with the Fujisaki-Okamoto CCA2 transform over BLS12-381.
 *
 * Ciphertext format (224 bytes):
 *   - U = r * G2                                  (96 bytes, compressed G2)
 *   - V = sigma XOR H2(e(H1(id), r * PK2))        (32 bytes)
 *   - W = plaintext XOR H3(sigma)                 (96 bytes)
 * where r = Hr(sigma || plaintext) mod q.
 */
export function encryptBid(params: {
  readonly masterPublicKey: Hex;
  readonly auctionIdentity: Hex;
  readonly bid: BidPlaintext;
  readonly foSeed?: Uint8Array;
}): EncryptedBidResult {
  const pkBytes = hexToBytes(params.masterPublicKey);
  if (pkBytes.length !== COMPRESSED_G2_BYTES) {
    throw new Error(`Expected ${COMPRESSED_G2_BYTES}-byte compressed G2 master public key`);
  }
  const pkPoint = bls12_381.G2.Point.fromBytes(pkBytes);
  pkPoint.assertValidity();

  const plaintext = encodeBidPlaintext(params.bid);
  const seed = params.foSeed ?? new Uint8Array(randomBytes(FO_SEED_BYTES));
  if (seed.length !== FO_SEED_BYTES) {
    throw new Error(`Expected ${FO_SEED_BYTES}-byte FO seed`);
  }

  const r = hashToScalarHr(seed, plaintext);
  const uPoint = bls12_381.G2.Point.BASE.multiply(r);
  const uBytes = uPoint.toBytes(true);

  const qId = hashIdentityToG1(params.auctionIdentity);
  const gt = bls12_381.pairing(qId, pkPoint.multiply(r));
  const gtBytes = bls12_381.fields.Fp12.toBytes(gt);

  const vBytes = xorBytes(seed, hashGtH2(gtBytes));
  const wBytes = xorBytes(plaintext, hashSeedMaskH3(seed, plaintext.length));

  const ctBytes = concatBytes(uBytes, vBytes, wBytes);
  if (ctBytes.length !== FO_IBE_CIPHERTEXT_BYTES) {
    throw new Error(`Unexpected ciphertext length: ${ctBytes.length}`);
  }

  const ciphertext = bytesToHex(ctBytes);
  return {
    ciphertext,
    ciphertextHash: keccak256(ciphertext),
  };
}

/**
 * Permissionlessly decrypts a 224-byte FO-IBE bid ciphertext using the on-chain verified
 * threshold decryption key `sigma_id` and enforces the Fujisaki-Okamoto CCA2 check:
 *   `Hr(sigma' || plaintext') * G2 == U`
 *
 * Any malformed, tampered, or wrong-identity ciphertext fails the check cleanly,
 * identifying griefer bids for earnest-bond slashing.
 */
export function decryptBid(params: {
  readonly decryptionKey: Hex;
  readonly ciphertext: Hex;
}): DecryptedBidResult {
  let ctBytes: Uint8Array;
  let keyBytes: Uint8Array;
  try {
    ctBytes = hexToBytes(params.ciphertext);
    keyBytes = hexToBytes(params.decryptionKey);
  } catch {
    return { ok: false, reason: 'invalid-hex-encoding' };
  }

  if (keyBytes.length !== COMPRESSED_G1_BYTES) {
    return { ok: false, reason: 'invalid-decryption-key-length' };
  }
  if (ctBytes.length !== FO_IBE_CIPHERTEXT_BYTES) {
    return { ok: false, reason: 'invalid-ciphertext-length' };
  }

  const uBytes = ctBytes.subarray(0, COMPRESSED_G2_BYTES);
  const vBytes = ctBytes.subarray(
    COMPRESSED_G2_BYTES,
    COMPRESSED_G2_BYTES + FO_SEED_BYTES,
  );
  const wBytes = ctBytes.subarray(COMPRESSED_G2_BYTES + FO_SEED_BYTES);

  let sigmaPoint;
  let uPoint;
  try {
    sigmaPoint = bls12_381.G1.Point.fromBytes(keyBytes);
    sigmaPoint.assertValidity();

    uPoint = bls12_381.G2.Point.fromBytes(uBytes);
    uPoint.assertValidity();
    // Enforce exact canonical encoding of U
    if (!bytesEqual(uPoint.toBytes(true), uBytes)) {
      return { ok: false, reason: 'noncanonical-u-encoding' };
    }
  } catch {
    return { ok: false, reason: 'invalid-curve-point' };
  }

  // e(sigma_id, U) = e(s * H1(id), r * G2) = e(H1(id), r * PK2)
  const gt = bls12_381.pairing(sigmaPoint, uPoint);
  const gtBytes = bls12_381.fields.Fp12.toBytes(gt);

  const seed = xorBytes(vBytes, hashGtH2(gtBytes));
  const plaintext = xorBytes(wBytes, hashSeedMaskH3(seed, wBytes.length));

  // Fujisaki-Okamoto CCA2 re-encryption verification
  const rCheck = hashToScalarHr(seed, plaintext);
  const uExpected = bls12_381.G2.Point.BASE.multiply(rCheck).toBytes(true);
  if (!bytesEqual(uExpected, uBytes)) {
    return { ok: false, reason: 'fo-cca2-reencryption-mismatch' };
  }

  try {
    const bid = decodeBidPlaintext(plaintext);
    return { ok: true, bid };
  } catch {
    return { ok: false, reason: 'invalid-bid-abi-encoding' };
  }
}
