import { bls12_381 } from '@noble/curves/bls12-381.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { randomBytes } from '@noble/hashes/utils.js';
import { bytesToHex, hexToBytes, type Hex } from 'viem';

import { createSignatureWitness, publicKeyToEip2537Limbs, type Eip2537PublicKeyG2Limbs, type SignatureWitness } from './bid-codec.js';
import { hashIdentityToG1 } from './identity.js';

const FR_ORDER = bls12_381.fields.Fr.ORDER;

export interface CommitteeNodeShare {
  /** 1-indexed Shamir evaluation x-coordinate (1..n). */
  readonly index: number;
  readonly secretShare: bigint;
  readonly publicKey: Hex;
}

export interface ThresholdCommittee {
  readonly threshold: number;
  readonly totalNodes: number;
  readonly masterPublicKey: Hex;
  readonly masterPublicKeyLimbs: Eip2537PublicKeyG2Limbs;
  readonly shares: readonly CommitteeNodeShare[];
}

export interface PartialDecryptionKey {
  readonly index: number;
  readonly partialSignature: Hex;
}

export interface AggregatedDecryptionKey {
  readonly identity: Hex;
  readonly decryptionKey: Hex;
  readonly witness: SignatureWitness;
  readonly tieBreakSeed: Hex;
}

function modFr(x: bigint): bigint {
  const r = x % FR_ORDER;
  return r >= 0n ? r : r + FR_ORDER;
}

function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  let result = 1n;
  let b = modFr(base);
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) === 1n) {
      result = (result * b) % mod;
    }
    b = (b * b) % mod;
    e >>= 1n;
  }
  return result;
}

function modInvFr(a: bigint): bigint {
  const norm = modFr(a);
  if (norm === 0n) {
    throw new Error('Cannot invert zero in Fr');
  }
  return modPow(norm, FR_ORDER - 2n, FR_ORDER);
}

function deriveScalar(seed: Uint8Array, label: string, counter: number): bigint {
  const payload = new Uint8Array(seed.length + label.length + 4);
  payload.set(seed, 0);
  payload.set(new TextEncoder().encode(label), seed.length);
  new DataView(payload.buffer).setUint32(seed.length + label.length, counter, false);
  const digest = sha256(payload);
  let acc = 0n;
  for (const byte of digest) {
    acc = (acc << 8n) | BigInt(byte);
  }
  const s = modFr(acc);
  return s === 0n ? 1n : s;
}

/**
 * Generates a real `t-of-n` Shamir secret-shared threshold-BLS12-381 committee
 * over Fr (G2 master public key, G1 decryption keys).
 *
 * Pass `seed` for deterministic testnet/KAT generation; omit for cryptographic randomness.
 */
export function createThresholdCommittee(params: {
  readonly threshold: number;
  readonly totalNodes: number;
  readonly seed?: Uint8Array;
}): ThresholdCommittee {
  const { threshold, totalNodes } = params;
  if (threshold < 1 || totalNodes < threshold) {
    throw new Error(`Invalid threshold parameters: ${threshold}-of-${totalNodes}`);
  }

  const rootSeed = params.seed ?? new Uint8Array(randomBytes(32));

  // Degree-(t-1) polynomial f(x) = a_0 + a_1 x + ... + a_{t-1} x^{t-1} mod Fr
  const coeffs: bigint[] = [];
  for (let i = 0; i < threshold; i++) {
    coeffs.push(deriveScalar(rootSeed, 'BAS3D_DKG_COEFF_V1', i));
  }

  const masterSecret = coeffs[0];
  const masterPkPoint = bls12_381.G2.Point.BASE.multiply(masterSecret);
  const masterPublicKey = bytesToHex(masterPkPoint.toBytes(true));
  const masterPublicKeyLimbs = publicKeyToEip2537Limbs(masterPublicKey);

  const shares: CommitteeNodeShare[] = [];
  for (let idx = 1; idx <= totalNodes; idx++) {
    const x = BigInt(idx);
    let y = 0n;
    let xPow = 1n;
    for (let k = 0; k < threshold; k++) {
      y = modFr(y + modFr(coeffs[k] * xPow));
      xPow = modFr(xPow * x);
    }
    const nodePk = bytesToHex(bls12_381.G2.Point.BASE.multiply(y).toBytes(true));
    shares.push({ index: idx, secretShare: y, publicKey: nodePk });
  }

  return {
    threshold,
    totalNodes,
    masterPublicKey,
    masterPublicKeyLimbs,
    shares,
  };
}

/**
 * Node `share` computes its partial BLS12-381 decryption key `sigma_i = s_i * H1(identity)`.
 */
export function producePartialDecryptionKey(
  share: CommitteeNodeShare,
  identity: Hex,
): PartialDecryptionKey {
  const qId = hashIdentityToG1(identity);
  const partialPoint = qId.multiply(share.secretShare);
  return {
    index: share.index,
    partialSignature: bytesToHex(partialPoint.toBytes(true)),
  };
}

/**
 * Verifies a single node's partial decryption share against its registered G2 public key.
 */
export function verifyPartialDecryptionKey(
  partial: PartialDecryptionKey,
  identity: Hex,
  nodePublicKey: Hex,
): boolean {
  try {
    const sigPoint = bls12_381.G1.Point.fromBytes(hexToBytes(partial.partialSignature));
    sigPoint.assertValidity();
    const pkPoint = bls12_381.G2.Point.fromBytes(hexToBytes(nodePublicKey));
    pkPoint.assertValidity();
    const qId = hashIdentityToG1(identity);
    return bls12_381.shortSignatures.verify(sigPoint, qId, pkPoint);
  } catch {
    return false;
  }
}

/**
 * Combines `>= threshold` distinct partial shares via Lagrange interpolation at x = 0
 * to produce the unique canonical 48-byte decryption key `sigma_id = s * H1(identity)`
 * plus its EIP-2537 `(yHi, yLo)` witness and `sha256(sigma_id)` tie-break seed.
 */
export function aggregateDecryptionKey(params: {
  readonly identity: Hex;
  readonly partials: readonly PartialDecryptionKey[];
  readonly threshold: number;
  readonly masterPublicKey: Hex;
}): AggregatedDecryptionKey {
  const { identity, partials, threshold, masterPublicKey } = params;
  if (partials.length < threshold) {
    throw new Error(
      `Insufficient partial shares: got ${partials.length}, need ${threshold}`,
    );
  }

  const selected = partials.slice(0, threshold);
  const seen = new Set<number>();
  for (const p of selected) {
    if (p.index <= 0 || seen.has(p.index)) {
      throw new Error(`Invalid or duplicate participant index: ${p.index}`);
    }
    seen.add(p.index);
  }

  let acc = bls12_381.G1.Point.ZERO;

  for (let i = 0; i < selected.length; i++) {
    const xi = BigInt(selected[i].index);
    let num = 1n;
    let den = 1n;
    for (let j = 0; j < selected.length; j++) {
      if (i === j) continue;
      const xj = BigInt(selected[j].index);
      num = modFr(num * modFr(-xj));
      den = modFr(den * modFr(xi - xj));
    }
    const lambda = modFr(num * modInvFr(den));
    const sigPoint = bls12_381.G1.Point.fromBytes(
      hexToBytes(selected[i].partialSignature),
    );
    sigPoint.assertValidity();
    acc = acc.add(sigPoint.multiply(lambda));
  }

  const pkPoint = bls12_381.G2.Point.fromBytes(hexToBytes(masterPublicKey));
  pkPoint.assertValidity();
  const qId = hashIdentityToG1(identity);

  if (!bls12_381.shortSignatures.verify(acc, qId, pkPoint)) {
    throw new Error('Aggregated threshold decryption key failed pairing verification');
  }

  const compressedBytes = acc.toBytes(true);
  const decryptionKey = bytesToHex(compressedBytes);
  const witness = createSignatureWitness(decryptionKey);
  const tieBreakSeed = bytesToHex(sha256(compressedBytes));

  return {
    identity,
    decryptionKey,
    witness,
    tieBreakSeed,
  };
}
