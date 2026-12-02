import { bls12_381 } from '@noble/curves/bls12-381.js';
import {
  bytesToHex,
  decodeAbiParameters,
  encodeAbiParameters,
  hexToBytes,
  type Hex,
} from 'viem';

const LOW_LIMB_BITS = 256n;
const LOW_LIMB_MASK = (1n << LOW_LIMB_BITS) - 1n;

export const BID_PLAINTEXT_BYTES = 96;
export const COMPRESSED_G1_BYTES = 48;
export const COMPRESSED_G2_BYTES = 96;

export interface BidPlaintext {
  /** Max payment units per 1e18 sale-token units (e.g. 2_000_000n = $2.00 in 6-dec USDG). */
  readonly maxPrice: bigint;
  /** Desired sale token quantity in sale-token base units (e.g. 4_000_000n * 10n**18n). */
  readonly quantity: bigint;
  /** 32-byte random blinding salt. */
  readonly salt: Hex;
}

export interface Eip2537PublicKeyG2Limbs {
  readonly x0Hi: bigint;
  readonly x0Lo: bigint;
  readonly x1Hi: bigint;
  readonly x1Lo: bigint;
  readonly y0Hi: bigint;
  readonly y0Lo: bigint;
  readonly y1Hi: bigint;
  readonly y1Lo: bigint;
}

export interface SignatureWitness {
  readonly yHi: bigint;
  readonly yLo: bigint;
}

export function encodeBidPlaintext(bid: BidPlaintext): Uint8Array {
  if (bid.maxPrice < 0n || bid.quantity < 0n) {
    throw new Error('Bid maxPrice and quantity must be non-negative');
  }
  const encoded = encodeAbiParameters(
    [{ type: 'uint256' }, { type: 'uint256' }, { type: 'bytes32' }],
    [bid.maxPrice, bid.quantity, bid.salt],
  );
  const bytes = hexToBytes(encoded);
  if (bytes.length !== BID_PLAINTEXT_BYTES) {
    throw new Error(`Expected ${BID_PLAINTEXT_BYTES}-byte bid plaintext`);
  }
  return bytes;
}

export function decodeBidPlaintext(bytes: Uint8Array): BidPlaintext {
  if (bytes.length !== BID_PLAINTEXT_BYTES) {
    throw new Error(`Invalid bid plaintext length: ${bytes.length}`);
  }
  const [maxPrice, quantity, salt] = decodeAbiParameters(
    [{ type: 'uint256' }, { type: 'uint256' }, { type: 'bytes32' }],
    bytesToHex(bytes),
  );
  return { maxPrice, quantity, salt };
}

/**
 * Decompresses a canonical 96-byte compressed BLS12-381 G2 public key into
 * EIP-2537 padded limb coordinates in `(c0 || c1)` order for `ThresholdKeyVerifier`.
 */
export function publicKeyToEip2537Limbs(
  compressedPublicKey: Hex,
): Eip2537PublicKeyG2Limbs {
  const bytes = hexToBytes(compressedPublicKey);
  if (bytes.length !== COMPRESSED_G2_BYTES) {
    throw new Error(`Expected ${COMPRESSED_G2_BYTES}-byte compressed G2 key`);
  }
  const point = bls12_381.G2.Point.fromBytes(bytes);
  point.assertValidity();

  const canonical = point.toBytes(true);
  if (bytesToHex(canonical) !== bytesToHex(bytes)) {
    throw new Error('Non-canonical compressed G2 public key');
  }

  const { x, y } = point.toAffine();
  return {
    x0Hi: x.c0 >> LOW_LIMB_BITS,
    x0Lo: x.c0 & LOW_LIMB_MASK,
    x1Hi: x.c1 >> LOW_LIMB_BITS,
    x1Lo: x.c1 & LOW_LIMB_MASK,
    y0Hi: y.c0 >> LOW_LIMB_BITS,
    y0Lo: y.c0 & LOW_LIMB_MASK,
    y1Hi: y.c1 >> LOW_LIMB_BITS,
    y1Lo: y.c1 & LOW_LIMB_MASK,
  };
}

/**
 * Extracts the canonical `(yHi, yLo)` witness for a 48-byte compressed BLS12-381 G1
 * signature, enabling gas-optimal `unsealAuctionWithWitness` verification.
 */
export function createSignatureWitness(signature: Hex): SignatureWitness {
  const bytes = hexToBytes(signature);
  if (bytes.length !== COMPRESSED_G1_BYTES) {
    throw new Error(`Expected ${COMPRESSED_G1_BYTES}-byte compressed G1 signature`);
  }
  if ((bytes[0] & 0xc0) !== 0x80) {
    throw new Error('Invalid G1 compression/infinity flags');
  }

  const point = bls12_381.G1.Point.fromBytes(bytes);
  point.assertValidity();

  const canonical = point.toBytes(true);
  if (bytesToHex(canonical) !== bytesToHex(bytes)) {
    throw new Error('Non-canonical compressed G1 signature');
  }

  const { y } = point.toAffine();
  return {
    yHi: y >> LOW_LIMB_BITS,
    yLo: y & LOW_LIMB_MASK,
  };
}
