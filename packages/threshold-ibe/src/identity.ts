import { bls12_381 } from '@noble/curves/bls12-381.js';
import { encodeAbiParameters, hexToBytes, keccak256, type Address, type Hex } from 'viem';

export const AUCTION_IDENTITY_DOMAIN = 'BAS3D_CLEAR_V1';
export const BLS_G1_DST = 'BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_';

export interface AuctionIdentityParams {
  readonly chainId: bigint | number;
  readonly clearingAddress: Address;
  readonly auctionId: bigint | number;
  readonly closeBlock: bigint | number;
}

/**
 * Computes the exact domain-separated 32-byte auction identity matching
 * `SealedBidClearing.computeAuctionIdentity(auctionId)` in Solidity.
 */
export function computeAuctionIdentity(params: AuctionIdentityParams): Hex {
  const encoded = encodeAbiParameters(
    [
      { type: 'string' },
      { type: 'uint256' },
      { type: 'address' },
      { type: 'uint256' },
      { type: 'uint64' },
    ],
    [
      AUCTION_IDENTITY_DOMAIN,
      BigInt(params.chainId),
      params.clearingAddress,
      BigInt(params.auctionId),
      BigInt(params.closeBlock),
    ],
  );
  return keccak256(encoded);
}

/**
 * Hashes a 32-byte auction identity to a BLS12-381 G1 point using RFC 9380
 * (`BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_`), matching `BLS2.hashToPoint`.
 */
export function hashIdentityToG1(identity: Hex) {
  const bytes = hexToBytes(identity);
  if (bytes.length !== 32) {
    throw new Error(`Expected 32-byte identity, got ${bytes.length} bytes`);
  }
  return bls12_381.shortSignatures.hash(bytes);
}
