# Bas3d Sealed-Bid Clearing (`SealedBidClearing.sol` + FO-IBE)

**Native `USDG` / `USDC` sealed-bid primary, Pre-IPO, and RWA clearing** powered by **Prague EVM EIP-2537 BLS12-381 (`0x0f`)** and **Boneh-Franklin Fujisaki-Okamoto CCA2 Identity-Based Encryption (`FO-IBE`)** on **Robinhood Chain** (`4663` / `46630`) and **Arbitrum**.

> Zero wrapped confidential tokens (`ERC-7984` / `CUSD`). Zero external FHE coprocessor trust. Zero mocked BLS12-381 cryptography.

---

## Architecture Overview

```mermaid
flowchart LR
    Bidder["Institutional / Retail Bidder"]
    Vault["Bas3dMarginVault.sol<br/>(Native USDG / USDC)"]
    Clearing["SealedBidClearing.sol<br/>(ArbSys 0x64 + Escrow + Merkle Claim)"]
    Verifier["ThresholdKeyVerifier.sol<br/>(EIP-2537 0x0f BLS12-381)"]
    Committee["3-of-5 Threshold BLS Committee<br/>(@based-labs/threshold-ibe)"]
    Solver["Deterministic Uniform-Price Solver<br/>(Optimistic Keeper -> Phase 2 SP1/RISC0 ZK)"]

    Bidder -- "1. Pre-fund margin (optional)<br/>decouples deposit size/timing" --> Vault
    Bidder -- "2. Encrypt limitPrice & qty<br/>with FO-IBE(PK2, auctionId)" --> Clearing
    Vault -- "lockForAuction()" --> Clearing
    Committee -- "3. At ArbSys >= closeBlock:<br/>release sigma_id = sk * H(id)" --> Clearing
    Clearing -- "verifyIdentityKeyWithWitness()" --> Verifier
    Verifier -- "EIP-2537 0x0f pairing check<br/>+ tieBreakSeed = sha256(sigma_id)" --> Clearing
    Clearing -- "4. Unsealed ciphertexts + seed" --> Solver
    Solver -- "5. Post ClearingSolution +<br/>bonded allocationsRoot" --> Clearing
    Clearing -- "6. Challenge window -> Finalize<br/>(Issuer proceeds + Auto-LP + Fee)" --> Bidder
```

### Core Properties & Invariants
1. **Native Stablecoin Settlement (`USDG` / `USDC`):** Bidders escrow standard ERC-20 `USDG` or `USDC` directly or via the non-custodial `Bas3dMarginVault` (which decouples funding size and timing from individual auction bids).
2. **CCA2-Secure Threshold `FO-IBE` over BLS12-381:** Each bid encrypts `(maxPrice, maxQuantity, salt)` to the committee's static `G2` master public key `PK2` and a domain-separated auction identity:
   ```text
   auctionIdentity = keccak256(abi.encode("BAS3D_SEALED_BID_V1", chainId, clearingContract, auctionId, closeBlock))
   ```
   Any ciphertext tampering (`V`/`W` bit-flip) or cross-auction replay is rejected by Fujisaki-Okamoto re-encryption verification during decryption.
3. **Real On-Chain EIP-2537 BLS12-381 Verification (`0x0f`):** `ThresholdKeyVerifier` enforces strict canonical 48-byte `G1` decoding, witness sign-bit verification, EIP-150 gas guards, immutable EIP-2537 `(c0 || c1)` `PK2` limbs, and a 4-way constructor self-test. Unsealing derives an unbiased `tieBreakSeed = sha256(decryptionKey)` for marginal-tick pro-rata ordering.
4. **Arbitrum Nitro L2 Block Clock (`ArbSys(0x64)`):** Bidding deadlines and unseal gates bind directly to `ArbSys(0x64).arbBlockNumber()` on Robinhood Chain (`4663`, `46630`) and Arbitrum (`42161`, `421614`), never gating on `extcodesize`.
5. **Griefer-Resistant Clearing & Conservation of Wei:** Malformed or under-escrowed bids are slashed by `bondBps` (25% keeper bounty, 75% issuer share); per-bid Merkle claims strictly enforce `paymentSpent + bondSlashed + refundAmount == escrowAmount`, leaving zero dust trapped in the contract.
6. **Liveness Escape Hatch (No Key Substitution):** If the threshold committee stalls past `closeBlock + unsealTimeoutBlocks`, anyone can trigger `emergencyCancelIfUnsealed`, returning 100% of `saleSupply` to the issuer and 100% of escrowed `USDG` to bidders without ever substituting the committee key.
7. **Upgrade Path (Phase 1 -> Phase 2):** This testnet prototype uses a bonded optimistic keeper + `DISPUTE_GUARDIAN` challenge window (`rejectClearingProposal`) for clearing-root verification, designed to swap directly to a succinct SP1/RISC0 ZK clearing proof verifier in Phase 2 without changing bidder ciphertext formats or claim interfaces.

---

## Measured Benchmarks (Prague EVM / Solc `0.8.36`, `via_ir = false`)

### EIP-2537 BLS12-381 On-Chain Gas Costs (`forge test -vvv`)
| Operation | Measured Gas | Notes |
| --- | ---: | --- |
| `ThresholdKeyVerifier.verifyIdentityKey` (48B compressed G1) | **149,684** | On-chain Fp sqrt decompression + EIP-2537 `0x0f` pairing |
| `ThresholdKeyVerifier.verifyIdentityKeyWithWitness` (48B + `y` witness) | **144,797** | Sign-bit + on-curve check + EIP-2537 `0x0f` pairing |
| `SealedBidClearing.unsealAuctionWithWitness` (full auction unseal) | **255,060** | `ArbSys(0x64)` gate + EIP-2537 `0x0f` + storage + `tieBreakSeed` + event |

### Contract Bytecode Sizes (`forge build --sizes`)
| Contract | Runtime Size | EIP-170 Headroom |
| --- | ---: | ---: |
| `ThresholdKeyVerifier` | 5,581 B | 18,995 B |
| `SealedBidClearing` | 15,601 B | 8,975 B |
| `Bas3dMarginVault` | 2,113 B | 22,463 B |
| `AllowlistComplianceHook` | 764 B | 23,812 B |

---

## Repository Structure

```text
bas3d-sealed-bid-clearing/
├── contracts/
│   ├── foundry.toml
│   ├── src/
│   │   ├── interfaces/
│   │   │   ├── IArbSys.sol
│   │   │   ├── IComplianceHook.sol
│   │   │   ├── IERC20Minimal.sol
│   │   │   └── IThresholdKeyVerifier.sol
│   │   ├── verifiers/
│   │   │   └── ThresholdKeyVerifier.sol       # Real EIP-2537 0x0f BLS12-381 verifier
│   │   ├── clearing/
│   │   │   ├── Bas3dMarginVault.sol           # Reusable native USDG/USDC margin vault
│   │   │   └── SealedBidClearing.sol          # Sealed-bid uniform-price clearing engine
│   │   └── mocks/
│   │       ├── AllowlistComplianceHook.sol    # Optional KYC / escrow-cap hook
│   │       ├── MockRWAToken.sol               # 18-dec Pre-IPO / RWA test token (bPREIPO)
│   │       └── MockUSDG.sol                   # 6-dec native stablecoin mock (tUSDG)
│   ├── test/
│   │   ├── fixtures/clearing-kat.json         # TS-generated cross-language KAT fixture
│   │   ├── ThresholdKeyVerifier.t.sol         # EIP-2537 positive/negative/gas tests
│   │   └── SealedBidClearing.t.sol            # Full $20M native USDG e2e test on chain 46630
│   └── script/
│       └── DeployRobinhoodTestnet.s.sol       # Robinhood Chain Testnet (46630) / Anvil deploy
├── apps/
│   └── demo-ui/                               # Lightweight browser UI (real in-browser BLS12-381 FO-IBE + Testnet 46630 wallet)
│       ├── index.html
│       ├── styles.css
│       ├── src/app.ts
│       ├── build.mjs                          # Bundles standalone dist/index.html via esbuild
│       └── serve.mjs                          # Local static preview server
└── packages/
    └── threshold-ibe/                         # @based-labs/threshold-ibe TypeScript SDK (Node + Browser isomorphic)
        ├── src/
        │   ├── identity.ts                    # Domain-separated auction identity (Solidity parity)
        │   ├── bid-codec.ts                   # Bid encoding, EIP-2537 G2 limbs, Merkle leaf codec
        │   ├── committee.ts                   # 3-of-5 Shamir/Lagrange threshold BLS12-381 committee
        │   ├── fo-ibe.ts                      # Boneh-Franklin Fujisaki-Okamoto CCA2 IBE
        │   ├── clearing-engine.ts             # Uniform-price solver + OZ-compatible Merkle proofs
        │   ├── demo.ts                        # End-to-end $20M sealed-bid CLI simulation
        │   └── export-kat.ts                  # Generates contracts/test/fixtures/clearing-kat.json
        └── test/
            ├── fo-ibe.test.ts                 # 6 cryptographic & threshold committee tests
            └── clearing-engine.test.ts        # 2 clearing, slashing, and Merkle proof tests
```

---

## Quickstart

### Prerequisites
- **Node.js `>= 22`** and **`pnpm`**
- **Foundry (`forge` / `cast` / `anvil`)** with Prague EVM support (`forge --version` `>= 1.10`)

### Install, Build, Test & Run Demo
```bash
pnpm install

# 1. Typecheck TypeScript SDK and browser demo UI
pnpm typecheck

# 2. Build Solidity contracts (Prague EVM, Solc 0.8.36), SDK, and standalone browser UI
pnpm build

# 3. Run full test suite:
#    - Foundry EIP-2537 0x0f contract tests (6 tests, cross-language KAT parity)
#    - Vitest FO-IBE + uniform-price clearing SDK tests (8 tests)
pnpm test

# 4. Run end-to-end $20M native USDG sealed-bid auction CLI demo
pnpm demo

# 5. Build self-contained static browser demo (apps/demo-ui/dist/index.html)
pnpm build:ui
```

To regenerate the cross-language KAT fixture (`contracts/test/fixtures/clearing-kat.json`) from TypeScript:
```bash
pnpm --filter @based-labs/threshold-ibe exec tsx src/export-kat.ts
```

---

## Deploying to Robinhood Chain Testnet (`46630`)

1. **Dry-run locally (no broadcast):**
   ```bash
   PRIVATE_KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80 \
   forge script script/DeployRobinhoodTestnet.s.sol:DeployRobinhoodTestnet \
     --root contracts -vvv
   ```
2. **Broadcast to Robinhood Chain Testnet (`46630`):**
   ```bash
   ROBINHOOD_TESTNET_RPC_URL="https://<your-robinhood-testnet-rpc>" \
   PRIVATE_KEY="0x<funded-testnet-private-key>" \
   PROTOCOL_FEE_RECIPIENT="0x<optional-treasury-address>" \
   DISPUTE_GUARDIAN="0x<optional-guardian-address>" \
   forge script script/DeployRobinhoodTestnet.s.sol:DeployRobinhoodTestnet \
     --root contracts \
     --rpc-url robinhood_testnet \
     --broadcast -vvvv
   ```

`DeployRobinhoodTestnet.s.sol` automatically sets `USE_ARBSYS = true` on Robinhood Chain (`4663`, `46630`) and Arbitrum (`42161`, `421614`), executes `ThresholdKeyVerifier`'s 4-way EIP-2537 `0x0f` constructor self-test on-chain during deployment, and prints all deployed contract addresses (`ThresholdKeyVerifier`, `SealedBidClearing`, `Bas3dMarginVault`, `MockUSDG`, `MockRWAToken`, `AllowlistComplianceHook`).
