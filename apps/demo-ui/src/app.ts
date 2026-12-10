import {
  bytesToHex,
  createPublicClient,
  custom,
  decodeEventLog,
  encodeFunctionData,
  getAddress,
  hexToBytes,
  http,
  keccak256,
  padHex,
  parseAbiItem,
  zeroAddress,
  type Address,
  type Hex,
} from 'viem';

import {
  aggregateDecryptionKey,
  computeAuctionIdentity,
  createThresholdCommittee,
  decryptBid,
  encryptBid,
  producePartialDecryptionKey,
  solveUniformClearing,
  verifyAllocationMerkleProof,
  verifyPartialDecryptionKey,
  type BidAllocationOutcome,
  type ClearingSolution,
  type CommittedSealedBid,
  type ThresholdCommittee,
} from '@based-labs/threshold-ibe';

const USDG = 10n ** 6n;
const TOKEN = 10n ** 18n;
const CHAIN_ID = 46630n;
const CHAIN_ID_HEX = '0xb626';
const ROBINHOOD_TESTNET_RPC = 'https://rpc.testnet.chain.robinhood.com';
const ROBINHOOD_TESTNET_EXPLORER = 'https://explorer.testnet.chain.robinhood.com';

const SIM_SALE_SUPPLY = 10_000_000n * TOKEN;
const SIM_FLOOR_PRICE = 1n * USDG;
const SIM_BOND_BPS = 200;
const SIM_FEE_BPS = 75n;
const SIM_AUTO_LP_BPS = 2_500n;
const SIM_OPEN_BLOCK = 123_490_000n;
const SIM_CLOSE_BLOCK = 123_500_000n;

// Live Robinhood Chain Testnet (46630) Deployment
const DEFAULT_CLEARING_ADDRESS: Address =
  '0xD92c602A0cfb708210766CB14cCad24E95AaD046';
const DEFAULT_MARGIN_VAULT_ADDRESS: Address =
  '0x741391Fe4de9488325C7141639CeD2BE357D4493';
const DEFAULT_TUSDG_ADDRESS: Address =
  '0xfEfF5C09CB654810cA51cE3433776D62274aE43D';
const DEFAULT_BPREIPO_ADDRESS: Address =
  '0xD916F84B7050C548Ef314C6BD0c1BfAfa71126C7';

const TESTNET_DEFAULT_DURATION_BLOCKS = 520n; // ~2 min on Robinhood Testnet
const TESTNET_POLL_MS = 3_000;
const LOG_CHUNK_SIZE = 10_000n;

const SEALED_BID_SUBMITTED_EVENT = parseAbiItem(
  'event SealedBidSubmitted(uint256 indexed auctionId, uint32 indexed bidId, address indexed bidder, uint128 escrowAmount, bool fromMargin, bytes32 ciphertextHash, bytes ciphertext)',
);

const SEALED_BID_CLEARING_ABI = [
  {
    type: 'function',
    name: 'nextAuctionId',
    stateMutability: 'view',
    inputs: [],
    outputs: [{ name: '', type: 'uint256' }],
  },
  {
    type: 'function',
    name: 'currentBlockNumber',
    stateMutability: 'view',
    inputs: [],
    outputs: [{ name: '', type: 'uint256' }],
  },
  {
    type: 'function',
    name: 'MARGIN_VAULT',
    stateMutability: 'view',
    inputs: [],
    outputs: [{ name: '', type: 'address' }],
  },
  {
    type: 'function',
    name: 'computeAuctionIdentity',
    stateMutability: 'view',
    inputs: [{ name: 'auctionId', type: 'uint256' }],
    outputs: [{ name: '', type: 'bytes32' }],
  },
  {
    type: 'function',
    name: 'getAuction',
    stateMutability: 'view',
    inputs: [{ name: 'auctionId', type: 'uint256' }],
    outputs: [
      {
        name: '',
        type: 'tuple',
        components: [
          { name: 'issuer', type: 'address' },
          { name: 'saleToken', type: 'address' },
          { name: 'paymentToken', type: 'address' },
          { name: 'complianceHook', type: 'address' },
          { name: 'autoLpRecipient', type: 'address' },
          { name: 'saleSupply', type: 'uint128' },
          { name: 'floorPrice', type: 'uint128' },
          { name: 'minEscrow', type: 'uint128' },
          { name: 'keeperBond', type: 'uint128' },
          { name: 'totalEscrowed', type: 'uint128' },
          { name: 'openBlock', type: 'uint64' },
          { name: 'closeBlock', type: 'uint64' },
          { name: 'unsealTimeoutBlocks', type: 'uint64' },
          { name: 'challengePeriod', type: 'uint32' },
          { name: 'bidCount', type: 'uint32' },
          { name: 'bondBps', type: 'uint16' },
          { name: 'feeBps', type: 'uint16' },
          { name: 'autoLpBps', type: 'uint16' },
          { name: 'state', type: 'uint8' },
          { name: 'bidsRoot', type: 'bytes32' },
          { name: 'tieBreakSeed', type: 'bytes32' },
          { name: 'decryptionKey', type: 'bytes' },
        ],
      },
    ],
  },
  {
    type: 'function',
    name: 'proposals',
    stateMutability: 'view',
    inputs: [{ name: 'auctionId', type: 'uint256' }],
    outputs: [
      { name: 'keeper', type: 'address' },
      { name: 'proposedAt', type: 'uint64' },
      { name: 'clearingPrice', type: 'uint128' },
      { name: 'totalTokensAllocated', type: 'uint128' },
      { name: 'totalPaymentCollected', type: 'uint128' },
      { name: 'totalSlashedBonds', type: 'uint128' },
      { name: 'allocationsRoot', type: 'bytes32' },
    ],
  },
  {
    type: 'function',
    name: 'bids',
    stateMutability: 'view',
    inputs: [
      { name: 'auctionId', type: 'uint256' },
      { name: 'bidId', type: 'uint32' },
    ],
    outputs: [
      { name: 'bidder', type: 'address' },
      { name: 'escrowAmount', type: 'uint128' },
      { name: 'fromMargin', type: 'bool' },
      { name: 'claimed', type: 'bool' },
      { name: 'ciphertextHash', type: 'bytes32' },
    ],
  },
  {
    type: 'function',
    name: 'createAuction',
    stateMutability: 'nonpayable',
    inputs: [
      {
        name: 'params',
        type: 'tuple',
        components: [
          { name: 'saleToken', type: 'address' },
          { name: 'paymentToken', type: 'address' },
          { name: 'saleSupply', type: 'uint128' },
          { name: 'floorPrice', type: 'uint128' },
          { name: 'minEscrow', type: 'uint128' },
          { name: 'keeperBond', type: 'uint128' },
          { name: 'openBlock', type: 'uint64' },
          { name: 'closeBlock', type: 'uint64' },
          { name: 'unsealTimeoutBlocks', type: 'uint64' },
          { name: 'challengePeriod', type: 'uint32' },
          { name: 'bondBps', type: 'uint16' },
          { name: 'feeBps', type: 'uint16' },
          { name: 'autoLpBps', type: 'uint16' },
          { name: 'autoLpRecipient', type: 'address' },
          { name: 'complianceHook', type: 'address' },
        ],
      },
    ],
    outputs: [{ name: 'auctionId', type: 'uint256' }],
  },
  {
    type: 'function',
    name: 'submitSealedBid',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'auctionId', type: 'uint256' },
      { name: 'escrowAmount', type: 'uint128' },
      { name: 'ciphertext', type: 'bytes' },
    ],
    outputs: [{ name: 'bidId', type: 'uint32' }],
  },
  {
    type: 'function',
    name: 'submitSealedBidFromMargin',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'auctionId', type: 'uint256' },
      { name: 'escrowAmount', type: 'uint128' },
      { name: 'ciphertext', type: 'bytes' },
    ],
    outputs: [{ name: 'bidId', type: 'uint32' }],
  },
  {
    type: 'function',
    name: 'unsealAuctionWithWitness',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'auctionId', type: 'uint256' },
      { name: 'signature', type: 'bytes' },
      { name: 'yHi', type: 'uint128' },
      { name: 'yLo', type: 'uint256' },
    ],
    outputs: [],
  },
  {
    type: 'function',
    name: 'proposeClearing',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'auctionId', type: 'uint256' },
      {
        name: 'input',
        type: 'tuple',
        components: [
          { name: 'clearingPrice', type: 'uint128' },
          { name: 'totalTokensAllocated', type: 'uint128' },
          { name: 'totalPaymentCollected', type: 'uint128' },
          { name: 'totalSlashedBonds', type: 'uint128' },
          { name: 'allocationsRoot', type: 'bytes32' },
        ],
      },
    ],
    outputs: [],
  },
  {
    type: 'function',
    name: 'finalizeClearing',
    stateMutability: 'nonpayable',
    inputs: [{ name: 'auctionId', type: 'uint256' }],
    outputs: [],
  },
  {
    type: 'function',
    name: 'claimAllocation',
    stateMutability: 'nonpayable',
    inputs: [
      {
        name: 'claim',
        type: 'tuple',
        components: [
          { name: 'auctionId', type: 'uint256' },
          { name: 'bidId', type: 'uint32' },
          { name: 'tokensAllocated', type: 'uint128' },
          { name: 'paymentSpent', type: 'uint128' },
          { name: 'bondSlashed', type: 'uint128' },
          { name: 'refundAmount', type: 'uint128' },
        ],
      },
      { name: 'merkleProof', type: 'bytes32[]' },
    ],
    outputs: [],
  },
  {
    type: 'function',
    name: 'claimCancelledRefund',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'auctionId', type: 'uint256' },
      { name: 'bidId', type: 'uint32' },
    ],
    outputs: [],
  },
] as const;

const ERC20_ABI = [
  {
    type: 'function',
    name: 'balanceOf',
    stateMutability: 'view',
    inputs: [{ name: 'account', type: 'address' }],
    outputs: [{ name: '', type: 'uint256' }],
  },
  {
    type: 'function',
    name: 'allowance',
    stateMutability: 'view',
    inputs: [
      { name: 'owner', type: 'address' },
      { name: 'spender', type: 'address' },
    ],
    outputs: [{ name: '', type: 'uint256' }],
  },
  {
    type: 'function',
    name: 'approve',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'spender', type: 'address' },
      { name: 'value', type: 'uint256' },
    ],
    outputs: [{ name: '', type: 'bool' }],
  },
  {
    type: 'function',
    name: 'faucet',
    stateMutability: 'nonpayable',
    inputs: [{ name: 'amount', type: 'uint256' }],
    outputs: [],
  },
] as const;

const MARGIN_VAULT_ABI = [
  {
    type: 'function',
    name: 'availableBalance',
    stateMutability: 'view',
    inputs: [
      { name: 'user', type: 'address' },
      { name: 'token', type: 'address' },
    ],
    outputs: [{ name: '', type: 'uint256' }],
  },
  {
    type: 'function',
    name: 'deposit',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'token', type: 'address' },
      { name: 'amount', type: 'uint256' },
    ],
    outputs: [],
  },
] as const;

interface UiBidEntry {
  bid: CommittedSealedBid;
  label: string;
  ciphertextHash: Hex;
  encryptMs: number;
  isGrieferInjected: boolean;
  claimed?: boolean;
}

interface OnChainAuction {
  issuer: Address;
  saleToken: Address;
  paymentToken: Address;
  complianceHook: Address;
  autoLpRecipient: Address;
  saleSupply: bigint;
  floorPrice: bigint;
  minEscrow: bigint;
  keeperBond: bigint;
  totalEscrowed: bigint;
  openBlock: bigint;
  closeBlock: bigint;
  unsealTimeoutBlocks: bigint;
  challengePeriod: number;
  bidCount: number;
  bondBps: number;
  feeBps: number;
  autoLpBps: number;
  state: number; // 0 None, 1 Open, 2 Unsealed, 3 Proposed, 4 Finalized, 5 Cancelled
  bidsRoot: Hex;
  tieBreakSeed: Hex;
  decryptionKey: Hex;
}

interface OnChainProposal {
  keeper: Address;
  proposedAt: bigint;
  clearingPrice: bigint;
  totalTokensAllocated: bigint;
  totalPaymentCollected: bigint;
  totalSlashedBonds: bigint;
  allocationsRoot: Hex;
}

type TxAction = 'connect' | 'mint' | 'create' | 'bid' | 'unseal' | 'settle' | 'finalize' | 'claim';

interface TestnetState {
  loading: boolean;
  error: string | null;
  currentBlock: bigint;
  latestBlockTimestamp: bigint;
  nextAuctionId: bigint;
  marginVault: Address;
  auction: OnChainAuction | null;
  proposal: OnChainProposal | null;
  onChainIdentity: Hex | null;
  entries: UiBidEntry[];
  solution: ClearingSolution | null;
  unsealGasUsed: bigint | null;
  walletTusdg: bigint | null;
  walletMargin: bigint | null;
  walletBpreipo: bigint | null;
  txBusy: boolean;
  txAction: TxAction | null;
  txClaimBidId: number | null;
  txMessage: string | null;
}

interface Eip1193Provider {
  request(args: { method: string; params?: unknown[] }): Promise<unknown>;
  on?: (event: string, listener: (...args: unknown[]) => void) => void;
}

declare global {
  interface Window {
    ethereum?: Eip1193Provider;
  }
}

// --- Formatting helpers ---
function fmtUsdg(v: bigint): string {
  const neg = v < 0n;
  const abs = neg ? -v : v;
  const whole = abs / USDG;
  const frac = (abs % USDG).toString().padStart(6, '0').slice(0, 2);
  return `${neg ? '-' : ''}$${whole.toLocaleString('en-US')}.${frac}`;
}

function fmtTableUsdg(v: bigint): string {
  const neg = v < 0n;
  const abs = neg ? -v : v;
  const whole = abs / USDG;
  const frac = (abs % USDG).toString().padStart(6, '0').slice(0, 2);
  return `${neg ? '-' : ''}$${whole.toLocaleString('en-US')}${frac === '00' ? '' : `.${frac}`}`;
}

function fmtPrice(v: bigint): string {
  const whole = v / USDG;
  const frac = (v % USDG).toString().padStart(6, '0').slice(0, 2);
  return `$${whole.toLocaleString('en-US')}.${frac}`;
}

function fmtTokens(v: bigint): string {
  const whole = v / TOKEN;
  return `${whole.toLocaleString('en-US')}`;
}

function fmtShortTokens(v: bigint): string {
  const n = Number(v / TOKEN);
  if (n >= 1_000_000 && n % 100_000 === 0) {
    const m = n / 1_000_000;
    return `${Number.isInteger(m) ? m : m.toFixed(1)}M`;
  }
  if (n >= 1_000 && n % 1_000 === 0) {
    return `${n / 1_000}K`;
  }
  return n.toLocaleString('en-US');
}

function shortHex(h: string, head = 10, tail = 8): string {
  if (h.length <= head + tail + 3) return h;
  return `${h.slice(0, head)}…${h.slice(-tail)}`;
}

function fmtCountdown(totalSecs: number): string {
  const s = Math.max(1, Math.round(totalSecs));
  if (s < 60) return `${s}s`;
  const mins = Math.floor(s / 60);
  const rem = s % 60;
  return rem === 0 ? `${mins}m` : `${mins}m ${rem}s`;
}

function displayBidNum(bidId: number): number {
  return bidId + 1;
}

function escapeHtml(text: string): string {
  return text
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

function $(id: string): HTMLElement {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing DOM element #${id}`);
  return el;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => window.setTimeout(resolve, ms));
}

function formatErr(err: unknown): string {
  if (err && typeof err === 'object') {
    const e = err as { shortMessage?: string; message?: string; code?: number };
    if (e.code === 4001) return 'Transaction rejected in wallet.';
    return e.shortMessage ?? e.message ?? String(err);
  }
  return String(err);
}

function txLinkHtml(txHash: string): string {
  const safe = escapeHtml(txHash);
  return `<a href="${ROBINHOOD_TESTNET_EXPLORER}/tx/${safe}" target="_blank" rel="noopener noreferrer">${shortHex(safe, 12, 8)}</a>`;
}

// --- Local storage helpers for friendly testnet bid labels & ciphertext fallback ---
function bidMetaKey(clearing: Address, aId: bigint, bidId: number): string {
  return `bas3d_clear_bid_${CHAIN_ID}_${clearing.toLowerCase()}_${aId}_${bidId}`;
}

function saveBidMeta(
  clearing: Address,
  aId: bigint,
  bidId: number,
  meta: { label: string; ciphertext: Hex; isGriefer?: boolean },
): void {
  try {
    window.localStorage.setItem(bidMetaKey(clearing, aId, bidId), JSON.stringify(meta));
  } catch {
    // Ignore storage quota or private mode errors
  }
}

function loadBidMeta(
  clearing: Address,
  aId: bigint,
  bidId: number,
): { label?: string; ciphertext?: Hex; isGriefer?: boolean } | null {
  try {
    const raw = window.localStorage.getItem(bidMetaKey(clearing, aId, bidId));
    if (!raw) return null;
    return JSON.parse(raw) as { label?: string; ciphertext?: Hex; isGriefer?: boolean };
  } catch {
    return null;
  }
}

// --- Application State ---
let committee: ThresholdCommittee;
let clearingAddress: Address = DEFAULT_CLEARING_ADDRESS;
let auctionId = 1n;
let auctionIdentity: Hex = '0x' as Hex;
let executionMode: 'sim' | 'testnet' = 'sim';
let connectedWallet: Address | null = null;
let selectedNodeIndices = new Set<number>();

// Browser Simulation State
let simEntries: UiBidEntry[] = [];
let simUnsealedKey: Hex | null = null;
let simTieBreakSeed: Hex | null = null;
let simLastUnsealMs = 0;
let simLastClearMs = 0;
let simSolution: ClearingSolution | null = null;

// Live Robinhood Testnet State
const rpcClient = createPublicClient({
  transport: http(ROBINHOOD_TESTNET_RPC, { timeout: 12_000 }),
});

let testnetState: TestnetState = {
  loading: false,
  error: null,
  currentBlock: 0n,
  latestBlockTimestamp: 0n,
  nextAuctionId: 0n,
  marginVault: DEFAULT_MARGIN_VAULT_ADDRESS,
  auction: null,
  proposal: null,
  onChainIdentity: null,
  entries: [],
  solution: null,
  unsealGasUsed: null,
  walletTusdg: null,
  walletMargin: null,
  walletBpreipo: null,
  txBusy: false,
  txAction: null,
  txClaimBidId: null,
  txMessage: null,
};

let testnetPollTimer: number | null = null;
let syncInFlight = false;
let clearedView: 'table' | 'curve' = 'table';

// --- Active Mode Accessors ---
function activeEntries(): UiBidEntry[] {
  return executionMode === 'testnet' ? testnetState.entries : simEntries;
}

function activeSolution(): ClearingSolution | null {
  return executionMode === 'testnet' ? testnetState.solution : simSolution;
}

function activeUnsealedKey(): Hex | null {
  if (executionMode === 'testnet') {
    const k = testnetState.auction?.decryptionKey;
    return k && k.length > 2 ? k : null;
  }
  return simUnsealedKey;
}

function activeTieBreakSeed(): Hex | null {
  if (executionMode === 'testnet') {
    const s = testnetState.auction?.tieBreakSeed;
    return s && s !== padHex('0x0', { size: 32 }) ? s : null;
  }
  return simTieBreakSeed;
}

function activeSaleSupply(): bigint {
  return executionMode === 'testnet' && testnetState.auction && testnetState.auction.state !== 0
    ? testnetState.auction.saleSupply
    : SIM_SALE_SUPPLY;
}

function activeFloorPrice(): bigint {
  return executionMode === 'testnet' && testnetState.auction && testnetState.auction.state !== 0
    ? testnetState.auction.floorPrice
    : SIM_FLOOR_PRICE;
}

function activeFeeBps(): bigint {
  return executionMode === 'testnet' && testnetState.auction && testnetState.auction.state !== 0
    ? BigInt(testnetState.auction.feeBps)
    : SIM_FEE_BPS;
}

function activeAutoLpBps(): bigint {
  return executionMode === 'testnet' && testnetState.auction && testnetState.auction.state !== 0
    ? BigInt(testnetState.auction.autoLpBps)
    : SIM_AUTO_LP_BPS;
}

function activeBondBps(): number {
  return executionMode === 'testnet' && testnetState.auction && testnetState.auction.state !== 0
    ? testnetState.auction.bondBps
    : SIM_BOND_BPS;
}

function setTamperResult(message: string | null, tone: 'ok' | 'err' = 'ok'): void {
  const el = $('tamper-result');
  if (!message) {
    el.className = 'status-toast hidden';
    el.textContent = '';
    return;
  }
  el.textContent = message;
  el.className = `status-toast ${tone}`;
}

function setTestnetStatus(
  message: string | null,
  tone: 'neutral' | 'ok' | 'err' = 'neutral',
  isHtml = false,
): void {
  const el = $('testnet-status');
  if (!message) {
    el.className = 'status-toast hidden';
    el.textContent = '';
    return;
  }
  if (isHtml) {
    el.innerHTML = message;
  } else {
    el.textContent = message;
  }
  el.className = 'status-toast' + (tone === 'ok' ? ' ok' : tone === 'err' ? ' err' : '');
}

function recomputeIdentity(): void {
  if (executionMode === 'testnet' && testnetState.onChainIdentity) {
    auctionIdentity = testnetState.onChainIdentity;
  } else {
    const closeBlk =
      executionMode === 'testnet' && testnetState.auction && testnetState.auction.state !== 0
        ? testnetState.auction.closeBlock
        : executionMode === 'testnet' && testnetState.currentBlock > 0n
          ? testnetState.currentBlock + TESTNET_DEFAULT_DURATION_BLOCKS
          : SIM_CLOSE_BLOCK;
    auctionIdentity = computeAuctionIdentity({
      chainId: CHAIN_ID,
      clearingAddress,
      auctionId,
      closeBlock: closeBlk,
    });
  }
  $('tele-identity').textContent = auctionIdentity;
  $('tele-pk2').textContent = committee.masterPublicKey;
}

function nextSyntheticAddress(index: number): Address {
  const hex = (0xa1 + index * 0x11).toString(16).padStart(40, '0');
  return getAddress(`0x${hex}`);
}

interface DraftCiphertextPreview {
  identity: Hex;
  maxPriceUsdg: bigint;
  quantityTokens: bigint;
  ciphertext: Hex;
  encryptMs: number;
}

let draftPreview: DraftCiphertextPreview | null = null;
let draftPreviewTimer: number | null = null;

function updateDraftCiphertextPreview(): void {
  if (!committee || !auctionIdentity) return;
  const priceInput = $('bid-price') as HTMLInputElement;
  const qtyInput = $('bid-qty') as HTMLInputElement;
  const priceFloat = Number(priceInput.value);
  const qtyFloat = Number(qtyInput.value);

  $('last-ct-box').classList.remove('hidden');

  if (!Number.isFinite(priceFloat) || priceFloat <= 0 || !Number.isFinite(qtyFloat) || qtyFloat <= 0) {
    draftPreview = null;
    $('last-ct-ms').textContent = 'Enter limit & qty';
    $('last-ct-hex').textContent = 'Waiting for valid bid fields...';
    return;
  }

  const maxPriceUsdg = BigInt(Math.round(priceFloat * 1e6));
  const quantityTokens = BigInt(Math.round(qtyFloat)) * TOKEN;
  const saltBytes = bytesToHex(crypto.getRandomValues(new Uint8Array(32)));

  const t0 = performance.now();
  const enc = encryptBid({
    masterPublicKey: committee.masterPublicKey,
    auctionIdentity,
    bid: {
      maxPrice: maxPriceUsdg,
      quantity: quantityTokens,
      salt: saltBytes,
    },
  });
  const encryptMs = performance.now() - t0;

  draftPreview = {
    identity: auctionIdentity,
    maxPriceUsdg,
    quantityTokens,
    ciphertext: enc.ciphertext,
    encryptMs,
  };

  $('last-ct-ms').textContent = `${encryptMs.toFixed(1)} ms`;
  $('last-ct-hex').textContent = enc.ciphertext;
}

function scheduleDraftCiphertextPreview(): void {
  if (draftPreviewTimer !== null) {
    window.clearTimeout(draftPreviewTimer);
  }
  draftPreviewTimer = window.setTimeout(() => {
    draftPreviewTimer = null;
    updateDraftCiphertextPreview();
  }, 90);
}

// --- Browser Simulation Mode Logic ---
function addSimulatedBid(params: {
  label: string;
  bidder: Address;
  maxPriceUsdg: bigint;
  quantityTokens: bigint;
  escrowUsdg: bigint;
  fromMargin: boolean;
  tamper?: boolean;
  deterministicSaltIndex?: number;
  precomputed?: { ciphertext: Hex; encryptMs: number };
  updatePreviewBox?: boolean;
}): UiBidEntry {
  const bidId = simEntries.length;
  let ciphertext: Hex;
  let encryptMs: number;

  if (params.precomputed && !params.tamper) {
    ciphertext = params.precomputed.ciphertext;
    encryptMs = params.precomputed.encryptMs;
  } else {
    const saltBytes =
      params.deterministicSaltIndex !== undefined
        ? padHex(`0x${(params.deterministicSaltIndex + 1).toString(16)}`, { size: 32 })
        : bytesToHex(crypto.getRandomValues(new Uint8Array(32)));

    const t0 = performance.now();
    const enc = encryptBid({
      masterPublicKey: committee.masterPublicKey,
      auctionIdentity,
      bid: {
        maxPrice: params.maxPriceUsdg,
        quantity: params.quantityTokens,
        salt: saltBytes,
      },
    });
    encryptMs = performance.now() - t0;
    ciphertext = enc.ciphertext;
  }

  if (params.tamper) {
    const raw = hexToBytes(ciphertext);
    const lastIdx = raw.length - 1;
    raw[lastIdx] = (raw[lastIdx] ?? 0) ^ 0xff;
    ciphertext = bytesToHex(raw);
  }

  const entry: UiBidEntry = {
    bid: {
      bidId,
      bidder: params.bidder,
      escrowAmount: params.escrowUsdg,
      fromMargin: params.fromMargin,
      ciphertext,
    },
    label: params.label,
    ciphertextHash: keccak256(ciphertext),
    encryptMs,
    isGrieferInjected: Boolean(params.tamper),
  };

  simEntries.push(entry);

  if (params.updatePreviewBox) {
    $('last-ct-box').classList.remove('hidden');
    $('last-ct-ms').textContent = `${encryptMs.toFixed(1)} ms`;
    $('last-ct-hex').textContent = ciphertext;
  }

  return entry;
}

function loadInstitutionalPreset(): void {
  resetSimAuction(false);

  const specs = [
    {
      label: 'Fund A (Omnibus Margin)',
      addr: '0x00000000000000000000000000000000000000a1' as Address,
      escrow: 15_000_000n * USDG,
      fromMargin: true,
      maxPrice: 3n * USDG,
      qty: 4_000_000n * TOKEN,
    },
    {
      label: 'DAO Treasury Vault B',
      addr: '0x00000000000000000000000000000000000000b2' as Address,
      escrow: 10_000_000n * USDG,
      fromMargin: false,
      maxPrice: 2_500_000n,
      qty: 3_000_000n * TOKEN,
    },
    {
      label: 'Retail Pool C',
      addr: '0x00000000000000000000000000000000000000c3' as Address,
      escrow: 10_000_000n * USDG,
      fromMargin: false,
      maxPrice: 2n * USDG,
      qty: 4_000_000n * TOKEN,
    },
    {
      label: 'Bidder D',
      addr: '0x00000000000000000000000000000000000000d4' as Address,
      escrow: 5_000_000n * USDG,
      fromMargin: false,
      maxPrice: 2n * USDG,
      qty: 2_000_000n * TOKEN,
    },
    {
      label: 'Lowball E',
      addr: '0x00000000000000000000000000000000000000e5' as Address,
      escrow: 5_000_000n * USDG,
      fromMargin: false,
      maxPrice: 1_500_000n,
      qty: 3_000_000n * TOKEN,
    },
    {
      label: 'Griefer F (Malformed CT)',
      addr: '0x00000000000000000000000000000000000000f6' as Address,
      escrow: 1_000_000n * USDG,
      fromMargin: false,
      maxPrice: 5n * USDG,
      qty: 200_000n * TOKEN,
      tamper: true,
    },
  ];

  specs.forEach((s, idx) => {
    addSimulatedBid({
      label: s.label,
      bidder: s.addr,
      maxPriceUsdg: s.maxPrice,
      quantityTokens: s.qty,
      escrowUsdg: s.escrow,
      fromMargin: s.fromMargin,
      tamper: s.tamper,
      deterministicSaltIndex: idx,
    });
  });

  renderAll();
  updateDraftCiphertextPreview();
}

function resetSimAuction(clearSigners = false): void {
  simEntries = [];
  simUnsealedKey = null;
  simTieBreakSeed = null;
  simLastUnsealMs = 0;
  simLastClearMs = 0;
  simSolution = null;
  clearedView = 'table';
  if (clearSigners) {
    selectedNodeIndices = new Set<number>();
  }
  setTamperResult(null);
  renderAll();
  if (clearSigners) {
    updateDraftCiphertextPreview();
  }
}

function computeAggregatedCommitteeKey(identity: Hex) {
  const chosenShares = [...selectedNodeIndices]
    .sort((a, b) => a - b)
    .map((idx) => {
      const share = committee.shares[idx - 1];
      if (!share) throw new Error(`Missing share for node ${idx}`);
      return share;
    });

  const partials = chosenShares.map((s) => producePartialDecryptionKey(s, identity));
  for (const p of partials) {
    const share = committee.shares[p.index - 1];
    if (!share || !verifyPartialDecryptionKey(p, identity, share.publicKey)) {
      throw new Error(`Partial verification failed for node #${p.index}`);
    }
  }

  return aggregateDecryptionKey({
    identity,
    partials,
    threshold: committee.threshold,
    masterPublicKey: committee.masterPublicKey,
  });
}

function runSimUnsealAndClear(): void {
  if (simEntries.length === 0 || selectedNodeIndices.size < committee.threshold) {
    return;
  }

  const wasOpen = !simSolution;
  const tUnseal0 = performance.now();
  const aggregated = computeAggregatedCommitteeKey(auctionIdentity);
  simLastUnsealMs = performance.now() - tUnseal0;

  const tClear0 = performance.now();
  simSolution = solveUniformClearing({
    config: {
      auctionId,
      saleSupply: SIM_SALE_SUPPLY,
      floorPrice: SIM_FLOOR_PRICE,
      bondBps: SIM_BOND_BPS,
    },
    bids: simEntries.map((e) => e.bid),
    decryptionKey: aggregated.decryptionKey,
    tieBreakSeed: aggregated.tieBreakSeed,
  });
  simLastClearMs = performance.now() - tClear0;

  simUnsealedKey = aggregated.decryptionKey;
  simTieBreakSeed = aggregated.tieBreakSeed;
  if (wasOpen) {
    clearedView = 'table';
  }

  renderAll();
}

function runCca2TamperTest(): void {
  const key = activeUnsealedKey();
  const list = activeEntries();
  if (!key || list.length === 0) return;
  const target = list.find((e) => !e.isGrieferInjected) ?? list[0];
  if (!target) return;

  const raw = hexToBytes(target.bid.ciphertext);
  raw[130] = (raw[130] ?? 0) ^ 0x01;
  const mutated = bytesToHex(raw);

  const decrypted = decryptBid({
    ciphertext: mutated,
    decryptionKey: key,
  });

  if (!decrypted.ok) {
    setTamperResult(
      `CCA2 passed: 1-bit flip in Bid #${displayBidNum(target.bid.bidId)} failed FO verification (${decrypted.reason}). ${activeBondBps() / 100}% bond slashable.`,
      'ok',
    );
  } else {
    setTamperResult('Unexpected: tampered ciphertext decrypted.', 'err');
  }
}

// --- Live Robinhood Testnet RPC & Wallet Helpers ---
async function readContractWithFallback<T>(fn: (client: ReturnType<typeof createPublicClient>) => Promise<T>): Promise<T> {
  try {
    return await fn(rpcClient);
  } catch (rpcErr) {
    if (window.ethereum) {
      const chainIdHex = (await window.ethereum.request({ method: 'eth_chainId' }).catch(() => '')) as string;
      if (chainIdHex.toLowerCase() === CHAIN_ID_HEX) {
        const walletClient = createPublicClient({ transport: custom(window.ethereum) });
        return await fn(walletClient);
      }
    }
    throw rpcErr;
  }
}

async function ensureTestnetWalletReady(): Promise<Address> {
  if (!window.ethereum) {
    throw new Error('No EIP-1193 wallet detected. Install MetaMask or Rabby, or switch to Browser BLS12-381 mode.');
  }

  if (!connectedWallet) {
    const accounts = (await window.ethereum.request({ method: 'eth_requestAccounts' })) as string[];
    const first = accounts[0];
    if (!first) throw new Error('No wallet account authorized.');
    connectedWallet = getAddress(first);
  }

  const currentChain = (await window.ethereum.request({ method: 'eth_chainId' })) as string;
  if (currentChain.toLowerCase() !== CHAIN_ID_HEX) {
    try {
      await window.ethereum.request({
        method: 'wallet_switchEthereumChain',
        params: [{ chainId: CHAIN_ID_HEX }],
      });
    } catch (switchErr) {
      const code = (switchErr as { code?: number })?.code;
      if (code === 4902) {
        await window.ethereum.request({
          method: 'wallet_addEthereumChain',
          params: [
            {
              chainId: CHAIN_ID_HEX,
              chainName: 'Robinhood Chain Testnet',
              nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 },
              rpcUrls: [ROBINHOOD_TESTNET_RPC],
              blockExplorerUrls: [ROBINHOOD_TESTNET_EXPLORER],
            },
          ],
        });
      } else {
        throw new Error('Please switch your wallet to Robinhood Chain Testnet.');
      }
    }
  }

  return connectedWallet;
}

interface RawTxReceipt {
  status: string;
  gasUsed?: string;
  transactionHash: string;
  logs?: Array<{ address: string; topics: Hex[]; data: Hex }>;
}

async function waitForReceipt(txHash: Hex): Promise<RawTxReceipt> {
  const deadline = Date.now() + 90_000;
  while (Date.now() < deadline) {
    let receipt: RawTxReceipt | null = null;
    if (window.ethereum) {
      try {
        receipt = (await window.ethereum.request({
          method: 'eth_getTransactionReceipt',
          params: [txHash],
        })) as RawTxReceipt | null;
      } catch {
        // Fallback to HTTP RPC
      }
    }
    if (!receipt) {
      try {
        const viemReceipt = await rpcClient.getTransactionReceipt({ hash: txHash });
        receipt = {
          status: viemReceipt.status === 'success' ? '0x1' : '0x0',
          gasUsed: `0x${viemReceipt.gasUsed.toString(16)}`,
          transactionHash: viemReceipt.transactionHash,
          logs: viemReceipt.logs.map((l) => ({
            address: l.address,
            topics: [...l.topics] as Hex[],
            data: l.data,
          })),
        };
      } catch {
        // Not mined yet
      }
    }

    if (receipt) {
      if (receipt.status !== '0x1') {
        throw new Error(`Transaction reverted on-chain (${shortHex(txHash, 12, 8)}).`);
      }
      return receipt;
    }
    await sleep(900);
  }
  throw new Error(`Timed out waiting for receipt (${shortHex(txHash, 12, 8)}). Click Refresh shortly.`);
}

async function sendWalletTxAndWait(params: {
  to: Address;
  data: Hex;
  stepLabel: string;
}): Promise<{ txHash: Hex; receipt: RawTxReceipt }> {
  const from = await ensureTestnetWalletReady();
  testnetState.txMessage = `${params.stepLabel}: sign in wallet...`;
  setTestnetStatus(`${params.stepLabel}: waiting for wallet signature...`, 'neutral');
  renderTestnetControls();
  renderCommittee();

  const txHash = (await window.ethereum!.request({
    method: 'eth_sendTransaction',
    params: [{ from, to: params.to, data: params.data }],
  })) as Hex;

  testnetState.txMessage = `${params.stepLabel}: confirming...`;
  setTestnetStatus(
    `${escapeHtml(params.stepLabel)}: confirming ${txLinkHtml(txHash)}...`,
    'neutral',
    true,
  );
  renderTestnetControls();
  renderCommittee();

  const receipt = await waitForReceipt(txHash);
  return { txHash, receipt };
}

async function runLockedTestnetTx(
  action: TxAction,
  fn: () => Promise<void>,
  claimBidId: number | null = null,
): Promise<void> {
  if (testnetState.txBusy) return;
  testnetState.txBusy = true;
  testnetState.txAction = action;
  testnetState.txClaimBidId = claimBidId;
  testnetState.txMessage = 'Preparing transaction...';
  renderAll();
  try {
    await fn();
  } catch (err) {
    setTestnetStatus(formatErr(err), 'err');
  } finally {
    testnetState.txBusy = false;
    testnetState.txAction = null;
    testnetState.txClaimBidId = null;
    testnetState.txMessage = null;
    renderAll();
  }
}

async function connectWallet(): Promise<void> {
  await runLockedTestnetTx('connect', async () => {
    await ensureTestnetWalletReady();
    setTestnetStatus(null);
    await syncTestnetState({ autoSelectLatest: true });
  });
}

async function fetchSealedBidLogs(
  clearing: Address,
  targetAuctionId: bigint,
  fromBlock: bigint,
  toBlock: bigint,
): Promise<Map<number, { bidder: Address; escrowAmount: bigint; fromMargin: boolean; ciphertextHash: Hex; ciphertext: Hex }>> {
  const map = new Map<
    number,
    { bidder: Address; escrowAmount: bigint; fromMargin: boolean; ciphertextHash: Hex; ciphertext: Hex }
  >();
  if (toBlock < fromBlock) return map;

  const start = fromBlock > 5n ? fromBlock - 5n : 0n;
  let cursor = start;
  const maxEnd = toBlock;

  while (cursor <= maxEnd) {
    const chunkEnd = cursor + LOG_CHUNK_SIZE - 1n < maxEnd ? cursor + LOG_CHUNK_SIZE - 1n : maxEnd;
    try {
      const logs = await readContractWithFallback((client) =>
        client.getLogs({
          address: clearing,
          event: SEALED_BID_SUBMITTED_EVENT,
          args: { auctionId: targetAuctionId },
          fromBlock: cursor,
          toBlock: chunkEnd,
        }),
      );
      for (const log of logs) {
        const args = log.args;
        if (
          args.bidId !== undefined &&
          args.bidder &&
          args.escrowAmount !== undefined &&
          args.fromMargin !== undefined &&
          args.ciphertextHash &&
          args.ciphertext
        ) {
          map.set(Number(args.bidId), {
            bidder: getAddress(args.bidder),
            escrowAmount: args.escrowAmount,
            fromMargin: args.fromMargin,
            ciphertextHash: args.ciphertextHash,
            ciphertext: args.ciphertext,
          });
        }
      }
    } catch {
      // Ignore individual chunk errors; fallback reads contract bids() mapping + local cache
    }
    cursor = chunkEnd + 1n;
  }

  return map;
}

async function syncTestnetState(options?: { autoSelectLatest?: boolean; silent?: boolean }): Promise<void> {
  if (syncInFlight) return;
  syncInFlight = true;
  if (!options?.silent) {
    testnetState.loading = true;
    renderTestnetControls();
  }

  try {
    const [currentBlock, nextId, marginVault, latestBlock] = await Promise.all([
      readContractWithFallback((c) =>
        c.readContract({
          address: clearingAddress,
          abi: SEALED_BID_CLEARING_ABI,
          functionName: 'currentBlockNumber',
        }),
      ),
      readContractWithFallback((c) =>
        c.readContract({
          address: clearingAddress,
          abi: SEALED_BID_CLEARING_ABI,
          functionName: 'nextAuctionId',
        }),
      ),
      readContractWithFallback((c) =>
        c.readContract({
          address: clearingAddress,
          abi: SEALED_BID_CLEARING_ABI,
          functionName: 'MARGIN_VAULT',
        }),
      ),
      readContractWithFallback((c) => c.getBlock({ blockTag: 'latest' })).catch(() => null),
    ]);

    testnetState.currentBlock = currentBlock;
    testnetState.latestBlockTimestamp = latestBlock?.timestamp ?? BigInt(Math.floor(Date.now() / 1000));
    testnetState.nextAuctionId = nextId;
    testnetState.marginVault = getAddress(marginVault);

    if (nextId > 0n) {
      auctionId = nextId;
    }

    const rawAuction = await readContractWithFallback((c) =>
      c.readContract({
        address: clearingAddress,
        abi: SEALED_BID_CLEARING_ABI,
        functionName: 'getAuction',
        args: [auctionId],
      }),
    );

    const auction: OnChainAuction = {
      issuer: getAddress(rawAuction.issuer),
      saleToken: getAddress(rawAuction.saleToken),
      paymentToken: getAddress(rawAuction.paymentToken),
      complianceHook: getAddress(rawAuction.complianceHook),
      autoLpRecipient: getAddress(rawAuction.autoLpRecipient),
      saleSupply: rawAuction.saleSupply,
      floorPrice: rawAuction.floorPrice,
      minEscrow: rawAuction.minEscrow,
      keeperBond: rawAuction.keeperBond,
      totalEscrowed: rawAuction.totalEscrowed,
      openBlock: rawAuction.openBlock,
      closeBlock: rawAuction.closeBlock,
      unsealTimeoutBlocks: rawAuction.unsealTimeoutBlocks,
      challengePeriod: Number(rawAuction.challengePeriod),
      bidCount: Number(rawAuction.bidCount),
      bondBps: Number(rawAuction.bondBps),
      feeBps: Number(rawAuction.feeBps),
      autoLpBps: Number(rawAuction.autoLpBps),
      state: Number(rawAuction.state),
      bidsRoot: rawAuction.bidsRoot,
      tieBreakSeed: rawAuction.tieBreakSeed,
      decryptionKey: rawAuction.decryptionKey,
    };

    testnetState.auction = auction.state === 0 ? null : auction;

    if (auction.state !== 0) {
      const [identityHex, proposalTuple] = await Promise.all([
        readContractWithFallback((c) =>
          c.readContract({
            address: clearingAddress,
            abi: SEALED_BID_CLEARING_ABI,
            functionName: 'computeAuctionIdentity',
            args: [auctionId],
          }),
        ),
        auction.state >= 3
          ? readContractWithFallback((c) =>
              c.readContract({
                address: clearingAddress,
                abi: SEALED_BID_CLEARING_ABI,
                functionName: 'proposals',
                args: [auctionId],
              }),
            )
          : Promise.resolve(null),
      ]);

      testnetState.onChainIdentity = identityHex;
      testnetState.proposal = proposalTuple
        ? {
            keeper: getAddress(proposalTuple[0]),
            proposedAt: proposalTuple[1],
            clearingPrice: proposalTuple[2],
            totalTokensAllocated: proposalTuple[3],
            totalPaymentCollected: proposalTuple[4],
            totalSlashedBonds: proposalTuple[5],
            allocationsRoot: proposalTuple[6],
          }
        : null;

      // Load real bids from chain events + bids() mapping
      const onChainEntries: UiBidEntry[] = [];
      if (auction.bidCount > 0) {
        const logUpper = currentBlock < auction.closeBlock + 20n ? currentBlock : auction.closeBlock + 20n;
        const logMap = await fetchSealedBidLogs(clearingAddress, auctionId, auction.openBlock, logUpper);

        const bidRecordPromises = Array.from({ length: auction.bidCount }, (_, i) =>
          readContractWithFallback((c) =>
            c.readContract({
              address: clearingAddress,
              abi: SEALED_BID_CLEARING_ABI,
              functionName: 'bids',
              args: [auctionId, i],
            }),
          ),
        );
        const bidRecords = await Promise.all(bidRecordPromises);

        for (let i = 0; i < auction.bidCount; i++) {
          const rec = bidRecords[i]!;
          const logHit = logMap.get(i);
          const meta = loadBidMeta(clearingAddress, auctionId, i);
          const bidder = getAddress(rec[0]);
          const escrowAmount = rec[1];
          const fromMargin = rec[2];
          const claimed = rec[3];
          const ciphertextHash = rec[4];
          const ciphertext = (logHit?.ciphertext ?? meta?.ciphertext ?? ('0x' as Hex)) as Hex;

          const isYou = connectedWallet && bidder.toLowerCase() === connectedWallet.toLowerCase();
          const label = meta?.label ?? (isYou ? `Your Wallet (${shortHex(bidder, 6, 4)})` : `Bidder ${shortHex(bidder, 6, 4)}`);

          onChainEntries.push({
            bid: {
              bidId: i,
              bidder,
              escrowAmount,
              fromMargin,
              ciphertext,
            },
            label,
            ciphertextHash,
            encryptMs: 0,
            isGrieferInjected: Boolean(meta?.isGriefer),
            claimed,
          });
        }
      }
      testnetState.entries = onChainEntries;

      // If unsealed / proposed / finalized on-chain, solve deterministically from on-chain key
      if (auction.state >= 2 && auction.state <= 4 && auction.decryptionKey && auction.decryptionKey.length > 2) {
        const allCiphertextsPresent = onChainEntries.every((e) => e.bid.ciphertext.length >= 450);
        if (allCiphertextsPresent) {
          testnetState.solution = solveUniformClearing({
            config: {
              auctionId,
              saleSupply: auction.saleSupply,
              floorPrice: auction.floorPrice,
              bondBps: auction.bondBps,
            },
            bids: onChainEntries.map((e) => e.bid),
            decryptionKey: auction.decryptionKey,
            tieBreakSeed: auction.tieBreakSeed,
          });
        } else {
          testnetState.solution = null;
        }
      } else {
        testnetState.solution = null;
      }
    } else {
      testnetState.onChainIdentity = null;
      testnetState.proposal = null;
      testnetState.entries = [];
      testnetState.solution = null;
    }

    // Fetch wallet balances if connected
    const paymentToken = auction.state !== 0 ? auction.paymentToken : DEFAULT_TUSDG_ADDRESS;
    const saleToken = auction.state !== 0 ? auction.saleToken : DEFAULT_BPREIPO_ADDRESS;

    if (connectedWallet) {
      const [tusdgBal, marginBal, bpreipoBal] = await Promise.all([
        readContractWithFallback((c) =>
          c.readContract({
            address: paymentToken,
            abi: ERC20_ABI,
            functionName: 'balanceOf',
            args: [connectedWallet!],
          }),
        ).catch(() => null),
        readContractWithFallback((c) =>
          c.readContract({
            address: testnetState.marginVault,
            abi: MARGIN_VAULT_ABI,
            functionName: 'availableBalance',
            args: [connectedWallet!, paymentToken],
          }),
        ).catch(() => null),
        readContractWithFallback((c) =>
          c.readContract({
            address: saleToken,
            abi: ERC20_ABI,
            functionName: 'balanceOf',
            args: [connectedWallet!],
          }),
        ).catch(() => null),
      ]);
      testnetState.walletTusdg = tusdgBal;
      testnetState.walletMargin = marginBal;
      testnetState.walletBpreipo = bpreipoBal;
    } else {
      testnetState.walletTusdg = null;
      testnetState.walletMargin = null;
      testnetState.walletBpreipo = null;
    }

    testnetState.error = null;
  } catch (err) {
    testnetState.error = formatErr(err);
    if (!options?.silent) {
      setTestnetStatus(`RPC read error: ${testnetState.error}`, 'err');
    }
  } finally {
    testnetState.loading = false;
    syncInFlight = false;
    if (executionMode === 'testnet') {
      const prevIdentity = auctionIdentity;
      recomputeIdentity();
      if (prevIdentity !== auctionIdentity) {
        updateDraftCiphertextPreview();
      }
      renderAll();
    }
  }
}

async function mintTestnetUsdg(): Promise<void> {
  await runLockedTestnetTx('mint', async () => {
    const paymentToken = testnetState.auction?.paymentToken ?? DEFAULT_TUSDG_ADDRESS;
    const mintAmount = 10_000_000n * USDG;
    const data = encodeFunctionData({
      abi: ERC20_ABI,
      functionName: 'faucet',
      args: [mintAmount],
    });
    const { txHash } = await sendWalletTxAndWait({
      to: paymentToken,
      data,
      stepLabel: 'Mint 10M tUSDG',
    });
    setTestnetStatus(`Minted 10,000,000 tUSDG! Tx: ${txLinkHtml(txHash)}`, 'ok', true);
    await syncTestnetState();
  });
}

async function createTestnetAuction(): Promise<void> {
  await runLockedTestnetTx('create', async () => {
    const wallet = await ensureTestnetWalletReady();
    const saleToken = DEFAULT_BPREIPO_ADDRESS;
    const paymentToken = DEFAULT_TUSDG_ADDRESS;

    const [bal, curBlock] = await Promise.all([
      readContractWithFallback((c) =>
        c.readContract({
          address: saleToken,
          abi: ERC20_ABI,
          functionName: 'balanceOf',
          args: [wallet],
        }),
      ),
      readContractWithFallback((c) =>
        c.readContract({
          address: clearingAddress,
          abi: SEALED_BID_CLEARING_ABI,
          functionName: 'currentBlockNumber',
        }),
      ),
    ]);

    if (bal === 0n) {
      throw new Error(
        `Wallet ${shortHex(wallet, 6, 4)} holds 0 bPREIPO (${shortHex(saleToken, 8, 6)}). Switch to the deployer wallet holding bPREIPO, or select an existing open Auction ID.`,
      );
    }

    const saleSupply = bal >= 1_000_000n * TOKEN ? 1_000_000n * TOKEN : bal;

    const allowance = await readContractWithFallback((c) =>
      c.readContract({
        address: saleToken,
        abi: ERC20_ABI,
        functionName: 'allowance',
        args: [wallet, clearingAddress],
      }),
    );

    if (allowance < saleSupply) {
      const approveData = encodeFunctionData({
        abi: ERC20_ABI,
        functionName: 'approve',
        args: [clearingAddress, saleSupply],
      });
      await sendWalletTxAndWait({
        to: saleToken,
        data: approveData,
        stepLabel: `Step 1/2 Approve ${fmtShortTokens(saleSupply)} bPREIPO`,
      });
    }

    const openBlock = curBlock;
    const closeBlock = curBlock + TESTNET_DEFAULT_DURATION_BLOCKS;

    const createData = encodeFunctionData({
      abi: SEALED_BID_CLEARING_ABI,
      functionName: 'createAuction',
      args: [
        {
          saleToken,
          paymentToken,
          saleSupply,
          floorPrice: 1n * USDG,
          minEscrow: 1_000n * USDG,
          keeperBond: 0n,
          openBlock,
          closeBlock,
          unsealTimeoutBlocks: 100_000n,
          challengePeriod: 0,
          bondBps: 200,
          feeBps: 75,
          autoLpBps: 2500,
          autoLpRecipient: wallet,
          complianceHook: zeroAddress,
        },
      ],
    });

    const { txHash } = await sendWalletTxAndWait({
      to: clearingAddress,
      data: createData,
      stepLabel: 'Create Live Sealed-Bid Auction',
    });

    const latestId = await readContractWithFallback((c) =>
      c.readContract({
        address: clearingAddress,
        abi: SEALED_BID_CLEARING_ABI,
        functionName: 'nextAuctionId',
      }),
    );
    if (latestId > 0n) {
      auctionId = latestId;
    }
    testnetState.unsealGasUsed = null;
    setTestnetStatus(
      `Auction #${auctionId} created (${fmtShortTokens(saleSupply)} bPREIPO, open ~2 min until L2 block #${closeBlock.toLocaleString('en-US')})! Tx: ${txLinkHtml(txHash)}`,
      'ok',
      true,
    );
    await syncTestnetState();
  });
}

async function submitTestnetBid(params: {
  label: string;
  maxPriceUsdg: bigint;
  quantityTokens: bigint;
  escrowUsdg: bigint;
  fromMargin: boolean;
  tamper?: boolean;
  precomputed?: { ciphertext: Hex; encryptMs: number };
}): Promise<void> {
  await runLockedTestnetTx('bid', async () => {
    const wallet = await ensureTestnetWalletReady();
    await syncTestnetState({ silent: true });

    const a = testnetState.auction;
    if (!a || a.state !== 1) {
      throw new Error(`Auction #${auctionId} is not open on-chain. Create a live auction or select an open Auction ID.`);
    }
    if (testnetState.currentBlock < a.openBlock) {
      throw new Error(
        `Auction #${auctionId} has not opened yet (opens at L2 block #${a.openBlock.toLocaleString('en-US')}).`,
      );
    }
    if (testnetState.currentBlock >= a.closeBlock) {
      throw new Error(
        `Auction #${auctionId} already closed at L2 block #${a.closeBlock.toLocaleString('en-US')}. Unseal it on-chain or create a new auction.`,
      );
    }
    if (params.escrowUsdg < a.minEscrow) {
      throw new Error(`Escrow must be at least ${fmtUsdg(a.minEscrow)} (auction minEscrow).`);
    }

    const identity = testnetState.onChainIdentity;
    if (!identity) {
      throw new Error('Could not resolve on-chain auctionIdentity.');
    }

    // Encrypt ciphertext against the exact on-chain auctionIdentity
    let ciphertext: Hex;
    let encryptMs: number;
    if (params.precomputed && !params.tamper) {
      ciphertext = params.precomputed.ciphertext;
      encryptMs = params.precomputed.encryptMs;
    } else {
      const saltBytes = bytesToHex(crypto.getRandomValues(new Uint8Array(32)));
      const t0 = performance.now();
      const enc = encryptBid({
        masterPublicKey: committee.masterPublicKey,
        auctionIdentity: identity,
        bid: {
          maxPrice: params.maxPriceUsdg,
          quantity: params.quantityTokens,
          salt: saltBytes,
        },
      });
      encryptMs = performance.now() - t0;
      ciphertext = enc.ciphertext;
    }

    if (params.tamper) {
      const raw = hexToBytes(ciphertext);
      const lastIdx = raw.length - 1;
      raw[lastIdx] = (raw[lastIdx] ?? 0) ^ 0xff;
      ciphertext = bytesToHex(raw);
    }

    // Ensure tUSDG balance + approval (+ MarginVault deposit if fromMargin)
    const paymentToken = a.paymentToken;
    const vaultAddr = testnetState.marginVault;

    if (params.fromMargin) {
      const avail = await readContractWithFallback((c) =>
        c.readContract({
          address: vaultAddr,
          abi: MARGIN_VAULT_ABI,
          functionName: 'availableBalance',
          args: [wallet, paymentToken],
        }),
      );
      if (avail < params.escrowUsdg) {
        const shortfall = params.escrowUsdg - avail;
        const bal = await readContractWithFallback((c) =>
          c.readContract({
            address: paymentToken,
            abi: ERC20_ABI,
            functionName: 'balanceOf',
            args: [wallet],
          }),
        );
        if (bal < shortfall) {
          throw new Error(
            `Insufficient tUSDG balance (${fmtUsdg(bal)}). Need ${fmtUsdg(shortfall)} more to fund MarginVault. Click "Mint 10M tUSDG" above.`,
          );
        }
        const vaultAllow = await readContractWithFallback((c) =>
          c.readContract({
            address: paymentToken,
            abi: ERC20_ABI,
            functionName: 'allowance',
            args: [wallet, vaultAddr],
          }),
        );
        if (vaultAllow < shortfall) {
          const approveData = encodeFunctionData({
            abi: ERC20_ABI,
            functionName: 'approve',
            args: [vaultAddr, shortfall],
          });
          await sendWalletTxAndWait({
            to: paymentToken,
            data: approveData,
            stepLabel: `Approve ${fmtUsdg(shortfall)} tUSDG for MarginVault`,
          });
        }
        const depositData = encodeFunctionData({
          abi: MARGIN_VAULT_ABI,
          functionName: 'deposit',
          args: [paymentToken, shortfall],
        });
        await sendWalletTxAndWait({
          to: vaultAddr,
          data: depositData,
          stepLabel: `Deposit ${fmtUsdg(shortfall)} tUSDG into MarginVault`,
        });
      }
    } else {
      const bal = await readContractWithFallback((c) =>
        c.readContract({
          address: paymentToken,
          abi: ERC20_ABI,
          functionName: 'balanceOf',
          args: [wallet],
        }),
      );
      if (bal < params.escrowUsdg) {
        throw new Error(
          `Insufficient tUSDG balance (${fmtUsdg(bal)}). Need ${fmtUsdg(params.escrowUsdg)}. Click "Mint 10M tUSDG" above.`,
        );
      }
      const allow = await readContractWithFallback((c) =>
        c.readContract({
          address: paymentToken,
          abi: ERC20_ABI,
          functionName: 'allowance',
          args: [wallet, clearingAddress],
        }),
      );
      if (allow < params.escrowUsdg) {
        const approveData = encodeFunctionData({
          abi: ERC20_ABI,
          functionName: 'approve',
          args: [clearingAddress, params.escrowUsdg],
        });
        await sendWalletTxAndWait({
          to: paymentToken,
          data: approveData,
          stepLabel: `Approve ${fmtUsdg(params.escrowUsdg)} tUSDG`,
        });
      }
    }

    const fnName = params.fromMargin ? 'submitSealedBidFromMargin' : 'submitSealedBid';
    const bidData = encodeFunctionData({
      abi: SEALED_BID_CLEARING_ABI,
      functionName: fnName,
      args: [auctionId, params.escrowUsdg, ciphertext],
    });

    const { txHash, receipt } = await sendWalletTxAndWait({
      to: clearingAddress,
      data: bidData,
      stepLabel: params.fromMargin ? 'Submit Margin Bid' : 'Submit Sealed Bid',
    });

    // Extract confirmed bidId from SealedBidSubmitted log to save label/ciphertext metadata
    let confirmedBidId: number | null = null;
    for (const log of receipt.logs ?? []) {
      if (log.address.toLowerCase() !== clearingAddress.toLowerCase()) continue;
      try {
        const decoded = decodeEventLog({
          abi: [SEALED_BID_SUBMITTED_EVENT],
          data: log.data,
          topics: log.topics as [Hex, ...Hex[]],
        });
        if (decoded.eventName === 'SealedBidSubmitted' && decoded.args.bidId !== undefined) {
          confirmedBidId = Number(decoded.args.bidId);
          break;
        }
      } catch {
        // Not SealedBidSubmitted
      }
    }

    if (confirmedBidId !== null) {
      saveBidMeta(clearingAddress, auctionId, confirmedBidId, {
        label: params.label,
        ciphertext,
        isGriefer: Boolean(params.tamper),
      });
    }

    $('last-ct-box').classList.remove('hidden');
    $('last-ct-ms').textContent = `${encryptMs.toFixed(1)} ms`;
    $('last-ct-hex').textContent = ciphertext;

    setTestnetStatus(
      `Bid${confirmedBidId !== null ? ` #${displayBidNum(confirmedBidId)}` : ''} confirmed on-chain. Tx: ${txLinkHtml(txHash)}`,
      'ok',
      true,
    );
    await syncTestnetState();
    updateDraftCiphertextPreview();
  });
}

async function unsealTestnetAuction(): Promise<void> {
  await runLockedTestnetTx('unseal', async () => {
    const a = testnetState.auction;
    if (!a || a.state !== 1) {
      throw new Error('Auction is not in Open state.');
    }
    if (testnetState.currentBlock < a.closeBlock) {
      const rem = a.closeBlock - testnetState.currentBlock;
      throw new Error(`Cannot unseal before L2 close block #${a.closeBlock.toLocaleString('en-US')} (${rem} blocks remaining).`);
    }
    if (selectedNodeIndices.size < committee.threshold) {
      throw new Error(`Select at least ${committee.threshold} of ${committee.totalNodes} committee signers first.`);
    }
    const identity = testnetState.onChainIdentity;
    if (!identity) {
      throw new Error('Missing on-chain auctionIdentity.');
    }

    const aggregated = computeAggregatedCommitteeKey(identity);
    const data = encodeFunctionData({
      abi: SEALED_BID_CLEARING_ABI,
      functionName: 'unsealAuctionWithWitness',
      args: [auctionId, aggregated.decryptionKey, aggregated.witness.yHi, aggregated.witness.yLo],
    });

    const { txHash, receipt } = await sendWalletTxAndWait({
      to: clearingAddress,
      data,
      stepLabel: 'Unseal Auction',
    });

    if (receipt.gasUsed) {
      testnetState.unsealGasUsed = BigInt(receipt.gasUsed);
    }

    setTestnetStatus(
      `Auction #${auctionId} unsealed on-chain via EIP-2537 0x0f (${testnetState.unsealGasUsed ? `${Number(testnetState.unsealGasUsed).toLocaleString('en-US')} gas` : 'verified'})! Tx: ${txLinkHtml(txHash)}`,
      'ok',
      true,
    );
    await syncTestnetState();
  });
}

async function proposeTestnetClearing(): Promise<void> {
  await runLockedTestnetTx('settle', async () => {
    const wallet = await ensureTestnetWalletReady();
    const a = testnetState.auction;
    const sol = testnetState.solution;
    if (!a || a.state !== 2) {
      throw new Error('Auction must be Unsealed before settling.');
    }
    if (!sol) {
      throw new Error('Unable to solve clearing locally (missing ciphertext data).');
    }

    if (a.keeperBond > 0n) {
      const allow = await readContractWithFallback((c) =>
        c.readContract({
          address: a.paymentToken,
          abi: ERC20_ABI,
          functionName: 'allowance',
          args: [wallet, clearingAddress],
        }),
      );
      if (allow < a.keeperBond) {
        const approveData = encodeFunctionData({
          abi: ERC20_ABI,
          functionName: 'approve',
          args: [clearingAddress, a.keeperBond],
        });
        await sendWalletTxAndWait({
          to: a.paymentToken,
          data: approveData,
          stepLabel: `Approve ${fmtUsdg(a.keeperBond)} Keeper Bond`,
        });
      }
    }

    const autoFinalize = a.challengePeriod === 0;
    const proposeData = encodeFunctionData({
      abi: SEALED_BID_CLEARING_ABI,
      functionName: 'proposeClearing',
      args: [
        auctionId,
        {
          clearingPrice: sol.clearingPrice,
          totalTokensAllocated: sol.totalTokensAllocated,
          totalPaymentCollected: sol.totalPaymentCollected,
          totalSlashedBonds: sol.totalSlashedBonds,
          allocationsRoot: sol.allocationsRoot,
        },
      ],
    });

    const { txHash: proposeTxHash } = await sendWalletTxAndWait({
      to: clearingAddress,
      data: proposeData,
      stepLabel: autoFinalize ? 'Step 1/2: Post Clearing Root' : 'Post Clearing Root',
    });

    if (autoFinalize) {
      try {
        const finalizeData = encodeFunctionData({
          abi: SEALED_BID_CLEARING_ABI,
          functionName: 'finalizeClearing',
          args: [auctionId],
        });
        const { txHash: finalizeTxHash } = await sendWalletTxAndWait({
          to: clearingAddress,
          data: finalizeData,
          stepLabel: 'Step 2/2: Finalize Settlement',
        });
        setTestnetStatus(
          `Auction #${auctionId} settled at ${sol.clearingPrice > 0n ? fmtPrice(sol.clearingPrice) : '$0.00'} tUSDG! Claim allocations & refunds below. Tx: ${txLinkHtml(finalizeTxHash)}`,
          'ok',
          true,
        );
        await syncTestnetState();
        return;
      } catch (finalizeErr) {
        await syncTestnetState({ silent: true });
        throw new Error(
          `Clearing root posted (${shortHex(proposeTxHash, 10, 6)}), but finalization was not completed: ${formatErr(finalizeErr)} Click "Finalize Settlement" to finish.`,
        );
      }
    }

    setTestnetStatus(
      `Clearing root posted on-chain at ${sol.clearingPrice > 0n ? fmtPrice(sol.clearingPrice) : '$0.00'} tUSDG! Tx: ${txLinkHtml(proposeTxHash)}`,
      'ok',
      true,
    );
    await syncTestnetState();
  });
}

async function finalizeTestnetClearing(): Promise<void> {
  await runLockedTestnetTx('finalize', async () => {
    const a = testnetState.auction;
    if (!a || a.state !== 3) {
      throw new Error('Auction must have a posted clearing root to finalize.');
    }
    const data = encodeFunctionData({
      abi: SEALED_BID_CLEARING_ABI,
      functionName: 'finalizeClearing',
      args: [auctionId],
    });
    const { txHash } = await sendWalletTxAndWait({
      to: clearingAddress,
      data,
      stepLabel: 'Finalize Settlement',
    });
    setTestnetStatus(
      `Auction #${auctionId} settled on-chain! Claim allocations & refunds below. Tx: ${txLinkHtml(txHash)}`,
      'ok',
      true,
    );
    await syncTestnetState();
  });
}

async function claimTestnetAllocation(bidId: number): Promise<void> {
  await runLockedTestnetTx('claim', async () => {
    const a = testnetState.auction;
    const sol = testnetState.solution;
    if (!a || a.state !== 4 || !sol) {
      throw new Error('Auction must be Finalized on-chain before claiming.');
    }
    const o = sol.outcomes[bidId];
    if (!o) throw new Error(`Missing allocation outcome for Bid #${displayBidNum(bidId)}.`);

    const data = encodeFunctionData({
      abi: SEALED_BID_CLEARING_ABI,
      functionName: 'claimAllocation',
      args: [
        {
          auctionId: o.auctionId,
          bidId: o.bidId,
          tokensAllocated: o.tokensAllocated,
          paymentSpent: o.paymentSpent,
          bondSlashed: o.bondSlashed,
          refundAmount: o.refundAmount,
        },
        [...o.merkleProof],
      ],
    });

    const { txHash } = await sendWalletTxAndWait({
      to: clearingAddress,
      data,
      stepLabel: `Claim Bid #${displayBidNum(bidId)} On-Chain`,
    });

    $('proof-modal-backdrop').classList.add('hidden');
    setTestnetStatus(
      `Bid #${displayBidNum(bidId)} claimed on-chain (${fmtTokens(o.tokensAllocated)} bPREIPO, ${fmtUsdg(o.refundAmount)} refund)! Tx: ${txLinkHtml(txHash)}`,
      'ok',
      true,
    );
    await syncTestnetState();
  }, bidId);
}

async function claimTestnetCancelledRefund(bidId: number): Promise<void> {
  await runLockedTestnetTx('claim', async () => {
    const a = testnetState.auction;
    if (!a || a.state !== 5) {
      throw new Error('Auction is not cancelled.');
    }
    const data = encodeFunctionData({
      abi: SEALED_BID_CLEARING_ABI,
      functionName: 'claimCancelledRefund',
      args: [auctionId, bidId],
    });
    const { txHash } = await sendWalletTxAndWait({
      to: clearingAddress,
      data,
      stepLabel: `Claim Cancelled Refund for Bid #${displayBidNum(bidId)}`,
    });
    setTestnetStatus(`Cancelled bid #${displayBidNum(bidId)} refunded! Tx: ${txLinkHtml(txHash)}`, 'ok', true);
    await syncTestnetState();
  }, bidId);
}

function startTestnetPolling(): void {
  stopTestnetPolling();
  testnetPollTimer = window.setInterval(() => {
    if (executionMode === 'testnet' && !testnetState.txBusy) {
      void syncTestnetState({ silent: true });
    }
  }, TESTNET_POLL_MS);
}

function stopTestnetPolling(): void {
  if (testnetPollTimer !== null) {
    window.clearInterval(testnetPollTimer);
    testnetPollTimer = null;
  }
}

// --- SVG Step Demand Curve ---
function renderDemandCurve(): void {
  const sol = activeSolution();
  if (!sol) {
    return;
  }

  const saleSupply = activeSaleSupply();
  const floorPrice = activeFloorPrice();

  const validBids = sol.outcomes
    .filter(
      (o): o is BidAllocationOutcome & { decryptedMaxPrice: bigint; decryptedQuantity: bigint } =>
        o.decryptedMaxPrice !== undefined && o.decryptedQuantity !== undefined && o.status !== 'SLASHED',
    )
    .sort((a, b) => (b.decryptedMaxPrice > a.decryptedMaxPrice ? 1 : b.decryptedMaxPrice < a.decryptedMaxPrice ? -1 : 0));

  const priceLevels: Array<{ price: number; qty: number }> = [];
  for (const b of validBids) {
    const p = Number(b.decryptedMaxPrice) / 1e6;
    const q = Number(b.decryptedQuantity / TOKEN);
    const prev = priceLevels[priceLevels.length - 1];
    if (prev && Math.abs(prev.price - p) < 1e-9) {
      prev.qty += q;
    } else {
      priceLevels.push({ price: p, qty: q });
    }
  }

  const supplyN = Math.max(1, Number(saleSupply / TOKEN));
  const totalDemand = priceLevels.reduce((s, l) => s + l.qty, 0);
  const maxQ = Math.max(supplyN * 1.45, totalDemand * 1.08, 1);
  const maxP = Math.max(3.5, ...priceLevels.map((l) => l.price * 1.15));
  const clearingP = Number(sol.clearingPrice) / 1e6;

  $('curve-title').textContent = `Step Demand Curve vs. ${fmtShortTokens(saleSupply)} Fixed Supply`;
  $('curve-summary').textContent =
    `Clearing P* = ${fmtPrice(sol.clearingPrice)} · Allocated ${fmtTokens(sol.totalTokensAllocated)} / ${fmtTokens(saleSupply)} bPREIPO`;

  const W = 680;
  const H = 248;
  const padL = 56;
  const padR = 24;
  const padT = 20;
  const padB = 46;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;

  const xOf = (q: number) => padL + (q / maxQ) * plotW;
  const yOf = (p: number) => padT + plotH - (p / maxP) * plotH;

  let cumQ = 0;
  let stepPath = '';
  let fillPath = '';
  for (const lvl of priceLevels) {
    const x1 = xOf(cumQ);
    const x2 = xOf(cumQ + lvl.qty);
    const y = yOf(lvl.price);
    stepPath += cumQ === 0 ? `M ${x1.toFixed(1)} ${y.toFixed(1)} ` : `L ${x1.toFixed(1)} ${y.toFixed(1)} `;
    stepPath += `L ${x2.toFixed(1)} ${y.toFixed(1)} `;
    cumQ += lvl.qty;
  }
  if (priceLevels.length > 0) {
    const endX = xOf(cumQ);
    const baseY = yOf(0);
    stepPath += `L ${endX.toFixed(1)} ${baseY.toFixed(1)}`;
    fillPath = `${stepPath} L ${xOf(0).toFixed(1)} ${baseY.toFixed(1)} Z`;
  }

  const supplyX = xOf(supplyN);
  const clearY = yOf(clearingP);
  const floorY = yOf(Number(floorPrice) / 1e6);

  const yStep = maxP <= 5 ? 1 : Math.ceil(maxP / 4);
  const yTicks: number[] = [];
  for (let t = 0; t <= maxP; t += yStep) yTicks.push(t);

  const xTicks = [0, 0.33, 0.66, 1].map((frac) => Math.round(maxQ * frac));
  const fmtAxisQ = (q: number) =>
    q >= 1_000_000 ? `${(q / 1_000_000).toFixed(q % 1_000_000 === 0 ? 0 : 1)}M` : q >= 1_000 ? `${Math.round(q / 1_000)}K` : String(q);

  const svg = $('demand-svg');
  svg.innerHTML = `
    <g font-family="var(--font-mono)" font-size="11" fill="var(--ink-muted)">
      ${yTicks
        .map(
          (t) => `
        <line x1="${padL}" y1="${yOf(t).toFixed(1)}" x2="${W - padR}" y2="${yOf(t).toFixed(1)}" stroke="var(--border)" stroke-width="1" />
        <text x="${padL - 8}" y="${(yOf(t) + 4).toFixed(1)}" text-anchor="end">$${t.toFixed(2)}</text>
      `,
        )
        .join('')}
      ${xTicks
        .map(
          (t) => `
        <text x="${xOf(t).toFixed(1)}" y="${H - 24}" text-anchor="middle">${fmtAxisQ(t)}</text>
      `,
        )
        .join('')}
      <text x="${padL + plotW / 2}" y="${H - 5}" text-anchor="middle" font-size="10.5" fill="var(--ink-muted)">Cumulative Demand (bPREIPO)</text>
    </g>

    ${fillPath ? `<path d="${fillPath}" fill="var(--cyan-soft)" opacity="0.9" />` : ''}
    ${stepPath ? `<path d="${stepPath}" fill="none" stroke="var(--cyan)" stroke-width="2.2" stroke-linejoin="miter" />` : ''}

    <line x1="${padL}" y1="${floorY.toFixed(1)}" x2="${W - padR}" y2="${floorY.toFixed(1)}" stroke="var(--border-strong)" stroke-dasharray="3 3" stroke-width="1" />
    <text x="${padL + 8}" y="${(floorY - 6).toFixed(1)}" text-anchor="start" font-family="var(--font-mono)" font-size="10.5" fill="var(--ink-muted)">Floor ${fmtPrice(floorPrice)}</text>

    <line x1="${supplyX.toFixed(1)}" y1="${padT}" x2="${supplyX.toFixed(1)}" y2="${yOf(0).toFixed(1)}" stroke="var(--ink-secondary)" stroke-dasharray="4 3" stroke-width="1.3" />
    <text x="${(supplyX + 6).toFixed(1)}" y="${(padT + 12).toFixed(1)}" font-family="var(--font-mono)" font-size="11" font-weight="600" fill="var(--ink-secondary)">Supply ${fmtShortTokens(saleSupply)}</text>

    ${
      sol.clearingPrice > 0n
        ? `
      <line x1="${padL}" y1="${clearY.toFixed(1)}" x2="${supplyX.toFixed(1)}" y2="${clearY.toFixed(1)}" stroke="var(--emerald)" stroke-dasharray="4 3" stroke-width="1.4" />
      <circle cx="${supplyX.toFixed(1)}" cy="${clearY.toFixed(1)}" r="5" fill="var(--emerald)" stroke="var(--surface)" stroke-width="2" />
      <rect x="${Math.min(supplyX + 8, W - 150).toFixed(1)}" y="${(clearY - 13).toFixed(1)}" width="136" height="24" rx="5" fill="var(--inset)" stroke="var(--emerald-border)" />
      <text x="${Math.min(supplyX + 15, W - 143).toFixed(1)}" y="${(clearY + 3).toFixed(1)}" font-family="var(--font-mono)" font-size="11" font-weight="600" fill="var(--emerald)">P* = ${fmtPrice(sol.clearingPrice)} USDG</text>
    `
        : ''
    }
  `;
}

// --- Unified Primary Stage Switcher ---
function renderStageView(): void {
  const sol = activeSolution();
  const toggle = $('cleared-view-toggle');
  const sub = $('book-panel-sub');
  const tableView = $('stage-table-view');
  const curveView = $('stage-curve-view');
  const allocBtn = $('view-alloc-btn');
  const curveBtn = $('view-curve-btn');

  if (!sol) {
    $('book-panel-title').textContent =
      executionMode === 'testnet'
        ? testnetState.auction
          ? `Live On-Chain Orderbook (Auction #${auctionId})`
          : 'Live On-Chain Orderbook'
        : 'Live On-Chain Orderbook (What the Sequencer Sees)';
    sub.textContent = 'Limit prices & quantities are veiled under 224B FO-IBE ciphertexts';
    sub.classList.remove('hidden');
    toggle.classList.add('hidden');
    tableView.classList.remove('hidden');
    curveView.classList.add('hidden');
    return;
  }

  sub.classList.add('hidden');
  toggle.classList.remove('hidden');
  const isTable = clearedView === 'table';
  const aState = executionMode === 'testnet' ? (testnetState.auction?.state ?? 0) : 4;
  $('book-panel-title').textContent = isTable
    ? executionMode === 'testnet' && aState === 2
      ? 'Decrypted Clearing Preview (Ready to Settle)'
      : executionMode === 'testnet' && aState === 3
        ? 'Clearing Root Posted (Ready to Finalize)'
        : 'Cleared Allocations & Merkle Claims'
    : 'Demand Curve & Settlement Proceeds';
  tableView.classList.toggle('hidden', !isTable);
  curveView.classList.toggle('hidden', isTable);
  allocBtn.classList.toggle('active', isTable);
  curveBtn.classList.toggle('active', !isTable);
  allocBtn.setAttribute('aria-selected', String(isTable));
  curveBtn.setAttribute('aria-selected', String(!isTable));
}

// --- Testnet Controls Bar ---
function renderTestnetControls(): void {
  const isTestnet = executionMode === 'testnet';
  $('testnet-bar').classList.toggle('hidden', !isTestnet);
  $('load-preset-btn').classList.toggle('hidden', isTestnet);
  $('reset-auction-btn').textContent = isTestnet ? 'Refresh' : 'Reset';
  $('griefer-submit-btn').textContent = isTestnet
    ? '+ Broadcast griefer bid'
    : '+ Inject griefer ciphertext';

  if (!isTestnet) return;

  const balEl = $('testnet-balances');
  if (testnetState.loading && testnetState.currentBlock === 0n) {
    balEl.textContent = 'Syncing live chain state...';
  } else if (connectedWallet) {
    const tusdgStr = testnetState.walletTusdg !== null ? fmtTableUsdg(testnetState.walletTusdg) : '...';
    const marginStr = testnetState.walletMargin !== null ? fmtTableUsdg(testnetState.walletMargin) : '...';
    const rwaStr = testnetState.walletBpreipo !== null ? fmtShortTokens(testnetState.walletBpreipo) : '...';
    balEl.textContent = `tUSDG: ${tusdgStr} · MarginVault: ${marginStr} · bPREIPO: ${rwaStr}`;
  } else {
    balEl.textContent = 'Connect your wallet to mint tUSDG, place sealed bids, and settle.';
  }

  const walletBtn = $('connect-wallet-btn') as HTMLButtonElement;
  if (connectedWallet) {
    walletBtn.className = 'btn btn-subtle btn-sm mono';
    walletBtn.innerHTML = `<span class="wallet-dot" aria-hidden="true"></span>${shortHex(connectedWallet, 6, 4)}`;
  } else {
    walletBtn.className = 'btn btn-hero btn-sm';
    walletBtn.textContent = 'Connect Wallet';
  }
  walletBtn.disabled = testnetState.txBusy;
  const mintBtn = $('mint-tusdg-btn') as HTMLButtonElement;
  mintBtn.disabled = testnetState.txBusy;
  mintBtn.textContent = testnetState.txAction === 'mint' ? 'Minting...' : 'Mint 10M tUSDG';
}

// --- Committee & Action Buttons Rendering ---
function renderCommittee(): void {
  const grid = $('committee-grid');
  grid.innerHTML = committee.shares
    .map((share) => {
      const selected = selectedNodeIndices.has(share.index);
      return `
        <button class="node-btn ${selected ? 'selected' : ''}" data-node="${share.index}" type="button" title="Node #${share.index} pk: ${share.publicKey}">
          <div class="node-head">
            <span>N#${share.index}</span>
            <span class="mono" style="font-size:10px;color:${selected ? 'var(--cyan)' : 'var(--ink-muted)'}">${selected ? 'ON' : 'OFF'}</span>
          </div>
        </button>
      `;
    })
    .join('');

  grid.querySelectorAll<HTMLButtonElement>('.node-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const idx = Number(btn.dataset.node);
      if (selectedNodeIndices.has(idx)) {
        selectedNodeIndices.delete(idx);
      } else {
        selectedNodeIndices.add(idx);
      }
      renderCommittee();
      if (executionMode === 'sim' && simSolution && selectedNodeIndices.size >= committee.threshold) {
        runSimUnsealAndClear();
      }
    });
  });

  const count = selectedNodeIndices.size;
  const remaining = Math.max(0, committee.threshold - count);
  const ok = count >= committee.threshold;

  const readout = $('quorum-readout');
  readout.textContent = ok ? 'Quorum ready' : `Need ${remaining} more`;
  readout.style.color = ok ? 'var(--emerald)' : count > 0 ? 'var(--cyan)' : 'var(--ink-muted)';

  const chip = $('hero-quorum-chip');
  chip.className = `quorum-chip${ok ? ' ready' : ''}`;
  chip.title = ok
    ? `${count} of ${committee.totalNodes} committee signers active (quorum met). Click to inspect Committee controls.`
    : `${count} of ${committee.totalNodes} committee signers active (at least ${committee.threshold} required). Click to open Committee controls.`;
  $('hero-quorum-text').textContent = `${count}/${committee.totalNodes} signed`;

  let pipsHtml = '';
  for (let i = 0; i < committee.totalNodes; i++) {
    if (i === committee.threshold) {
      pipsHtml += '<span class="quorum-sep"></span>';
    }
    const pipClass = i < count ? (ok ? 'quorum-pip ready' : 'quorum-pip on') : 'quorum-pip';
    pipsHtml += `<span class="${pipClass}"></span>`;
  }
  $('hero-quorum-pips').innerHTML = pipsHtml;

  const heroBtn = $('unseal-clear-btn') as HTMLButtonElement;
  const bidBtn = $('encrypt-submit-btn') as HTMLButtonElement;
  const grieferBtn = $('griefer-submit-btn') as HTMLButtonElement;
  const tamperBtn = $('tamper-test-btn') as HTMLButtonElement;

  if (executionMode === 'sim') {
    chip.classList.remove('hidden');
    heroBtn.disabled = !simSolution && (!ok || simEntries.length === 0);
    bidBtn.disabled = Boolean(simSolution);
    bidBtn.textContent = 'Encrypt & Add Bid (FO-IBE)';
    grieferBtn.disabled = Boolean(simSolution);
    tamperBtn.disabled = !simUnsealedKey || simEntries.length === 0;
    return;
  }

  // Testnet mode button state machine
  const a = testnetState.auction;
  const busy = testnetState.txBusy;
  const action = testnetState.txAction;
  const canBidOnChain = Boolean(
    a &&
      a.state === 1 &&
      testnetState.currentBlock >= a.openBlock &&
      testnetState.currentBlock < a.closeBlock &&
      !busy,
  );
  bidBtn.disabled = !canBidOnChain;
  bidBtn.textContent =
    action === 'bid'
      ? testnetState.txMessage ?? 'Sending Bid...'
      : 'Encrypt & Broadcast Bid';
  grieferBtn.disabled = !canBidOnChain;
  tamperBtn.disabled = !activeUnsealedKey() || testnetState.entries.length === 0;

  if (!a || a.state === 0) {
    chip.classList.add('hidden');
    heroBtn.disabled = busy;
    heroBtn.className = 'btn btn-hero';
    heroBtn.textContent = action === 'create' ? 'Creating Auction...' : 'Create Live Auction →';
    return;
  }

  if (a.state === 1) {
    chip.classList.remove('hidden');
    const blocksLeft = a.closeBlock > testnetState.currentBlock ? a.closeBlock - testnetState.currentBlock : 0n;
    if (blocksLeft > 0n) {
      const secsLeft = Math.max(1, Math.round(Number(blocksLeft) * 0.23));
      heroBtn.disabled = true;
      heroBtn.className = 'btn btn-hero';
      heroBtn.textContent = `Closes in ${blocksLeft.toLocaleString('en-US')} blks (~${fmtCountdown(secsLeft)})`;
    } else {
      heroBtn.disabled = busy || !ok;
      heroBtn.className = 'btn btn-hero';
      heroBtn.textContent =
        action === 'unseal'
          ? 'Unsealing On-Chain...'
          : ok
            ? 'Unseal On-Chain →'
            : `Select ${remaining} More Signers`;
    }
    return;
  }

  chip.classList.add('hidden');

  if (a.state === 2) {
    const autoFinalize = a.challengePeriod === 0;
    heroBtn.disabled = busy || !testnetState.solution;
    heroBtn.className = 'btn btn-hero';
    heroBtn.textContent =
      action === 'settle'
        ? testnetState.txMessage ?? 'Settling On-Chain...'
        : autoFinalize
          ? 'Settle Auction On-Chain →'
          : 'Post Clearing Root →';
    return;
  }

  if (a.state === 3) {
    const prop = testnetState.proposal;
    const unlockAt = prop ? prop.proposedAt + BigInt(a.challengePeriod) : 0n;
    const waitSec = unlockAt > testnetState.latestBlockTimestamp ? Number(unlockAt - testnetState.latestBlockTimestamp) : 0;
    heroBtn.disabled = busy || waitSec > 0;
    heroBtn.className = 'btn btn-hero';
    heroBtn.textContent =
      action === 'finalize'
        ? 'Finalizing Settlement...'
        : waitSec > 0
          ? `Challenge Window (${fmtCountdown(waitSec)})`
          : 'Finalize Settlement →';
    return;
  }

  if (a.state === 4 || a.state === 5) {
    heroBtn.disabled = busy;
    heroBtn.className = 'btn btn-action';
    heroBtn.textContent = action === 'create' ? 'Creating Auction...' : '+ Create Next Live Auction';
  }
}

// --- Orderbook / Allocations Table ---
function renderTable(): void {
  const headRow = $('book-thead-row');
  const tbody = $('book-tbody');
  const list = activeEntries();
  const sol = activeSolution();
  const isTestnet = executionMode === 'testnet';
  const aState = isTestnet ? (testnetState.auction?.state ?? 0) : sol ? 4 : 1;

  if (!sol) {
    headRow.innerHTML = `
      <th>Bidder</th>
      <th class="text-right">Escrow (USDG)</th>
      <th>Route</th>
      <th>Limit &amp; Qty</th>
      <th>${isTestnet && aState === 5 ? 'Refund' : 'Ciphertext (224B)'}</th>
    `;

    if (list.length === 0) {
      const emptyMsg = isTestnet
        ? !testnetState.auction
          ? 'No active auction yet. Click "Create Live Auction" to open a 2-minute round.'
          : aState === 1
            ? `Auction #${auctionId} is open with 0 bids. Encrypt & broadcast a sealed bid on the right.`
            : `Auction #${auctionId} closed with 0 bids on-chain.`
        : 'No bids committed yet. Add a bid on the right or click "Reload $20M book".';
      tbody.innerHTML = `<tr><td colspan="5" style="text-align:center;padding:32px;color:var(--ink-muted)">${escapeHtml(emptyMsg)}</td></tr>`;
      return;
    }

    tbody.innerHTML = list
      .map((e) => {
        const rightCol =
          isTestnet && aState === 5
            ? e.claimed
              ? `<span class="pill pill-filled">Refunded</span>`
              : `<button class="btn btn-action btn-sm claim-cancel-btn" data-bid="${e.bid.bidId}" type="button" ${testnetState.txBusy ? 'disabled' : ''}>Claim Refund</button>`
            : `<span class="mono" style="font-size:11.5px;color:var(--ink-muted)" title="${e.bid.ciphertext}">${e.bid.ciphertext.length > 2 ? shortHex(e.bid.ciphertext, 12, 8) : shortHex(e.ciphertextHash, 12, 8)}</span>`;

        return `
      <tr>
        <td>
          <div style="font-weight:600;color:var(--ink)"><span class="mono" style="color:var(--ink-muted);font-weight:500;margin-right:6px">#${displayBidNum(e.bid.bidId)}</span>${escapeHtml(e.label)}</div>
          <div class="mono" style="font-size:11px;color:var(--ink-muted)">${shortHex(e.bid.bidder, 8, 6)}</div>
        </td>
        <td class="text-right mono" style="font-weight:600;color:var(--ink)">${fmtTableUsdg(e.bid.escrowAmount)}</td>
        <td><span class="pill ${e.bid.fromMargin ? 'pill-cyan' : 'pill-muted'}">${e.bid.fromMargin ? 'MarginVault' : 'Direct'}</span></td>
        <td><span class="pill pill-veiled">Encrypted</span></td>
        <td>${rightCol}</td>
      </tr>
    `;
      })
      .join('');

    tbody.querySelectorAll<HTMLButtonElement>('.claim-cancel-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        void claimTestnetCancelledRefund(Number(btn.dataset.bid));
      });
    });
    return;
  }

  headRow.innerHTML = `
    <th>Bidder</th>
    <th>Outcome</th>
    <th class="text-right">Decrypted Bid</th>
    <th class="text-right">Allocated</th>
    <th class="text-right">Paid / Refund</th>
    <th class="text-right">${isTestnet && aState === 4 ? 'Claim / Proof' : 'Proof'}</th>
  `;

  if (sol.outcomes.length === 0) {
    tbody.innerHTML = `<tr><td colspan="6" style="text-align:center;padding:32px;color:var(--ink-muted)">0 bids submitted in this auction. Finalize to return 100% of sale supply to the issuer.</td></tr>`;
    return;
  }

  tbody.innerHTML = sol.outcomes
    .map((o) => {
      const entry = list[o.bidId];
      const pillClass =
        o.status === 'FILLED_FULL'
          ? 'pill-filled'
          : o.status === 'FILLED_PRO_RATA'
            ? 'pill-cyan'
            : o.status === 'SLASHED'
              ? 'pill-slashed'
              : 'pill-muted';
      const statusLabel =
        o.status === 'FILLED_FULL'
          ? 'Filled'
          : o.status === 'FILLED_PRO_RATA'
            ? 'Pro-Rata'
            : o.status === 'SLASHED'
              ? 'Slashed'
              : 'Unfilled';
      const decryptedCol =
        o.decryptedMaxPrice !== undefined && o.decryptedQuantity !== undefined
          ? `<div style="color:var(--ink)">${fmtPrice(o.decryptedMaxPrice)} <span style="color:var(--ink-muted)">× ${fmtShortTokens(o.decryptedQuantity)}</span></div>`
          : `<div style="color:var(--crimson)" title="${escapeHtml(o.reason ?? 'FO-IBE CCA2 verification failed')}">Invalid ciphertext</div><div style="font-size:11px;color:var(--ink-muted)">${fmtTableUsdg(o.bondSlashed)} slashed</div>`;

      const isClaimingThis = testnetState.txAction === 'claim' && testnetState.txClaimBidId === o.bidId;
      const claimBtnHtml =
        isTestnet && aState === 4
          ? entry?.claimed
            ? `<span class="pill pill-filled" style="margin-right:6px">Claimed</span>`
            : `<button class="btn btn-hero btn-sm claim-onchain-btn" data-bid="${o.bidId}" type="button" style="padding:4px 9px;font-size:11.5px;margin-right:6px" ${testnetState.txBusy ? 'disabled' : ''}>${isClaimingThis ? 'Claiming...' : 'Claim'}</button>`
          : '';

      return `
        <tr>
          <td>
            <div style="font-weight:600;color:var(--ink)"><span class="mono" style="color:var(--ink-muted);font-weight:500;margin-right:6px">#${displayBidNum(o.bidId)}</span>${escapeHtml(entry?.label ?? shortHex(o.bidder))}</div>
            <div style="font-size:11px;color:var(--ink-muted)">${o.fromMargin ? 'MarginVault' : 'Direct wallet'}</div>
          </td>
          <td><span class="pill ${pillClass}">${statusLabel}</span></td>
          <td class="text-right mono">${decryptedCol}</td>
          <td class="text-right mono" style="font-weight:600;color:${o.tokensAllocated > 0n ? 'var(--emerald)' : 'var(--ink-muted)'}">${fmtTokens(o.tokensAllocated)}</td>
          <td class="text-right mono">
            <div style="color:var(--ink);font-weight:600">${fmtTableUsdg(o.paymentSpent)}</div>
            <div style="font-size:11px;color:var(--ink-muted)">${fmtTableUsdg(o.refundAmount)} refund</div>
          </td>
          <td class="text-right" style="white-space:nowrap">
            ${claimBtnHtml}<button class="btn btn-action btn-sm inspect-proof-btn" data-bid="${o.bidId}" type="button">Verify</button>
          </td>
        </tr>
      `;
    })
    .join('');

  tbody.querySelectorAll<HTMLButtonElement>('.inspect-proof-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      openProofModal(Number(btn.dataset.bid));
    });
  });

  tbody.querySelectorAll<HTMLButtonElement>('.claim-onchain-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      void claimTestnetAllocation(Number(btn.dataset.bid));
    });
  });
}

function openProofModal(bidId: number): void {
  const sol = activeSolution();
  const list = activeEntries();
  if (!sol) return;
  const o = sol.outcomes[bidId];
  const entry = list[bidId];
  if (!o) return;

  const proofValid = verifyAllocationMerkleProof(
    o.merkleProof,
    sol.allocationsRoot,
    o.leaf,
  );
  const conserved = o.paymentSpent + o.bondSlashed + o.refundAmount === o.escrowAmount;

  const claimCalldata = encodeFunctionData({
    abi: SEALED_BID_CLEARING_ABI,
    functionName: 'claimAllocation',
    args: [
      {
        auctionId: o.auctionId,
        bidId: o.bidId,
        tokensAllocated: o.tokensAllocated,
        paymentSpent: o.paymentSpent,
        bondSlashed: o.bondSlashed,
        refundAmount: o.refundAmount,
      },
      [...o.merkleProof],
    ],
  });

  const canClaimNow =
    executionMode === 'testnet' &&
    testnetState.auction?.state === 4 &&
    !entry?.claimed;

  const claimActionBlock =
    executionMode === 'testnet' && testnetState.auction?.state === 4
      ? entry?.claimed
        ? `<div class="status-toast ok">Allocation already claimed on-chain.</div>`
        : `<button id="modal-claim-btn" class="btn btn-hero" type="button" style="width:100%" ${testnetState.txBusy ? 'disabled' : ''}>Claim Allocation On-Chain →</button>`
      : '';

  $('proof-modal-title').textContent = `Bid #${displayBidNum(o.bidId)} (${entry?.label ?? shortHex(o.bidder)}) · On-Chain Claim Proof`;
  $('proof-modal-body').innerHTML = `
    <div class="status-toast ${proofValid && conserved ? 'ok' : 'err'}">
      OpenZeppelin Double-Hashed Merkle Verification: <strong>${proofValid ? 'VALID' : 'FAILED'}</strong> ·
      Wei Conservation (${fmtUsdg(o.paymentSpent)} + ${fmtUsdg(o.bondSlashed)} + ${fmtUsdg(o.refundAmount)} == ${fmtUsdg(o.escrowAmount)}): <strong>${conserved ? 'EXACT (0 wei dust)' : 'MISMATCH'}</strong>
    </div>
    ${claimActionBlock}
    <div class="proof-item">
      <div class="proof-item-label">Double-Hashed Leaf = keccak256(bytes.concat(keccak256(abi.encode(...))))</div>
      <div class="proof-item-value">${o.leaf}</div>
    </div>

    <div class="proof-item">
      <div class="proof-item-label">Allocations Merkle Root (Posted on SealedBidClearing.sol)</div>
      <div class="proof-item-value">${sol.allocationsRoot}</div>
    </div>

    <div class="proof-item">
      <div class="proof-item-label">Sorted-Pair Merkle Proof (${o.merkleProof.length} sibling nodes)</div>
      <div class="proof-item-value">${o.merkleProof.length > 0 ? o.merkleProof.map((h, i) => `[${i}] ${h}`).join('<br/>') : '(single-bid tree: empty sibling proof)'}</div>
    </div>

    <div class="proof-item">
      <div class="proof-item-label">Exact Solidity claimAllocation(claim, proof) Calldata</div>
      <div class="hex-block">${claimCalldata}</div>
    </div>
  `;

  if (canClaimNow) {
    $('modal-claim-btn').addEventListener('click', () => {
      void claimTestnetAllocation(o.bidId);
    });
  }

  $('proof-modal-backdrop').classList.remove('hidden');
}

// --- Top Hero & Metrics Strip ---
function renderHeaderAndKpis(): void {
  const list = activeEntries();
  const sol = activeSolution();
  const isTestnet = executionMode === 'testnet';
  const a = isTestnet ? testnetState.auction : null;

  const totalEscrow =
    isTestnet && a ? a.totalEscrowed : list.reduce((s, e) => s + e.bid.escrowAmount, 0n);
  const bidCount = isTestnet && a ? a.bidCount : list.length;

  $('kpi-escrow').textContent = fmtUsdg(totalEscrow);
  $('kpi-bids').textContent = `${bidCount} ${bidCount === 1 ? 'bid' : 'bids'} committed`;

  const heroDot = $('hero-dot');
  const heroState = $('hero-state-text');
  const heroTitle = $('hero-title');
  const heroSummary = $('hero-summary');
  const heroBtn = $('unseal-clear-btn');
  const priceEl = $('kpi-price');
  const windowEl = $('auction-window');
  const gasEl = $('kpi-gas');

  const saleSupply = activeSaleSupply();
  const floorPrice = activeFloorPrice();
  const feeBps = activeFeeBps();
  const autoLpBps = activeAutoLpBps();
  const bondBps = activeBondBps();

  heroTitle.innerHTML = isTestnet
    ? a
      ? `Auction #${auctionId} · <span class="mono">${fmtShortTokens(saleSupply)} bPREIPO</span> / native <span class="mono">tUSDG</span>`
      : `Pre-IPO Tranche A · <span class="mono">Sealed-Bid Clearing</span>`
    : `Pre-IPO Tranche A · <span class="mono">10M bPREIPO</span> / native <span class="mono">USDG</span>`;

  gasEl.textContent =
    isTestnet && testnetState.unsealGasUsed
      ? `${Number(testnetState.unsealGasUsed).toLocaleString('en-US')} gas`
      : '255,060 gas';

  if (!isTestnet) {
    const blocksLeft = SIM_CLOSE_BLOCK - SIM_OPEN_BLOCK;
    const approxMins = Math.max(1, Math.round((Number(blocksLeft) * 0.25) / 60));

    if (!sol) {
      windowEl.innerHTML = `Closes in <span class="mono" style="color:var(--ink)">${blocksLeft.toLocaleString('en-US')}</span> L2 blocks (~${approxMins} min)`;
      windowEl.title = `Enforced on-chain via Arbitrum L2 block height (ArbSys 0x64): Block #${SIM_OPEN_BLOCK.toLocaleString('en-US')} of #${SIM_CLOSE_BLOCK.toLocaleString('en-US')} (~250ms/block).`;
      heroDot.className = 'status-dot';
      heroState.textContent = 'SEALED BIDDING OPEN';
      heroSummary.textContent = `${list.length} bids (${fmtUsdg(totalEscrow)} native USDG) are encrypted on-chain with BLS12-381 FO-IBE. Limit prices stay hidden until close block.`;
      heroBtn.textContent = 'Unseal & Clear Auction →';
      heroBtn.className = 'btn btn-hero';

      priceEl.className = 'metric-value num';
      priceEl.textContent = 'Encrypted';
      $('kpi-raised').textContent = `Floor ${fmtPrice(floorPrice)} · hidden until close`;
      $('kpi-timing').textContent = 'EIP-2537 0x0f · <$0.01 on L2';
      $('kpi-fees').textContent = '-';
      $('kpi-conservation').textContent = `${bondBps / 100}% earnest bond · ${Number(feeBps)} bps fee`;

      $('tele-sigma').textContent = `Locked until L2 Close Block #${SIM_CLOSE_BLOCK.toLocaleString('en-US')} (ArbSys 0x64)`;
      $('tele-root').textContent = 'Pending unseal & clearing';
    } else {
      windowEl.innerHTML = `Closed at L2 Block <span class="mono" style="color:var(--ink)">#${SIM_CLOSE_BLOCK.toLocaleString('en-US')}</span>`;
      windowEl.title = `Verified on-chain via Arbitrum L2 block height (ArbSys 0x64) at close block #${SIM_CLOSE_BLOCK.toLocaleString('en-US')}.`;
      heroDot.className = 'status-dot cleared';
      heroState.textContent = `CLEARED AT ${fmtPrice(sol.clearingPrice)} USDG`;

      renderClearedMetrics(sol, feeBps, autoLpBps, `Unseal ${simLastUnsealMs.toFixed(0)} ms · solve ${simLastClearMs.toFixed(0)} ms`);
      heroSummary.textContent = `Uniform clearing solved at ${fmtPrice(sol.clearingPrice)} / bPREIPO: ${fmtUsdg(sol.totalPaymentCollected)} raised, ${fmtUsdg(sol.totalSlashedBonds)} griefer bond slashed, 0 wei trapped dust.`;
      heroBtn.textContent = '↻ Reset & Run Again';
      heroBtn.className = 'btn btn-action';
    }
    return;
  }

  // Testnet mode Hero & KPIs
  if (!a || a.state === 0) {
    windowEl.innerHTML = `L2 Block <span class="mono" style="color:var(--ink)">#${testnetState.currentBlock.toLocaleString('en-US')}</span>`;
    heroDot.className = 'status-dot';
    heroState.textContent = 'READY TO LAUNCH';
    heroSummary.textContent =
      'Launch a 2-minute sealed-bid round to test encrypted bidding, threshold unsealing, and on-chain settlement.';
    priceEl.className = 'metric-value num';
    priceEl.textContent = '-';
    $('kpi-raised').textContent = 'No active auction';
    $('kpi-timing').textContent = 'EIP-2537 0x0f · <$0.01 on L2';
    $('kpi-fees').textContent = '-';
    $('kpi-conservation').textContent = '2% earnest bond · 75 bps fee';
    $('tele-sigma').textContent = 'Waiting for live auction';
    $('tele-root').textContent = 'Pending on-chain auction';
    return;
  }

  const blocksLeft = a.closeBlock > testnetState.currentBlock ? a.closeBlock - testnetState.currentBlock : 0n;
  const secsLeft = Math.max(0, Math.round(Number(blocksLeft) * 0.23));

  if (a.state === 1) {
    if (blocksLeft > 0n) {
      windowEl.innerHTML = `Closes in <span class="mono" style="color:var(--ink)">${blocksLeft.toLocaleString('en-US')}</span> L2 blocks (~${fmtCountdown(secsLeft)})`;
      heroDot.className = 'status-dot';
      heroState.textContent = 'ON-CHAIN BIDDING OPEN';
      heroSummary.textContent = `${a.bidCount} sealed ${a.bidCount === 1 ? 'bid' : 'bids'} (${fmtUsdg(a.totalEscrowed)} tUSDG) committed on-chain. Submit bids now, then unseal once close block #${a.closeBlock.toLocaleString('en-US')} is reached.`;
    } else {
      windowEl.innerHTML = `Closed at L2 Block <span class="mono" style="color:var(--ink)">#${a.closeBlock.toLocaleString('en-US')}</span>`;
      heroDot.className = 'status-dot';
      heroState.textContent = 'CLOSED · READY TO UNSEAL';
      heroSummary.textContent = `Bidding closed. Select at least 3-of-5 committee signers to verify the threshold decryption key on-chain via EIP-2537.`;
    }
    priceEl.className = 'metric-value num';
    priceEl.textContent = 'Encrypted';
    $('kpi-raised').textContent = `Floor ${fmtPrice(floorPrice)} · hidden on-chain`;
    $('kpi-timing').textContent = 'EIP-2537 0x0f · <$0.01 on L2';
    $('kpi-fees').textContent = '-';
    $('kpi-conservation').textContent = `${bondBps / 100}% earnest bond · ${Number(feeBps)} bps fee`;
    $('tele-sigma').textContent = `Locked until L2 Close Block #${a.closeBlock.toLocaleString('en-US')} (ArbSys 0x64)`;
    $('tele-root').textContent = 'Pending on-chain unseal';
    return;
  }

  windowEl.innerHTML = `Closed at L2 Block <span class="mono" style="color:var(--ink)">#${a.closeBlock.toLocaleString('en-US')}</span>`;
  heroDot.className = 'status-dot cleared';

  if (a.state === 2) {
    heroState.textContent = 'UNSEALED · READY TO SETTLE';
    if (sol) {
      renderClearedMetrics(
        sol,
        feeBps,
        autoLpBps,
        testnetState.unsealGasUsed ? 'Measured from live EIP-2537 tx' : 'EIP-2537 0x0f key verified on-chain',
      );
      heroSummary.textContent =
        a.challengePeriod === 0
          ? `Decryption key verified on-chain and bids solved at P* = ${fmtPrice(sol.clearingPrice)}. Settle on-chain to commit the clearing Merkle root and unlock bidder claims (2 quick wallet signatures).`
          : `Decryption key verified on-chain and bids solved at P* = ${fmtPrice(sol.clearingPrice)}. Post the clearing Merkle root on-chain to begin the challenge window.`;
    }
  } else if (a.state === 3) {
    heroState.textContent = 'CLEARING ROOT POSTED';
    if (sol) {
      renderClearedMetrics(
        sol,
        feeBps,
        autoLpBps,
        testnetState.unsealGasUsed ? 'Measured from live EIP-2537 tx' : 'EIP-2537 0x0f key verified on-chain',
      );
      heroSummary.textContent = `Clearing Merkle root posted at P* = ${fmtPrice(sol.clearingPrice)}. Finalize settlement to distribute issuer proceeds and unlock bidder claims.`;
    }
  } else if (a.state === 4) {
    heroState.textContent = `SETTLED AT ${sol ? fmtPrice(sol.clearingPrice) : fmtPrice(testnetState.proposal?.clearingPrice ?? 0n)} tUSDG`;
    if (sol) {
      renderClearedMetrics(
        sol,
        feeBps,
        autoLpBps,
        testnetState.unsealGasUsed ? 'Measured from live EIP-2537 tx' : 'Settled on-chain',
      );
      heroSummary.textContent = `Auction #${auctionId} settled on-chain. Claim allocated bPREIPO and excess tUSDG refunds below.`;
    }
  } else if (a.state === 5) {
    heroState.textContent = 'CANCELLED ON-CHAIN';
    heroSummary.textContent = `Auction #${auctionId} was cancelled via the timeout escape hatch. Bidders can claim 100% of their escrowed tUSDG below.`;
  }
}

function renderClearedMetrics(
  sol: ClearingSolution,
  feeBps: bigint,
  autoLpBps: bigint,
  timingLabel: string,
): void {
  const protocolFee = (sol.totalPaymentCollected * feeBps) / 10_000n;
  const keeperBounty = (sol.totalSlashedBonds * 2_500n) / 10_000n;
  const issuerSlashShare = sol.totalSlashedBonds - keeperBounty;
  const netIssuerPool = sol.totalPaymentCollected - protocolFee + issuerSlashShare;
  const autoLpUsdg = (netIssuerPool * autoLpBps) / 10_000n;
  const issuerCash = netIssuerPool - autoLpUsdg;
  const issuerPct = Math.round(Number(10_000n - autoLpBps) / 100);
  const lpPct = Math.round(Number(autoLpBps) / 100);

  const priceEl = $('kpi-price');
  priceEl.className = 'metric-value positive num';
  priceEl.textContent = sol.clearingPrice > 0n ? fmtPrice(sol.clearingPrice) : '$0.00';
  $('kpi-raised').textContent = `${fmtUsdg(sol.totalPaymentCollected)} raised`;
  $('kpi-timing').textContent = timingLabel;
  $('kpi-fees').textContent = `${fmtUsdg(sol.totalSlashedBonds)} / ${fmtUsdg(protocolFee)}`;
  $('kpi-conservation').textContent = '0 wei dust · Merkle proofs valid';

  $('split-strip').innerHTML = `
    <div class="split-cell">
      <div class="split-cell-label">Issuer Proceeds (${issuerPct}%)</div>
      <div class="split-cell-val" style="color:var(--emerald)">${fmtUsdg(issuerCash)}</div>
    </div>
    <div class="split-cell">
      <div class="split-cell-label">Auto-LP Seed (${lpPct}% -> v4)</div>
      <div class="split-cell-val" style="color:var(--cyan)">${fmtUsdg(autoLpUsdg)}</div>
    </div>
    <div class="split-cell">
      <div class="split-cell-label">BAS3D Fee (${Number(feeBps)} bps)</div>
      <div class="split-cell-val">${fmtUsdg(protocolFee)}</div>
    </div>
    <div class="split-cell">
      <div class="split-cell-label">Keeper Slash Bounty</div>
      <div class="split-cell-val" style="color:var(--crimson)">${fmtUsdg(keeperBounty)}</div>
    </div>
  `;

  $('tele-sigma').textContent = activeUnsealedKey() ?? '-';
  $('tele-root').innerHTML = `seed: ${activeTieBreakSeed() ?? '-'}<br/>root: ${sol.allocationsRoot}`;
}

function renderAll(): void {
  renderTestnetControls();
  renderHeaderAndKpis();
  renderCommittee();
  renderDemandCurve();
  renderTable();
  renderStageView();
}

// --- Bootstrap & Event Listeners ---
function init(): void {
  const dkgSeed = new TextEncoder().encode('BAS3D_ROBINHOOD_TESTNET_PILOT_V1');
  committee = createThresholdCommittee({
    threshold: 3,
    totalNodes: 5,
    seed: dkgSeed,
  });
  recomputeIdentity();

  const labelInput = $('bidder-label') as HTMLInputElement;
  const priceInput = $('bid-price') as HTMLInputElement;
  const qtyInput = $('bid-qty') as HTMLInputElement;
  const escrowInput = $('bid-escrow') as HTMLInputElement;
  const marginInput = $('bid-margin-toggle') as HTMLInputElement;

  const syncSuggestedEscrow = () => {
    const p = Number(priceInput.value);
    const q = Number(qtyInput.value);
    if (Number.isFinite(p) && Number.isFinite(q) && p > 0 && q > 0) {
      const minCost = Math.ceil(p * q);
      if (Number(escrowInput.value) < minCost) {
        escrowInput.value = String(minCost);
      }
    }
  };
  priceInput.addEventListener('change', syncSuggestedEscrow);
  qtyInput.addEventListener('change', syncSuggestedEscrow);

  [priceInput, qtyInput].forEach((el) => {
    el.addEventListener('input', scheduleDraftCiphertextPreview);
  });

  // Sidebar Tabs
  const setTab = (tab: 'bid' | 'committee') => {
    const isBid = tab === 'bid';
    $('tab-bid-btn').classList.toggle('active', isBid);
    $('tab-committee-btn').classList.toggle('active', !isBid);
    $('tab-bid-btn').setAttribute('aria-selected', String(isBid));
    $('tab-committee-btn').setAttribute('aria-selected', String(!isBid));
    $('tab-bid-pane').classList.toggle('hidden', !isBid);
    $('tab-committee-pane').classList.toggle('hidden', isBid);
  };
  $('tab-bid-btn').addEventListener('click', () => setTab('bid'));
  $('tab-committee-btn').addEventListener('click', () => setTab('committee'));
  $('hero-quorum-chip').addEventListener('click', () => {
    setTab('committee');
    $('tab-committee-pane').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  });

  // Cleared Primary Stage View Switcher
  $('view-alloc-btn').addEventListener('click', () => {
    clearedView = 'table';
    renderStageView();
  });
  $('view-curve-btn').addEventListener('click', () => {
    clearedView = 'curve';
    renderStageView();
  });

  // Bid Form Submit
  $('bid-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const label = labelInput.value.trim() || `Bidder #${activeEntries().length + 1}`;
    const priceFloat = Number(priceInput.value);
    const qtyFloat = Number(qtyInput.value);
    const escrowFloat = Number(escrowInput.value);
    const fromMargin = marginInput.checked;

    const minEscrowGuard = executionMode === 'testnet' ? 0 : 1000;
    if (
      !Number.isFinite(priceFloat) ||
      priceFloat <= 0 ||
      !Number.isFinite(qtyFloat) ||
      qtyFloat <= 0 ||
      !Number.isFinite(escrowFloat) ||
      (minEscrowGuard === 0 ? escrowFloat <= 0 : escrowFloat < minEscrowGuard)
    ) {
      return;
    }

    const maxPriceUsdg = BigInt(Math.round(priceFloat * 1e6));
    const quantityTokens = BigInt(Math.round(qtyFloat)) * TOKEN;
    const escrowUsdg = BigInt(Math.round(escrowFloat * 1e6));

    const matchingDraft =
      draftPreview &&
      draftPreview.identity === auctionIdentity &&
      draftPreview.maxPriceUsdg === maxPriceUsdg &&
      draftPreview.quantityTokens === quantityTokens
        ? { ciphertext: draftPreview.ciphertext, encryptMs: draftPreview.encryptMs }
        : undefined;

    if (executionMode === 'testnet') {
      await submitTestnetBid({
        label,
        maxPriceUsdg,
        quantityTokens,
        escrowUsdg,
        fromMargin,
        precomputed: matchingDraft,
      });
      return;
    }

    if (simSolution) return;
    const bidder = connectedWallet ?? nextSyntheticAddress(simEntries.length);
    addSimulatedBid({
      label,
      bidder,
      maxPriceUsdg,
      quantityTokens,
      escrowUsdg,
      fromMargin,
      precomputed: matchingDraft,
    });
    renderAll();
    updateDraftCiphertextPreview();
  });

  // Griefer Bid Button
  $('griefer-submit-btn').addEventListener('click', () => {
    if (executionMode === 'testnet') {
      const minEscrow = testnetState.auction?.minEscrow ?? 1_000n * USDG;
      const grieferEscrow = minEscrow > 10_000n * USDG ? minEscrow : 10_000n * USDG;
      void submitTestnetBid({
        label: `Griefer #${testnetState.entries.length + 1} (Corrupted CT)`,
        maxPriceUsdg: 5n * USDG,
        quantityTokens: 200_000n * TOKEN,
        escrowUsdg: grieferEscrow,
        fromMargin: false,
        tamper: true,
      });
      return;
    }

    if (simSolution) return;
    addSimulatedBid({
      label: `Griefer #${simEntries.length + 1} (Corrupted CT)`,
      bidder: connectedWallet ?? nextSyntheticAddress(simEntries.length),
      maxPriceUsdg: 5n * USDG,
      quantityTokens: 200_000n * TOKEN,
      escrowUsdg: 1_000_000n * USDG,
      fromMargin: false,
      tamper: true,
      updatePreviewBox: true,
    });
    renderAll();
  });

  $('load-preset-btn').addEventListener('click', loadInstitutionalPreset);

  $('reset-auction-btn').addEventListener('click', () => {
    if (executionMode === 'testnet') {
      void syncTestnetState();
    } else {
      resetSimAuction(true);
    }
  });

  // Hero Primary Action Button
  $('unseal-clear-btn').addEventListener('click', () => {
    if (executionMode === 'sim') {
      if (simSolution) {
        selectedNodeIndices = new Set<number>();
        loadInstitutionalPreset();
      } else {
        runSimUnsealAndClear();
      }
      return;
    }

    // Real On-Chain Testnet State Machine
    const a = testnetState.auction;
    if (!a || a.state === 0 || a.state === 4 || a.state === 5) {
      void createTestnetAuction();
    } else if (a.state === 1) {
      void unsealTestnetAuction();
    } else if (a.state === 2) {
      void proposeTestnetClearing();
    } else if (a.state === 3) {
      void finalizeTestnetClearing();
    }
  });

  $('tamper-test-btn').addEventListener('click', runCca2TamperTest);
  $('connect-wallet-btn').addEventListener('click', () => void connectWallet());
  $('mint-tusdg-btn').addEventListener('click', () => void mintTestnetUsdg());

  // Listen for wallet account / chain changes
  if (window.ethereum?.on) {
    window.ethereum.on('accountsChanged', (accounts: unknown) => {
      const list = Array.isArray(accounts) ? (accounts as string[]) : [];
      connectedWallet = list[0] ? getAddress(list[0]) : null;
      if (executionMode === 'testnet') {
        void syncTestnetState();
      } else {
        renderTestnetControls();
      }
    });
    window.ethereum.on('chainChanged', () => {
      if (executionMode === 'testnet') {
        void syncTestnetState();
      }
    });
  }

  // Mode toggle
  $('mode-sim-btn').addEventListener('click', () => {
    executionMode = 'sim';
    stopTestnetPolling();
    $('mode-sim-btn').classList.add('active');
    $('mode-testnet-btn').classList.remove('active');
    recomputeIdentity();
    updateDraftCiphertextPreview();
    renderAll();
  });

  $('mode-testnet-btn').addEventListener('click', () => {
    executionMode = 'testnet';
    $('mode-testnet-btn').classList.add('active');
    $('mode-sim-btn').classList.remove('active');
    setTamperResult(null);
    // Default realistic Testnet bid sizing (500K tokens @ $2.25, $1.5M escrow) if still on 2M preset
    if (qtyInput.value === '2000000' && escrowInput.value === '6000000') {
      qtyInput.value = '500000';
      escrowInput.value = '1500000';
    }
    renderAll();
    void syncTestnetState({ autoSelectLatest: true });
    startTestnetPolling();
  });

  // Theme toggle
  $('theme-toggle-btn').addEventListener('click', () => {
    const html = document.documentElement;
    const isDark = html.getAttribute('data-theme') === 'dark';
    html.setAttribute('data-theme', isDark ? 'light' : 'dark');
    $('theme-toggle-btn').textContent = isDark ? 'Dark' : 'Light';
  });

  // Dossier Chapter Pagination (Single-Chapter Pages + Optional All-Sections Mode)
  const DOSSIER_CHAPTERS = [
    { id: 'sec-gap', slug: 'gap', num: '01', label: 'The Clearing Gap' },
    { id: 'sec-flow', slug: 'protocol', num: '02', label: 'Protocol Walkthrough' },
    { id: 'sec-arch', slug: 'architecture', num: '03', label: 'Architecture & Gas' },
    { id: 'sec-wedge', slug: 'wedge', num: '04', label: 'Commercial Wedge' },
    { id: 'sec-compare', slug: 'compare', num: '05', label: 'Landscape Matrix' },
    { id: 'sec-faq', slug: 'faq', num: '06', label: 'FAQ' },
  ] as const;

  let activePage: 'demo' | 'about' = 'demo';
  let activeChapter: string = 'sec-gap';

  const railLinks = document.querySelectorAll<HTMLButtonElement>('.rail-link');
  const dossierSections = document.querySelectorAll<HTMLElement>('#about-page .ed-section');

  const updateUrlHash = () => {
    try {
      if (activePage === 'demo') {
        window.history.replaceState(null, '', '#demo');
      } else if (activeChapter === 'all') {
        window.history.replaceState(null, '', '#about/all');
      } else {
        const ch = DOSSIER_CHAPTERS.find((c) => c.id === activeChapter) ?? DOSSIER_CHAPTERS[0];
        window.history.replaceState(null, '', `#about/${ch.slug}`);
      }
    } catch {
      // Ignore in sandboxed contexts
    }
  };

  const renderChapterPager = () => {
    const pager = $('chapter-pager');
    const footerCta = $('dossier-footer-cta');
    if (activeChapter === 'all') {
      pager.classList.add('hidden');
      footerCta.classList.remove('hidden');
      return;
    }

    footerCta.classList.add('hidden');
    pager.classList.remove('hidden');

    const idx = Math.max(0, DOSSIER_CHAPTERS.findIndex((c) => c.id === activeChapter));
    const prev = idx > 0 ? DOSSIER_CHAPTERS[idx - 1] : null;
    const next = idx < DOSSIER_CHAPTERS.length - 1 ? DOSSIER_CHAPTERS[idx + 1] : null;

    const leftHtml = prev
      ? `<button class="pager-btn prev" type="button" data-pager-target="${prev.id}">
           <span class="pager-dir">&larr; Previous · ${prev.num}</span>
           <span class="pager-title">${prev.label}</span>
         </button>`
      : `<button class="pager-btn prev" type="button" data-pager-target="demo">
           <span class="pager-dir">&larr; Interactive App</span>
           <span class="pager-title">Back to Live Demo</span>
         </button>`;

    const rightHtml = next
      ? `<button class="pager-btn next" type="button" data-pager-target="${next.id}">
           <span class="pager-dir">Next · ${next.num} &rarr;</span>
           <span class="pager-title">${next.label}</span>
         </button>`
      : `<button class="pager-btn next primary-end" type="button" data-pager-target="demo">
           <span class="pager-dir">Try It Live &rarr;</span>
           <span class="pager-title">Open Interactive Demo</span>
         </button>`;

    pager.innerHTML = leftHtml + rightHtml;
    pager.querySelectorAll<HTMLButtonElement>('[data-pager-target]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const target = btn.dataset.pagerTarget;
        if (!target) return;
        if (target === 'demo') setPage('demo');
        else setDossierChapter(target, true, true);
      });
    });
  };

  const setDossierChapter = (target: string, updateHash = true, scrollTop = false) => {
    const isAll = target === 'all';
    const valid = isAll || DOSSIER_CHAPTERS.some((c) => c.id === target);
    activeChapter = valid ? target : 'sec-gap';

    railLinks.forEach((b) => {
      const isActive = b.dataset.railTarget === activeChapter;
      b.classList.toggle('active', isActive);
      if (isActive) b.setAttribute('aria-current', 'page');
      else b.removeAttribute('aria-current');
    });

    $('about-masthead').classList.toggle('hidden', !isAll && activeChapter !== 'sec-gap');

    dossierSections.forEach((sec) => {
      sec.classList.toggle('hidden', !isAll && sec.id !== activeChapter);
    });

    renderChapterPager();

    if (updateHash && activePage === 'about') {
      updateUrlHash();
    }
    if (scrollTop) {
      window.scrollTo({ top: 0, behavior: 'auto' });
    }
  };

  // Top-level Page Navigation (Live Demo <-> About & FAQ)
  const setPage = (page: 'demo' | 'about', updateHash = true) => {
    activePage = page;
    const isDemo = page === 'demo';
    $('demo-page').classList.toggle('hidden', !isDemo);
    $('about-page').classList.toggle('hidden', isDemo);
    $('demo-topbar-controls').classList.toggle('hidden', !isDemo);
    $('nav-demo-btn').classList.toggle('active', isDemo);
    $('nav-about-btn').classList.toggle('active', !isDemo);
    if (isDemo) {
      $('nav-demo-btn').setAttribute('aria-current', 'page');
      $('nav-about-btn').removeAttribute('aria-current');
    } else {
      $('nav-about-btn').setAttribute('aria-current', 'page');
      $('nav-demo-btn').removeAttribute('aria-current');
      setDossierChapter(activeChapter, false, false);
    }
    if (updateHash) {
      updateUrlHash();
    }
    window.scrollTo({ top: 0, behavior: 'auto' });
  };

  $('nav-demo-btn').addEventListener('click', () => setPage('demo'));
  $('nav-about-btn').addEventListener('click', () => setPage('about'));
  $('about-to-demo-bottom-btn').addEventListener('click', () => setPage('demo'));
  $('footer-about-btn').addEventListener('click', () => setPage('about'));

  const applyHash = (rawHash: string) => {
    const h = rawHash.toLowerCase();
    if (h === '#demo' || h === '') {
      setPage('demo', false);
      return;
    }
    if (h === '#faq' || h === '#about/faq') {
      setDossierChapter('sec-faq', false, false);
      setPage('about', false);
      return;
    }
    if (h === '#about/all') {
      setDossierChapter('all', false, false);
      setPage('about', false);
      return;
    }
    if (h === '#about' || h.startsWith('#about/')) {
      const slug = h.replace('#about/', '').replace('#about', '');
      const match = DOSSIER_CHAPTERS.find((c) => c.slug === slug);
      setDossierChapter(match ? match.id : 'sec-gap', false, false);
      setPage('about', false);
    }
  };

  window.addEventListener('hashchange', () => applyHash(window.location.hash));

  // Interactive 4-Stage Protocol Walkthrough (Dossier Section 02)
  const PROTOCOL_STAGES = [
    {
      title: '1. Client-Side CCA2 FO-IBE Encryption',
      body: 'Before the auction closes, each bidder encrypts their limit price, maximum quantity, and random 32-byte salt locally in the browser or SDK against the committee master key PK2 and this auction’s domain-separated identity. No committee interaction is needed prior to close.',
      visible: 'Bidder address + 224-byte ciphertext hash committed on-chain',
      hidden: 'Limit price, max token quantity, and bidding strategy (0 bits leaked)',
      artifactTitle: 'CIPHERTEXT WIRE FORMAT (224 BYTES)',
      artifactTag: 'BLS12-381 · CCA2',
      artifactHtml: `
        <div><span class="hl-cyan">U</span> = r · G2 <span style="color:var(--ink-muted)">(96B G2 compressed header)</span></div>
        <div><span class="hl-cyan">W</span> = rho XOR H2(e(Q_id, PK2)^r) <span style="color:var(--ink-muted)">(32B masked seed)</span></div>
        <div><span class="hl-cyan">C</span> = AEAD_Enc(H4(rho), limitPrice || maxQty || salt) <span style="color:var(--ink-muted)">(96B)</span></div>
        <div style="margin-top:8px;padding-top:8px;border-top:1px dashed var(--border)">
          <span class="hl-ink">Fujisaki-Okamoto binding:</span> r = H3(rho || C) mod q<br/>
          <span class="hl-emerald">Any 1-bit tamper fails re-encryption check on unseal.</span>
        </div>
      `,
    },
    {
      title: '2. Native USDG Escrow & Optional Margin Vault',
      body: 'Bidders post standard ERC-20 USDG directly into SealedBidClearing.sol (never wrapped into synthetic privacy tokens) or draw from pre-funded omnibus balances inside Bas3dMarginVault to decouple funding size and timing from individual auctions.',
      visible: 'Escrowed USDG margin cap (or pooled pre-funded vault balance)',
      hidden: 'True bid cost (over-escrow & pooled margin decouple sizing)',
      artifactTitle: 'ON-CHAIN COMMITMENT (SOLIDITY)',
      artifactTag: 'NATIVE USDG',
      artifactHtml: `
        <div><span class="hl-ink">function</span> <span class="hl-cyan">submitSealedBidFromMargin</span>(id, escrow, ct)</div>
        <div class="code-indent">complianceHook.<span class="hl-ink">isEligible</span>(id, bidder, escrow) <span style="color:var(--ink-muted)">// KYC</span></div>
        <div class="code-indent">MARGIN_VAULT.<span class="hl-ink">lockForAuction</span>(bidder, USDG, escrow)</div>
        <div class="code-indent">bids[id][bidId].<span class="hl-ink">ciphertextHash</span> = keccak256(ct)</div>
        <div style="margin-top:8px;padding-top:8px;border-top:1px dashed var(--border)">
          <span class="hl-emerald">Custody ready:</span> Fireblocks, Paxos USDG &amp; ERC-20 compliant.
        </div>
      `,
    },
    {
      title: '3. Threshold Key Release at Arbitrum L2 Close Block',
      body: 'Once ArbSys(0x64).arbBlockNumber() reaches closeBlock, any t-of-n independent committee operators publish partial BLS12-381 shares. Lagrange interpolation produces the exact same 48-byte decryption key sigma_id regardless of which 3-of-5 subset signs.',
      visible: 'One 48B decryption key sigma_id verified via EIP-2537 0x0f',
      hidden: 'Secret shares never leave operator enclaves, and PK2 stays immutable',
      artifactTitle: 'EIP-2537 ON-CHAIN AUTHENTICATION',
      artifactTag: '255,060 GAS TOTAL',
      artifactHtml: `
        <div><span class="hl-ink">require</span>(ArbSys(0x64).arbBlockNumber() &gt;= closeBlock)</div>
        <div><span class="hl-cyan">e(sigma_id, G2) == e(Q_id, PK2)</span> <span style="color:var(--ink-muted)">// 0x0f: 102,900 gas</span></div>
        <div><span class="hl-ink">tieBreakSeed</span> = sha256(sigma_id) <span style="color:var(--ink-muted)">// 128-bit unbiased tie-break</span></div>
        <div style="margin-top:8px;padding-top:8px;border-top:1px dashed var(--border)">
          <span class="hl-emerald">O(1) scale:</span> 1 pairing unseals 10 bids or 10,000 bids (&lt;$0.01).
        </div>
      `,
    },
    {
      title: '4. Uniform Clearing, Bond Slashing & Atomic Auto-LP',
      body: 'With sigma_id public on-chain, anyone can decrypt valid bids off-chain and compute the single uniform clearing price P*. Bidders cannot walk away from losing bids, malformed ciphertexts forfeit their 2% bond, and settlement can atomically seed a Uniswap v4 pool at P*.',
      visible: 'Uniform clearing price P*, Merkle allocations root & 0 wei dust',
      hidden: 'Zero free-option reveal ghosting, with a timeout refund hatch if stalled',
      artifactTitle: 'CONSERVATION OF WEI & SETTLEMENT',
      artifactTag: '0 WEI DUST',
      artifactHtml: `
        <div><span class="hl-ink">per-bid invariant:</span> paid + slashed + refund == escrow</div>
        <div><span class="hl-cyan">griefer penalty:</span> 2% bond (25% keeper / 75% issuer pool)</div>
        <div><span class="hl-ink">proceeds split:</span> Issuer cash + Auto-LP -&gt; Uniswap v4 @ P*</div>
        <div style="margin-top:8px;padding-top:8px;border-top:1px dashed var(--border)">
          <span class="hl-emerald">Upgrade path:</span> Bonded optimistic root -&gt; Phase 2 SP1/RISC0 ZK.
        </div>
      `,
    },
  ];

  const renderProtocolStage = (idx: number) => {
    const s = PROTOCOL_STAGES[idx] ?? PROTOCOL_STAGES[0];
    if (!s) return;
    document.querySelectorAll<HTMLButtonElement>('.step-tab').forEach((btn) => {
      const active = Number(btn.dataset.step) === idx;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-selected', String(active));
    });
    $('protocol-stage-view').innerHTML = `
      <div class="stage-copy">
        <h4>${s.title}</h4>
        <p>${s.body}</p>
        <div class="stage-visibility">
          <div class="stage-vis-row">
            <span class="stage-vis-tag">On-chain</span>
            <span>${s.visible}</span>
          </div>
          <div class="stage-vis-row">
            <span class="stage-vis-tag ${idx >= 2 ? 'verified-tag' : 'hidden-tag'}">${idx >= 2 ? 'Guarantee' : 'Protected'}</span>
            <span>${s.hidden}</span>
          </div>
        </div>
      </div>
      <div class="stage-artifact">
        <div class="stage-artifact-title">
          <span>${s.artifactTitle}</span>
          <span class="hl-cyan">${s.artifactTag}</span>
        </div>
        ${s.artifactHtml}
      </div>
    `;
  };

  document.querySelectorAll<HTMLButtonElement>('.step-tab').forEach((btn) => {
    btn.addEventListener('click', () => renderProtocolStage(Number(btn.dataset.step)));
  });
  renderProtocolStage(0);

  // Sticky Left Dossier Rail Click -> Switch Chapter
  railLinks.forEach((btn) => {
    btn.addEventListener('click', () => {
      const targetId = btn.dataset.railTarget;
      if (!targetId) return;
      setDossierChapter(targetId, true, true);
    });
  });

  // Modal close
  $('close-modal-btn').addEventListener('click', () => {
    $('proof-modal-backdrop').classList.add('hidden');
  });
  $('proof-modal-backdrop').addEventListener('click', (ev) => {
    if (ev.target === $('proof-modal-backdrop')) {
      $('proof-modal-backdrop').classList.add('hidden');
    }
  });

  loadInstitutionalPreset();
  setDossierChapter('sec-gap', false, false);

  if (window.location.hash) {
    applyHash(window.location.hash);
  }
}

init();
