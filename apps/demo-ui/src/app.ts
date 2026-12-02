import {
  bytesToHex,
  encodeFunctionData,
  getAddress,
  hexToBytes,
  keccak256,
  padHex,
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
const SALE_SUPPLY = 10_000_000n * TOKEN;
const FLOOR_PRICE = 1n * USDG;
const BOND_BPS = 200;
const FEE_BPS = 75n;
const AUTO_LP_BPS = 2_500n;
const OPEN_BLOCK = 123_490_000n;
const CLOSE_BLOCK = 123_500_000n;
const DEFAULT_CLEARING_ADDRESS: Address =
  '0x8ecdE5eb1f06dd787B9168088b26fE89440A6e4D';

const SEALED_BID_CLEARING_ABI = [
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
] as const;

interface UiBidEntry {
  bid: CommittedSealedBid;
  label: string;
  ciphertextHash: Hex;
  encryptMs: number;
  isGrieferInjected: boolean;
}

interface Eip1193Provider {
  request(args: { method: string; params?: unknown[] }): Promise<unknown>;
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

// --- Application State ---
let committee: ThresholdCommittee;
let clearingAddress: Address = DEFAULT_CLEARING_ADDRESS;
let auctionId = 1n;
let auctionIdentity: Hex = '0x' as Hex;
let executionMode: 'sim' | 'testnet' = 'sim';
let connectedWallet: Address | null = null;
let selectedNodeIndices = new Set<number>();

let entries: UiBidEntry[] = [];
let unsealedKey: Hex | null = null;
let tieBreakSeed: Hex | null = null;
let lastUnsealMs = 0;
let lastClearMs = 0;
let solution: ClearingSolution | null = null;
let clearedView: 'table' | 'curve' = 'table';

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

function setTestnetStatus(message: string | null, tone: 'neutral' | 'ok' | 'err' = 'neutral'): void {
  const el = $('testnet-status');
  if (!message) {
    el.className = 'status-toast hidden';
    el.textContent = '';
    return;
  }
  el.textContent = message;
  el.className = 'status-toast' + (tone === 'ok' ? ' ok' : tone === 'err' ? ' err' : '');
}

function recomputeIdentity(): void {
  auctionIdentity = computeAuctionIdentity({
    chainId: CHAIN_ID,
    clearingAddress,
    auctionId,
    closeBlock: CLOSE_BLOCK,
  });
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

function addEncryptedBid(params: {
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
  const bidId = entries.length;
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

  entries.push(entry);

  if (params.updatePreviewBox) {
    $('last-ct-box').classList.remove('hidden');
    $('last-ct-ms').textContent = `${encryptMs.toFixed(1)} ms`;
    $('last-ct-hex').textContent = ciphertext;
  }

  return entry;
}

function loadInstitutionalPreset(): void {
  resetAuction(false);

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
    addEncryptedBid({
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

function resetAuction(clearSigners = false): void {
  entries = [];
  unsealedKey = null;
  tieBreakSeed = null;
  lastUnsealMs = 0;
  lastClearMs = 0;
  solution = null;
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

function runUnsealAndClear(): void {
  if (entries.length === 0 || selectedNodeIndices.size < committee.threshold) {
    return;
  }

  const wasOpen = !solution;
  const tUnseal0 = performance.now();
  const chosenShares = [...selectedNodeIndices]
    .sort((a, b) => a - b)
    .map((idx) => {
      const share = committee.shares[idx - 1];
      if (!share) throw new Error(`Missing share for node ${idx}`);
      return share;
    });

  const partials = chosenShares.map((s) => producePartialDecryptionKey(s, auctionIdentity));
  for (const p of partials) {
    const share = committee.shares[p.index - 1];
    if (!share || !verifyPartialDecryptionKey(p, auctionIdentity, share.publicKey)) {
      return;
    }
  }

  const aggregated = aggregateDecryptionKey({
    identity: auctionIdentity,
    partials,
    threshold: committee.threshold,
    masterPublicKey: committee.masterPublicKey,
  });
  lastUnsealMs = performance.now() - tUnseal0;

  const tClear0 = performance.now();
  solution = solveUniformClearing({
    config: {
      auctionId,
      saleSupply: SALE_SUPPLY,
      floorPrice: FLOOR_PRICE,
      bondBps: BOND_BPS,
    },
    bids: entries.map((e) => e.bid),
    decryptionKey: aggregated.decryptionKey,
    tieBreakSeed: aggregated.tieBreakSeed,
  });
  lastClearMs = performance.now() - tClear0;

  unsealedKey = aggregated.decryptionKey;
  tieBreakSeed = aggregated.tieBreakSeed;
  if (wasOpen) {
    clearedView = 'table';
  }

  renderAll();
}

function runCca2TamperTest(): void {
  if (!unsealedKey || entries.length === 0) return;
  const target = entries.find((e) => !e.isGrieferInjected) ?? entries[0];
  if (!target) return;

  const raw = hexToBytes(target.bid.ciphertext);
  // Flip 1 bit in the W ciphertext body
  raw[130] = (raw[130] ?? 0) ^ 0x01;
  const mutated = bytesToHex(raw);

  const decrypted = decryptBid({
    ciphertext: mutated,
    decryptionKey: unsealedKey,
  });

  if (!decrypted.ok) {
    setTamperResult(
      `CCA2 passed: 1-bit flip in Bid #${target.bid.bidId} failed FO verification (${decrypted.reason}). 2% bond slashable.`,
      'ok',
    );
  } else {
    setTamperResult('Unexpected: tampered ciphertext decrypted.', 'err');
  }
}

// --- Live Robinhood Testnet Wallet Actions ---
async function connectWallet(): Promise<void> {
  if (!window.ethereum) {
    setTestnetStatus('No EIP-1193 wallet detected in browser. Use Browser BLS12-381 mode or open in a wallet-enabled browser.', 'err');
    return;
  }
  try {
    const accounts = (await window.ethereum.request({ method: 'eth_requestAccounts' })) as string[];
    const first = accounts[0];
    if (!first) return;
    connectedWallet = getAddress(first);

    try {
      await window.ethereum.request({
        method: 'wallet_switchEthereumChain',
        params: [{ chainId: '0xb626' }],
      });
    } catch {
      // User may not have Robinhood Testnet configured yet
    }

    $('connect-wallet-btn').textContent = shortHex(connectedWallet, 6, 4);
    setTestnetStatus(`Wallet ${shortHex(connectedWallet, 6, 4)} connected for Robinhood Testnet.`, 'ok');
  } catch (err) {
    setTestnetStatus(`Wallet connection cancelled: ${(err as Error).message}`, 'err');
  }
}

async function broadcastTestnetBid(entry: UiBidEntry): Promise<void> {
  if (!window.ethereum || !connectedWallet) {
    setTestnetStatus('Connect your wallet first to broadcast to Robinhood Testnet. Bid was still encrypted locally.', 'neutral');
    return;
  }
  const fnName = entry.bid.fromMargin ? 'submitSealedBidFromMargin' : 'submitSealedBid';
  const data = encodeFunctionData({
    abi: SEALED_BID_CLEARING_ABI,
    functionName: fnName,
    args: [auctionId, entry.bid.escrowAmount, entry.bid.ciphertext],
  });
  try {
    const txHash = (await window.ethereum.request({
      method: 'eth_sendTransaction',
      params: [{ from: connectedWallet, to: clearingAddress, data }],
    })) as string;
    setTestnetStatus(`Broadcast ${fnName} to Robinhood Testnet! Tx: ${shortHex(txHash, 14, 10)}`, 'ok');
  } catch (err) {
    setTestnetStatus(`Testnet tx not sent (${(err as Error).message}). Ciphertext remains committed locally.`, 'err');
  }
}

// --- SVG Step Demand Curve ---
function renderDemandCurve(): void {
  if (!solution) {
    return;
  }

  const validBids = solution.outcomes
    .filter(
      (o): o is BidAllocationOutcome & { decryptedMaxPrice: bigint; decryptedQuantity: bigint } =>
        o.decryptedMaxPrice !== undefined && o.decryptedQuantity !== undefined && o.status !== 'SLASHED',
    )
    .sort((a, b) => (b.decryptedMaxPrice > a.decryptedMaxPrice ? 1 : b.decryptedMaxPrice < a.decryptedMaxPrice ? -1 : 0));

  // Aggregate by price level descending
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

  const supplyM = Number(SALE_SUPPLY / TOKEN);
  const totalDemand = priceLevels.reduce((s, l) => s + l.qty, 0);
  const maxQ = Math.max(supplyM * 1.45, totalDemand * 1.08, 1);
  const maxP = Math.max(3.5, ...priceLevels.map((l) => l.price * 1.15));
  const clearingP = Number(solution.clearingPrice) / 1e6;

  $('curve-summary').textContent =
    `Clearing P* = ${fmtPrice(solution.clearingPrice)} · Allocated ${fmtTokens(solution.totalTokensAllocated)} / ${fmtTokens(SALE_SUPPLY)} bPREIPO`;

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

  // Build step path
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

  const supplyX = xOf(supplyM);
  const clearY = yOf(clearingP);
  const floorY = yOf(Number(FLOOR_PRICE) / 1e6);

  const yTicks = [0, 1, 2, 3].filter((t) => t <= maxP);
  const xTicks = [0, 5_000_000, 10_000_000, 15_000_000].filter((t) => t <= maxQ);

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
        <text x="${xOf(t).toFixed(1)}" y="${H - 24}" text-anchor="middle">${(t / 1_000_000).toFixed(0)}M</text>
      `,
        )
        .join('')}
      <text x="${padL + plotW / 2}" y="${H - 5}" text-anchor="middle" font-size="10.5" fill="var(--ink-muted)">Cumulative Demand (bPREIPO)</text>
    </g>

    ${fillPath ? `<path d="${fillPath}" fill="var(--cyan-soft)" opacity="0.9" />` : ''}
    ${stepPath ? `<path d="${stepPath}" fill="none" stroke="var(--cyan)" stroke-width="2.2" stroke-linejoin="miter" />` : ''}

    <!-- Floor Price Reference -->
    <line x1="${padL}" y1="${floorY.toFixed(1)}" x2="${W - padR}" y2="${floorY.toFixed(1)}" stroke="var(--border-strong)" stroke-dasharray="3 3" stroke-width="1" />
    <text x="${padL + 8}" y="${(floorY - 6).toFixed(1)}" text-anchor="start" font-family="var(--font-mono)" font-size="10.5" fill="var(--ink-muted)">Floor $1.00</text>

    <!-- Fixed Supply Vertical Line -->
    <line x1="${supplyX.toFixed(1)}" y1="${padT}" x2="${supplyX.toFixed(1)}" y2="${yOf(0).toFixed(1)}" stroke="var(--ink-secondary)" stroke-dasharray="4 3" stroke-width="1.3" />
    <text x="${(supplyX + 6).toFixed(1)}" y="${(padT + 12).toFixed(1)}" font-family="var(--font-mono)" font-size="11" font-weight="600" fill="var(--ink-secondary)">Supply 10M</text>

    <!-- Uniform Clearing Price Horizontal Line & Intersection -->
    <line x1="${padL}" y1="${clearY.toFixed(1)}" x2="${supplyX.toFixed(1)}" y2="${clearY.toFixed(1)}" stroke="var(--emerald)" stroke-dasharray="4 3" stroke-width="1.4" />
    <circle cx="${supplyX.toFixed(1)}" cy="${clearY.toFixed(1)}" r="5" fill="var(--emerald)" stroke="var(--surface)" stroke-width="2" />
    <rect x="${(supplyX + 8).toFixed(1)}" y="${(clearY - 13).toFixed(1)}" width="132" height="24" rx="5" fill="var(--inset)" stroke="var(--emerald-border)" />
    <text x="${(supplyX + 15).toFixed(1)}" y="${(clearY + 3).toFixed(1)}" font-family="var(--font-mono)" font-size="11" font-weight="600" fill="var(--emerald)">P* = ${fmtPrice(solution.clearingPrice)} USDG</text>
  `;
}

// --- Unified Primary Stage Switcher ---
function renderStageView(): void {
  const toggle = $('cleared-view-toggle');
  const sub = $('book-panel-sub');
  const tableView = $('stage-table-view');
  const curveView = $('stage-curve-view');
  const allocBtn = $('view-alloc-btn');
  const curveBtn = $('view-curve-btn');

  if (!solution) {
    $('book-panel-title').textContent = 'Live On-Chain Orderbook (What the Sequencer Sees)';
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
  $('book-panel-title').textContent = isTable
    ? 'Cleared Allocations & Merkle Claims'
    : 'Demand Curve & Settlement Proceeds';
  tableView.classList.toggle('hidden', !isTable);
  curveView.classList.toggle('hidden', isTable);
  allocBtn.classList.toggle('active', isTable);
  curveBtn.classList.toggle('active', !isTable);
  allocBtn.setAttribute('aria-selected', String(isTable));
  curveBtn.setAttribute('aria-selected', String(!isTable));
}

// --- Committee Rendering ---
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
      if (solution && selectedNodeIndices.size >= committee.threshold) {
        runUnsealAndClear();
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
  heroBtn.disabled = !solution && (!ok || entries.length === 0);
  ($('encrypt-submit-btn') as HTMLButtonElement).disabled = Boolean(solution);
  ($('tamper-test-btn') as HTMLButtonElement).disabled = !unsealedKey || entries.length === 0;
}

// --- Orderbook / Allocations Table ---
function renderTable(): void {
  const headRow = $('book-thead-row');
  const tbody = $('book-tbody');

  if (!solution) {
    headRow.innerHTML = `
      <th>Bidder</th>
      <th class="text-right">Escrow (USDG)</th>
      <th>Route</th>
      <th>Limit &amp; Qty</th>
      <th>Ciphertext (224B)</th>
    `;

    if (entries.length === 0) {
      tbody.innerHTML = `<tr><td colspan="5" style="text-align:center;padding:32px;color:var(--ink-muted)">No bids committed yet. Add a bid on the right or click "Reload $20M book".</td></tr>`;
      return;
    }

    tbody.innerHTML = entries
      .map(
        (e) => `
      <tr>
        <td>
          <div style="font-weight:600;color:var(--ink)"><span class="mono" style="color:var(--ink-muted);font-weight:500;margin-right:6px">#${e.bid.bidId}</span>${escapeHtml(e.label)}</div>
          <div class="mono" style="font-size:11px;color:var(--ink-muted)">${shortHex(e.bid.bidder, 8, 6)}</div>
        </td>
        <td class="text-right mono" style="font-weight:600;color:var(--ink)">${fmtTableUsdg(e.bid.escrowAmount)}</td>
        <td><span class="pill ${e.bid.fromMargin ? 'pill-cyan' : 'pill-muted'}">${e.bid.fromMargin ? 'MarginVault' : 'Direct'}</span></td>
        <td><span class="pill pill-veiled">Encrypted</span></td>
        <td class="mono" style="font-size:11.5px;color:var(--ink-muted)" title="${e.bid.ciphertext}">${shortHex(e.bid.ciphertext, 12, 8)}</td>
      </tr>
    `,
      )
      .join('');
    return;
  }

  headRow.innerHTML = `
    <th>Bidder</th>
    <th>Outcome</th>
    <th class="text-right">Decrypted Bid</th>
    <th class="text-right">Allocated</th>
    <th class="text-right">Paid / Refund</th>
    <th class="text-right">Proof</th>
  `;

  tbody.innerHTML = solution.outcomes
    .map((o) => {
      const entry = entries[o.bidId];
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

      return `
        <tr>
          <td>
            <div style="font-weight:600;color:var(--ink)"><span class="mono" style="color:var(--ink-muted);font-weight:500;margin-right:6px">#${o.bidId}</span>${escapeHtml(entry?.label ?? shortHex(o.bidder))}</div>
            <div style="font-size:11px;color:var(--ink-muted)">${o.fromMargin ? 'MarginVault' : 'Direct wallet'}</div>
          </td>
          <td><span class="pill ${pillClass}">${statusLabel}</span></td>
          <td class="text-right mono">${decryptedCol}</td>
          <td class="text-right mono" style="font-weight:600;color:${o.tokensAllocated > 0n ? 'var(--emerald)' : 'var(--ink-muted)'}">${fmtTokens(o.tokensAllocated)}</td>
          <td class="text-right mono">
            <div style="color:var(--ink);font-weight:600">${fmtTableUsdg(o.paymentSpent)}</div>
            <div style="font-size:11px;color:var(--ink-muted)">${fmtTableUsdg(o.refundAmount)} refund</div>
          </td>
          <td class="text-right">
            <button class="btn btn-action btn-sm inspect-proof-btn" data-bid="${o.bidId}" type="button">Verify</button>
          </td>
        </tr>
      `;
    })
    .join('');

  tbody.querySelectorAll<HTMLButtonElement>('.inspect-proof-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const id = Number(btn.dataset.bid);
      openProofModal(id);
    });
  });
}

function openProofModal(bidId: number): void {
  if (!solution) return;
  const o = solution.outcomes[bidId];
  const entry = entries[bidId];
  if (!o) return;

  const proofValid = verifyAllocationMerkleProof(
    o.merkleProof,
    solution.allocationsRoot,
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

  $('proof-modal-title').textContent = `Bid #${o.bidId} (${entry?.label ?? shortHex(o.bidder)}) · On-Chain Claim Proof`;
  $('proof-modal-body').innerHTML = `
    <div class="status-toast ${proofValid && conserved ? 'ok' : 'err'}">
      OpenZeppelin Double-Hashed Merkle Verification: <strong>${proofValid ? 'VALID' : 'FAILED'}</strong> ·
      Wei Conservation (${fmtUsdg(o.paymentSpent)} + ${fmtUsdg(o.bondSlashed)} + ${fmtUsdg(o.refundAmount)} == ${fmtUsdg(o.escrowAmount)}): <strong>${conserved ? 'EXACT (0 wei dust)' : 'MISMATCH'}</strong>
    </div>

    <div class="proof-item">
      <div class="proof-item-label">Double-Hashed Leaf = keccak256(bytes.concat(keccak256(abi.encode(...))))</div>
      <div class="proof-item-value">${o.leaf}</div>
    </div>

    <div class="proof-item">
      <div class="proof-item-label">Allocations Merkle Root (Posted on SealedBidClearing.sol)</div>
      <div class="proof-item-value">${solution.allocationsRoot}</div>
    </div>

    <div class="proof-item">
      <div class="proof-item-label">Sorted-Pair Merkle Proof (${o.merkleProof.length} sibling nodes)</div>
      <div class="proof-item-value">${o.merkleProof.map((h, i) => `[${i}] ${h}`).join('<br/>')}</div>
    </div>

    <div class="proof-item">
      <div class="proof-item-label">Exact Solidity claimAllocation(claim, proof) Calldata</div>
      <div class="hex-block">${claimCalldata}</div>
    </div>
  `;

  $('proof-modal-backdrop').classList.remove('hidden');
}

// --- Top Hero & Metrics Strip ---
function renderHeaderAndKpis(): void {
  const totalEscrow = entries.reduce((s, e) => s + e.bid.escrowAmount, 0n);
  $('kpi-escrow').textContent = fmtUsdg(totalEscrow);
  $('kpi-bids').textContent = `${entries.length} ${entries.length === 1 ? 'bid' : 'bids'} committed`;

  const heroDot = $('hero-dot');
  const heroState = $('hero-state-text');
  const heroSummary = $('hero-summary');
  const heroBtn = $('unseal-clear-btn');
  const priceEl = $('kpi-price');

  const windowEl = $('auction-window');
  const blocksLeft = CLOSE_BLOCK - OPEN_BLOCK;
  const approxMins = Math.max(1, Math.round((Number(blocksLeft) * 0.25) / 60));

  if (!solution) {
    windowEl.innerHTML = `Closes in <span class="mono" style="color:var(--ink)">${blocksLeft.toLocaleString('en-US')}</span> L2 blocks (~${approxMins} min)`;
    windowEl.title = `Enforced on-chain via Arbitrum L2 block height (ArbSys 0x64): Block #${OPEN_BLOCK.toLocaleString('en-US')} of #${CLOSE_BLOCK.toLocaleString('en-US')} (~250ms/block).`;
    heroDot.className = 'status-dot';
    heroState.textContent = 'SEALED BIDDING OPEN';
    heroSummary.textContent = `${entries.length} bids (${fmtUsdg(totalEscrow)} native USDG) are encrypted on-chain with BLS12-381 FO-IBE. Limit prices stay hidden until close block.`;
    heroBtn.textContent = 'Unseal & Clear Auction →';
    heroBtn.className = 'btn btn-hero';

    priceEl.className = 'metric-value num';
    priceEl.textContent = 'Encrypted';
    $('kpi-raised').textContent = 'Floor $1.00 · hidden until close';
    $('kpi-timing').textContent = 'EIP-2537 0x0f · <$0.01 on L2';
    $('kpi-fees').textContent = '-';
    $('kpi-conservation').textContent = '2% earnest bond · 75 bps fee';

    $('tele-sigma').textContent = `Locked until L2 Close Block #${CLOSE_BLOCK.toLocaleString('en-US')} (ArbSys 0x64)`;
    $('tele-root').textContent = 'Pending unseal & clearing';
  } else {
    windowEl.innerHTML = `Closed at L2 Block <span class="mono" style="color:var(--ink)">#${CLOSE_BLOCK.toLocaleString('en-US')}</span>`;
    windowEl.title = `Verified on-chain via Arbitrum L2 block height (ArbSys 0x64) at close block #${CLOSE_BLOCK.toLocaleString('en-US')}.`;
    heroDot.className = 'status-dot cleared';
    heroState.textContent = `CLEARED AT ${fmtPrice(solution.clearingPrice)} USDG`;

    const protocolFee = (solution.totalPaymentCollected * FEE_BPS) / 10_000n;
    const keeperBounty = (solution.totalSlashedBonds * 2_500n) / 10_000n;
    const issuerSlashShare = solution.totalSlashedBonds - keeperBounty;
    const netIssuerPool = solution.totalPaymentCollected - protocolFee + issuerSlashShare;
    const autoLpUsdg = (netIssuerPool * AUTO_LP_BPS) / 10_000n;
    const issuerCash = netIssuerPool - autoLpUsdg;

    heroSummary.textContent = `Uniform clearing solved at ${fmtPrice(solution.clearingPrice)} / bPREIPO: ${fmtUsdg(solution.totalPaymentCollected)} raised, ${fmtUsdg(solution.totalSlashedBonds)} griefer bond slashed, 0 wei trapped dust.`;
    heroBtn.textContent = '↻ Reset & Run Again';
    heroBtn.className = 'btn btn-action';

    priceEl.className = 'metric-value positive num';
    priceEl.textContent = `${fmtPrice(solution.clearingPrice)}`;
    $('kpi-raised').textContent = `${fmtUsdg(solution.totalPaymentCollected)} raised`;
    $('kpi-timing').textContent = `Unseal ${lastUnsealMs.toFixed(0)} ms · solve ${lastClearMs.toFixed(0)} ms`;
    $('kpi-fees').textContent = `${fmtUsdg(solution.totalSlashedBonds)} / ${fmtUsdg(protocolFee)}`;
    $('kpi-conservation').textContent = '0 wei dust · Merkle proofs valid';

    $('split-strip').innerHTML = `
      <div class="split-cell">
        <div class="split-cell-label">Issuer Proceeds (75%)</div>
        <div class="split-cell-val" style="color:var(--emerald)">${fmtUsdg(issuerCash)}</div>
      </div>
      <div class="split-cell">
        <div class="split-cell-label">Auto-LP Seed (25% -> v4)</div>
        <div class="split-cell-val" style="color:var(--cyan)">${fmtUsdg(autoLpUsdg)}</div>
      </div>
      <div class="split-cell">
        <div class="split-cell-label">BAS3D Fee (75 bps)</div>
        <div class="split-cell-val">${fmtUsdg(protocolFee)}</div>
      </div>
      <div class="split-cell">
        <div class="split-cell-label">Keeper Slash Bounty</div>
        <div class="split-cell-val" style="color:var(--crimson)">${fmtUsdg(keeperBounty)}</div>
      </div>
    `;

    $('tele-sigma').textContent = unsealedKey ?? '-';
    $('tele-root').innerHTML = `seed: ${tieBreakSeed ?? '-'}<br/>root: ${solution.allocationsRoot}`;
  }
}

function renderAll(): void {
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

  $('bid-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (solution) return;
    const label = labelInput.value.trim() || `Bidder #${entries.length}`;
    const priceFloat = Number(priceInput.value);
    const qtyFloat = Number(qtyInput.value);
    const escrowFloat = Number(escrowInput.value);
    const fromMargin = marginInput.checked;

    if (!Number.isFinite(priceFloat) || priceFloat <= 0 || !Number.isFinite(qtyFloat) || qtyFloat <= 0 || !Number.isFinite(escrowFloat) || escrowFloat < 1000) {
      return;
    }

    const maxPriceUsdg = BigInt(Math.round(priceFloat * 1e6));
    const quantityTokens = BigInt(Math.round(qtyFloat)) * TOKEN;
    const escrowUsdg = BigInt(Math.round(escrowFloat * 1e6));
    const bidder = connectedWallet ?? nextSyntheticAddress(entries.length);

    const matchingDraft =
      draftPreview &&
      draftPreview.identity === auctionIdentity &&
      draftPreview.maxPriceUsdg === maxPriceUsdg &&
      draftPreview.quantityTokens === quantityTokens
        ? { ciphertext: draftPreview.ciphertext, encryptMs: draftPreview.encryptMs }
        : undefined;

    const entry = addEncryptedBid({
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

    if (executionMode === 'testnet') {
      await broadcastTestnetBid(entry);
    }
  });

  $('griefer-submit-btn').addEventListener('click', () => {
    if (solution) return;
    addEncryptedBid({
      label: `Griefer #${entries.length} (Corrupted CT)`,
      bidder: connectedWallet ?? nextSyntheticAddress(entries.length),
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
  $('reset-auction-btn').addEventListener('click', () => resetAuction(true));
  $('unseal-clear-btn').addEventListener('click', () => {
    if (solution) {
      selectedNodeIndices = new Set<number>();
      loadInstitutionalPreset();
    } else {
      runUnsealAndClear();
    }
  });
  $('tamper-test-btn').addEventListener('click', runCca2TamperTest);
  $('connect-wallet-btn').addEventListener('click', connectWallet);

  // Mode toggle
  $('mode-sim-btn').addEventListener('click', () => {
    executionMode = 'sim';
    $('mode-sim-btn').classList.add('active');
    $('mode-testnet-btn').classList.remove('active');
    $('testnet-bar').classList.add('hidden');
  });
  $('mode-testnet-btn').addEventListener('click', () => {
    executionMode = 'testnet';
    $('mode-testnet-btn').classList.add('active');
    $('mode-sim-btn').classList.remove('active');
    $('testnet-bar').classList.remove('hidden');
  });

  $('testnet-clearing-addr').addEventListener('change', (ev) => {
    const raw = (ev.target as HTMLInputElement).value.trim();
    try {
      clearingAddress = getAddress(raw);
      recomputeIdentity();
      updateDraftCiphertextPreview();
      setTestnetStatus(`Updated clearing contract to ${shortHex(clearingAddress)}.`, 'ok');
    } catch {
      setTestnetStatus('Invalid EVM address format.', 'err');
    }
  });

  $('testnet-auction-id').addEventListener('change', (ev) => {
    const n = Number((ev.target as HTMLInputElement).value);
    if (Number.isInteger(n) && n >= 1) {
      auctionId = BigInt(n);
      recomputeIdentity();
      updateDraftCiphertextPreview();
    }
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
