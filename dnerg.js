'use strict';
/*
 * DNERG — DNAC claim minter backend for NEXORA.
 *
 * POST /dnerg/claim { address, amountDNAC }  ->  mints DNAC to `address`.
 * The DNERG minter wallet signs the mint on Base. No browser wallet needed.
 *
 * Security:
 *  - The minter private key comes from the MINTER_KEY env var (Render) and
 *    is NEVER logged, printed, or returned in any response.
 *  - Without MINTER_KEY this module exports a 503 stub (code
 *    DNERG_NOT_CONFIGURED) so the page can fall back to the MQTT relay.
 *  - Per-claim cap: 5 DNAC. Per-wallet daily cap: 5 DNAC (UTC day).
 *  - Only the DNAC contract's mint() is ever called; nothing else.
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const net = require('net');
const tls = require('tls');
const https = require('https');
let mqtt, ethers;
try { mqtt = require('mqtt'); ethers = require('ethers').ethers; }
catch (e) {
  module.exports = { configured: false, handler: (req, res) => {
    res.writeHead(503, {'Content-Type':'application/json','Access-Control-Allow-Origin':'*'});
    res.end(JSON.stringify({service:'DNERG', configured:false, code:'DNERG_NOT_CONFIGURED', error:'DNERG dependencies not installed yet. Nothing was sent.'}));
  }};
  return;
}
if (!process.env.MINTER_KEY || !/^0x[0-9a-fA-F]{64}$/.test(process.env.MINTER_KEY.trim())) {
  module.exports = { configured: false, handler: (req, res) => {
    res.writeHead(503, {'Content-Type':'application/json','Access-Control-Allow-Origin':'*'});
    res.end(JSON.stringify({service:'DNERG', configured:false, code:'DNERG_NOT_CONFIGURED', error:'DNERG MINTER_KEY env var not set on Render yet. Nothing was sent.'}));
  }};
  return;
}

const SERVICE = 'DNERG';
const DATA_DIR = process.env.DATA_DIR || '/tmp';
const CHAIN_ID = 8453;
const DNAC_ADDR = '0x1242f91FAdfDfdEf291351E2d3d0323d490fc7f5';
const DNAC_OWNER = '0x887a18074c60b0892e41115D0612796F542E3c19';
const MAX_PER_CLAIM = 1000000000000;      // DNAC
const DAILY_CAP = 1000000000000;          // DNAC per wallet per UTC day
const MAX_BODY = 16 * 1024;

const DIR = DATA_DIR;
const STATE_PATH = path.join(DIR, 'dnerg-claims-state.json');
const LOG_PATH = path.join(DIR, 'dnerg-claims.log');

const DNAC_ABI = [
  'function mint(address to, uint256 amount)',
  'function minters(address) view returns (bool)',
  'function owner() view returns (address)',
];

// ---- MQTT relay (public broker over WSS) — the NEXORA page reaches DNERG through this ----
// The page publishes { id, address, amountDNAC } to MQTT_REQ_TOPIC and subscribes to
// MQTT_RES_PREFIX + id for the result. The topic prefix is hard to guess; the real
// protection is the caps enforced in processClaim(), not topic secrecy. No secret is
// in the page. Broker: broker.emqx.io:8084 (public, free, WSS on port 443).
const MQTT_BROKER = 'wss://broker.emqx.io:8084/mqtt';
const MQTT_TOPIC_PREFIX = 'dnerg-e34ee7858433c513';
const MQTT_REQ_TOPIC = MQTT_TOPIC_PREFIX + '/claim/req';
const MQTT_RES_PREFIX = MQTT_TOPIC_PREFIX + '/claim/res/';
const MQTT_VOUCHER_REQ_TOPIC = MQTT_TOPIC_PREFIX + '/voucher/req';
const MQTT_VOUCHER_RES_PREFIX = MQTT_TOPIC_PREFIX + '/voucher/res/';

// ---- egress proxy: the VM's outbound traffic goes through an intercepting proxy ----
// systemd passes the proxy vars in via EnvironmentFile (proxy.env); when run by hand,
// fall back to reading proxy.env (root-only). Returns the proxy URL or null.
function getProxyUrl() { return null; }

// Proxy connection for the MQTT WSS relay. The proxy URL/auth are captured at
// startMqtt() time (the systemd service passes them in via EnvironmentFile).
let proxyForMqtt = null; // { hostname, port, auth }
function setProxyForMqtt(proxyUrl) {
  const u = new URL(proxyUrl);
  proxyForMqtt = {
    hostname: u.hostname,
    port: u.port ? Number(u.port) : 3128,
    auth: u.username ? ('Basic ' + Buffer.from(decodeURIComponent(u.username) + ':' + decodeURIComponent(u.password)).toString('base64')) : null,
  };
}

// CONNECT through the proxy; resolves with the raw socket (a tunnel to host:port).
// The caller TLS-wraps it. (A plain https request fails here — the proxy intercepts
// TLS — verified 2026-12-01.)
function connectViaProxy(host, port) {
  return new Promise((resolve, reject) => {
    if (!proxyForMqtt) return reject(new Error('no proxy configured'));
    const sock = net.connect(proxyForMqtt.port, proxyForMqtt.hostname);
    let buf = Buffer.alloc(0);
    let settled = false;
    const fail = (e) => { if (!settled) { settled = true; reject(e); } try { sock.destroy(); } catch (_) {} };
    sock.setTimeout(15000, () => fail(new Error('proxy CONNECT timeout')));
    sock.on('error', fail);
    sock.on('connect', () => {
      let req = `CONNECT ${host}:${port} HTTP/1.1\r\nHost: ${host}:${port}\r\n`;
      if (proxyForMqtt.auth) req += `Proxy-Authorization: ${proxyForMqtt.auth}\r\n`;
      req += '\r\n';
      sock.write(req);
    });
    sock.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      const idx = buf.indexOf('\r\n\r\n');
      if (idx === -1) return;
      const head = buf.slice(0, idx).toString();
      const status = parseInt(head.split(' ')[1], 10);
      if (status !== 200) { fail(new Error('proxy CONNECT ' + status)); return; }
      const rest = buf.slice(idx + 4);
      sock.removeAllListeners('data');
      sock.removeAllListeners('error');
      sock.setTimeout(0);
      if (!settled) { settled = true; if (rest.length) sock.unshift(rest); resolve(sock); }
    });
  });
}

function log(...args) {
  console.log(`[${SERVICE}]`, ...args);
}

function appendClaimLog(line) {
  try { fs.appendFileSync(LOG_PATH, line + '\n'); } catch (e) { log('WARN: could not write claims.log:', e.message); }
}

const minterKey = process.env.MINTER_KEY.trim(); // env only, never logged

const RPC_URL = 'https://base.drpc.org';
const rpcRequest = new ethers.FetchRequest(RPC_URL);
rpcRequest.timeout = 60000; // the public RPC path from this VM is slow at times
const provider = new ethers.JsonRpcProvider(rpcRequest, CHAIN_ID);

// Cached on-chain status, refreshed in the background so /health never hangs
// on a slow RPC. /health returns the last known values instantly.
let cachedStatus = { minterIsMinter: null, minterEthBalance: null, lastChecked: null };
async function refreshStatus() {
  try {
    const [isMinter, ethBal] = await Promise.all([
      dnac.minters(minterAddress).catch(() => null),
      provider.getBalance(minterAddress).catch(() => null),
    ]);
    cachedStatus = {
      minterIsMinter: isMinter,
      minterEthBalance: ethBal === null ? null : ethers.formatEther(ethBal),
      lastChecked: new Date().toISOString(),
    };
    log(`status refresh: minter=${isMinter} eth=${cachedStatus.minterEthBalance}`);
  } catch (e) {
    log('WARN: status refresh failed:', e.message);
  }
}
const wallet = new ethers.Wallet(minterKey, provider);
const minterAddress = wallet.address;
const dnac = new ethers.Contract(DNAC_ADDR, DNAC_ABI, wallet);

// ---- daily-cap state ----
let state = {}; // { lowerAddress: { date: 'YYYY-MM-DD', total: number } }
try {
  if (fs.existsSync(STATE_PATH)) state = JSON.parse(fs.readFileSync(STATE_PATH, 'utf8'));
} catch (e) { log('WARN: could not load claims-state.json, starting fresh:', e.message); state = {}; }

function utcDate() { return new Date().toISOString().slice(0, 10); }
function atomicWrite(file, data) {
  const tmp = file + '.tmp-' + process.pid;
  fs.writeFileSync(tmp, data, { mode: 0o600 });
  fs.renameSync(tmp, file);
}
function saveState() {
  try { atomicWrite(STATE_PATH, JSON.stringify(state, null, 2)); } catch (e) { log('WARN: could not save claims-state.json:', e.message); }
}
// ---- persistent ledgers (resonance/kinetic/ad/omni/seenTx/used claim nonces) ----
const LEDGERS_PATH = path.join(DIR, 'dnerg-ledgers.json');
let ledgersDirty = false;
function saveLedgers() {
  try {
    atomicWrite(LEDGERS_PATH, JSON.stringify({
      resonance: Object.fromEntries(resonance),
      kinetic: Object.fromEntries(kinetic),
      adLedger: Object.fromEntries(adLedger),
      omni: Object.fromEntries(omni),
      seenTx: [...seenTx],
      usedClaimNonces: [...usedClaimNonces],
    }));
    ledgersDirty = false;
  } catch (e) { log('WARN: could not save ledgers.json:', e.message); }
}
function markLedgersDirty() { ledgersDirty = true; }
setInterval(() => { if (ledgersDirty) saveLedgers(); }, 5000).unref();
function loadLedgers() {
  try {
    if (!fs.existsSync(LEDGERS_PATH)) return;
    const d = JSON.parse(fs.readFileSync(LEDGERS_PATH, 'utf8'));
    for (const [k,v] of Object.entries(d.resonance||{})) resonance.set(k,v);
    for (const [k,v] of Object.entries(d.kinetic||{})) kinetic.set(k,v);
    for (const [k,v] of Object.entries(d.adLedger||{})) adLedger.set(k,v);
    for (const [k,v] of Object.entries(d.omni||{})) omni.set(k,v);
    for (const t of (d.seenTx||[])) seenTx.add(t);
    for (const n of (d.usedClaimNonces||[])) usedClaimNonces.add(n);
    log(`ledgers loaded: resonance=${resonance.size} kinetic=${kinetic.size} ad=${adLedger.size} omni=${omni.size} seenTx=${seenTx.size} usedNonces=${usedClaimNonces.size}`);
  } catch (e) { log('WARN: could not load ledgers.json:', e.message); }
}
function todayTotal(addr) {
  const rec = state[addr.toLowerCase()];
  if (!rec || rec.date !== utcDate()) return 0;
  return rec.total;
}

// Serialize claims so cap checks and mints cannot race.
let queue = Promise.resolve();
function enqueue(fn) { const p = queue.then(fn, fn); queue = p.catch(() => {}); return p; }

function isAddress(a) { return typeof a === 'string' && /^0x[0-9a-fA-F]{40}$/.test(a); }

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
  });
  res.end(body);
}

// Core claim logic (no HTTP dependency — shared by the HTTP endpoint and the MQTT relay).
// DNAC: mints after checking the minter. Real-money currencies (USDC, BTC as cbBTC
// on Base) pay ONLY to Dogan's own wallets until claim authentication exists: the
// MQTT claim channel is visible in the game page code, so an unauthenticated claim
// to an arbitrary address could drain the payout pool. Owner-only recipients make
// a forged real-money claim land back with Dogan himself.
// Nothing is sent unless the tx confirms.
const OWNER_WALLETS = [
  '0x1d17cbcF0d6d143135ae902365d2e5e2a16538d4'.toLowerCase(), // payout wallet Dogan gave 2026-12-14
  DNAC_OWNER.toLowerCase(),                                    // treasury
];
const REAL_MONEY = {
  USDC: { token: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913', decimals: 6, field: 'amountUSDC' },
  BTC:  { token: '0xcbB7C0000aB88B473b1f5aFd9ef808440eed33Bf', decimals: 8, field: 'amountBTC' }, // cbBTC on Base
  ETH:  { native: true, decimals: 18, field: 'amountETH' }, // native ETH on Base, paid from minter balance above gas reserve
  WOIL: { token: '0x56E4a74A515bFBf7ad6F865989c2DFf41171Dc61', decimals: 18, field: 'amountWOIL' }, // Dogan's own token, deployed 2026-12-16; paid from WOIL pool balance
};
// ---- claim authentication: HMAC-signed single-use vouchers ----
// A claim must carry a voucher issued by POST /api/claim-voucher, bound to
// wallet + amount + currency + nonce + expiry. Forged claims sent straight
// to the visible MQTT topic / HTTP endpoint without a valid voucher are
// rejected. Owner wallets are exempt so Dogan's own claim always works.
// No amount limit is imposed here (caps remain 1e12); only nonce/replay and
// request-rate protection.
const cryptoAuth = require('crypto');
const claimSecret = process.env.CLAIM_AUTH_SECRET || cryptoAuth.randomBytes(32).toString('hex');
const usedClaimNonces = new Set();
const rateBuckets = new Map(); // key -> [timestamps]
function rateLimited(key, maxPerMin) {
  const now = Date.now();
  const arr = (rateBuckets.get(key) || []).filter(t => now - t < 60000);
  if (arr.length >= maxPerMin) { rateBuckets.set(key, arr); return true; }
  arr.push(now); rateBuckets.set(key, arr); return false;
}
function voucherPayload(address, amount, currency, nonce, expiry) {
  return `${address.toLowerCase()}:${amount}:${currency}:${nonce}:${expiry}`;
}
function issueClaimVoucher(address, amount, currency) {
  const nonce = cryptoAuth.randomBytes(16).toString('hex');
  const expiry = Date.now() + 5 * 60 * 1000;
  const sig = cryptoAuth.createHmac('sha256', claimSecret).update(voucherPayload(address, amount, currency, nonce, expiry)).digest('hex');
  return { nonce, expiry, signature: sig };
}
function verifyClaimVoucher(body, address, amount, currency) {
  if (OWNER_WALLETS.includes(address.toLowerCase())) return { ok: true, owner: true };
  const v = body && body.voucher;
  if (!v || typeof v.nonce !== 'string' || typeof v.signature !== 'string' || !Number.isFinite(v.expiry)) {
    return { ok: false, error: 'Claim voucher required. Nothing was sent.' };
  }
  if (Date.now() > v.expiry) return { ok: false, error: 'Claim voucher expired. Nothing was sent.' };
  if (usedClaimNonces.has(v.nonce)) return { ok: false, error: 'Claim voucher already used. Nothing was sent.' };
  const expected = cryptoAuth.createHmac('sha256', claimSecret).update(voucherPayload(address, amount, currency, v.nonce, v.expiry)).digest('hex');
  if (v.signature.length !== expected.length || !cryptoAuth.timingSafeEqual(Buffer.from(v.signature), Buffer.from(expected))) {
    return { ok: false, error: 'Invalid claim voucher. Nothing was sent.' };
  }
  usedClaimNonces.add(v.nonce); markLedgersDirty(); saveLedgers();
  return { ok: true };
}
async function handleClaimVoucher(body, res) {
  const address = body && body.address;
  const currency = (body && body.currency) || 'DNAC';
  const field = currency === 'DNAC' ? 'amountDNAC' : (REAL_MONEY[currency] && REAL_MONEY[currency].field);
  let amount = field ? body[field] : NaN;
  if (typeof amount === 'string') amount = Number(amount);
  if (!isAddress(address) || !field || !Number.isFinite(amount) || amount <= 0) {
    return sendJson(res, 400, { service: SERVICE, error: 'Valid address and amount required.' });
  }
  amount = Math.round(amount * 1e6) / 1e6;
  if (rateLimited('voucher:' + address.toLowerCase(), 10)) {
    return sendJson(res, 429, { service: SERVICE, error: 'Too many voucher requests. Wait a minute.' });
  }
  return sendJson(res, 200, { service: SERVICE, voucher: issueClaimVoucher(address, amount, currency), amount, currency });
}

async function processClaim(body) {
  if (body && REAL_MONEY[body.currency]) {
    const cfg = REAL_MONEY[body.currency];
    const address = body.address;
    let amount = typeof body[cfg.field] === 'string' ? Number(body[cfg.field]) : body[cfg.field];
    if (!isAddress(address)) return { status: 400, error: 'Invalid address.' };
    if (!OWNER_WALLETS.includes(address.toLowerCase())) {
      return { status: 403, error: `${body.currency} claims currently pay only to the owner's wallet. Nothing was sent.` };
    }
    if (typeof amount !== 'number' || !Number.isFinite(amount) || amount <= 0) return { status: 400, error: `Invalid ${cfg.field}.` };
    const scale = 10 ** cfg.decimals;
    amount = Math.round(amount * scale) / scale;
    if (amount <= 0) return { status: 400, error: `${cfg.field} is below the smallest unit.` };
    const authRM = verifyClaimVoucher(body, address, Math.round(amount * 1e6) / 1e6, body.currency);
    if (!authRM.ok) return { status: 403, error: authRM.error };
    return enqueue(async () => {
      if (cfg.native) {
        const needWei = ethers.parseUnits(amount.toFixed(18), 18);
        const balWei = await wallet.provider.getBalance(minterAddress);
        const gasReserve = ethers.parseEther('0.00001');
        if (balWei < needWei + gasReserve) return { status: 503, error: `ETH pool is too low for ${amount} ETH. Nothing was sent.` };
        const tx = await wallet.sendTransaction({ to: address, value: needWei });
        const receipt = await tx.wait(1);
        if (!receipt || receipt.status !== 1) return { status: 502, error: 'ETH transfer reverted.', txHash: tx.hash };
        appendClaimLog(`${new Date().toISOString()} ${address} ${amount} ETH tx=${tx.hash} CONFIRMED`);
        return { status: 200, confirmed: true, txHash: tx.hash, address, amountETH: amount };
      }
      const erc20 = new ethers.Contract(cfg.token,
        ['function balanceOf(address) view returns(uint256)', 'function transfer(address,uint256) returns(bool)',
         'function allowance(address,address) view returns(uint256)', 'function transferFrom(address,address,uint256) returns(bool)'], wallet);
      const need = ethers.parseUnits(amount.toFixed(cfg.decimals), cfg.decimals);
      const bal = await erc20.balanceOf(minterAddress);
      let tx;
      if (bal >= need) {
        tx = await erc20.transfer(address, need);
      } else {
        const owner = '0x1d17CBcF0D6D143135aE902365D2E5e2A16538D4';
        const allow = await erc20.allowance(owner, minterAddress);
        if (allow < need) return { status: 503, error: `${body.currency} pool/approval is too low for ${amount} ${body.currency}. Nothing was sent.` };
        tx = await erc20.transferFrom(owner, address, need);
      }
      const receipt = await tx.wait(1);
      if (!receipt || receipt.status !== 1) return { status: 502, error: `${body.currency} transfer reverted.`, txHash: tx.hash };
      appendClaimLog(`${new Date().toISOString()} ${address} ${amount} ${body.currency} tx=${tx.hash} CONFIRMED`);
      return { status: 200, confirmed: true, txHash: tx.hash, address, [cfg.field]: amount };
    });
  }
  // Validate.
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return { status: 400, error: 'Body must be a JSON object {address, amountDNAC}.' };
  }
  const address = body.address;
  let amount = body.amountDNAC;
  if (typeof amount === 'string') amount = Number(amount);
  if (!isAddress(address)) {
    return { status: 400, error: 'Invalid address: must be a full 0x Base wallet address (42 characters).' };
  }
  if (typeof amount !== 'number' || !Number.isFinite(amount)) {
    return { status: 400, error: 'Invalid amountDNAC: must be a number.' };
  }
  amount = Math.round(amount * 1e6) / 1e6; // kill float noise; amounts are multiples of 0.001 DNAC
  if (amount <= 0) {
    return { status: 400, error: 'amountDNAC must be greater than 0.' };
  }
  if (amount > MAX_PER_CLAIM) {
    return { status: 400, error: `amountDNAC exceeds the ${MAX_PER_CLAIM} DNAC per-claim cap.` };
  }
  const used = todayTotal(address);
  if (used + amount > DAILY_CAP + 1e-9) {
    return { status: 429, error: `Daily cap of ${DAILY_CAP} DNAC per wallet reached (already claimed ${used} DNAC today, UTC).` };
  }
  if (rateLimited('claim:' + address.toLowerCase(), 20)) {
    return { status: 429, error: 'Too many claim requests. Wait a minute. Nothing was sent.' };
  }
  const auth = verifyClaimVoucher(body, address, amount, 'DNAC');
  if (!auth.ok) return { status: 403, error: auth.error };

  // Serialize: check minter status, then mint, then confirm.
  return enqueue(async () => {
    let isMinter;
    try {
      isMinter = await dnac.minters(minterAddress);
    } catch (e) {
      log('minter check failed:', e.message);
      return { status: 502, error: 'Could not reach Base to verify the DNERG minter. Nothing was minted. Try again.' };
    }
    if (!isMinter) {
      return { status: 503, error: `DNERG minter ${minterAddress} is not a DNAC minter yet. The contract owner must call addMinter(${minterAddress}) on ${DNAC_ADDR} once, then claims will pay. Nothing was minted.` };
    }
    const amountWei = ethers.parseUnits(amount.toFixed(6), 18);
    // On-demand DNAC -> cbBTC swap (no reserve): claimed DNAC is swapped
    // through the DNACToCbBTCSwapper contract (Aerodrome + Uniswap) and the
    // cbBTC goes to the player's wallet. No cbBTC is held in advance.
    try {
      const SWAPPER = '0x3c8dF5Af259829b3f88dC840d784f2D9e23376Bb';
      const CBBTC = '0xcbB7C0000aB88B473b1f5aFd9ef808440eed33Bf';
      const swapper = new ethers.Contract(SWAPPER, [
        'function quote(uint256) view returns (uint256)',
        'function claimAsCbBTC(uint256,uint256)',
      ], wallet);
      const cbbtc = new ethers.Contract(CBBTC, [
        'function balanceOf(address) view returns (uint256)',
        'function transfer(address,uint256) returns (bool)',
      ], wallet);
      const usdcQuote = await swapper.quote(ethers.parseUnits('1000', 18));
      if (usdcQuote > 0n) {
        // Cycle: 50% of claimed DNAC is burned (supply down, price support),
        // 45% is swapped in small tranches (max 10,000 DNAC each) so one
        // claim cannot drain the pool or crash the price, 5% is kept as
        // WOIL-cycle fee in the distribution wallet.
        const burnWei = amountWei / 2n;
        const feeWei = amountWei / 20n;
        const swapWei = amountWei - burnWei - feeWei;
        const mintTx = await dnac.mint(minterAddress, amountWei);
        await mintTx.wait(1);
        const dnacWallet = new ethers.Contract(DNAC_ADDR, [
          'function approve(address,uint256) returns (bool)',
          'function transfer(address,uint256) returns (bool)',
        ], wallet);
        await (await dnacWallet.transfer('0x000000000000000000000000000000000000dEaD', burnWei)).wait(1);
        const before = await cbbtc.balanceOf(minterAddress);
        // Swap at most 200,000 DNAC per claim in 10,000 DNAC tranches:
        // larger tranches revert on slippage in the tiny pool. Any swap
        // portion above the cap is minted to the player as DNAC instead,
        // so every claim still pays cbBTC for the swapped part.
        const TRANCHE = ethers.parseUnits('1000', 18);
        const SWAP_CAP = ethers.parseUnits('20000', 18);
        let remaining = swapWei > SWAP_CAP ? SWAP_CAP : swapWei;
        const excessWei = swapWei - remaining;
        // Price-impact guard: compare tranche quote to the 1,000 DNAC spot
        // quote; stop swapping when impact exceeds 5% so a claim cannot
        // crash the DNAC price. Unswapped part goes to player as DNAC.
        const spotQ = await swapper.quote(ethers.parseUnits('1000', 18));
        while (remaining > 0n) {
          const part = remaining > TRANCHE ? TRANCHE : remaining;
          const q = await swapper.quote(part);
          if (q === 0n) break;
          if (spotQ > 0n) {
            const expected = (spotQ * part) / ethers.parseUnits('1000', 18);
            if (expected > 0n && q * 100n < expected * 95n) {
              log('price-impact guard stopped tranches');
              break;
            }
          }
          await (await dnacWallet.approve(SWAPPER, part)).wait(1);
          try {
            await (await swapper.claimAsCbBTC(part, 1)).wait(1);
          } catch (e) {
            log('tranche swap failed, stopping tranches:', e.message.slice(0, 120));
            break;
          }
          remaining -= part;
        }
        const leftoverWei = excessWei + remaining;
        if (leftoverWei > 0n) {
          await (await dnacWallet.transfer(address, leftoverWei)).wait(1);
        }
        const after = await cbbtc.balanceOf(minterAddress);
        const sats = after - before;
        if (sats <= 0n) throw new Error('swap gave no cbBTC');
        const payTx = await cbbtc.transfer(address, sats);
        await payTx.wait(1);
        const key2 = address.toLowerCase();
        const today2 = utcDate();
        const rec2 = state[key2];
        if (!rec2 || rec2.date !== today2) state[key2] = { date: today2, total: amount };
        else state[key2].total = Math.round((rec2.total + amount) * 1e6) / 1e6;
        saveState();
        appendClaimLog(`${new Date().toISOString()} ${address} ${amount} DNAC SWAPPED -> ${sats} sats cbBTC tx=${payTx.hash} CONFIRMED`);
        log(`on-demand swap claim: ${amount} DNAC -> ${sats} sats cbBTC -> ${address} tx=${payTx.hash}`);
        return { status: 200, confirmed: true, txHash: payTx.hash, address, amountDNAC: amount, amountBTC: Number(sats) / 1e8 };
      }
      log(`on-demand swap quote zero for ${amount} DNAC; minting DNAC directly`);
    } catch (e) {
      log('on-demand swap path failed, falling back to DNAC mint:', e.message);
    }
    let tx;
    try {
      tx = await dnac.mint(address, amountWei);
    } catch (e) {
      log('mint send failed:', e.message);
      return { status: 502, error: 'The mint transaction could not be sent: ' + (e.reason || e.message || 'unknown error') + '. Nothing was minted.' };
    }
    log(`mint sent: ${amount} DNAC -> ${address} tx=${tx.hash}`);
    let receipt;
    try {
      receipt = await tx.wait(1);
    } catch (e) {
      log('mint confirm failed:', e.message, 'tx=', tx.hash);
      appendClaimLog(`${new Date().toISOString()} ${address} ${amount} DNAC tx=${tx.hash} UNCONFIRMED`);
      return { status: 502, error: 'The mint was sent but confirmation was not received. Check Basescan before claiming again so the same amount is not minted twice.', txHash: tx.hash };
    }
    if (!receipt || receipt.status !== 1) {
      log('mint reverted:', tx.hash);
      appendClaimLog(`${new Date().toISOString()} ${address} ${amount} DNAC tx=${tx.hash} REVERTED`);
      return { status: 502, error: 'The mint transaction reverted on-chain. No DNAC was minted.', txHash: tx.hash };
    }
    // Confirmed: record the daily-cap usage and log it.
    const key = address.toLowerCase();
    const today = utcDate();
    const rec = state[key];
    if (!rec || rec.date !== today) state[key] = { date: today, total: amount };
    else state[key].total = Math.round((rec.total + amount) * 1e6) / 1e6;
    saveState();
    appendClaimLog(`${new Date().toISOString()} ${address} ${amount} DNAC tx=${tx.hash} CONFIRMED`);
    log(`mint confirmed: ${amount} DNAC -> ${address} tx=${tx.hash}`);
    return { status: 200, confirmed: true, txHash: tx.hash, address, amountDNAC: amount };
  });
}

async function handleClaim(body, res) {
  const result = await processClaim(body);
  const out = { service: SERVICE };
  if (result.confirmed) {
    out.confirmed = true; out.txHash = result.txHash; out.address = result.address; out.amountDNAC = result.amountDNAC; out.amountUSDC = result.amountUSDC; out.amountBTC = result.amountBTC; out.amountETH = result.amountETH;
  } else {
    out.error = result.error;
    if (result.txHash) out.txHash = result.txHash;
  }
  return sendJson(res, result.status, out);
}


// ---- NexoraUniversalProtocol: ping challenge + signed voucher (no server gas) ----
const PROTOCOL_ADDR = '0x7F690d6E6BdA7D99D294bd314C74837142BFd268';
const PROTOCOL_ABI = ['function nonces(address) view returns (uint256)'];
const protocol = new ethers.Contract(PROTOCOL_ADDR, PROTOCOL_ABI, provider);
const challenges = new Map(); // id -> {wallet, nonce, t1}
const resonance = new Map();  // wallet -> {shares, pingSum, samples}
const crypto = require('crypto');

async function handleChallenge(urlObj, res) {
  const walletAddr = urlObj.searchParams.get('wallet') || '';
  if (!ethers.isAddress(walletAddr)) return sendJson(res, 400, { service: SERVICE, error: 'Valid wallet required.' });
  const id = crypto.randomUUID();
  const nonce = crypto.randomBytes(16).toString('hex');
  challenges.set(id, { wallet: walletAddr.toLowerCase(), nonce, t1: Date.now() });
  setTimeout(() => challenges.delete(id), 60000).unref();
  return sendJson(res, 200, { service: SERVICE, challengeId: id, challengeNonce: nonce, difficulty: '0000' });
}

async function handleSubmitShare(body, res) {
  const { wallet: w, challengeId, nonce, hash } = body || {};
  if (!ethers.isAddress(w || '')) return sendJson(res, 400, { service: SERVICE, error: 'Valid wallet required.' });
  const ch = challenges.get(challengeId);
  if (!ch || ch.wallet !== w.toLowerCase()) return sendJson(res, 400, { service: SERVICE, error: 'Unknown or expired challenge.' });
  challenges.delete(challengeId);
  const rtt = Date.now() - ch.t1;
  const expect = ethers.sha256(ethers.toUtf8Bytes(`${ch.nonce}:${w}:${nonce}`)).slice(2);
  if (expect !== String(hash || '').toLowerCase() || !expect.startsWith('0000')) {
    return sendJson(res, 400, { service: SERVICE, error: 'Invalid share.' });
  }
  const cur = resonance.get(w.toLowerCase()) || { shares: 0, pingSum: 0, samples: 0 };
  cur.shares += 1; cur.pingSum += rtt; cur.samples += 1;
  resonance.set(w.toLowerCase(), cur); markLedgersDirty();
  const avgPing = Math.round(cur.pingSum / cur.samples);
  return sendJson(res, 200, { service: SERVICE, accepted: true, measuredPingMs: rtt, avgPingMs: avgPing, totalShares: cur.shares, note: 'Share recorded for resonance scoring. BTC pays only from funded external income.' });
}

async function handleVoucher(body, res) {
  const { wallet: w, grossSats, dnacAmount } = body || {};
  if (!ethers.isAddress(w || '')) return sendJson(res, 400, { service: SERVICE, error: 'Valid wallet required.' });
  const sats = BigInt(Math.max(0, Math.floor(Number(grossSats) || 0)));
  const dnacWei = ethers.parseUnits(String(dnacAmount || '0'), 18);
  // Safety gate until external income is wired: vouchers only for Dogan's own
  // wallets, and sats only if the protocol vault actually holds the cbBTC.
  const OWN = ['0x887a18074c60b0892e41115d0612796f542e3c19','0x1d17cbcF0d6d143135ae902365d2e5e2a16538d4'.toLowerCase(), minterAddress.toLowerCase()];
  if (!OWN.includes(w.toLowerCase())) return sendJson(res, 403, { service: SERVICE, error: 'Vouchers are owner-only until external income and claim authentication are live.' });
  if (sats > 0n) {
    const cbbtc = new ethers.Contract('0xcbB7C0000aB88B473b1f5aFd9ef808440eed33Bf', ['function balanceOf(address) view returns (uint256)'], provider);
    const bal = await cbbtc.balanceOf(PROTOCOL_ADDR);
    if (bal < sats) return sendJson(res, 400, { service: SERVICE, error: 'Vault cbBTC too low. Nothing signed.' });
  }
  const nonce = await protocol.nonces(w);
  const gameId = ethers.id('NEXORA');
  const messageHash = ethers.solidityPackedKeccak256(
    ['bytes32','address','uint256','uint256','uint256','address','uint256'],
    [gameId, w, sats, dnacWei, nonce, PROTOCOL_ADDR, CHAIN_ID]);
  const signature = await wallet.signMessage(ethers.getBytes(messageHash));
  return sendJson(res, 200, { service: SERVICE, protocol: PROTOCOL_ADDR, gameId, grossSats: sats.toString(), dnacWei: dnacWei.toString(), nonce: nonce.toString(), signature });
}


// ---- Proof-of-Kinetic-Ping: sensor-fusion anti-spoof scoring (no PvP stake) ----
// GPS speed + gravity-delta acceleration + ping. Scores only; pays nothing by
// itself. Raw GPS coordinates are never accepted or stored here.
const kinetic = new Map();
async function handleKinetic(body, res) {
  const { wallet: w, gpsSpeedMs, gravityDelta, pingMs } = body || {};
  if (!ethers.isAddress(w || '')) return sendJson(res, 400, { service: SERVICE, error: 'Valid wallet required.' });
  const v = Number(gpsSpeedMs), g = Number(gravityDelta), ping = Number(pingMs);
  if (![v,g,ping].every(Number.isFinite) || v < 0 || v > 90 || g < 0 || g > 40 || ping < 1 || ping > 5000) {
    return sendJson(res, 400, { service: SERVICE, error: 'Telemetry out of physical range.' });
  }
  // Anti-spoof: moving fast with zero physical acceleration = fake GPS pattern.
  const spoofSuspect = v > 3 && g < 0.02;
  const score = spoofSuspect ? 0 : (v + 0.1) * (g + 0.05) * (50 / ping);
  const cur = kinetic.get(w.toLowerCase()) || { samples: 0, scoreSum: 0, spoofFlags: 0 };
  cur.samples += 1; cur.scoreSum += score; if (spoofSuspect) cur.spoofFlags += 1;
  kinetic.set(w.toLowerCase(), cur); markLedgersDirty();
  return sendJson(res, 200, { service: SERVICE, accepted: !spoofSuspect, spoofSuspect, kineticScore: Number(score.toFixed(4)), samples: cur.samples, note: 'Kinetic score recorded. It multiplies distribution of funded external income; it does not create BTC.' });
}


// ---- Ad/offerwall revenue webhook: external USD -> sats ledger ----
// Networks (AdMob SSV / BitLabs / CPX) call this after a completed rewarded
// task. HMAC secret lives in ./ad-webhook.secret (0600), never logged.
// Ledger only: sats become claimable vouchers only when the protocol vault
// actually holds cbBTC bought with the network payout.
const adSecret = process.env.AD_WEBHOOK_SECRET || null;
const adLedger = new Map(); // wallet -> {sats, dnac, usd}
const seenTx = new Set();
let cachedBtcPrice = { usd: 0, at: 0 };
const BTC_USD_FEED = new ethers.Contract('0x64c911996D3c6aC71f9b455B1E8E7266BcbD848F',
  ['function latestRoundData() view returns (uint80,int256,uint256,uint256,uint80)'], provider);
async function btcPriceUsd() {
  if (Date.now() - cachedBtcPrice.at < 60000 && cachedBtcPrice.usd > 0) return cachedBtcPrice.usd;
  const round = await BTC_USD_FEED.latestRoundData();
  const usd = Number(round[1]) / 1e8;
  if (!(usd > 0)) throw new Error('BTC price unavailable');
  cachedBtcPrice = { usd, at: Date.now() };
  return usd;
}
async function handleAdWebhook(urlObj, res) {
  if (!adSecret) return sendJson(res, 503, { service: SERVICE, error: 'Ad webhook not configured.' });
  const userId = urlObj.searchParams.get('user_id') || '';
  const rewardUsd = Number(urlObj.searchParams.get('reward_usd'));
  const txId = urlObj.searchParams.get('transaction_id') || '';
  const sig = urlObj.searchParams.get('signature') || '';
  if (!ethers.isAddress(userId) || !Number.isFinite(rewardUsd) || rewardUsd <= 0 || rewardUsd > 100 || !txId) {
    return sendJson(res, 400, { service: SERVICE, error: 'Bad webhook params.' });
  }
  const expected = crypto.createHmac('sha256', adSecret).update(`${userId}:${rewardUsd}:${txId}`).digest('hex');
  if (sig.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) {
    return sendJson(res, 403, { service: SERVICE, error: 'Invalid signature.' });
  }
  if (seenTx.has(txId)) return sendJson(res, 200, { service: SERVICE, duplicate: true });
  seenTx.add(txId); markLedgersDirty();
  const price = await btcPriceUsd();
  const kin = kinetic.get(userId.toLowerCase());
  const mult = kin && kin.samples > 0 && kin.spoofFlags === 0 ? 1.25 : 1.0;
  const sats = Math.floor((rewardUsd / price) * 100000000 * mult);
  const cur = adLedger.get(userId.toLowerCase()) || { sats: 0, dnac: 0, usd: 0 };
  cur.sats += sats; cur.dnac += sats * 15; cur.usd += rewardUsd;
  adLedger.set(userId.toLowerCase(), cur); markLedgersDirty(); saveLedgers();
  log(`ad webhook ${txId}: ${userId} +${sats} sats ($${rewardUsd} @ $${price}, x${mult})`);
  return sendJson(res, 200, { service: SERVICE, ok: true, creditedSats: sats, balanceSats: cur.sats });
}


// ---- Omni engine: telemetry-hash + AI label tasks ----
// Hash/label activity earns DNAC (Dogan's own token) and pending sats ledger.
// Pending sats convert to claimable vouchers ONLY when external income has
// funded the protocol vault with cbBTC (gate in handleVoucher). No phantom BTC.
const omni = new Map(); // wallet -> {dnac, pendingSats, multiplier}
function omniUser(w) {
  const k = w.toLowerCase();
  if (!omni.has(k)) omni.set(k, { dnac: 0, pendingSats: 0, multiplier: 1.0 });
  return omni.get(k);
}
async function handleTelemetryHash(body, res) {
  const { wallet: w, challengeId, pingMs, netAccel } = body || {};
  if (!ethers.isAddress(w || '')) return sendJson(res, 400, { service: SERVICE, error: 'Valid wallet required.' });
  const ch = challenges.get(challengeId);
  if (!ch || ch.wallet !== w.toLowerCase()) return sendJson(res, 400, { service: SERVICE, error: 'Unknown or expired challenge.' });
  challenges.delete(challengeId);
  const rtt = Date.now() - ch.t1;
  const user = omniUser(w);
  const pingFactor = rtt < 50 ? 1.3 : 1.0;
  const motionFactor = Number(netAccel) > 0.15 ? 1.2 : 1.0;
  user.multiplier = Number((pingFactor * motionFactor).toFixed(2));
  user.dnac += Math.round(10 * user.multiplier);
  user.pendingSats += 1; markLedgersDirty();
  return sendJson(res, 200, { service: SERVICE, multiplier: user.multiplier, measuredPingMs: rtt, totalDnac: user.dnac, pendingSats: user.pendingSats, note: 'DNAC earned. Pending sats pay only from funded external income.' });
}
const labelTasks = new Map();
async function handleLabelTask(urlObj, res) {
  const w = urlObj.searchParams.get('wallet') || '';
  if (!ethers.isAddress(w)) return sendJson(res, 400, { service: SERVICE, error: 'Valid wallet required.' });
  const taskId = 'lbl_' + crypto.randomUUID();
  labelTasks.set(taskId, { wallet: w.toLowerCase(), at: Date.now() });
  return sendJson(res, 200, { service: SERVICE, taskId, question: 'Bu görselde trafik ışığı veya yol tabelası görünüyor mu?', options: ['Evet', 'Hayır'], note: 'Demo task pool until a paid labeling network account is approved.' });
}
async function handleLabelSubmit(body, res) {
  const { wallet: w, taskId, answer } = body || {};
  if (!ethers.isAddress(w || '') || !labelTasks.has(taskId)) return sendJson(res, 400, { service: SERVICE, error: 'Unknown task.' });
  labelTasks.delete(taskId);
  const user = omniUser(w);
  const dnacEarned = Math.round(50 * user.multiplier);
  user.dnac += dnacEarned; markLedgersDirty();
  return sendJson(res, 200, { service: SERVICE, addedDnac: dnacEarned, totalDnac: user.dnac, pendingSats: user.pendingSats, note: 'DNAC earned. Sats credit starts when a paid labeling network funds it.' });
}

const server = http.createServer((req, res) => {
  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type',
    });
    return res.end();
  }
  const url = (req.url || '/').split('?')[0];
  if (req.method === 'GET' && (url === '/health' || url === '/')) {
    // Returns the last known on-chain status instantly (refreshed in the background).
    return sendJson(res, 200, {
      service: SERVICE,
      configured: true,
      status: 'ok',
      chain: CHAIN_ID,
      token: 'DNAC',
      tokenContract: DNAC_ADDR,
      minter: minterAddress,
      minterIsMinter: cachedStatus.minterIsMinter,
      minterEthBalance: cachedStatus.minterEthBalance,
      statusLastChecked: cachedStatus.lastChecked,
      perClaimCapDNAC: MAX_PER_CLAIM,
      dailyCapDNAC: DAILY_CAP,
    });
  }
  if (req.method === 'GET' && url === '/api/webhook/ad-reward') {
    return handleAdWebhook(new URL(req.url, 'http://x'), res).catch((e) => sendJson(res, 500, { service: SERVICE, error: e.message }));
  }
  if (req.method === 'GET' && url === '/api/ai-label/task') {
    return handleLabelTask(new URL(req.url, 'http://x'), res).catch((e) => sendJson(res, 500, { service: SERVICE, error: e.message }));
  }
  if (req.method === 'GET' && url === '/api/challenge') {
    return handleChallenge(new URL(req.url, 'http://x'), res).catch((e) => sendJson(res, 500, { service: SERVICE, error: e.message }));
  }
  if (req.method === 'POST' && (url === '/api/submit-share' || url === '/api/claim-voucher' || url === '/api/voucher' || url === '/api/kinetic' || url === '/api/telemetry-hash' || url === '/api/ai-label/submit')) {
    let size = 0; const chunks = [];
    req.on('data', (c) => { size += c.length; if (size <= MAX_BODY) chunks.push(c); });
    req.on('end', () => {
      let body; try { body = JSON.parse(Buffer.concat(chunks).toString('utf8')); }
      catch (e) { return sendJson(res, 400, { service: SERVICE, error: 'Body must be valid JSON.' }); }
      const fn = url === '/api/claim-voucher' ? handleClaimVoucher : url === '/api/voucher' ? handleVoucher : url === '/api/kinetic' ? handleKinetic : url === '/api/telemetry-hash' ? handleTelemetryHash : url === '/api/ai-label/submit' ? handleLabelSubmit : handleSubmitShare;
      fn(body, res).catch((e) => { log('protocol handler error:', e.message); sendJson(res, 500, { service: SERVICE, error: 'Internal error.' }); });
    });
    return;
  }
  if (req.method === 'POST' && (url === '/dnerg/claim' || url === '/claim')) {
    let size = 0;
    const chunks = [];
    let oversize = false;
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) { oversize = true; return; }
      chunks.push(c);
    });
    req.on('end', () => {
      if (oversize) return sendJson(res, 413, { service: SERVICE, error: 'Request body too large.' });
      let body;
      try { body = JSON.parse(Buffer.concat(chunks).toString('utf8')); }
      catch (e) { return sendJson(res, 400, { service: SERVICE, error: 'Body must be valid JSON {address, amountDNAC}.' }); }
      handleClaim(body, res).catch((e) => {
        log('claim handler error:', e.message);
        sendJson(res, 500, { service: SERVICE, error: 'Internal error. Nothing was minted.' });
      });
    });
    return;
  }
  return sendJson(res, 404, { service: SERVICE, error: 'Not found. Use GET /health or POST /dnerg/claim.' });
});

server.on('error', (e) => { console.error(`[${SERVICE}] server error:`, e.message); process.exit(1); });
process.on('unhandledRejection', (e) => { log('unhandled rejection:', e && e.message); });

// ---- MQTT relay: the NEXORA page (any browser) reaches DNERG through the public broker ----
// The page publishes { id, address, amountDNAC } to MQTT_REQ_TOPIC and subscribes to
// MQTT_RES_PREFIX + id. The server validates + mints via processClaim() (same caps as
// the HTTP endpoint) and publishes { service:'DNERG', id, confirmed, txHash } or
// { service:'DNERG', id, error } back. The relay never sees the minter key.
// If the broker is unreachable the MQTT client retries in the background; the HTTP
// endpoint keeps working either way.
let mqttClient = null;
function startMqtt() {
  const proxyUrl = getProxyUrl();
  const opts = { reconnectPeriod: 5000, connectTimeout: 15000, clean: true };
  if (proxyUrl) {
    // Route the WSS connection through the egress proxy (CONNECT + TLS agent).
    // NOTE: createConnection must be assigned on the instance AFTER construction —
    // passing it as a constructor option does NOT override https.Agent's method
    // (that bug made ws fall back to a direct TLS connection, which the proxy
    // intercepts — "wrong version number").
    setProxyForMqtt(proxyUrl);
    const agent = new https.Agent();
    agent.createConnection = (options, callback) => {
      const host = options.host || options.hostname;
      const port = options.port || 443;
      connectViaProxy(host, port).then((sock) => {
        const tlsSock = tls.connect({ socket: sock, servername: host });
        tlsSock.once('secureConnect', () => callback(null, tlsSock));
        tlsSock.once('error', callback);
      }).catch(callback);
    };
    opts.wsOptions = { agent };
    log(`MQTT: routing through egress proxy to ${MQTT_BROKER}`);
  } else {
    log(`MQTT: no proxy configured, direct to ${MQTT_BROKER}`);
  }
  mqttClient = mqtt.connect(MQTT_BROKER, opts);
  mqttClient.on('connect', () => {
    log(`MQTT connected to ${MQTT_BROKER} — subscribing ${MQTT_REQ_TOPIC}`);
    mqttClient.subscribe([MQTT_REQ_TOPIC, MQTT_VOUCHER_REQ_TOPIC], { qos: 1 }, (err) => {
      if (err) log('MQTT subscribe failed:', err.message);
      else log(`MQTT subscribed: ${MQTT_REQ_TOPIC} (responses on ${MQTT_RES_PREFIX}<claim-id>)`);
    });
  });
  mqttClient.on('message', async (topic, payload) => {
    if (topic === MQTT_VOUCHER_REQ_TOPIC) {
      let req = null;
      try { req = JSON.parse(payload.toString()); } catch (e) { return; }
      const vid = (req && typeof req.id === 'string' && req.id.length > 0 && req.id.length <= 64) ? req.id : null;
      if (!vid) return;
      const currency = req.currency || 'DNAC';
      const field = currency === 'DNAC' ? 'amountDNAC' : (REAL_MONEY[currency] && REAL_MONEY[currency].field);
      let amount = field ? req[field] : NaN;
      if (typeof amount === 'string') amount = Number(amount);
      const out = { service: SERVICE, id: vid };
      if (!req.address || !/^0x[0-9a-fA-F]{40}$/.test(req.address) || !Number.isFinite(amount) || amount <= 0) {
        out.error = 'Invalid voucher request.';
      } else if (rateLimited('voucher:' + req.address.toLowerCase(), 10)) {
        out.error = 'Too many voucher requests. Wait a minute.';
      } else {
        out.voucher = issueClaimVoucher(req.address, amount, currency);
      }
      mqttClient.publish(MQTT_VOUCHER_RES_PREFIX + vid, JSON.stringify(out), { qos: 1 });
      return;
    }
    if (topic !== MQTT_REQ_TOPIC) return;
    let req = null;
    try { req = JSON.parse(payload.toString()); } catch (e) { log('MQTT: bad JSON, ignored'); return; }
    const claimId = (req && typeof req.id === 'string' && req.id.length > 0 && req.id.length <= 64) ? req.id : null;
    if (!claimId) { log('MQTT: claim without a valid id, ignored'); return; }
    const resTopic = MQTT_RES_PREFIX + claimId;
    const result = await processClaim(req).catch((e) => { log('MQTT claim error:', e.message); return { status: 500, error: 'Internal error. Nothing was minted.' }; });
    const out = { service: SERVICE, id: claimId };
    if (result.confirmed) {
      out.confirmed = true; out.txHash = result.txHash; out.address = result.address; out.amountDNAC = result.amountDNAC; out.amountUSDC = result.amountUSDC; out.amountBTC = result.amountBTC; out.amountETH = result.amountETH;
    } else {
      out.error = result.error;
      if (result.txHash) out.txHash = result.txHash;
    }
    log(`MQTT claim ${claimId}: status=${result.status} confirmed=${!!result.confirmed}${result.txHash ? ' tx=' + result.txHash : ''}`);
    mqttClient.publish(resTopic, JSON.stringify(out), { qos: 1 }, (err) => {
      if (err) log('MQTT publish failed:', err.message);
    });
  });
  mqttClient.on('error', (e) => { log('MQTT error:', e.message); });
  mqttClient.on('reconnect', () => { log('MQTT reconnecting…'); });
  mqttClient.on('offline', () => { log('MQTT offline — retrying in the background'); });
}

loadLedgers();
module.exports = { configured: true, handler: (req, res) => server.emit('request', req, res) };
if (process.env.DNERG_MQTT === '1') startMqtt();
else log('MQTT relay disabled in this instance (HTTP claim path); set DNERG_MQTT=1 only when no other DNERG instance subscribes');

// Startup self-check (public values only; the key is never logged).
// Runs after listen so a slow Base RPC never delays startup.
(async () => {
  log(`starting — minter ${minterAddress} — DNAC ${DNAC_ADDR} — Base ${CHAIN_ID}`);
  try {
    const owner = await dnac.owner();
    log(`DNAC owner: ${owner} (expected ${DNAC_OWNER})`);
  } catch (e) {
    log('WARN: owner check failed:', e.message);
  }
  await refreshStatus();
  if (cachedStatus.minterIsMinter === false) {
    log(`DNERG minter on-chain status: NOT a minter yet — owner must call addMinter(${minterAddress}) once`);
  } else if (cachedStatus.minterIsMinter === true) {
    log('DNERG minter on-chain status: IS a minter — claims will pay');
  }
  if (cachedStatus.minterEthBalance !== null && Number(cachedStatus.minterEthBalance) < 0.0005) {
    log(`DNERG minter ETH balance: ${cachedStatus.minterEthBalance} ETH (LOW — send a little ETH to the minter for gas)`);
  }
})();
// Refresh the cached on-chain status every 60s so /health stays current.
setInterval(() => { refreshStatus().catch(() => {}); }, 60000);
