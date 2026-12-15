'use strict';
/*
 * WOIL BRIDGE — Webhook & API Receipt Witness
 * Save this file as server.js in your GitHub repo.
 *
 * What it does:
 * - POST /witness  (x-api-key) -> seals payload hash into a SHA-256 chain,
 *   returns a JSON receipt. Raw payload is NEVER stored.
 * - GET  /verify?hash=<proof_hash> -> finds receipt + re-verifies full chain.
 * - POST /stripe-webhook -> verifies Stripe signature, on
 *   checkout.session.completed creates ONE wbl_live_ key (idempotent),
 *   on customer.subscription.deleted revokes keys for that customer.
 * - POST /admin/keys/create and /admin/keys/revoke (x-admin-secret).
 * - GET  / and /health -> landing page for Stripe business website + health.
 *
 * Required env vars (set in Render / Cloud Run, never in code):
 *   ADMIN_SECRET         long random secret for admin endpoints
 *   STRIPE_WEBHOOK_SECRET  whsec_... from the Stripe webhook endpoint
 * Optional:
 *   PORT (default 8080), DATA_DIR,
 *   STRIPE_LINK_STARTER, STRIPE_LINK_PRO (Stripe Payment Links)
 *   SUPPORT_EMAIL (default woubleuofficial@gmail.com)
 *
 * HONEST LIMIT: file storage is only persistent on a disk/volume.
 * Cloud Run / free Render filesystems are ephemeral — attach a volume
 * or move KEYS_FILE / LEDGER_FILE / EVENTS_FILE to Firestore/Postgres
 * before relying on receipts surviving a restart.
 * No key is issued without a verified Stripe signature.
 */
const http = require('http');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const PORT = Number(process.env.PORT || 8080);
const ADMIN_SECRET = process.env.ADMIN_SECRET || '';
const STRIPE_WEBHOOK_SECRET = process.env.STRIPE_WEBHOOK_SECRET || '';
const STRIPE_LINK_STARTER = process.env.STRIPE_LINK_STARTER || '';
const STRIPE_LINK_PRO = process.env.STRIPE_LINK_PRO || '';
const SUPPORT_EMAIL = process.env.SUPPORT_EMAIL || 'woubleuofficial@gmail.com';
const MAX_BODY = 1024 * 1024; // 1 MB

const DATA_DIR = process.env.DATA_DIR || __dirname;
const KEYS_FILE = path.join(DATA_DIR, 'wbl_keys.json');
const LEDGER_FILE = path.join(DATA_DIR, 'wbl_ledger.json');
const EVENTS_FILE = path.join(DATA_DIR, 'wbl_stripe_events.json');
const SUBS_FILE = path.join(DATA_DIR, 'wbl_subscriptions.json');
const DNAQR_FILE = path.join(DATA_DIR, 'wbl_dnaqr.json');

function loadJson(file, fallback) {
  try {
    if (fs.existsSync(file)) return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (e) { console.error('loadJson', file, e.message); }
  return fallback;
}
function saveJson(file, data) {
  const tmp = file + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2), 'utf8');
  fs.renameSync(tmp, file);
}
let apiKeys = loadJson(KEYS_FILE, []);
let ledger = loadJson(LEDGER_FILE, []);
let stripeEvents = loadJson(EVENTS_FILE, []); // event ids = idempotency keys
let subscriptions = loadJson(SUBS_FILE, []);
let dnaqrs = loadJson(DNAQR_FILE, []); // dynamic DNAQR records

function createDnaqr(id, owner, label, destination) {
  const createdAt = new Date().toISOString();
  const rec = {
    id, owner: owner || 'anonymous', label: label || '',
    destination, created_at: createdAt, scans: 0,
    last_scan_at: null, status: 'ACTIVE',
    provenance_hash: sha256(`${id}|${owner || 'anonymous'}|${createdAt}|${destination}`),
  };
  dnaqrs.push(rec); saveJson(DNAQR_FILE, dnaqrs);
  return rec;
}
// Founder seed: survives redeploys even on ephemeral free-tier disk.
if (!dnaqrs.some((d) => d.id === 'woubleu')) {
  dnaqrs.push({
    id: 'woubleu', owner: 'W (woubleu)', label: 'W — Spotify',
    destination: 'https://open.spotify.com/artist/7ceTEb1K5baL54wqVXkwqr',
    created_at: '2026-12-11T00:00:00.000Z', scans: 0, last_scan_at: null,
    status: 'ACTIVE',
    provenance_hash: sha256('woubleu|W (woubleu)|2026-12-11T00:00:00.000Z|https://open.spotify.com/artist/7ceTEb1K5baL54wqVXkwqr'),
  });
}

function sha256(input) {
  return crypto.createHash('sha256').update(input).digest('hex');
}
function safeEqual(a, b) {
  const ba = Buffer.from(String(a || ''));
  const bb = Buffer.from(String(b || ''));
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}
function createApiKey(owner, plan, customerId) {
  const plainKey = 'wbl_live_' + crypto.randomBytes(24).toString('hex');
  const record = {
    id: crypto.randomUUID(),
    prefix: plainKey.slice(0, 12),
    key_hash: sha256(plainKey),
    owner: owner || 'anonymous',
    customer_id: customerId || null,
    plan: plan || 'starter',
    status: 'ACTIVE',
    created_at: new Date().toISOString(),
  };
  apiKeys.push(record);
  saveJson(KEYS_FILE, apiKeys);
  return { plainKey, record }; // plainKey is returned ONLY here, once
}
function revokeKeysForCustomer(customerId) {
  let n = 0;
  for (const k of apiKeys) {
    if (customerId && k.customer_id === customerId && k.status === 'ACTIVE') {
      k.status = 'REVOKED'; n++;
    }
  }
  if (n) saveJson(KEYS_FILE, apiKeys);
  return n;
}
function verifyFullChain() {
  for (let i = 0; i < ledger.length; i++) {
    const it = ledger[i];
    const prev = i === 0 ? 'GENESIS_WBL_0000' : ledger[i - 1].proof_hash;
    if (it.previous_hash !== prev) return false;
    const calc = sha256(
      `${it.previous_hash}|${it.timestamp_utc}|${it.key_prefix}|${it.payload_hash}|${it.payload_bytes}`
    );
    if (calc !== it.proof_hash) return false;
  }
  return true;
}

// Stripe signature check (no SDK needed): v1 = HMAC_SHA256(secret, t + '.' + rawBody)
function verifyStripeSignature(rawBody, header) {
  if (!STRIPE_WEBHOOK_SECRET || !header) return false;
  const parts = Object.fromEntries(
    String(header).split(',').map((p) => {
      const i = p.indexOf('='); return [p.slice(0, i), p.slice(i + 1)];
    })
  );
  if (!parts.t || !parts.v1) return false;
  const expected = crypto.createHmac('sha256', STRIPE_WEBHOOK_SECRET)
    .update(`${parts.t}.${rawBody}`).digest('hex');
  return safeEqual(expected, parts.v1);
}
function readBody(req, cb) {
  let size = 0; const chunks = [];
  req.on('data', (c) => {
    size += c.length;
    if (size > MAX_BODY) { req.destroy(); }
    else chunks.push(c);
  });
  req.on('end', () => cb(Buffer.concat(chunks).toString('utf8')));
  req.on('error', () => cb(''));
}
function json(res, code, obj) {
  res.setHeader('Content-Type', 'application/json');
  res.writeHead(code);
  res.end(JSON.stringify(obj));
}
function landingPage() {
  const starterBtn = STRIPE_LINK_STARTER
    ? `<a href="${STRIPE_LINK_STARTER}">Subscribe Starter ($19/mo)</a>`
    : '<span>Starter link not configured yet</span>';
  const proBtn = STRIPE_LINK_PRO
    ? `<a href="${STRIPE_LINK_PRO}">Subscribe Pro ($79/mo)</a>`
    : '<span>Pro link not configured yet</span>';
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>WOIL BRIDGE — Webhook &amp; API Receipt Witness</title></head>
<body style="font-family:sans-serif;max-width:760px;margin:24px auto;padding:0 16px">
<h1>WOIL BRIDGE — Webhook &amp; API Receipt Witness</h1>
<p>B2B SaaS API service providing cryptographic SHA-256 timestamping and
webhook delivery verification receipts for software developers.
Raw payloads are never stored — only their SHA-256 hash.</p>
<h2>Starter — $19 / month</h2><p>Up to 10,000 sealed receipts / month.</p>${starterBtn}
<h2>Pro — $79 / month</h2><p>Up to 100,000 sealed receipts / month, dispute JSON export.</p>${proBtn}
<h2>Contact &amp; terms</h2>
<p>Support: ${SUPPORT_EMAIL}<br>Cancel anytime in Stripe; cancellation
revokes the API key. Refunds follow the Stripe checkout terms shown at payment.</p>
</body></html>`;
}

const server = http.createServer((req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, x-api-key, x-admin-secret');
  if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const p = url.pathname;

  if (req.method === 'GET' && p === '/') {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.writeHead(200); return res.end(landingPage());
  }
  if (req.method === 'GET' && p === '/addminter') {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.writeHead(200); return res.end(`<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>DNERG addMinter</title><style>body{font-family:-apple-system,sans-serif;background:#0b0e14;color:#eee;padding:24px}button{background:#0052ff;color:#fff;border:0;border-radius:14px;padding:18px;font-size:18px;width:100%}code{word-break:break-all;color:#9db8ff}#s{margin-top:16px;line-height:1.5}</style></head><body><h2>DNERG Activation</h2><p>DNAC contract<br><code>0x1242f91FAdfDfdEf291351E2d3d0323d490fc7f5</code></p><p>addMinter<br><code>0x0733902955215f605E4125279C164a80655c9E54</code></p><p>Owner must be<br><code>0x887a18074c60b0892e41115D0612796F542E3c19</code></p><button id="b">Connect wallet &amp; sign addMinter</button><div id="s"></div><script>const s=document.getElementById('s');document.getElementById('b').onclick=async()=>{try{if(!window.ethereum){s.textContent='No wallet found. Open this page inside the Base Wallet app browser.';return;}const acc=await window.ethereum.request({method:'eth_requestAccounts'});s.textContent='Connected: '+acc[0];if(acc[0].toLowerCase()!=='0x887a18074c60b0892e41115d0612796f542e3c19'){s.textContent+=' - WRONG WALLET, switch to owner wallet. Nothing sent.';return;}try{await window.ethereum.request({method:'wallet_switchEthereumChain',params:[{chainId:'0x2105'}]});}catch(e){}const tx=await window.ethereum.request({method:'eth_sendTransaction',params:[{from:acc[0],to:'0x1242f91FAdfDfdEf291351E2d3d0323d490fc7f5',data:'0x983b2d560000000000000000000000000733902955215f605e4125279c164a80655c9e54'}]});s.innerHTML='Sent! Tx: <code>'+tx+'</code><br><a style="color:#9db8ff" href="https://basescan.org/tx/'+tx+'">View on Basescan</a>';}catch(e){s.textContent='Error: '+(e.message||e);}};</script></body></html>`);
  }
  if (req.method === 'GET' && p === '/approveusdc') {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.writeHead(200); return res.end(`<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Approve USDC for DNERG</title><style>body{font-family:-apple-system,sans-serif;background:#0b0e14;color:#eee;padding:24px}button{background:#0052ff;color:#fff;border:0;border-radius:14px;padding:18px;font-size:18px;width:100%}input{width:100%;padding:14px;font-size:18px;border-radius:12px;border:1px solid #333;background:#141a26;color:#eee;box-sizing:border-box;margin:10px 0}code{word-break:break-all;color:#9db8ff}#s{margin-top:16px;line-height:1.5}</style></head><body><h2>USDC Payout Approval</h2><p>Wallet<br><code>0x1d17CBcF0D6D143135aE902365D2E5e2A16538D4</code></p><p>DNERG can pay USDC claims up to this amount from your wallet. You can revoke anytime.</p><label>Amount (USDC)</label><input id="amt" type="number" value="10" min="1"><button id="b">Connect wallet &amp; approve</button><div id="s"></div><script>const s=document.getElementById('s');document.getElementById('b').onclick=async()=>{try{if(!window.ethereum){s.textContent='No wallet found. Open this page inside your wallet app browser.';return;}const acc=await window.ethereum.request({method:'eth_requestAccounts'});if(acc[0].toLowerCase()!=='0x1d17cbcf0d6d143135ae902365d2e5e2a16538d4'){s.textContent='Connected: '+acc[0]+' - WRONG WALLET. Nothing sent.';return;}try{await window.ethereum.request({method:'wallet_switchEthereumChain',params:[{chainId:'0x2105'}]});}catch(e){}const amt=BigInt(Math.round(parseFloat(document.getElementById('amt').value)*1000000));const data='0x095ea7b3'+'0000000000000000000000000733902955215f605e4125279c164a80655c9e54'+amt.toString(16).padStart(64,'0');const tx=await window.ethereum.request({method:'eth_sendTransaction',params:[{from:acc[0],to:'0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',data}]});s.innerHTML='Sent! Tx: <code>'+tx+'</code><br><a style="color:#9db8ff" href="https://basescan.org/tx/'+tx+'">View on Basescan</a>';}catch(e){s.textContent='Error: '+(e.message||e);}};</script></body></html>`);
  }
  if (req.method === 'GET' && p === '/health') {
    return json(res, 200, { status: 'ONLINE', ledger_count: ledger.length, chain_valid: verifyFullChain() });
  }
  if (req.method === 'GET' && p === '/verify') {
    const hash = url.searchParams.get('hash');
    const receipt = ledger.find((r) => r.proof_hash === hash) || null;
    const chainValid = verifyFullChain();
    return json(res, receipt ? 200 : 404, {
      verified: Boolean(receipt) && chainValid,
      full_chain_integrity: chainValid, receipt,
    });
  }

  if (req.method === 'POST' && p === '/witness') {
    const incoming = req.headers['x-api-key'];
    if (!incoming) return json(res, 401, { status: 'REJECTED', reason: 'x-api-key missing' });
    const rec = apiKeys.find((k) => k.key_hash === sha256(incoming) && k.status === 'ACTIVE');
    if (!rec) return json(res, 401, { status: 'REJECTED', reason: 'Invalid or revoked API key' });
    return readBody(req, (raw) => {
      const timestampUtc = new Date().toISOString();
      const payloadHash = sha256(raw);
      const payloadBytes = Buffer.byteLength(raw, 'utf8');
      const previousHash = ledger.length ? ledger[ledger.length - 1].proof_hash : 'GENESIS_WBL_0000';
      const proofHash = sha256(`${previousHash}|${timestampUtc}|${rec.prefix}|${payloadHash}|${payloadBytes}`);
      const receipt = { index: ledger.length + 1, timestamp_utc: timestampUtc,
        key_prefix: rec.prefix, payload_hash: payloadHash, payload_bytes: payloadBytes,
        previous_hash: previousHash, proof_hash: proofHash };
      ledger.push(receipt); saveJson(LEDGER_FILE, ledger);
      return json(res, 200, { witness_status: 'SEALED', receipt });
    });
  }

  if (req.method === 'POST' && p === '/stripe-webhook') {
    if (!STRIPE_WEBHOOK_SECRET) return json(res, 503, { error: 'STRIPE_WEBHOOK_SECRET not configured' });
    return readBody(req, (raw) => {
      if (!verifyStripeSignature(raw, req.headers['stripe-signature'])) {
        return json(res, 400, { error: 'Invalid Stripe signature' });
      }
      let event; try { event = JSON.parse(raw); } catch { return json(res, 400, { error: 'Invalid JSON' }); }
      if (stripeEvents.includes(event.id)) {
        return json(res, 200, { received: true, status: 'ALREADY_PROCESSED' });
      }
      stripeEvents.push(event.id); saveJson(EVENTS_FILE, stripeEvents);

      if (event.type === 'checkout.session.completed') {
        const s = event.data.object || {};
        // One-time payments (DNAQR pack, production deposit) must NOT issue
        // API keys or subscription records. Only subscription checkouts do.
        if (s.mode !== 'subscription') {
          // DNAQR pack ($49): auto-create the buyer's dynamic DNAQR record.
          // Destination starts at the founder page and is set to the buyer's
          // chosen page via /admin/dnaqr/update after purchase.
          if (Number(s.amount_total || 0) === 4900) {
            const buyerEmail = (s.customer_details && s.customer_details.email) || '';
            const buyerName = (s.customer_details && s.customer_details.name) || 'DNAQR owner';
            let slug = buyerEmail.split('@')[0].toLowerCase().replace(/[^a-z0-9-]/g, '-').replace(/^-+|-+$/g, '').slice(0, 40);
            if (!/^[a-z0-9][a-z0-9-]{1,63}$/.test(slug)) slug = 'dnaqr-' + crypto.randomBytes(4).toString('hex');
            if (dnaqrs.some((d) => d.id === slug)) slug = slug + '-' + crypto.randomBytes(2).toString('hex');
            const rec = createDnaqr(slug, buyerName, 'DNAQR', 'https://www.instagram.com/woubleu/');
            console.log(`[STRIPE] DNAQR created: /dnaqr/${rec.id} for ${buyerEmail}`);
            return json(res, 200, { received: true, status: 'DNAQR_CREATED', dnaqr_id: rec.id });
          }
          return json(res, 200, { received: true, status: 'ONE_TIME_PAYMENT_RECORDED' });
        }
        const email = (s.customer_details && s.customer_details.email) || 'stripe_customer';
        const plan = Number(s.amount_total || 0) >= 7900 ? 'pro' : 'starter';
        const created = createApiKey(email, plan, s.customer || null);
        subscriptions.push({ id: s.id, customer_id: s.customer || null, email,
          plan, status: 'active', key_prefix: created.record.prefix,
          created_at: new Date().toISOString() });
        saveJson(SUBS_FILE, subscriptions);
        // Plain key is logged ONCE for the operator to deliver to the customer.
        // Deliver it via your own email flow; it is never stored in plain text.
        console.log(`[STRIPE] new ${plan} key for ${email}: ${created.plainKey}`);
        return json(res, 200, { received: true, status: 'KEY_ISSUED', issued_prefix: created.record.prefix });
      }
      if (event.type === 'customer.subscription.deleted') {
        const obj = event.data.object || {};
        const revoked = revokeKeysForCustomer(obj.customer || null);
        for (const sub of subscriptions) {
          if (sub.customer_id === obj.customer) sub.status = 'cancelled';
        }
        saveJson(SUBS_FILE, subscriptions);
        return json(res, 200, { received: true, status: 'KEY_REVOKED', revoked });
      }
      return json(res, 200, { received: true, status: 'IGNORED' });
    });
  }

  if (req.method === 'POST' && (p === '/admin/keys/create' || p === '/admin/keys/revoke')) {
    if (!ADMIN_SECRET) return json(res, 503, { error: 'ADMIN_SECRET not configured' });
    if (!safeEqual(req.headers['x-admin-secret'], ADMIN_SECRET)) return json(res, 403, { error: 'Forbidden' });
    return readBody(req, (raw) => {
      let data = {}; try { data = raw ? JSON.parse(raw) : {}; } catch { return json(res, 400, { error: 'Invalid JSON' }); }
      if (p === '/admin/keys/create') {
        const created = createApiKey(data.owner, data.plan, data.customer_id);
        return json(res, 201, { warning: 'Shown once only. Save it now.',
          api_key: created.plainKey, prefix: created.record.prefix, plan: created.record.plan });
      }
      const target = apiKeys.find((k) => k.prefix === data.prefix);
      if (!target) return json(res, 404, { error: 'Key not found' });
      target.status = 'REVOKED'; saveJson(KEYS_FILE, apiKeys);
      return json(res, 200, { status: 'REVOKED', prefix: target.prefix });
    });
  }

  // Dynamic DNAQR: the printed QR points here, destination can change
  // without reprinting. Scans are counted; provenance is hash-sealed.
  const dnaqrMatch = p.match(/^\/dnaqr\/([a-z0-9][a-z0-9-]{1,63})(\/verify)?$/);
  if (req.method === 'GET' && dnaqrMatch) {
    const rec = dnaqrs.find((d) => d.id === dnaqrMatch[1] && d.status === 'ACTIVE');
    if (!rec) return json(res, 404, { error: 'DNAQR not found' });
    if (dnaqrMatch[2]) {
      return json(res, 200, {
        dnaqr_id: rec.id, owner: rec.owner, label: rec.label,
        created_at: rec.created_at, scans: rec.scans,
        destination_host: new URL(rec.destination).host,
        provenance_hash: rec.provenance_hash, status: rec.status,
      });
    }
    rec.scans += 1; rec.last_scan_at = new Date().toISOString();
    saveJson(DNAQR_FILE, dnaqrs);
    res.writeHead(302, { Location: rec.destination });
    return res.end();
  }
  if (req.method === 'POST' && (p === '/admin/dnaqr/create' || p === '/admin/dnaqr/update')) {
    if (!ADMIN_SECRET) return json(res, 503, { error: 'ADMIN_SECRET not configured' });
    if (!safeEqual(req.headers['x-admin-secret'], ADMIN_SECRET)) return json(res, 403, { error: 'Forbidden' });
    return readBody(req, (raw) => {
      let data = {}; try { data = raw ? JSON.parse(raw) : {}; } catch { return json(res, 400, { error: 'Invalid JSON' }); }
      const id = String(data.id || '').toLowerCase();
      if (!/^[a-z0-9][a-z0-9-]{1,63}$/.test(id)) return json(res, 400, { error: 'Invalid id' });
      let dest; try { dest = new URL(data.destination); } catch { return json(res, 400, { error: 'Invalid destination' }); }
      if (dest.protocol !== 'https:' && dest.protocol !== 'http:') return json(res, 400, { error: 'Destination must be http(s)' });
      if (p === '/admin/dnaqr/create') {
        if (dnaqrs.some((d) => d.id === id)) return json(res, 409, { error: 'DNAQR id already exists' });
        const createdAt = new Date().toISOString();
        const rec = {
          id, owner: data.owner || 'anonymous', label: data.label || '',
          destination: dest.href, created_at: createdAt, scans: 0,
          last_scan_at: null, status: 'ACTIVE',
          provenance_hash: sha256(`${id}|${data.owner || 'anonymous'}|${createdAt}|${dest.href}`),
        };
        dnaqrs.push(rec); saveJson(DNAQR_FILE, dnaqrs);
        return json(res, 201, { dnaqr_id: id, url_path: `/dnaqr/${id}`, provenance_hash: rec.provenance_hash });
      }
      const rec = dnaqrs.find((d) => d.id === id);
      if (!rec) return json(res, 404, { error: 'DNAQR not found' });
      rec.destination = dest.href; rec.updated_at = new Date().toISOString();
      saveJson(DNAQR_FILE, dnaqrs);
      return json(res, 200, { dnaqr_id: id, destination_host: dest.host, scans: rec.scans });
    });
  }

  return json(res, 404, { error: 'Route not found' });
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`WOIL BRIDGE active on port ${PORT}`);
  if (!ADMIN_SECRET) console.warn('WARN: ADMIN_SECRET not set — admin endpoints disabled');
  if (!STRIPE_WEBHOOK_SECRET) console.warn('WARN: STRIPE_WEBHOOK_SECRET not set — stripe webhook disabled');
});
