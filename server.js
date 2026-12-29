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
const REFERRALS_FILE = path.join(DATA_DIR, 'wbl_referrals.json');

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

/* ---------- NEXORA referrals (invite system) ----------
 * Simple server-side record: who invited whom, welcome bonus claimed once,
 * and pending points a referrer earns when an invited friend completes a
 * rewarded ad. Points are play points only; nothing here moves money.
 * HONEST LIMIT: same ephemeral-disk caveat as the rest of this service —
 * on free Render the file can reset on restart/redeploy. The client also
 * keeps a local welcome-claimed flag so a reset cannot re-grant the bonus
 * on the same device. Move REFERRALS_FILE to a real DB before scale. */
const REF_WELCOME_POINTS = 200;      // invited player, once
const REF_AD_POINTS = 25;            // referrer, per invited friend's ad watch
const REF_AD_MIN_INTERVAL_MS = 15000; // per-player floor between ad credits
let referrals = loadJson(REFERRALS_FILE, { players: {} });
if (!referrals || typeof referrals !== 'object' || !referrals.players) referrals = { players: {} };
function saveReferrals() {
  try { saveJson(REFERRALS_FILE, referrals); }
  catch (e) { console.error('saveReferrals', e.message); }
}
function validRefId(id) {
  return typeof id === 'string' && /^[A-Za-z0-9_-]{3,32}$/.test(id);
}
function refPlayer(id) {
  let pl = referrals.players[id];
  if (!pl) {
    pl = referrals.players[id] = {
      id, created_at: new Date().toISOString(), referred_by: null,
      welcome_claimed: false, ads_watched: 0, last_ad_at: 0,
      ref_pending: 0, ref_earned_total: 0, friends: [],
    };
  }
  return pl;
}
function refStatus(pl) {
  return {
    id: pl.id, referred_by: pl.referred_by,
    friends_count: pl.friends.length,
    ads_watched: pl.ads_watched,
    ref_pending: pl.ref_pending,
    ref_earned_total: pl.ref_earned_total,
    welcome_points: REF_WELCOME_POINTS,
    ad_points: REF_AD_POINTS,
  };
}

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

// DNERG claim backend (permanent home: this Render service, not the VM).
// Needs MINTER_KEY env var; without it dnerg.js exports a 503 stub and the
// NEXORA page falls back to the MQTT relay. Never let it crash the bridge.
let upload = null;
try { upload = require('./upload'); console.log('[UPLOAD] module loaded'); }
catch (e) { console.error('[UPLOAD] module failed to load:', e.message); }
let dnerg = null;
try { dnerg = require('./dnerg'); console.log(`[DNERG] module loaded, configured=${dnerg.configured}`); }
catch (e) { console.error('[DNERG] module failed to load:', e.message); }


/* ---------- MuseMusic Live Concert Globe ----------
 * Real-time listener presence + tap pulses over Server-Sent Events.
 * One shared room: the page always connects to musemusic.onrender.com
 * so listeners on either Render service meet in the same room.
 * Presence = live SSE connections only. No fake users, no location
 * collected: a pulse carries only the tapped point on the globe
 * (lat/lon of the tap) and the song title. In-memory only; a restart
 * clears presence and pulses, which is correct for a live room. */
const concertClients = new Set();
const concertLastPulseByIp = new Map();
function concertBroadcast(event, data) {
  const frame = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
  for (const res of concertClients) { try { res.write(frame); } catch (e) {} }
}
function concertPresence() {
  concertBroadcast('presence', { listeners: concertClients.size });
}
setInterval(() => { // keepalive so proxies do not drop idle streams
  for (const res of concertClients) { try { res.write(': ping\n\n'); } catch (e) {} }
}, 25000).unref();

const server = http.createServer((req, res) => {
  // DNERG routes: /dnerg/claim, /dnerg/health, /api/claim-voucher, /api/*
  const reqPath = (req.url || '/').split('?')[0];
  if (upload && (reqPath === '/upload' || reqPath === '/upload/' || reqPath.startsWith('/upload-api/') || reqPath.startsWith('/extra/'))) {
    res.setHeader('Access-Control-Allow-Origin', '*');
    return upload.handler(req, res, reqPath).catch((e) => { console.error('[UPLOAD]', e.message); if (!res.headersSent) { res.writeHead(500); res.end('upload error'); } });
  }
  if (dnerg && (reqPath.startsWith('/dnerg/') || reqPath.startsWith('/api/'))) {
    if (reqPath === '/dnerg/health') req.url = '/health';
    return dnerg.handler(req, res);
  }
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, x-api-key, x-admin-secret');
  if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const p = url.pathname;

  if ((req.method === 'GET' || req.method === 'HEAD') && (p === '/podcast.xml' || p === '/rss.xml' || p === '/feed.xml')) {
    // MuseMusic podcast RSS: every catalog song + self-uploaded songs as
    // episodes, so Threads/Apple/Spotify podcast features can read the feed.
    const esc = (s) => String(s || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
    const CATALOG = [
      ['hiqhsch00l','hiqhsch00l',144,2335961],['Nebula','nebula',216,3499635],
      ['Terracotta Dream','terracotta-dream',201,3260104],['DigiBigi','digibigi',180,2920358],
      ['Wpotify','wpotify',178,2906718],['Woutube','woutube',175,2860927],
      ['The Grayprint','the-grayprint',194,3133596],['Ewciyelo','ewciyelo',164,2658438],
      ['Kurdishco','kurdishco',164,2659205],['0RhPositive','0rhpositive',164,2659286],
      ['Lost In You','lost-in-you',236,3815948],['wwwdotcom','wwwdotcom',164,2704979],
      ['POPlmk','poplmk',162,2622808],['No Numberone','no-numberone',169,2731730],
      ['Blue Genie','blue-genie',172,2791477],['My Pleasure','my-pleasure',197,3190328],
      ['Qro','qro',133,2201021],['Daye','daye',164,2689646],
      ['Bad Boom','bad-boom',290,4691185],['International','international',210,3441432],
      ['Pepe','pepe',164,2714742],['Crystallize','crystallize',223,3609619],
      ['Woice','woice',158,2558657],['Magical Crown','magical-crown',160,2593972],
      ['Totally Fine','totally-fine',164,2649304],['Dermano','dermano',233,3779781],
      ['Maybe One Day','maybe-one-day',229,3713212],['Welat','welat',203,3294672],
      ['W In The Game','w-in-the-game',170,2745382],['Andromeda','andromeda',225,3635011],
    ];
    const BASE = 'https://musemusic.onrender.com';
    const dur = (s) => { s = Math.max(0, parseInt(s, 10) || 0); const m = Math.floor(s / 60), r = s % 60; return m + ':' + String(r).padStart(2, '0'); };
    const item = (title, audioUrl, length, type, seconds, pubDate, guid) =>
      '    <item>\n' +
      '      <title>' + esc(title) + '</title>\n' +
      '      <description>' + esc(title) + ' — W (woubleu). Listen on MuseMusic: ' + BASE + '</description>\n' +
      '      <link>' + BASE + '</link>\n' +
      '      <guid isPermaLink="false">' + esc(guid) + '</guid>\n' +
      '      <pubDate>' + pubDate.toUTCString() + '</pubDate>\n' +
      '      <enclosure url="' + esc(audioUrl) + '" length="' + (length || 0) + '" type="' + type + '"/>\n' +
      '      <itunes:author>W</itunes:author>\n' +
      '      <itunes:duration>' + dur(seconds) + '</itunes:duration>\n' +
      '      <itunes:explicit>true</itunes:explicit>\n' +
      '      <itunes:episodeType>full</itunes:episodeType>\n' +
      '    </item>';
    (async () => {
      const items = [];
      // Self-uploaded songs first (newest), so new uploads appear in the feed.
      try {
        if (upload && upload._test && upload._test.loadIndex) {
          const index = await upload._test.loadIndex();
          const mime = { m4a: 'audio/mp4', mp3: 'audio/mpeg', wav: 'audio/wav' };
          const catalogTitles = new Set(CATALOG.map((c) => c[0].toLowerCase()));
          for (const s of [...(index.songs || [])].filter((x) => x.l !== 'beats').reverse()) {
            if (!s.hash || !mime[s.ext] || catalogTitles.has(String(s.t || '').toLowerCase())) continue;
            items.push(item(s.t, BASE + '/extra/' + s.hash + '.' + s.ext, s.size || 0, mime[s.ext], s.d,
              s.added ? new Date(s.added) : new Date('2026-12-25T12:00:00Z'), 'musemusic-extra-' + s.hash));
          }
        }
      } catch (e) { console.error('[RSS] extra songs', e.message); }
      const baseDate = Date.parse('2026-12-22T18:00:00Z');
      [...CATALOG].reverse().forEach(([title, file, seconds, length], i) => {
        items.push(item(title, BASE + '/wdaily-songs/' + file + '.m4a', length, 'audio/mp4', seconds,
          new Date(baseDate - i * 3600 * 1000), 'musemusic-' + file));
      });
      const xml = '<?xml version="1.0" encoding="UTF-8"?>\n' +
        '<rss version="2.0" xmlns:itunes="http://www.itunes.com/dtds/podcast-1.0.dtd" xmlns:atom="http://www.w3.org/2005/Atom">\n' +
        '  <channel>\n' +
        '    <title>MuseMusic — W (woubleu)</title>\n' +
        '    <link>' + BASE + '</link>\n' +
        '    <atom:link href="' + BASE + '/podcast.xml" rel="self" type="application/rss+xml"/>\n' +
        '    <description>WOUBLEU &amp; CASPER — every song by W, in English, Kurdish, Turkish and mixed languages. Enter MuseMusic.</description>\n' +
        '    <language>en</language>\n' +
        '    <copyright>W (woubleu)</copyright>\n' +
        '    <itunes:author>W</itunes:author>\n' +
        '    <itunes:owner><itunes:name>W</itunes:name><itunes:email>woubleuofficial@gmail.com</itunes:email></itunes:owner>\n' +
        '    <itunes:image href="' + BASE + '/wdaily-assets/musemusic-cover.jpg"/>\n' +
        '    <image><url>' + BASE + '/wdaily-assets/musemusic-cover.jpg</url><title>MuseMusic — W (woubleu)</title><link>' + BASE + '</link></image>\n' +
        '    <itunes:category text="Music"/>\n' +
        '    <itunes:explicit>true</itunes:explicit>\n' +
        '    <itunes:type>episodic</itunes:type>\n' +
        items.join('\n') + '\n' +
        '  </channel>\n</rss>\n';
      res.setHeader('Content-Type', 'application/rss+xml; charset=utf-8');
      res.setHeader('Cache-Control', 'public, max-age=3600');
      res.setHeader('Content-Length', Buffer.byteLength(xml)); res.writeHead(200); return res.end(req.method === 'HEAD' ? undefined : xml);
    })().catch((e) => { console.error('[RSS]', e.message); if (!res.headersSent) { res.writeHead(500); res.end('rss unavailable'); } });
    return;
  }


  if (req.method === 'GET' && p === '/concert/events') {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      'Connection': 'keep-alive',
      'X-Accel-Buffering': 'no',
    });
    res.write('retry: 3000\n\n');
    concertClients.add(res);
    res.write(`event: presence\ndata: ${JSON.stringify({ listeners: concertClients.size })}\n\n`);
    concertPresence();
    const drop = () => { if (concertClients.delete(res)) concertPresence(); };
    req.on('close', drop);
    res.on('close', drop);
    return;
  }
  if (req.method === 'POST' && p === '/concert/pulse') {
    const ip = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
    const nowMs = Date.now();
    if (nowMs - (concertLastPulseByIp.get(ip) || 0) < 350) {
      return json(res, 429, { ok: false, error: 'too fast' });
    }
    concertLastPulseByIp.set(ip, nowMs);
    if (concertLastPulseByIp.size > 5000) concertLastPulseByIp.clear();
    return readBody(req, (raw) => {
      let body = {};
      try { body = JSON.parse(raw || '{}'); } catch (e) {}
      const lat = Number(body.lat), lon = Number(body.lon);
      if (!Number.isFinite(lat) || !Number.isFinite(lon) || lat < -90 || lat > 90 || lon < -180 || lon > 180) {
        return json(res, 400, { ok: false, error: 'bad point' });
      }
      const song = String(body.song || '').replace(/[<>&"']/g, '').slice(0, 60);
      concertBroadcast('pulse', { lat, lon, song, t: nowMs });
      return json(res, 200, { ok: true, listeners: concertClients.size });
    });
  }
  if (req.method === 'GET' && p === '/concert/health') {
    return json(res, 200, { ok: true, listeners: concertClients.size });
  }

  if (req.method === 'GET' && p === '/') {
    if ((req.headers.host || '').toLowerCase().startsWith('musemusic')) {
      try {
        const html = require('fs').readFileSync(require('path').join(__dirname, 'wdaily.html'), 'utf8');
        res.setHeader('Content-Type', 'text/html; charset=utf-8');
        res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
        res.writeHead(200); return res.end(html);
      } catch (e) { res.writeHead(500); return res.end('musemusic unavailable'); }
    }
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
  if (req.method === 'GET' && p === '/woildeploy') {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.writeHead(200); return res.end(`<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>WOIL Deploy</title><style>body{font-family:-apple-system,sans-serif;background:#0b0e14;color:#eee;padding:24px}button{background:#0052ff;color:#fff;border:0;border-radius:14px;padding:18px;font-size:18px;width:100%}code{word-break:break-all;color:#9db8ff}#s{margin-top:16px;line-height:1.5}</style></head><body><h2>WOIL Deploy — Base Mainnet</h2><p>1,000,000,000 WOIL. Treasury 600M, Fan Rewards 300M, Reserve 100M locked 1 year. Owner: treasury wallet.</p><p>Treasury<br><code>0x887a18074c60b0892e41115D0612796F542E3c19</code></p><p>Fan Rewards<br><code>0x68cf3c0b81748e6cce530adf8df22e29e7ccdc34</code></p><button id="b">Connect wallet &amp; deploy WOIL</button><div id="s"></div><script>const s=document.getElementById('s');document.getElementById('b').onclick=async()=>{try{if(!window.ethereum){s.textContent='No wallet found. Open this page inside the Base Wallet app browser.';return;}const acc=await window.ethereum.request({method:'eth_requestAccounts'});s.textContent='Connected: '+acc[0];try{await window.ethereum.request({method:'wallet_switchEthereumChain',params:[{chainId:'0x2105'}]});}catch(e){}const tx=await window.ethereum.request({method:'eth_sendTransaction',params:[{from:acc[0],data:'0x608060405234801562000010575f80fd5b5060405162002735380380620027358339818101604052810190620000369190620004e5565b8162000048816200027460201b60201c565b505f73ffffffffffffffffffffffffffffffffffffffff168273ffffffffffffffffffffffffffffffffffffffff1603620000ba576040517f08c379a0000000000000000000000000000000000000000000000000000000008152600401620000b19062000588565b60405180910390fd5b5f73ffffffffffffffffffffffffffffffffffffffff168173ffffffffffffffffffffffffffffffffffffffff16036200012b576040517f08c379a00000000000000000000000000000000000000000000000000000000081526004016200012290620005f6565b60405180910390fd5b80600260016101000a81548173ffffffffffffffffffffffffffffffffffffffff021916908373ffffffffffffffffffffffffffffffffffffffff1602179055506301e13380426200017e91906200064c565b600181905550620001be82606460326b033b2e3c9fd0803ce8000000620001a6919062000686565b620001b29190620006fd565b6200033560201b60201c565b620001f8816064601e6b033b2e3c9fd0803ce8000000620001e0919062000686565b620001ec9190620006fd565b6200033560201b60201c565b62000232826064600a6b033b2e3c9fd0803ce80000006200021a919062000686565b620002269190620006fd565b6200033560201b60201c565b6200026c306064600a6b033b2e3c9fd0803ce800000062000254919062000686565b620002609190620006fd565b6200033560201b60201c565b5050620007ce565b5f805f9054906101000a900473ffffffffffffffffffffffffffffffffffffffff169050815f806101000a81548173ffffffffffffffffffffffffffffffffffffffff021916908373ffffffffffffffffffffffffffffffffffffffff1602179055508173ffffffffffffffffffffffffffffffffffffffff168173ffffffffffffffffffffffffffffffffffffffff167f8be0079c531659141344cd1fd0a4f28419497f9722a3daafe3b4186f6b6457e060405160405180910390a35050565b5f73ffffffffffffffffffffffffffffffffffffffff168273ffffffffffffffffffffffffffffffffffffffff1603620003a6576040517f08c379a00000000000000000000000000000000000000000000000000000000081526004016200039d9062000782565b60405180910390fd5b8060055f828254620003b991906200064c565b925050819055508060035f8473ffffffffffffffffffffffffffffffffffffffff1673ffffffffffffffffffffffffffffffffffffffff1681526020019081526020015f205f8282546200040e91906200064c565b925050819055508173ffffffffffffffffffffffffffffffffffffffff165f73ffffffffffffffffffffffffffffffffffffffff167fddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef83604051620004749190620007b3565b60405180910390a35050565b5f80fd5b5f73ffffffffffffffffffffffffffffffffffffffff82169050919050565b5f620004af8262000484565b9050919050565b620004c181620004a3565b8114620004cc575f80fd5b50565b5f81519050620004df81620004b6565b92915050565b5f8060408385031215620004fe57620004fd62000480565b5b5f6200050d85828601620004cf565b92505060206200052085828601620004cf565b9150509250929050565b5f82825260208201905092915050565b7f574f494c3a207472656173757279206973207a65726f000000000000000000005f82015250565b5f620005706016836200052a565b91506200057d826200053a565b602082019050919050565b5f6020820190508181035f830152620005a18162000562565b9050919050565b7f574f494c3a2066616e57616c6c6574206973207a65726f0000000000000000005f82015250565b5f620005de6017836200052a565b9150620005eb82620005a8565b602082019050919050565b5f6020820190508181035f8301526200060f81620005d0565b9050919050565b5f819050919050565b7f4e487b71000000000000000000000000000000000000000000000000000000005f52601160045260245ffd5b5f620006588262000616565b9150620006658362000616565b925082820190508082111562000680576200067f6200061f565b5b92915050565b5f620006928262000616565b91506200069f8362000616565b9250828202620006af8162000616565b91508282048414831517620006c957620006c86200061f565b5b5092915050565b7f4e487b71000000000000000000000000000000000000000000000000000000005f52601260045260245ffd5b5f620007098262000616565b9150620007168362000616565b925082620007295762000728620006d0565b5b828204905092915050565b7f45524332303a206d696e7420746f207a65726f000000000000000000000000005f82015250565b5f6200076a6013836200052a565b9150620007778262000734565b602082019050919050565b5f6020820190508181035f8301526200079b816200075c565b9050919050565b620007ad8162000616565b82525050565b5f602082019050620007c85f830184620007a2565b92915050565b611f5980620007dc5f395ff3fe608060405234801561000f575f80fd5b506004361061014b575f3560e01c80638da5cb5b116100c1578063bf1ad7e01161007a578063bf1ad7e01461037d578063c624fc5c1461039b578063dd62ed3e146103b7578063e31c3779146103e7578063e99db8d814610405578063f2fde38b146104235761014b565b80638da5cb5b146102b757806395d89b41146102d5578063993eb1c5146102f3578063a9059cbb14610311578063a9b8cc1514610341578063b3b891581461035f5761014b565b80632c5623e2116101135780632c5623e214610207578063313ce567146102235780634627b6c41461024157806370a082311461025f578063715018a61461028f5780637b5c7f03146102995761014b565b806306fdde031461014f578063095ea7b31461016d5780630d10029f1461019d57806318160ddd146101b957806323b872dd146101d7575b5f80fd5b61015761043f565b6040516101649190611422565b60405180910390f35b610187600480360381019061018291906114d7565b61047c565b604051610194919061152f565b60405180910390f35b6101b760048036038101906101b291906115a9565b610499565b005b6101c16106ec565b6040516101ce9190611629565b60405180910390f35b6101f160048036038101906101ec9190611642565b6106f5565b6040516101fe919061152f565b60405180910390f35b610221600480360381019061021c9190611692565b61071e565b005b61022b610928565b60405161023891906116d8565b60405180910390f35b610249610930565b6040516102569190611700565b60405180910390f35b61027960048036038101906102749190611692565b610956565b6040516102869190611629565b60405180910390f35b61029761099c565b005b6102a1610a23565b6040516102ae9190611629565b60405180910390f35b6102bf610a4b565b6040516102cc9190611700565b60405180910390f35b6102dd610a72565b6040516102ea9190611422565b60405180910390f35b6102fb610aaf565b6040516103089190611629565b60405180910390f35b61032b600480360381019061032691906114d7565b610ad7565b604051610338919061152f565b60405180910390f35b610349610af4565b6040516103569190611629565b60405180910390f35b610367610b1c565b6040516103749190611629565b60405180910390f35b610385610b22565b6040516103929190611629565b60405180910390f35b6103b560048036038101906103b09190611692565b610b4a565b005b6103d160048036038101906103cc9190611719565b610c78565b6040516103de9190611629565b60405180910390f35b6103ef610cfa565b6040516103fc9190611629565b60405180910390f35b61040d610d20565b60405161041a919061152f565b60405180910390f35b61043d60048036038101906104389190611692565b610d32565b005b60606040518060400160405280600f81526020017f574f494c20456e65726779204f696c0000000000000000000000000000000000815250905090565b5f61048f610488610e28565b8484610e2f565b6001905092915050565b6104a1610e28565b73ffffffffffffffffffffffffffffffffffffffff166104bf610a4b565b73ffffffffffffffffffffffffffffffffffffffff1614610515576040517f08c379a000000000000000000000000000000000000000000000000000000000815260040161050c906117a1565b60405180910390fd5b5f73ffffffffffffffffffffffffffffffffffffffff168473ffffffffffffffffffffffffffffffffffffffff1603610583576040517f08c379a000000000000000000000000000000000000000000000000000000000815260040161057a90611809565b60405180910390fd5b5f83116105c5576040517f08c379a00000000000000000000000000000000000000000000000000000000081526004016105bc90611871565b60405180910390fd5b8260035f600260019054906101000a900473ffffffffffffffffffffffffffffffffffffffff1673ffffffffffffffffffffffffffffffffffffffff1673ffffffffffffffffffffffffffffffffffffffff1681526020019081526020015f20541015610667576040517f08c379a000000000000000000000000000000000000000000000000000000000815260040161065e906118ff565b60405180910390fd5b610694600260019054906101000a900473ffffffffffffffffffffffffffffffffffffffff168585610ff2565b8373ffffffffffffffffffffffffffffffffffffffff167f9386eabe40f49355cb98221d28adc8727ad078465a1fe61335d981e1dec40e338484846040516106de93929190611957565b60405180910390a250505050565b5f600554905090565b5f61070884610702610e28565b8461124c565b610713848484610ff2565b600190509392505050565b610726610e28565b73ffffffffffffffffffffffffffffffffffffffff16610744610a4b565b73ffffffffffffffffffffffffffffffffffffffff161461079a576040517f08c379a0000000000000000000000000000000000000000000000000000000008152600401610791906117a1565b60405180910390fd5b60025f9054906101000a900460ff16156107e9576040517f08c379a00000000000000000000000000000000000000000000000000000000081526004016107e0906119d1565b60405180910390fd5b60015442101561082e576040517f08c379a000000000000000000000000000000000000000000000000000000000815260040161082590611a39565b60405180910390fd5b5f60035f3073ffffffffffffffffffffffffffffffffffffffff1673ffffffffffffffffffffffffffffffffffffffff1681526020019081526020015f205490505f81116108b1576040517f08c379a00000000000000000000000000000000000000000000000000000000081526004016108a890611aa1565b60405180910390fd5b600160025f6101000a81548160ff0219169083151502179055506108d6308383610ff2565b8173ffffffffffffffffffffffffffffffffffffffff167f9f65569b8b7eceb24ed73581f6ff3a7fc83652288330cd87c00f674d5ed1a99b8260405161091c9190611629565b60405180910390a25050565b5f6012905090565b600260019054906101000a900473ffffffffffffffffffffffffffffffffffffffff1681565b5f60035f8373ffffffffffffffffffffffffffffffffffffffff1673ffffffffffffffffffffffffffffffffffffffff1681526020019081526020015f20549050919050565b6109a4610e28565b73ffffffffffffffffffffffffffffffffffffffff166109c2610a4b565b73ffffffffffffffffffffffffffffffffffffffff1614610a18576040517f08c379a0000000000000000000000000000000000000000000000000000000008152600401610a0f906117a1565b60405180910390fd5b610a215f6112d7565b565b6064600a6b033b2e3c9fd0803ce8000000610a3e9190611aec565b610a489190611b5a565b81565b5f805f9054906101000a900473ffffffffffffffffffffffffffffffffffffffff16905090565b60606040518060400160405280600481526020017f574f494c00000000000000000000000000000000000000000000000000000000815250905090565b6064600a6b033b2e3c9fd0803ce8000000610aca9190611aec565b610ad49190611b5a565b81565b5f610aea610ae3610e28565b8484610ff2565b6001905092915050565b6064601e6b033b2e3c9fd0803ce8000000610b0f9190611aec565b610b199190611b5a565b81565b60015481565b606460326b033b2e3c9fd0803ce8000000610b3d9190611aec565b610b479190611b5a565b81565b610b52610e28565b73ffffffffffffffffffffffffffffffffffffffff16610b70610a4b565b73ffffffffffffffffffffffffffffffffffffffff1614610bc6576040517f08c379a0000000000000000000000000000000000000000000000000000000008152600401610bbd906117a1565b60405180910390fd5b5f73ffffffffffffffffffffffffffffffffffffffff168173ffffffffffffffffffffffffffffffffffffffff1603610c34576040517f08c379a0000000000000000000000000000000000000000000000000000000008152600401610c2b90611bd4565b60405180910390fd5b80600260016101000a81548173ffffffffffffffffffffffffffffffffffffffff021916908373ffffffffffffffffffffffffffffffffffffffff16021790555050565b5f60045f8473ffffffffffffffffffffffffffffffffffffffff1673ffffffffffffffffffffffffffffffffffffffff1681526020019081526020015f205f8373ffffffffffffffffffffffffffffffffffffffff1673ffffffffffffffffffffffffffffffffffffffff1681526020019081526020015f2054905092915050565b5f6001544210610d0c575f9050610d1d565b42600154610d1a9190611bf2565b90505b90565b60025f9054906101000a900460ff1681565b610d3a610e28565b73ffffffffffffffffffffffffffffffffffffffff16610d58610a4b565b73ffffffffffffffffffffffffffffffffffffffff1614610dae576040517f08c379a0000000000000000000000000000000000000000000000000000000008152600401610da5906117a1565b60405180910390fd5b5f73ffffffffffffffffffffffffffffffffffffffff168173ffffffffffffffffffffffffffffffffffffffff1603610e1c576040517f08c379a0000000000000000000000000000000000000000000000000000000008152600401610e1390611c95565b60405180910390fd5b610e25816112d7565b50565b5f33905090565b5f73ffffffffffffffffffffffffffffffffffffffff168373ffffffffffffffffffffffffffffffffffffffff1603610e9d576040517f08c379a0000000000000000000000000000000000000000000000000000000008152600401610e9490611cfd565b60405180910390fd5b5f73ffffffffffffffffffffffffffffffffffffffff168273ffffffffffffffffffffffffffffffffffffffff1603610f0b576040517f08c379a0000000000000000000000000000000000000000000000000000000008152600401610f0290611d65565b60405180910390fd5b8060045f8573ffffffffffffffffffffffffffffffffffffffff1673ffffffffffffffffffffffffffffffffffffffff1681526020019081526020015f205f8473ffffffffffffffffffffffffffffffffffffffff1673ffffffffffffffffffffffffffffffffffffffff1681526020019081526020015f20819055508173ffffffffffffffffffffffffffffffffffffffff168373ffffffffffffffffffffffffffffffffffffffff167f8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b92583604051610fe59190611629565b60405180910390a3505050565b5f73ffffffffffffffffffffffffffffffffffffffff168373ffffffffffffffffffffffffffffffffffffffff1603611060576040517f08c379a000000000000000000000000000000000000000000000000000000000815260040161105790611dcd565b60405180910390fd5b5f73ffffffffffffffffffffffffffffffffffffffff168273ffffffffffffffffffffffffffffffffffffffff16036110ce576040517f08c379a00000000000000000000000000000000000000000000000000000000081526004016110c590611e35565b60405180910390fd5b8060035f8573ffffffffffffffffffffffffffffffffffffffff1673ffffffffffffffffffffffffffffffffffffffff1681526020019081526020015f2054101561114e576040517f08c379a000000000000000000000000000000000000000000000000000000000815260040161114590611e9d565b60405180910390fd5b8060035f8573ffffffffffffffffffffffffffffffffffffffff1673ffffffffffffffffffffffffffffffffffffffff1681526020019081526020015f205f82825403925050819055508060035f8473ffffffffffffffffffffffffffffffffffffffff1673ffffffffffffffffffffffffffffffffffffffff1681526020019081526020015f205f82825401925050819055508173ffffffffffffffffffffffffffffffffffffffff168373ffffffffffffffffffffffffffffffffffffffff167fddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef8360405161123f9190611629565b60405180910390a3505050565b5f6112578484610c78565b90507fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff81146112d157818110156112c3576040517f08c379a00000000000000000000000000000000000000000000000000000000081526004016112ba90611f05565b60405180910390fd5b6112d08484848403610e2f565b5b50505050565b5f805f9054906101000a900473ffffffffffffffffffffffffffffffffffffffff169050815f806101000a81548173ffffffffffffffffffffffffffffffffffffffff021916908373ffffffffffffffffffffffffffffffffffffffff1602179055508173ffffffffffffffffffffffffffffffffffffffff168173ffffffffffffffffffffffffffffffffffffffff167f8be0079c531659141344cd1fd0a4f28419497f9722a3daafe3b4186f6b6457e060405160405180910390a35050565b5f81519050919050565b5f82825260208201905092915050565b5f5b838110156113cf5780820151818401526020810190506113b4565b5f8484015250505050565b5f601f19601f8301169050919050565b5f6113f482611398565b6113fe81856113a2565b935061140e8185602086016113b2565b611417816113da565b840191505092915050565b5f6020820190508181035f83015261143a81846113ea565b905092915050565b5f80fd5b5f80fd5b5f73ffffffffffffffffffffffffffffffffffffffff82169050919050565b5f6114738261144a565b9050919050565b61148381611469565b811461148d575f80fd5b50565b5f8135905061149e8161147a565b92915050565b5f819050919050565b6114b6816114a4565b81146114c0575f80fd5b50565b5f813590506114d1816114ad565b92915050565b5f80604083850312156114ed576114ec611442565b5b5f6114fa85828601611490565b925050602061150b858286016114c3565b9150509250929050565b5f8115159050919050565b61152981611515565b82525050565b5f6020820190506115425f830184611520565b92915050565b5f80fd5b5f80fd5b5f80fd5b5f8083601f84011261156957611568611548565b5b8235905067ffffffffffffffff8111156115865761158561154c565b5b6020830191508360018202830111156115a2576115a1611550565b5b9250929050565b5f805f80606085870312156115c1576115c0611442565b5b5f6115ce87828801611490565b94505060206115df878288016114c3565b935050604085013567ffffffffffffffff811115611600576115ff611446565b5b61160c87828801611554565b925092505092959194509250565b611623816114a4565b82525050565b5f60208201905061163c5f83018461161a565b92915050565b5f805f6060848603121561165957611658611442565b5b5f61166686828701611490565b935050602061167786828701611490565b9250506040611688868287016114c3565b9150509250925092565b5f602082840312156116a7576116a6611442565b5b5f6116b484828501611490565b91505092915050565b5f60ff82169050919050565b6116d2816116bd565b82525050565b5f6020820190506116eb5f8301846116c9565b92915050565b6116fa81611469565b82525050565b5f6020820190506117135f8301846116f1565b92915050565b5f806040838503121561172f5761172e611442565b5b5f61173c85828601611490565b925050602061174d85828601611490565b9150509250929050565b7f4f776e61626c653a2063616c6c6572206973206e6f7420746865206f776e65725f82015250565b5f61178b6020836113a2565b915061179682611757565b602082019050919050565b5f6020820190508181035f8301526117b88161177f565b9050919050565b7f574f494c3a2066616e206973207a65726f2061646472657373000000000000005f82015250565b5f6117f36019836113a2565b91506117fe826117bf565b602082019050919050565b5f6020820190508181035f830152611820816117e7565b9050919050565b7f574f494c3a20616d6f756e74206d757374206265203e203000000000000000005f82015250565b5f61185b6018836113a2565b915061186682611827565b602082019050919050565b5f6020820190508181035f8301526118888161184f565b9050919050565b7f574f494c3a20696e73756666696369656e742066616e207265776172647320705f8201527f6f6f6c0000000000000000000000000000000000000000000000000000000000602082015250565b5f6118e96023836113a2565b91506118f48261188f565b604082019050919050565b5f6020820190508181035f830152611916816118dd565b9050919050565b828183375f83830152505050565b5f61193683856113a2565b935061194383858461191d565b61194c836113da565b840190509392505050565b5f60408201905061196a5f83018661161a565b818103602083015261197d81848661192b565b9050949350505050565b7f574f494c3a207265736572766520616c72656164792072656c656173656400005f82015250565b5f6119bb601e836113a2565b91506119c682611987565b602082019050919050565b5f6020820190508181035f8301526119e8816119af565b9050919050565b7f574f494c3a2072657365727665207374696c6c206c6f636b65640000000000005f82015250565b5f611a23601a836113a2565b9150611a2e826119ef565b602082019050919050565b5f6020820190508181035f830152611a5081611a17565b9050919050565b7f574f494c3a206e6f2072657365727665000000000000000000000000000000005f82015250565b5f611a8b6010836113a2565b9150611a9682611a57565b602082019050919050565b5f6020820190508181035f830152611ab881611a7f565b9050919050565b7f4e487b71000000000000000000000000000000000000000000000000000000005f52601160045260245ffd5b5f611af6826114a4565b9150611b01836114a4565b9250828202611b0f816114a4565b91508282048414831517611b2657611b25611abf565b5b5092915050565b7f4e487b71000000000000000000000000000000000000000000000000000000005f52601260045260245ffd5b5f611b64826114a4565b9150611b6f836114a4565b925082611b7f57611b7e611b2d565b5b828204905092915050565b7f574f494c3a207a65726f206164647265737300000000000000000000000000005f82015250565b5f611bbe6012836113a2565b9150611bc982611b8a565b602082019050919050565b5f6020820190508181035f830152611beb81611bb2565b9050919050565b5f611bfc826114a4565b9150611c07836114a4565b9250828203905081811115611c1f57611c1e611abf565b5b92915050565b7f4f776e61626c653a206e6577206f776e657220697320746865207a65726f20615f8201527f6464726573730000000000000000000000000000000000000000000000000000602082015250565b5f611c7f6026836113a2565b9150611c8a82611c25565b604082019050919050565b5f6020820190508181035f830152611cac81611c73565b9050919050565b7f45524332303a20617070726f76652066726f6d207a65726f00000000000000005f82015250565b5f611ce76018836113a2565b9150611cf282611cb3565b602082019050919050565b5f6020820190508181035f830152611d1481611cdb565b9050919050565b7f45524332303a20617070726f766520746f207a65726f000000000000000000005f82015250565b5f611d4f6016836113a2565b9150611d5a82611d1b565b602082019050919050565b5f6020820190508181035f830152611d7c81611d43565b9050919050565b7f45524332303a207472616e736665722066726f6d207a65726f000000000000005f82015250565b5f611db76019836113a2565b9150611dc282611d83565b602082019050919050565b5f6020820190508181035f830152611de481611dab565b9050919050565b7f45524332303a207472616e7366657220746f207a65726f0000000000000000005f82015250565b5f611e1f6017836113a2565b9150611e2a82611deb565b602082019050919050565b5f6020820190508181035f830152611e4c81611e13565b9050919050565b7f45524332303a20696e73756666696369656e742062616c616e636500000000005f82015250565b5f611e87601b836113a2565b9150611e9282611e53565b602082019050919050565b5f6020820190508181035f830152611eb481611e7b565b9050919050565b7f45524332303a20696e73756666696369656e7420616c6c6f77616e63650000005f82015250565b5f611eef601d836113a2565b9150611efa82611ebb565b602082019050919050565b5f6020820190508181035f830152611f1c81611ee3565b905091905056fea26469706673582212209895efe801c9d8c8048c9ee9181248296a4134acc33d662f820ba58c5423259064736f6c63430008140033000000000000000000000000887a18074c60b0892e41115d0612796f542e3c1900000000000000000000000068cf3c0b81748e6cce530adf8df22e29e7ccdc34'}]});s.innerHTML='Deploy sent! Tx: <code>'+tx+'</code><br><a style="color:#9db8ff" href="https://basescan.org/tx/'+tx+'">View on Basescan</a>';}catch(e){s.textContent='Error: '+(e.message||e);}};</script></body></html>`);
  }
  if (req.method === 'GET' && (p === '/woubleu' || p === '/woubleu/')) {
    try {
      const html = require('fs').readFileSync(require('path').join(__dirname, 'woubleu.html'), 'utf8');
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
      res.writeHead(200); return res.end(html);
    } catch (e) { res.writeHead(500); return res.end('woubleu unavailable'); }
  }
  if (req.method === 'GET' && (p === '/nexora' || p === '/nexora/')) {
    try {
      const html = require('fs').readFileSync(require('path').join(__dirname, 'nexora.html'), 'utf8');
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
      res.writeHead(200); return res.end(html);
    } catch (e) { res.writeHead(500); return res.end('nexora unavailable'); }
  }
  if (req.method === 'GET' && (p === '/music' || p === '/music/')) {
    try {
      const html = require('fs').readFileSync(require('path').join(__dirname, 'music.html'), 'utf8');
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
      res.writeHead(200); return res.end(html);
    } catch (e) { res.writeHead(500); return res.end('music unavailable'); }
  }
  if (req.method === 'GET' && (p === '/wdaily' || p === '/wdaily/')) {
    try {
      const html = require('fs').readFileSync(require('path').join(__dirname, 'wdaily.html'), 'utf8');
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
      res.writeHead(200); return res.end(html);
    } catch (e) { res.writeHead(500); return res.end('wdaily unavailable'); }
  }
  if (req.method === 'GET' && p === '/sw.js') {
    try {
      const sw = require('fs').readFileSync(require('path').join(__dirname, 'sw.js'), 'utf8');
      res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
      res.setHeader('Cache-Control', 'no-store');
      res.writeHead(200); return res.end(sw);
    } catch (e) { res.writeHead(500); return res.end('sw unavailable'); }
  }
  if (req.method === 'GET' && p === '/musemusic-ad') {
    // Ad frame: in-page banner tag ONLY, inside iframe sandboxed
    // allow-scripts (no popups, no top-navigation, no same-origin)
    // plus a parent click shield. Telegram rewarded SDK removed:
    // it opened endless external ads and trapped the back button.
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.writeHead(200);
    return res.end('<!DOCTYPE html><html><head><meta charset="utf-8">' +
      '<meta name="viewport" content="width=device-width, initial-scale=1">' +
      '<title>Advertisement</title>' +
      '<style>body{margin:0;background:#0a0818;color:#a79fc0;font:600 14px system-ui,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;text-align:center;padding:20px;overflow:hidden}</style>' +
      '<script src="https://nap5k.com/tag.min.js" data-zone="12544557" async data-cfasync="false"></' + 'script>' +
      '</head><body><div>Advertisement<br><span style="font-weight:400">Your song starts when the timer ends.</span></div>' +
      '<script>document.addEventListener(\'click\',function(e){e.preventDefault();e.stopPropagation();},true);</' + 'script>' +
      '</body></html>');
  }
  if ((req.method === 'GET' || req.method === 'HEAD') && p.startsWith('/wdaily-songs/')) {
    const name = p.slice('/wdaily-songs/'.length);
    if (/^[a-z0-9][a-z0-9-]*\.m4a$/.test(name)) {
      try {
        if (!global.__songCache) global.__songCache = new Map();
        let buf = global.__songCache.get(name);
        if (!buf) {
          const file = require('path').join(__dirname, 'wdaily-songs', name);
          try { buf = require('fs').readFileSync(file); }
          catch (e2) {
            try { buf = Buffer.from(require('fs').readFileSync(file + '.b64', 'utf8'), 'base64'); }
            catch (e3) {
              let b64 = '';
              for (let i = 1; ; i++) {
                try { b64 += require('fs').readFileSync(file + '.b64.' + i, 'utf8'); }
                catch (e4) { break; }
              }
              if (!b64) throw e3;
              buf = Buffer.from(b64, 'base64');
            }
          }
          if (global.__songCache.size >= 4) global.__songCache.delete(global.__songCache.keys().next().value);
          global.__songCache.set(name, buf);
        }
        res.setHeader('Content-Type', 'audio/mp4');
        res.setHeader('Accept-Ranges', 'bytes');
        res.setHeader('Cache-Control', 'public, max-age=86400');
        const range = req.headers.range;
        const m = range && /^bytes=(\d*)-(\d*)$/.exec(range);
        if (m && (m[1] !== '' || m[2] !== '')) {
          let start = m[1] === '' ? buf.length - parseInt(m[2], 10) : parseInt(m[1], 10);
          let end = m[1] === '' || m[2] === '' ? buf.length - 1 : Math.min(parseInt(m[2], 10), buf.length - 1);
          if (start < 0) start = 0;
          if (start > end || start >= buf.length) {
            res.setHeader('Content-Range', 'bytes */' + buf.length);
            res.writeHead(416); return res.end();
          }
          res.setHeader('Content-Range', 'bytes ' + start + '-' + end + '/' + buf.length);
          res.setHeader('Content-Length', end - start + 1);
          res.writeHead(206); return res.end(req.method === 'HEAD' ? undefined : buf.subarray(start, end + 1));
        }
        res.setHeader('Content-Length', buf.length);
        res.writeHead(200); return res.end(req.method === 'HEAD' ? undefined : buf);
      } catch (e) { res.writeHead(404); return res.end('not found'); }
    }
    res.writeHead(404); return res.end('not found');
  }
  if ((req.method === 'GET' || req.method === 'HEAD') && p.startsWith('/wdaily-assets/')) {
    const name = p.slice('/wdaily-assets/'.length);
    if (/^[a-z0-9][a-z0-9-]*\.(jpg|png|gif|mp4)$/.test(name)) {
      try {
        const file = require('path').join(__dirname, 'wdaily-assets', name);
        let buf;
        try { buf = require('fs').readFileSync(file); }
        catch (e2) { buf = Buffer.from(require('fs').readFileSync(file + '.b64', 'utf8'), 'base64'); }
        res.setHeader('Content-Type', name.endsWith('.mp4') ? 'video/mp4' : name.endsWith('.png') ? 'image/png' : name.endsWith('.gif') ? 'image/gif' : 'image/jpeg');
        res.setHeader('Accept-Ranges','bytes');
        const _rg=req.headers.range,_rm=_rg&&/^bytes=(\d*)-(\d*)$/.exec(_rg);
        if(_rm&&(_rm[1]!==''||_rm[2]!=='')){let _st=_rm[1]===''?buf.length-parseInt(_rm[2],10):parseInt(_rm[1],10);let _en=_rm[1]===''||_rm[2]===''?buf.length-1:Math.min(parseInt(_rm[2],10),buf.length-1);if(_st<0)_st=0;if(_st>_en||_st>=buf.length){res.setHeader('Content-Range','bytes */'+buf.length);res.writeHead(416);return res.end();}res.setHeader('Content-Range','bytes '+_st+'-'+_en+'/'+buf.length);res.setHeader('Content-Length',_en-_st+1);res.writeHead(206);return res.end(buf.subarray(_st,_en+1));}
        res.setHeader('Content-Length',buf.length);
        res.setHeader('Cache-Control', 'public, max-age=86400');
        res.writeHead(200); return res.end(buf);
      } catch (e) { res.writeHead(404); return res.end('not found'); }
    }
    res.writeHead(404); return res.end('not found');
  }
  if (req.method === 'GET' && p === '/woil-tokenlist.json') {
    return json(res, 200, {
      name: 'woubleu Token List',
      logoURI: 'https://woil-bridge.onrender.com/wdaily-assets/woil-logo-animated.gif',
      keywords: ['woubleu', 'woil', 'base'],
      timestamp: '2026-12-21T00:00:00.000Z',
      version: { major: 1, minor: 1, patch: 0 },
      tokens: [{
        chainId: 8453,
        address: '0x56E4a74A515bFBf7ad6F865989c2DFf41171Dc61',
        name: 'WOIL Energy Oil',
        symbol: 'WOIL',
        decimals: 18,
        logoURI: 'https://woil-bridge.onrender.com/wdaily-assets/woil-logo-animated.gif',
      }, {
        chainId: 8453,
        address: '0x1242f91FAdfDfdEf291351E2d3d0323d490fc7f5',
        name: 'DNAChain',
        symbol: 'DNAC',
        decimals: 18,
        logoURI: 'https://woil-bridge.onrender.com/wdaily-assets/dnac-logo-animated.gif',
      }],
    });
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

  /* ---------- NEXORA referral endpoints ----------
   * POST /referral/register {id, ref}  -> create/find player; a valid ref
   *   (not self, first time only) links the inviter and grants the one-time
   *   +200 PTS welcome bonus in the response for the client to credit.
   * POST /referral/ad {id}             -> friend completed a rewarded ad;
   *   credits the inviter +25 PTS pending (rate-limited per player).
   * POST /referral/collect {id}        -> returns and zeroes pending points.
   * GET  /referral/status?id=          -> friends / pending / earned.
   * Note: /api/* is routed to DNERG above, so these live under /referral/. */
  if (req.method === 'GET' && p === '/referral/status') {
    const id = url.searchParams.get('id') || '';
    if (!validRefId(id)) return json(res, 400, { error: 'Invalid id' });
    const pl = referrals.players[id];
    if (!pl) return json(res, 200, { ok: true, registered: false, id, friends_count: 0, ref_pending: 0, ref_earned_total: 0, ads_watched: 0, welcome_points: REF_WELCOME_POINTS, ad_points: REF_AD_POINTS });
    return json(res, 200, Object.assign({ ok: true, registered: true }, refStatus(pl)));
  }
  if (req.method === 'POST' && (p === '/referral/register' || p === '/referral/ad' || p === '/referral/collect')) {
    return readBody(req, (raw) => {
      let data = {}; try { data = raw ? JSON.parse(raw) : {}; } catch { return json(res, 400, { error: 'Invalid JSON' }); }
      const id = String(data.id || '');
      if (!validRefId(id)) return json(res, 400, { error: 'Invalid id' });

      if (p === '/referral/register') {
        const isNew = !referrals.players[id];
        const pl = refPlayer(id);
        let welcome = 0;
        const ref = String(data.ref || '').replace(/^ref_/, '');
        if (validRefId(ref) && ref !== id && !pl.referred_by && !pl.welcome_claimed) {
          const inviter = refPlayer(ref);
          pl.referred_by = ref;
          pl.welcome_claimed = true;
          welcome = REF_WELCOME_POINTS;
          if (!inviter.friends.includes(id)) inviter.friends.push(id);
          console.log(`[REFERRAL] ${id} joined via ${ref} (+${welcome} welcome)`);
        }
        saveReferrals();
        return json(res, 200, Object.assign({ ok: true, is_new: isNew, welcome_granted: welcome }, refStatus(pl)));
      }

      if (p === '/referral/ad') {
        const pl = refPlayer(id);
        const now = Date.now();
        if (now - (pl.last_ad_at || 0) < REF_AD_MIN_INTERVAL_MS) {
          return json(res, 200, { ok: true, credited: 0, reason: 'too_soon' });
        }
        pl.last_ad_at = now;
        pl.ads_watched += 1;
        let credited = 0;
        if (pl.referred_by && referrals.players[pl.referred_by]) {
          const inviter = referrals.players[pl.referred_by];
          inviter.ref_pending += REF_AD_POINTS;
          inviter.ref_earned_total += REF_AD_POINTS;
          credited = REF_AD_POINTS;
        }
        saveReferrals();
        return json(res, 200, { ok: true, credited, ads_watched: pl.ads_watched });
      }

      // /referral/collect
      const pl = refPlayer(id);
      const points = pl.ref_pending;
      pl.ref_pending = 0;
      saveReferrals();
      return json(res, 200, Object.assign({ ok: true, collected: points }, refStatus(pl)));
    });
  }

  return json(res, 404, { error: 'Route not found' });
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`WOIL BRIDGE active on port ${PORT}`);
  if (!ADMIN_SECRET) console.warn('WARN: ADMIN_SECRET not set — admin endpoints disabled');
  if (!STRIPE_WEBHOOK_SECRET) console.warn('WARN: STRIPE_WEBHOOK_SECRET not set — stripe webhook disabled');
});
