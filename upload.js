'use strict';
/* MuseMusic self-upload — Dogan adds songs himself, no Muse needed.
 * Audio: content-addressed blobs mirrored to public Blossom servers
 * (sha256 verified on every fetch). Index + password hash: AES-GCM
 * encrypted, Schnorr-signed replaceable Nostr event (kind 30078) on
 * several relays. Nothing lives on Render's ephemeral disk, so songs
 * survive restarts/redeploys and appear on both Render services.
 * First visit: one-time setup code (hash in env) + Dogan chooses the
 * password. The password itself is never stored, only a scrypt hash
 * inside the encrypted index. */
const crypto = require('crypto');

const SIGNING_KEY = (process.env.UPLOAD_SIGNING_KEY || '').trim();
const SETUP_HASH = (process.env.UPLOAD_SETUP_HASH || '').trim();
const RELAYS = ['wss://relay.damus.io', 'wss://nos.lol', 'wss://relay.nostr.band', 'wss://relay.primal.net'];
const BLOSSOM = ['https://blossom.band', 'https://nostr.download', 'https://blossom.primal.net', 'https://cdn.satellite.earth'];
const D_TAG = 'musemusic-upload-v1';
const MAX_SONG = 30 * 1024 * 1024;

/* ---------- secp256k1 / BIP-340 Schnorr (BigInt, no deps) ---------- */
const P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const Gx = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const Gy = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;
const mod = (a, m = P) => ((a % m) + m) % m;
function powmod(a, e, m = P) { let r = 1n; a = mod(a, m); while (e) { if (e & 1n) r = r * a % m; a = a * a % m; e >>= 1n; } return r; }
const inv = (a, m = P) => powmod(a, m - 2n, m);
function pointAdd(p1, p2) {
  if (!p1) return p2; if (!p2) return p1;
  const [x1, y1] = p1, [x2, y2] = p2;
  if (x1 === x2 && mod(y1 + y2) === 0n) return null;
  const l = x1 === x2 ? mod(3n * x1 * x1 * inv(2n * y1)) : mod((y2 - y1) * inv(x2 - x1));
  const x3 = mod(l * l - x1 - x2);
  return [x3, mod(l * (x1 - x3) - y1)];
}
function pointMul(k, pt = [Gx, Gy]) {
  let r = null, a = pt; k = mod(k, N);
  while (k) { if (k & 1n) r = pointAdd(r, a); a = pointAdd(a, a); k >>= 1n; }
  return r;
}
const hexToBig = (h) => BigInt('0x' + h);
const bigToHex = (b) => b.toString(16).padStart(64, '0');
function taggedHash(tag, msg) {
  const th = crypto.createHash('sha256').update(tag).digest();
  return crypto.createHash('sha256').update(Buffer.concat([th, th, msg])).digest();
}
function liftX(x) {
  const y2 = mod(powmod(x, 3n) + 7n);
  let y = powmod(y2, (P + 1n) / 4n);
  if (mod(y * y) !== y2) return null;
  if (y & 1n) y = P - y;
  return [x, y];
}
function schnorrSign(msg32, seckeyHex) {
  let d = hexToBig(seckeyHex);
  const pt = pointMul(d);
  if (pt[1] & 1n) d = N - d;
  const pk = Buffer.from(bigToHex(pt[0]), 'hex');
  const aux = crypto.randomBytes(32);
  const t = Buffer.from(bigToHex(d), 'hex').map((b, i) => b ^ taggedHash('BIP0340/aux', aux)[i]);
  const rand = taggedHash('BIP0340/nonce', Buffer.concat([t, pk, msg32]));
  let k = mod(hexToBig(rand.toString('hex')), N);
  if (k === 0n) throw new Error('nonce zero');
  const R = pointMul(k);
  if (R[1] & 1n) k = N - k;
  const e = mod(hexToBig(taggedHash('BIP0340/challenge', Buffer.concat([Buffer.from(bigToHex(R[0]), 'hex'), pk, msg32])).toString('hex')), N);
  const sig = bigToHex(R[0]) + bigToHex(mod(k + e * d, N));
  return sig;
}
function schnorrVerify(sigHex, msg32, pkHex) {
  try {
    const r = hexToBig(sigHex.slice(0, 64)), s = hexToBig(sigHex.slice(64));
    if (r >= P || s >= N) return false;
    const pkPt = liftX(hexToBig(pkHex)); if (!pkPt) return false;
    const e = mod(hexToBig(taggedHash('BIP0340/challenge',
      Buffer.concat([Buffer.from(sigHex.slice(0, 64), 'hex'), Buffer.from(pkHex, 'hex'), msg32])).toString('hex')), N);
    const R = pointAdd(pointMul(s), pointMul(N - e, pkPt));
    return !!R && !(R[1] & 1n) && R[0] === r;
  } catch (e) { return false; }
}
const PUBKEY = SIGNING_KEY ? bigToHex(pointMul(hexToBig(SIGNING_KEY))[0]) : '';

/* ---------- Nostr event + relays ---------- */
function makeEvent(kind, content, tags) {
  const ev = { pubkey: PUBKEY, created_at: Math.floor(Date.now() / 1000), kind, tags, content };
  const id = crypto.createHash('sha256').update(JSON.stringify([0, ev.pubkey, ev.created_at, ev.kind, ev.tags, ev.content])).digest();
  ev.id = id.toString('hex');
  ev.sig = schnorrSign(id, SIGNING_KEY);
  return ev;
}
function relayQuery(filter, timeoutMs = 6000) {
  return Promise.all(RELAYS.map((url) => new Promise((resolve) => {
    const out = []; let done = false;
    const finish = () => { if (!done) { done = true; try { ws.close(); } catch (e) {} resolve(out); } };
    let ws;
    try { ws = new WebSocket(url); } catch (e) { return resolve(out); }
    const timer = setTimeout(finish, timeoutMs);
    ws.onopen = () => ws.send(JSON.stringify(['REQ', 'mm1', filter]));
    ws.onmessage = (m) => {
      try {
        const a = JSON.parse(m.data);
        if (a[0] === 'EVENT' && a[2]) out.push(a[2]);
        if (a[0] === 'EOSE') { clearTimeout(timer); finish(); }
      } catch (e) {}
    };
    ws.onerror = () => { clearTimeout(timer); finish(); };
  }))).then((lists) => lists.flat());
}
function relayPublish(ev, timeoutMs = 8000) {
  return Promise.all(RELAYS.map((url) => new Promise((resolve) => {
    let done = false;
    const finish = (ok) => { if (!done) { done = true; try { ws.close(); } catch (e) {} resolve(ok); } };
    let ws;
    try { ws = new WebSocket(url); } catch (e) { return resolve(false); }
    const timer = setTimeout(() => finish(false), timeoutMs);
    ws.onopen = () => ws.send(JSON.stringify(['EVENT', ev]));
    ws.onmessage = (m) => {
      try { const a = JSON.parse(m.data); if (a[0] === 'OK' && a[1] === ev.id) { clearTimeout(timer); finish(!!a[2]); } } catch (e) {}
    };
    ws.onerror = () => { clearTimeout(timer); finish(false); };
  }))).then((r) => r.filter(Boolean).length);
}

/* ---------- encrypted index ---------- */
const encKey = () => crypto.createHash('sha256').update(SIGNING_KEY + '|musemusic-index-enc').digest();
function encryptIndex(obj) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', encKey(), iv);
  const ct = Buffer.concat([c.update(JSON.stringify(obj), 'utf8'), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), ct]).toString('base64');
}
function decryptIndex(b64) {
  const buf = Buffer.from(b64, 'base64');
  const d = crypto.createDecipheriv('aes-256-gcm', encKey(), buf.subarray(0, 12));
  d.setAuthTag(buf.subarray(12, 28));
  return JSON.parse(Buffer.concat([d.update(buf.subarray(28)), d.final()]).toString('utf8'));
}
let cache = { at: 0, index: null };
async function loadIndex(force) {
  if (!force && cache.index && Date.now() - cache.at < 60000) return cache.index;
  const events = await relayQuery({ kinds: [30078], authors: [PUBKEY], '#d': [D_TAG], limit: 5 });
  let best = null;
  for (const ev of events) {
    if (ev.pubkey !== PUBKEY || ev.kind !== 30078) continue;
    const id = crypto.createHash('sha256').update(JSON.stringify([0, ev.pubkey, ev.created_at, ev.kind, ev.tags, ev.content])).digest();
    if (id.toString('hex') !== ev.id || !schnorrVerify(ev.sig, id, ev.pubkey)) continue;
    if (!best || ev.created_at > best.created_at) best = ev;
  }
  let index = { passwordHash: null, songs: [] };
  if (best) { try { index = decryptIndex(best.content); } catch (e) { console.error('[upload] index decrypt failed'); } }
  if (!Array.isArray(index.songs)) index.songs = [];
  cache = { at: Date.now(), index };
  return index;
}
async function saveIndex(index) {
  const ev = makeEvent(30078, encryptIndex(index), [['d', D_TAG]]);
  const ok = await relayPublish(ev);
  if (ok < 1) throw new Error('index publish failed on all relays');
  cache = { at: Date.now(), index };
  return ok;
}

/* ---------- password ---------- */
function hashPassword(pw) {
  const salt = crypto.randomBytes(16).toString('hex');
  return salt + ':' + crypto.scryptSync(pw, salt, 64).toString('hex');
}
function checkPassword(pw, stored) {
  if (!stored || !pw) return false;
  const [salt, hash] = stored.split(':');
  const calc = crypto.scryptSync(String(pw), salt, 64);
  const want = Buffer.from(hash, 'hex');
  return calc.length === want.length && crypto.timingSafeEqual(calc, want);
}

/* ---------- Blossom ---------- */
async function blossomUpload(buf, mime) {
  const sha = crypto.createHash('sha256').update(buf).digest('hex');
  const results = await Promise.all(BLOSSOM.map(async (base) => {
    try {
      const auth = makeEvent(24242, 'Upload song', [['t', 'upload'], ['x', sha],
        ['expiration', String(Math.floor(Date.now() / 1000) + 600)]]);
      const r = await fetch(base + '/upload', {
        method: 'PUT', body: buf,
        headers: { 'Content-Type': mime, Authorization: 'Nostr ' + Buffer.from(JSON.stringify(auth)).toString('base64') },
        signal: AbortSignal.timeout(60000),
      });
      const text = await r.text();
      return { base, status: r.status, ok: r.ok && text.includes(sha) };
    } catch (e) { return { base, status: 0, ok: false, error: e.message }; }
  }));
  return { sha, mirrors: results.filter((r) => r.ok).map((r) => r.base), results };
}
const audioCache = new Map();
async function fetchAudio(sha) {
  if (audioCache.has(sha)) return audioCache.get(sha);
  for (const base of BLOSSOM) {
    try {
      const r = await fetch(base + '/' + sha, { signal: AbortSignal.timeout(30000) });
      if (!r.ok) continue;
      const buf = Buffer.from(await r.arrayBuffer());
      if (crypto.createHash('sha256').update(buf).digest('hex') !== sha) continue;
      if (audioCache.size >= 3) audioCache.delete(audioCache.keys().next().value);
      audioCache.set(sha, buf);
      return buf;
    } catch (e) {}
  }
  return null;
}

/* ---------- HTTP ---------- */
const attempts = new Map();
function rateLimited(ip) {
  const now = Date.now();
  const list = (attempts.get(ip) || []).filter((t) => now - t < 15 * 60 * 1000);
  attempts.set(ip, list);
  return list.length >= 10;
}
function noteAttempt(ip) { const l = attempts.get(ip) || []; l.push(Date.now()); attempts.set(ip, l); }
function json(res, code, obj) { res.setHeader('Content-Type', 'application/json'); res.writeHead(code); res.end(JSON.stringify(obj)); }
function readJson(req) {
  return new Promise((resolve) => {
    let size = 0; const chunks = [];
    req.on('data', (c) => { size += c.length; if (size > 65536) req.destroy(); else chunks.push(c); });
    req.on('end', () => { try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')); } catch (e) { resolve({}); } });
    req.on('error', () => resolve({}));
  });
}
function magicOk(buf, ext) {
  if (ext === 'm4a') return buf.length > 12 && buf.subarray(4, 8).toString() === 'ftyp';
  if (ext === 'mp3') return buf.subarray(0, 3).toString() === 'ID3' || (buf[0] === 0xff && (buf[1] & 0xe0) === 0xe0);
  if (ext === 'wav') return buf.subarray(0, 4).toString() === 'RIFF' && buf.subarray(8, 12).toString() === 'WAVE';
  return false;
}
const MIMES = { m4a: 'audio/mp4', mp3: 'audio/mpeg', wav: 'audio/wav' };

const UPLOAD_PAGE = `<!doctype html><html lang="tr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>W — Şarkı Ekle</title>
<style>body{font-family:-apple-system,system-ui,sans-serif;background:#07050f;color:#f2ecff;margin:0;padding:24px 18px 60px}
.wrap{max-width:560px;margin:0 auto}h1{font-size:30px;margin:8px 0 4px}.sub{color:#a79fc0;margin-bottom:22px;line-height:1.5}
.card{background:#120d24;border:1px solid #2c2150;border-radius:20px;padding:20px;margin-bottom:18px}
label{display:block;font-weight:700;margin:14px 0 6px}input,select{width:100%;box-sizing:border-box;padding:15px;font-size:17px;border-radius:14px;border:1px solid #3a2c66;background:#0a0718;color:#fff}
button{width:100%;padding:17px;font-size:18px;font-weight:800;border:0;border-radius:16px;margin-top:18px;background:linear-gradient(90deg,#8b5cf6,#ec4899);color:#fff}
button:disabled{opacity:.45}#msg{margin-top:16px;line-height:1.55;white-space:pre-wrap}
.song{display:flex;justify-content:space-between;align-items:center;gap:10px;padding:12px 0;border-bottom:1px solid #241a45}
.song button{width:auto;padding:9px 14px;font-size:14px;margin:0;background:#2a1440}</style></head><body><div class="wrap">
<h1>𝐖 — Şarkı Ekle</h1><div class="sub">Şarkını buradan eklersin moruk. Yüklenen şarkı MuseMusic listesine otomatik girer, dinleyici hemen görür.</div>
<div class="card" id="setupCard" style="display:none"><b>Şifre oluştur / değiştir</b>
<label>Kurulum kodu</label><input id="setupCode" autocomplete="off">
<label>Kendine bir şifre seç (en az 10 karakter)</label><input id="setupPw" type="password" autocomplete="new-password">
<button id="setupBtn">Şifreyi oluştur</button></div>
<div class="card" id="upCard" style="display:none">
<label>Şifren</label><input id="pw" type="password" autocomplete="current-password">
<label>Şarkı adı</label><input id="title" placeholder="Şarkının adı">
<label>Bölüm (Playlist)</label><select id="lang"><option value="english">English</option><option value="kurdish">Kurdish</option><option value="turkish">Turkish</option><option value="mixed" selected>Mixed Language</option><option value="beats">Beats (reklamsız, otomatik çalar)</option></select>
<label>Şarkı dosyası (m4a / mp3 / wav)</label><input id="file" type="file" accept="audio/*,.m4a,.mp3,.wav">
<button id="upBtn">Şarkıyı ekle</button>
<div id="list"></div></div>
<div id="msg"></div></div>
<script>
var $=function(id){return document.getElementById(id)};
function say(t){$('msg').textContent=t}
if(new URLSearchParams(location.search).get('lang')==='beats'){$('lang').value='beats';document.querySelector('h1').textContent='𝐖 — Beat Ekle';document.querySelector('.sub').textContent='Beat dosyanı buradan eklersin moruk. Beats bölümüne otomatik girer, reklamsız çalar, hepsi sırayla otomatik devam eder. Muse olmasa da çalışır.';$('title').placeholder='Beat adı';$('upBtn').textContent='Beat ekle';}
async function status(){
  var r=await fetch('/upload-api/status'); var s=await r.json();
  $('setupCard').style.display='block';
  $('upCard').style.display=s.setupNeeded?'none':'block';
  var list=$('list'); list.innerHTML='';
  (s.songs||[]).forEach(function(song){
    var row=document.createElement('div'); row.className='song';
    var name=document.createElement('span'); name.textContent=song.t+' · '+({english:'English',kurdish:'Kurdish',turkish:'Turkish',mixed:'Mixed',beats:'Beats'}[song.l]||'Mixed');
    var del=document.createElement('button'); del.textContent='Sil';
    del.onclick=async function(){
      if(!confirm(song.t+' silinsin mi?'))return;
      var rr=await fetch('/upload-api/delete',{method:'POST',headers:{'Content-Type':'application/json'},
        body:JSON.stringify({password:$('pw').value,hash:song.hash})});
      var jj=await rr.json(); say(jj.ok?'Silindi moruk.':('Olmadı: '+(jj.error||rr.status))); status();
    };
    row.appendChild(name); row.appendChild(del); list.appendChild(row);
  });
}
$('setupBtn').onclick=async function(){
  var r=await fetch('/upload-api/setup',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({setupCode:$('setupCode').value.trim(),password:$('setupPw').value})});
  var j=await r.json();
  if(j.ok){say('Şifren oluştu moruk. Şimdi şarkını ekleyebilirsin.');status();}
  else say('Olmadı: '+(j.error||r.status));
};
$('upBtn').onclick=async function(){
  var f=$('file').files[0], title=$('title').value.trim();
  if(!$('pw').value)return say('Şifreni yaz moruk.');
  if(!title)return say('Şarkı adını yaz moruk.');
  if(!f)return say('Dosyayı seç moruk.');
  var ext=(f.name.split('.').pop()||'').toLowerCase();
  if(['m4a','mp3','wav'].indexOf(ext)<0)return say('Dosya m4a, mp3 veya wav olmalı moruk.');
  $('upBtn').disabled=true; say('Yükleniyor moruk, bekle…');
  var dur=0;
  try{ dur=await new Promise(function(res){var a=new Audio(URL.createObjectURL(f));
    a.onloadedmetadata=function(){res(Math.round(a.duration||0))};a.onerror=function(){res(0)};
    setTimeout(function(){res(0)},4000);}); }catch(e){}
  try{
    var r=await fetch('/upload-api/song',{method:'POST',body:f,headers:{
      'x-upload-password':$('pw').value,'x-song-title':encodeURIComponent(title),
      'x-file-ext':ext,'x-duration':String(dur),'x-song-lang':$('lang').value}});
    var j=await r.json();
    if(j.ok){say('Eklendi moruk: '+title+'\\nMuseMusic listesinde artık.');$('title').value='';$('file').value='';status();}
    else say('Olmadı: '+(j.error||r.status));
  }catch(e){say('Bağlantı koptu moruk, tekrar dene.');}
  $('upBtn').disabled=false;
};
status().catch(function(){say('Sayfa yüklenemedi moruk, yenile.');});
</script></body></html>`;

async function handler(req, res, p) {
  if (!SIGNING_KEY) return json(res, 503, { error: 'upload not configured' });
  const ip = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();

  if (req.method === 'GET' && (p === '/upload' || p === '/upload/')) {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.writeHead(200); return res.end(UPLOAD_PAGE);
  }
  if (req.method === 'GET' && p === '/upload-api/status') {
    const index = await loadIndex();
    return json(res, 200, { setupNeeded: !index.passwordHash, songs: index.songs });
  }
  if (req.method === 'GET' && p === '/upload-api/extra-songs') {
    const index = await loadIndex();
    return json(res, 200, { songs: index.songs.map((s) => ({ t: s.t, d: s.d || 0, l: ['english','kurdish','turkish','mixed','beats'].includes(s.l) ? s.l : 'mixed', u: '/extra/' + s.hash + '.' + s.ext })) });
  }
  if ((req.method === 'GET' || req.method === 'HEAD') && p.startsWith('/extra/')) {
    const m = /^\/extra\/([0-9a-f]{64})\.(m4a|mp3|wav)$/.exec(p);
    if (!m) { res.writeHead(404); return res.end('not found'); }
    const buf = await fetchAudio(m[1]);
    if (!buf) { res.writeHead(404); return res.end('not found'); }
    res.setHeader('Content-Type', MIMES[m[2]]);
    res.setHeader('Accept-Ranges', 'bytes');
    res.setHeader('Cache-Control', 'public, max-age=86400');
    const range = req.headers.range;
    const rm = range && /^bytes=(\d*)-(\d*)$/.exec(range);
    if (rm && (rm[1] !== '' || rm[2] !== '')) {
      let start = rm[1] === '' ? buf.length - parseInt(rm[2], 10) : parseInt(rm[1], 10);
      let end = rm[1] === '' || rm[2] === '' ? buf.length - 1 : Math.min(parseInt(rm[2], 10), buf.length - 1);
      if (start < 0) start = 0;
      if (start > end || start >= buf.length) { res.setHeader('Content-Range', 'bytes */' + buf.length); res.writeHead(416); return res.end(); }
      res.setHeader('Content-Range', 'bytes ' + start + '-' + end + '/' + buf.length);
      res.setHeader('Content-Length', end - start + 1);
      res.writeHead(206); return res.end(buf.subarray(start, end + 1));
    }
    res.setHeader('Content-Length', buf.length);
    res.writeHead(200); return res.end(buf);
  }
  if (req.method === 'POST' && p === '/upload-api/setup') {
    if (rateLimited(ip)) return json(res, 429, { error: 'Çok deneme oldu, 15 dakika bekle.' });
    const body = await readJson(req);
    const index = await loadIndex(true);
    /* setup code also resets a forgotten password */
    const codeHash = crypto.createHash('sha256').update(String(body.setupCode || '')).digest('hex');
    if (!SETUP_HASH || codeHash !== SETUP_HASH) { noteAttempt(ip); return json(res, 403, { error: 'Kurulum kodu yanlış.' }); }
    if (!body.password || String(body.password).length < 10) return json(res, 400, { error: 'Şifre en az 10 karakter olmalı.' });
    index.passwordHash = hashPassword(String(body.password));
    await saveIndex(index);
    return json(res, 200, { ok: true });
  }
  if (req.method === 'POST' && p === '/upload-api/delete') {
    if (rateLimited(ip)) return json(res, 429, { error: 'Çok deneme oldu, 15 dakika bekle.' });
    const body = await readJson(req);
    const index = await loadIndex(true);
    if (!checkPassword(body.password, index.passwordHash)) { noteAttempt(ip); return json(res, 403, { error: 'Şifre yanlış.' }); }
    index.songs = index.songs.filter((s) => s.hash !== body.hash);
    await saveIndex(index);
    return json(res, 200, { ok: true });
  }
  if (req.method === 'POST' && p === '/upload-api/song') {
    if (rateLimited(ip)) return json(res, 429, { error: 'Çok deneme oldu, 15 dakika bekle.' });
    const index = await loadIndex(true);
    if (!checkPassword(req.headers['x-upload-password'], index.passwordHash)) {
      noteAttempt(ip); req.resume(); return json(res, 403, { error: 'Şifre yanlış.' });
    }
    const ext = String(req.headers['x-file-ext'] || '').toLowerCase();
    const title = decodeURIComponent(String(req.headers['x-song-title'] || '')).trim().slice(0, 80);
    const lang = ['english','kurdish','turkish','mixed'].includes(String(req.headers['x-song-lang'] || '')) ? String(req.headers['x-song-lang']) : 'mixed';
    if (!MIMES[ext] || !title) { req.resume(); return json(res, 400, { error: 'Şarkı adı ve m4a/mp3/wav dosyası gerekli.' }); }
    const chunks = []; let size = 0; let tooBig = false;
    req.on('data', (c) => { size += c.length; if (size > MAX_SONG) { tooBig = true; req.destroy(); } else chunks.push(c); });
    req.on('error', () => { if (!res.headersSent) json(res, 400, { error: 'Dosya okunamadı.' }); });
    req.on('end', async () => {
      try {
        if (tooBig) return json(res, 413, { error: 'Dosya 30 MB üstünde.' });
        const buf = Buffer.concat(chunks);
        if (!magicOk(buf, ext)) return json(res, 400, { error: 'Dosya gerçek bir ' + ext + ' değil.' });
        const up = await blossomUpload(buf, MIMES[ext]);
        if (up.mirrors.length < 2) return json(res, 502, { error: 'Depolama sunucuları kabul etmedi, tekrar dene.', mirrors: up.mirrors.length });
        const fresh = await loadIndex(true);
        if (!fresh.songs.some((s) => s.hash === up.sha)) {
          fresh.songs.push({ t: title, l: lang, hash: up.sha, ext, d: Math.max(0, parseInt(req.headers['x-duration'], 10) || 0), size: buf.length, added: new Date().toISOString() });
          await saveIndex(fresh);
        }
        return json(res, 200, { ok: true, hash: up.sha, mirrors: up.mirrors.length });
      } catch (e) { console.error('[upload]', e.message); return json(res, 500, { error: 'Yükleme olmadı, tekrar dene.' }); }
    });
    return;
  }
  return json(res, 404, { error: 'not found' });
}

module.exports = { handler, _test: { schnorrSign, schnorrVerify, loadIndex, saveIndex, blossomUpload, fetchAudio, PUBKEY } };
