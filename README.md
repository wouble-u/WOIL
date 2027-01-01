# WOIL — Digital Oil Infrastructure

WOIL is an open research ecosystem for energy-backed digital infrastructure
by **W (woubleu)** — Dogan Aramaci, San Antonio, Texas.

The idea: real human activity — listening, movement, time, attention — is
energy. WOIL records that energy as verifiable proof instead of fake numbers.

## Live service: WOIL Bridge

**https://woil-bridge.onrender.com** — status: ONLINE

WOIL Bridge is a B2B API that seals webhook and event data into a SHA-256
hash chain and returns a verifiable receipt: proof of what arrived, and when,
that anyone can check. Raw payloads are never stored — only their hash.

### Endpoints

| Endpoint | What it does |
|---|---|
| `GET /health` | Service status, ledger count, chain validity |
| `POST /witness` | Seal a payload hash into the chain, returns a receipt (API key required) |
| `GET /verify?hash=<proof_hash>` | Verify a receipt against the full chain |
| `GET /dnaqr/<id>` | Dynamic DNAQR redirect — destination can change without reprinting, scans are counted |
| `GET /dnaqr/<id>/verify` | DNAQR owner, scan count, and provenance hash |

### Pricing

- **Starter — $19/month:** https://buy.stripe.com/3cI3cv5LjaNd2Cbcpl7ok00
- **Pro — $79/month:** https://buy.stripe.com/28EbJ1c9Hf3t0u360X7ok01
- **DNAQR Artist QR Pack — $49 one-time:** https://buy.stripe.com/3cI4gz6PndZp0u3dtp7ok02
- **W Song Production Deposit — $99 one-time:** https://buy.stripe.com/7sYdR9flT7B1gt12OL7ok03

## Run it yourself

Single-file Node.js, no dependencies:

```bash
STRIPE_WEBHOOK_SECRET=whsec_... ADMIN_SECRET=<long-random> node server.js
```

Environment variables: `PORT` (default 8080), `DATA_DIR`,
`STRIPE_WEBHOOK_SECRET`, `ADMIN_SECRET`, `STRIPE_LINK_STARTER`,
`STRIPE_LINK_PRO`, `SUPPORT_EMAIL`.

## Repository contents

- `server.js` — WOIL Bridge service (witness receipts, Stripe webhook, dynamic DNAQR)
- `contracts/` — WOIL token contract work (Solidity)
- `WHITEPAPER.md`, `TOKENOMICS.md`, `ARCHITECTURE.md`, `SDK.md`, `ROADMAP.md`

## Honest status

- WOIL Bridge API and dynamic DNAQR routes are live and verified.
- The WOIL token was deployed on Base on 2026-12-16: `0x56E4a74A515bFBf7ad6F865989c2DFf41171Dc61`. Deployment creates no market, liquidity, or price; none is claimed.
- File storage on the free tier is ephemeral; receipts and DNAQR records
  need a persistent disk or database before they can be relied on long-term.
- No fake users, fake streams, or invented numbers — real activity only.

## Contact

- Instagram / Threads: [@woubleu](https://www.instagram.com/woubleu/)
- Spotify: [W](https://open.spotify.com/artist/7ceTEb1K5baL54wqVXkwqr)
- Support: woubleuofficial@gmail.com
