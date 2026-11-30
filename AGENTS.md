# embergard.app worker — Project Context

## Purpose
Cloudflare Worker serving embergard.app API routes: Play Integrity verification,
Play Billing purchase validation, Stripe checkout/webhooks.

## Memory architecture (embedded)
- Canonical memory ledger: C-CDE workspace repo `memory/YYYY-MM-DD.md` + MEMORY.md
- This repo embeds its own operational state below — clone = full context
- Sibling clone `embergard.app-legal/` shares this remote: its AGENTS.md note
  describes the legal-content worktree only

## Routes (src/index.ts + src/play.ts)
- `POST /api/integrity` — Play Integrity verdict decode (needs EXPECTED_CERT_SHA256 secret post-first-upload)
- `POST /api/play/purchase` — RTDN Pub/Sub push (204 ACK → verify sub via Play Developer API, SA JWT RS256) AND app check mode ({purchaseToken} → {valid, tier, expiry})
- `POST /api/stripe/checkout`, `GET /api/stripe/session`, `POST /api/stripe/webhook`
- KV binding `PLAY_LICENSES` — license-state cache (60-day TTL); namespace creation pending

## Secrets (wrangler secret put / dashboard)
- GOOGLE_PLAY_SERVICE_ACCOUNT_JSON — stored locally at ~/.openclaw/secrets/embergard-play-api-sa.json (NEVER commit)
- STRIPE_SECRET_KEY (sandbox staged), STRIPE_WEBHOOK_SECRET (pending)

## Google-side wiring state (2026-11-30, done by MJ)
- APIs enabled: Google Play Developer + Cloud Pub/Sub ✓
- Topic `play-purchases` + push subscription `play-purchases-push` → this worker endpoint
  (payload unwrapping OFF, ack 10s, never expire) ✓
- SA invited to Play Console — pending MJ confirm

## Deploy (needs npm access — Mac proxy blocks npm; use MJ's machine)
- `npm install`
- `npx wrangler kv namespace create PLAY_LICENSES` → bind id in wrangler.toml
- `npx wrangler secret put GOOGLE_PLAY_SERVICE_ACCOUNT_JSON` (paste SA JSON)
- `npx wrangler secret put EXPECTED_CERT_SHA256` (SHA-256 from Play → App signing page, after first AAB upload)
- `npx wrangler deploy` → routes live at embergard.app/api/*
