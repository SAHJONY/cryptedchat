# CryptedChat

**Anonymous. Encrypted. Yours.**

CryptedChat is a self-hostable messaging platform with no accounts in
the usual sense: no name, no email, no phone number. An identity is a
handle plus a cryptographic fingerprint, generated on the user's own
device. All message encryption happens in the browser; the server is a
zero-knowledge relay that stores ciphertext and routing metadata only —
it cannot read messages, and it holds no keys.

This repository is the complete source: the Python relay server, the
browser client, the cryptographic protocol implementation, and the full
test suites that verify the claims below.

## What it does

- **Anonymous identities** — handle + public-key fingerprint. Contacts
  are verified by comparing fingerprints out-of-band; a wrong
  fingerprint is rejected before a contact is trusted.
- **End-to-end encrypted 1:1 channels** — a Double Ratchet protocol
  (X3DH-style session setup hybridized with ML-KEM-768 post-quantum
  key encapsulation) with per-message forward secrecy and
  post-compromise healing. A legacy static-ECDH mode interoperates for
  older sessions.
- **Sealed sender (1:1)** — per-message authorship is asserted *inside*
  the encrypted envelope and verified by the recipient; the server
  stores no sender column for messages and authorizes posting with
  conversation-scoped tokens (only SHA-256 hashes are stored).
- **Encrypted group chats** — Signal-style Sender Keys: each member's
  sending chain is distributed over the pairwise ratcheted channels,
  messages are chain-signed, chains rotate on every membership change
  (and periodically), and a removed member's posting token is revoked
  server-side. Groups are capped at 50 members and are text-only.
- **Guest rooms** — no-account, link-only rooms that live 24 hours. The
  room key travels only in the URL fragment, which browsers never send
  to the server; rooms can be burned instantly by their creator.
- **Sealed-message alerts (opt-in Web Push)** — the notification
  payload is a constant, zero-content object: no sender, no
  conversation, no preview. Turning alerts off deletes the stored
  push subscription.
- **Disappearing messages** — per-conversation timers (1 h / 24 h /
  7 d); the server physically deletes the ciphertext rows at expiry.
- **Sealed voice notes** — recorded in the browser, encrypted inside
  the same ratchet/legacy envelopes as text, in peer channels.
- **Plans & paywall (optional, operator-run)** — tiered plans on the
  live pricing model: Personal is free forever (no trial, no expiry,
  no read-only state); Personal Premium ($9.99/mo) unlocks the Secure
  Phone armor; Business ($99/mo), Pro ($249/mo) and Workforce
  ($499/mo) include the armor; white-label deployments are priced
  separately (setup $2,500–$10,000 + $299/mo). Payment is manual: the
  operator configures their own payment instructions (e.g. Zelle /
  Cash App / USDT) and/or an external crypto payment-link provider,
  and activates plans from the admin console after confirming receipt.
  There is no card charging and no auto-billing in this codebase.

## Honest limits

These are stated in full in [`security/THREAT-MODEL.md`](security/THREAT-MODEL.md)
and on the app's `/security` page; the short version:

- The server **does** see metadata: that a conversation exists, its
  participant pair (or group roster), timing, and ciphertext
  sizes/counts. Sealed sender hides per-message authorship, not the
  relationship itself.
- This is a **web app**: the server delivers the client code on each
  visit, so a compromised server could try to serve malicious code.
  Mitigations are a strict CSP, zero third-party resources, and all
  key material generated and kept client-side — but a native app with
  pinned, signed code is stronger on this axis.
- Keys live in browser storage. A compromised or unlocked device is
  largely out of scope for any messaging protocol; the ratchet limits
  the blast radius.
- Sender Keys groups trade per-message DH ratcheting for scalability:
  forward secrecy is per-chain, and a removed member keeps read access
  to history their keys already covered.
- Nothing here makes anyone "unbreakable" or "untraceable", and the
  project does not claim otherwise.

## Architecture

```
browser (all crypto here)                server (relay only)
┌──────────────────────────────┐         ┌────────────────────────────┐
│ identity keys (ECDH/ECDSA)   │  TLS    │ server.py (Python stdlib)  │
│ signed prekeys + ML-KEM keys │ ──────► │ SQLite: ciphertext, IVs,   │
│ Double Ratchet sessions      │  HTTPS  │ ratchet headers, metadata, │
│ Sender Keys (groups)         │         │ plan state, token hashes   │
│ AES-256-GCM per message      │         │ binds 127.0.0.1 ONLY       │
└──────────────────────────────┘         └────────────────────────────┘
```

- `server.py` — the whole server: HTTP API, SQLite storage, paywall,
  guest rooms, push sender (VAPID / RFC 8291), expiry sweeps. Python
  standard library only, plus the `cryptography` package for Web Push.
- `public/` — the client: `crypto.js` (ECDH + AES-GCM primitives),
  `ratchet.js` (X3DH + Double Ratchet + PQXDH), `groups.js` (Sender
  Keys), `pq.js` + `vendor/mlkem.js` (vendored ML-KEM-768, see
  `public/vendor/NOTICE.md`), `index.html` (the app), `security.html`
  (the public security page), `admin.html` (operator console),
  `sw.js` (service worker for push).
- `test/` — Node test suites (see below).
- `security/THREAT-MODEL.md` — the full threat model and self-audit.
- `docs/resilience.md` — the hot-standby / failover pattern.
- `brand/` — the logo and brand notes.

## Self-host guide

### Requirements

- Python 3.11+ and Node 20+ (Node is only needed to run the tests).
- The Python `cryptography` package — **optional**: without it, Web
  Push disables itself cleanly and everything else works.
- A way to terminate TLS in front of the app (reverse proxy or tunnel).
  The server itself speaks plain HTTP on localhost.

### Run it

```sh
# 1. Configure (copy the example, fill in your own values)
cp .env.example admin.env        # then edit it; chmod 600 admin.env
set -a; . ./admin.env; set +a    # or let systemd load it (see deploy/)

# 2. Generate your admin key (REQUIRED for /admin)
openssl rand -hex 32             # put the output in VAULT_ADMIN_KEY

# 3. Start
python3 server.py                # binds 127.0.0.1:$VAULT_PORT (3210)
```

Open `http://127.0.0.1:3210/` locally. The database (`vault.db`) is
created in the working directory on first run. The admin console is at
`/admin`; it asks for the admin key in the browser and sends it as a
header — it is never stored server-side anywhere but your environment.

### Put it behind HTTPS — read this first

**The threat model assumes a TLS-terminating proxy or tunnel in front
of the server.** The server binds `127.0.0.1` only and must stay that
way: never expose the plain-HTTP port directly. Terminate HTTPS with
nginx/Caddy/Cloudflare Tunnel/etc. and proxy to `127.0.0.1:3210`. Web
Push and the browser crypto APIs also require a secure context in
practice, so HTTPS is not optional for a real deployment.

A systemd unit is provided at `deploy/cryptedchat.service.example`
(dedicated unprivileged user, `EnvironmentFile` for secrets, restart
on failure). Copy it to `/etc/systemd/system/cryptedchat.service`,
adjust paths/user, `systemctl enable --now cryptedchat`.

### First-run notes

- With `VAULT_PAYMENT_ZELLE` / `VAULT_PAYMENT_CASHAPP` unset, the
  Pricing tab shows placeholders — set them to *your* payment details
  or your users will see the placeholders.
- Crypto payments stay off until you set `VAULT_PAY_API_BASE`,
  `VAULT_PAY_CHECKOUT_BASE`, and at least one wallet in
  `VAULT_PAY_WALLETS`. A rail with no wallet is never offered (a
  wallet-less payment link would be a testnet link).
- Personal is free forever: new identities get the free Personal plan
  with no trial period and no read-only expiry. Paid tiers (Premium
  and above) are activated manually from the admin console after the
  operator confirms payment.
- Web Push stays off until `VAULT_VAPID_PRIV` is set (generate a
  P-256 keypair; store only the base64url private scalar in the env).
- The KDF domain-separation strings in `public/crypto.js`
  (`sahjony-vault-v1` etc.) are wire-protocol constants kept for
  compatibility with the deployed protocol — they are not secrets.

## Running the tests

Start a throwaway instance on a scratch port with a test admin key,
then run the suites with Node (from the repository root):

```sh
VAULT_PORT=3321 VAULT_ADMIN_KEY=test-admin-key \
VAULT_ALLOW_SHORT_TTL=1 VAULT_SWEEP_SECONDS=1 \
python3 server.py &

node test/ratchet.js                                   # pure protocol, no server needed
node test/e2e.js       http://127.0.0.1:3321 t1        # legacy-ECDH end-to-end
VAULT_TEST_DB=$PWD/vault.db node test/groups.js  http://127.0.0.1:3321 t1
VAULT_TEST_DB=$PWD/vault.db node test/sealed.js  http://127.0.0.1:3321 t1
node test/ratchet-live.js http://127.0.0.1:3321 t1
node test/guest.js     http://127.0.0.1:3321 t1
node test/texts.js     http://127.0.0.1:3321 t1
node test/disappear.js http://127.0.0.1:3321 t1
VAULT_ADMIN_KEY=test-admin-key node test/paywall.js http://127.0.0.1:3321 t1
# push + voice suites need an instance with a VAPID key configured.
```

Suites print `PASS`/`FAIL` per check and exit non-zero on any failure.
Use a scratch directory/port for tests — several suites inspect the
SQLite DB directly and create throwaway identities.

## License

**GNU Affero General Public License v3.0 (AGPL-3.0)** — see
[`LICENSE`](LICENSE) for the full text. The license was chosen on
2026-11-29, at publication: anyone who runs a modified version of
CryptedChat as a network service must offer that service's users the
complete corresponding source of their modified version, so the
open-code promise this product makes to its users cannot be taken
private by a hosted fork.

## Security

See [`SECURITY.md`](SECURITY.md) for how to report a vulnerability
privately, and [`security/THREAT-MODEL.md`](security/THREAT-MODEL.md)
for the model those reports are judged against.
