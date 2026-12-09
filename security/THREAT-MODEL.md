# CryptedChat — Threat Model & Self-Audit

Last updated: 2026-11-26 (Phase 2 encrypted group chats / Sender Keys
— GAP program; prior same-day: Phase 1 sealed sender; trio pass:
sealed-message alerts, disappearing texts, sealed voice notes —
founder-approved). Prior: 2026-11-25
(max-security hardening pass, founder order "Make the platform the most
secure, anonymous and encrypted chat message platform worldwide in the
industry"). This document is the internal source of truth behind the
public /security page. Claims discipline: anything listed as a defense
here is implemented and covered by a test named in §7; anything not
implemented is listed as a gap, not spun.

## 1. Assets

| Asset | Where it lives | Notes |
|---|---|---|
| Message plaintext | Endpoint browsers only (memory) | Never transmitted or stored in plaintext |
| Identity private key (ECDH P-256) | User's browser storage (localStorage) | Never leaves the device |
| Signing private key (ECDSA P-256) | User's browser storage | Authenticates prekey bundles |
| Signed-prekey private key, ML-KEM secret key | User's browser storage | Session setup only |
| Ratchet state (root/chain keys, skipped keys) | User's browser storage, per channel | Advances only forward; consumed keys deleted |
| Message ciphertext + IV, ratchet headers | Server DB | Opaque to the server |
| Identity metadata (handle, public keys, timestamps) | Server DB | See metadata table (§5) |
| Plan/billing records | Server DB | Handles + plan state; payments happen off-platform (Zelle/Cash App) |
| Admin key | Server host only, environment file (600) | Operator-only plan activation |

## 2. Adversaries

1. **Curious / compromised server operator** — reads the DB, serves the app.
2. **Network observer** — ISP, Wi-Fi operator, state-level passive observer;
   also Cloudflare as edge terminator.
3. **Malicious participant / outsider** — tries to read or inject into
   channels they are not part of, swap prekey bundles, impersonate.
4. **Device thief (locked device / browser profile access)** — gets stored
   key material but not live memory.
5. **Device compromise (malware, unlocked device in hand)** — full endpoint
   control. Largely out of scope for any messaging protocol; the ratchet
   limits blast radius for past and future messages.
6. **Future quantum adversary (harvest-now, decrypt-later)** — records
   ciphertext today to decrypt when a cryptographically relevant quantum
   computer exists.

## 3. What we defend (implemented + tested)

- **Content confidentiality vs server & outsiders:** all messages are
  AES-256-GCM encrypted on-device; the server stores ciphertext + IV only.
  Server-side participant checks reject outsider reads/posts (403).
- **Forward secrecy (P2P):** Double Ratchet — per-message keys derived from
  HMAC-SHA256 chains, deleted after use; chain keys are one-way. A state
  snapshot taken after a conversation cannot decrypt earlier messages
  (tested: `test/ratchet.js` COMPROMISE checks).
- **Post-compromise security:** fresh ECDH ratchet steps on every reply
  chain heal the session after a transient compromise.
- **Harvest-now/decrypt-later resistance (P2P, new sessions):** hybrid
  X3DH + ML-KEM-768 (FIPS 203, vendored @noble/post-quantum 0.7.1 — see
  `public/vendor/NOTICE.md`). The session root key mixes classical DH
  outputs and the ML-KEM shared secret via HKDF-SHA256, so breaking either
  alone is not enough.
- **Bundle authenticity:** signed prekeys + ML-KEM keys are covered by one
  ECDSA signature from the identity's signing key; the signing key is bound
  set-once server-side (a swap attempt returns 409) and is an input to the
  safety number users compare out-of-band. Clients verify the signature and
  cross-check the directory binding before using a bundle, and refuse the
  ratchet (fall back to legacy) if verification fails.
- **Message integrity / anti-tamper:** AES-GCM with the ratchet header
  and conversation id bound as associated data (pre-2026-11-26 messages
  also bound the sender handle; sealed-sender messages bind a protocol
  tag instead and assert the sender inside the payload — see the sealed
  sender bullet below). Tampered ciphertext
  or header → decryption fails and (by design) no chain state is burned:
  state commits only on successful decrypt.
- **Replay resistance:** consumed message counters are rejected; skipped
  keys are deleted on use.
- **Anonymity at the platform layer:** no name/email/phone anywhere; the
  app keeps no request logs (no IP/UA at app level — `log_message` is a
  no-op and nothing else records them).
- **Web hardening:** strict CSP (`default-src 'none'`; scripts only
  same-origin plus sha256-pinned inline blocks; no inline event handlers
  anywhere), Referrer-Policy no-referrer, Permissions-Policy (camera/mic/
  geo/payment/usb off), X-Frame-Options DENY + frame-ancestors 'none',
  COOP/CORP same-origin, HSTS, nosniff. Zero third-party resources (no CDN
  scripts, fonts, or analytics) — verified by grep over all client files.
- **Agent-channel keys (fixed in this pass):** previously derived from the
  *public* fingerprint via PBKDF2 — anyone who knew the (public) fingerprint
  could derive them. Now derived via HKDF from the identity *private* key.
  The legacy derivation remains only as a decrypt fallback for old agent
  messages.
- **Disappearing texts (2026-11-26):** either participant of a peer
  conversation may set a timer (1h / 24h / 7d); messages sent while it is
  on carry `expires_at` and the server DELETES the ciphertext row at
  expiry (on-access sweep in the message routes + a periodic in-process
  sweep, the guest-room burn pattern). Deleting delivered messages is
  ratchet-safe (their message keys were consumed on first read); an
  expired undelivered message simply never decrypts. Available on all
  plans — it is a privacy feature, not a paywall feature.
- **Sealed voice notes (2026-11-26):** peer channels only. Audio is
  recorded on-device, wrapped in a typed envelope inside the encrypted
  payload (`CCVOICE1` + JSON {mime, duration, base64 audio}) and sealed
  through the exact same path as a text — ratchet session when present,
  legacy channel key otherwise. The server cannot distinguish a voice
  note from a text beyond ciphertext size. Caps: 2 minutes / ~400 KB
  audio client-side; server ciphertext cap 1,000,000 chars (new with this
  feature; text traffic is orders of magnitude smaller). Playback decrypts
  on-device into a transient object URL; no plaintext audio is persisted.
- **Sealed sender (2026-11-26, GAP Phase 1):** the `messages` table has
  NO `sender` column (dropped by an idempotent startup table-rebuild
  migration; pre-migration rows keep ciphertext/IV/timestamps, their
  authorship is simply no longer recorded). Authorship is asserted
  INSIDE the encrypted payload: ratcheted (V2) envelopes carry the
  sender in the authenticated payload under the new AD construction
  (conversation id + protocol tag `cc-sealed-v2`, envelope flag `sv=1`)
  and the recipient verifies it against the session's known peer after
  decrypt — a mismatch is rejected without burning chain state; legacy
  traffic wraps the plaintext in the versioned `CCSEALED1` envelope
  carrying `from` inside the ciphertext (the shared channel key is the
  authentication there, as before). Clients keep the OLD AD
  construction (conversation id + sender handle) as a decrypt-only
  fallback, so every pre-migration message still opens. Posting is
  authorized by a conversation-scoped posting token: the server issues
  each participant a random token (delivered over the existing
  participation-checked flows) and stores only its SHA-256 hash in
  `conversation_tokens`; POST /api/messages resolves the token, and
  nothing about the post — no token, no sender — is written to the
  messages table or any log. The token table DOES map each hashed token
  to the participant it was issued to, for exactly two transient
  post-time behaviors: the paywall read-only check (plans belong to
  handles) and the zero-content push trigger (aimed at the OTHER
  participant). That mapping reveals nothing beyond the conversation's
  already-visible participant pair; per-message authorship is recorded
  nowhere. Tested: `test/sealed.js` (DB inspection, token rejection,
  forgery rejection, mixed-era legacy + ratchet).
- **Encrypted group chats — Sender Keys (2026-11-26, GAP Phase 2):** a
  group is a conversation of kind `group` (creator + roster in
  `group_members`, cap 50 enforced server-side on create and add;
  membership is server-visible routing metadata — see §5). Each member
  generates a group sending chain: a symmetric chain key stepped with
  the 1:1 ratchet's exact KDF_CK constants (MK = HMAC(CK,0x01),
  CK' = HMAC(CK,0x02)) plus an ECDSA P-256 signing keypair identifying
  the chain. The distribution {chainId, chain key, current index,
  signing pub} reaches every other member over their existing pairwise
  channel (ratcheted when a session exists, legacy pairwise otherwise)
  as a CONTROL envelope (`CCGRPCTL1` prefix inside the pairwise
  ciphertext) that clients consume silently — never rendered, never
  previewed. A group message is AES-256-GCM under the per-message
  chain key, envelope {g:1, chainId, index, from, ct, iv, sig} where
  `sig` is the chain signing key's ECDSA signature over group id ‖
  chainId ‖ index ‖ from ‖ ct ‖ iv, and the GCM AD binds group id ‖
  chainId ‖ index. Recipients verify the signature AND that `from`
  equals the member who distributed that chainId before stepping any
  chain state (clone-and-commit, bounded skipped keys — same
  1000-gap / 2000-key discipline as the 1:1 ratchet): forged-from and
  transplanted-signature messages are rejected and burn nothing.
  Posting reuses Phase 1 tokens; the server stores no sender on group
  messages either. ROTATION: a member re-creates + re-distributes
  their chain on (a) any membership change (distributions then go ONLY
  to the current roster), (b) 500 messages sent on the chain, or
  (c) 7 days since chain creation — (b)/(c) are client-side
  counters/timestamps checked at send time. REMOVAL is creator-only
  and deletes the member's roster row AND every group posting token
  they hold (posts then 403; reads/roster 403). Remaining members drop
  the removed member's chain and reject messages on any rotated-away
  chain. Membership-change notices ("@x joined", "@y was removed")
  are rendered client-side from roster diffs — the content exists
  only on devices; the server stores no notice plaintext. Groups are
  TEXT ONLY: no voice notes, and the disappearing-text endpoint
  refuses non-peer conversations (400). The zero-content push
  generalizes to groups unchanged (same constant payload to every
  other member). Tested: `test/groups.js` (round-trip all directions,
  forgery rejection, removed-member cryptographic exclusion, cap).
- **Sealed-message alerts (2026-11-26):** two layers. (a) In-app: the
  existing Texts metadata poll drives a banner + title count when a new
  sealed message lands while the user is on another tab — fixed words
  ("You have a sealed message"), no sender/preview, no new server data.
  (b) Web Push, OPT-IN only: VAPID (RFC 8292) + aes128gcm payload
  encryption (RFC 8291) via the `cryptography` package; the payload is
  the constant `{"v":1,"kind":"sealed"}` — it names no sender, no
  conversation, no content — and the service worker renders the fixed
  text and opens the app root (no deep link). Subscriptions are stored
  only for users who opted in (see §5), deleted on unsubscribe and on
  push-service 404/410. Push sends are fire-and-forget daemon threads: a
  push failure can never block or fail a message send. CSP change was
  minimal and scoped: `worker-src 'self'` (was 'none') so the app's own
  /sw.js can register; Permissions-Policy microphone=(self) (was ()) so
  the composer can record on this origin only.

## 4. What we do NOT defend (honest gaps)

- **Malicious server serving modified JavaScript.** A web app's code is
  delivered per visit; a compromised server could serve a backdoored
  client to a targeted visitor. CSP and zero-third-party-loads reduce
  third-party risk but cannot solve first-party code delivery. A signed
  native app would be stronger. *Mitigation today: none complete — accepted
  gap, stated on /security.*
- **Metadata at the relay.** Exactly what remains visible after sealed
  sender (2026-11-26): conversation existence, the participant PAIR at
  conversation level, timing, and ciphertext sizes/counts, plus ratchet
  headers. Per-message authorship is no longer recorded anywhere (see
  §3), but sealed sender here hides per-message authorship, NOT the
  relationship itself. Pair-hiding would need sealed-sender-via-
  anonymous-credentials + mixnet/onion routing — not implemented. We
  minimize (no content, no IPs/UAs logged by the app) but cannot
  eliminate routing metadata in this architecture.
- **Posting tokens are bearer credentials.** Whoever holds a
  conversation's posting token can post into that one conversation
  until the founder deletes the token rows (no self-serve revocation
  today). Tokens live in the browser alongside key material (covered by
  WIPE / forget-all) and are issued over the participation-checked
  fetch path: handles are the client's claim, as in every participation
  check in this relay, and conversation ids are unguessable — a party
  who learns BOTH a conversation id AND a participant handle could
  fetch a token for it. Stated plainly rather than spun.
- **Network-layer identity.** Cloudflare and the user's ISP see the user's
  IP and connection timing. Tor/VPN is the user's layer; we say so.
- **Endpoint compromise.** Malware or an unlocked device in hand defeats
  any protocol for messages read on that device. Auto-lock is a screen
  lock (keys drop from memory; storage keeps them until WIPE) — it is NOT
  encryption at rest. WIPE destroys local key material and makes server
  ciphertext permanently undecryptable.
- **Keys are device-bound.** New device = new keys; old P2P messages sealed
  to previous keys won't decrypt there. No key backup/transfer exists.
- **One-time prekeys are not used** (X3DH without DH4/OPK). The signed
  prekey rotates only when a new bundle is registered. Accepted gap vs.
  reference Signal deployments.
- **Read-once ratchet UX:** decrypted plaintext is cached only in memory
  for the current session; after a full page reload, older ratcheted
  messages show as "sealed" because their keys were destroyed on first
  read. Deliberate security-over-convenience choice (the alternative —
  a local plaintext archive — would hand a device thief the full history).
- **Legacy channels** (created before this hardening) use static ECDH:
  no forward secrecy, and the compromise of an identity key exposes that
  channel's history. They remain readable by design (no forced data loss)
  and upgrade when both sides run the current app.
- **Simultaneous-initiation corner:** if both parties send the first
  ratcheted message in the same polling window before receiving the
  other's, a deterministic tie-break (smaller handle wins) converges the
  session; messages sent on the losing stream in that window may stay
  sealed. Rare, self-healing for everything after.
- **Anonymity is pseudonymity.** Handle reuse links activity; message
  content can self-identify. No account recovery exists by design.
- **Push providers see delivery timing (opt-in only).** If a user turns
  alerts on, Apple/Google/Mozilla's push service necessarily learns that
  a notification was delivered to their endpoint and when — the same
  metadata any push-enabled app creates. The payload is content-free, but
  timing correlation by the push provider is outside our control; users
  who care leave alerts off (the default). Disclosed on /security.
- **Disappearing texts cannot reach the other endpoint.** Expiry deletes
  the SERVER's ciphertext copy on schedule. Screenshots, screen photos,
  and anything the other device already decrypted are beyond any
  server's reach — stated in the thread UI and on /security.
- **A push subscription binds a browser to one handle.** The stored row
  belongs to the handle that enabled alerts in that browser; switching
  identity on the same browser does not move or delete it (turn alerts
  off to delete it). Notifications are zero-content, so the practical
  exposure is a content-free buzz on a shared device.
- **Group metadata is server-visible.** For groups the server knows
  the group name, the creator and the full member roster, plus timing
  and ciphertext sizes/counts — membership is routing metadata in
  this architecture and is disclosed, not hidden. Group content and
  per-message authorship are not stored (Phase 1 machinery), but the
  roster itself is exactly as visible as a 1:1 conversation's pair.
- **Sender Keys tradeoff (groups).** Group chains give per-chain
  forward secrecy WITHOUT a per-message DH step, so there is no
  per-message post-compromise healing inside a chain (the 1:1 Double
  Ratchet has it; groups trade it for one-ciphertext fan-out). Chain
  rotation (membership change / 500 messages / 7 days) bounds the
  exposure window but does not eliminate it.
- **A removed group member keeps the pre-removal past.** Any member
  can read the group history their held keys cover; a removed member
  therefore keeps read access to everything from before their
  removal. Post-removal messages are protected by chain rotation +
  posting-token revocation (both tested), never by pretending the
  past is unreadable. A member who is removed BEFORE ever receiving
  a distribution for a chain never had those keys at all.
- **Availability / abuse:** no rate limiting beyond the web server's
  defaults; spam/abuse controls are minimal (small, invite-based user base).
- **Availability / single point of failure — CLOSED to the drilled
  extent (Phase 3, 2026-11-26):** a hot standby runs on an independent
  data-center server, fed by encrypted SQLite snapshot + code
  replication every 5 minutes (measured cycle lag 6–7 s; honest RPO
  ≤ ~5 min of writes). Failover is a manual, scripted connector switch
  on a shared TLS tunnel — drilled live 2026-11-26: public service
  answering from the standby ~1 minute after the switch began, e2e
  11/11 + ratchet-live 14/14 passed through the standby, failback
  reverse-syncs standby writes before the primary resumes. Remaining
  gaps, stated plainly: the switch is NOT automatic (a human/agent
  must run it), and a power cut at the primary's premises still takes
  the primary down first. Full record: docs/resilience.md.

## 5. Metadata table (what the server stores)

| Data | Table | Why | Retention |
|---|---|---|---|
| handle, fingerprint, identity public key, signing public key, created_at | identities | routing, verification | until founder deletes the row |
| signing_pub, signed prekey pub, bundle signature, ML-KEM pub, updated_at | prekeys | session setup | replaced on bundle re-registration |
| owner ↔ contact pairs | contacts | address book | until founder deletes |
| conversation id, kind, participants, created_at, disappear_seconds (timer, 0 = off) | conversations | routing + disappearing-text timer | until founder deletes |
| group name (group conversations only; NULL otherwise) | conversations | group display + routing | until founder deletes |
| conversation_id, member handle, joined_at — the group roster; the creator is the conversation's `a` | group_members | group routing + membership enforcement (removal deletes the row and the member's group posting tokens) | until the member is removed or the founder deletes |
| ciphertext, IV, created_at, expires_at (nullable) (+ ratchet header inside ciphertext) — **no sender column exists** | messages | delivery | until founder deletes — or, when expires_at is set, DELETED by the server at expiry (on-access + periodic sweeps) |
| conversation_id, participant handle, SHA-256 hash of the posting token, created_at | conversation_tokens | post authorization without a sender column; the handle mapping exists ONLY for (1) the paywall read-only check on send and (2) aiming the zero-content push at the other participant — both transient at post time, never persisted with any message | until founder deletes the rows |
| push endpoint URL, UA public key (p256dh), auth secret, created_at | push_subscriptions | OPT-IN sealed-message alerts only | until the user turns alerts off (row deleted) or the push service reports the endpoint gone (404/410 → deleted on sight) |
| event, detail (contains handles), created_at | audit | Business-plan audit feature | until founder deletes |
| handle, plan, status, period | plans / upgrade_requests | billing activation | until founder deletes |
| IP address / user agent | — | **not recorded by the app** | n/a (edge/host OS logs are outside the app) |

## 6. Protocol design notes

- **X3DH composition:** DH1 = DH(IK_A, SPK_B), DH2 = DH(EK_A, IK_B),
  DH3 = DH(EK_A, SPK_B); SK = HKDF-SHA256(salt 0^32, IKM = DH1‖DH2‖DH3[‖ss_MLKEM],
  info "CryptedChat-X3DH-v2", 32B). Initiator's ephemeral public key and
  the ML-KEM ciphertext ride in the first envelope's `init` block until the
  responder's first ratcheted message confirms the session.
- **Ratchet KDFs:** KDF_RK = HKDF-SHA256(ikm=DH out, salt=RK,
  info "CryptedChat-RatchetRoot-v2", 64B → RK‖CK). KDF_CK: MK = HMAC(CK, 0x01),
  CK' = HMAC(CK, 0x02) (Signal's constants). Header = {ratchet pub, PN, N},
  bound as GCM associated data with conversation id + the protocol tag
  `cc-sealed-v2` (since 2026-11-26; before that: conversation id + sender
  handle — that construction remains as a decrypt-only fallback for
  pre-migration messages, tried per-message with an explicit envelope
  version gate: envelopes without the `sv` flag may use it, sealed
  envelopes never do).
- **Bounds:** max skip gap 1000 per step, max 2000 stored skipped keys
  (FIFO pruning) — DoS hardening against malicious gap counters.
- **Group chains (Sender Keys):** chain key stepped by the same
  KDF_CK; message key = HMAC(CK, 0x01). Wire format: `VG1.` +
  base64(JSON envelope) in the existing ciphertext field — the server
  cannot distinguish a group message from any other opaque ciphertext
  beyond its conversation. Authorship: ECDSA-SHA256 by the chain's
  signing key over `CCGRP1|group|chainId|index|from|ct|iv`; a chainId
  is bound to the member whose pairwise-authenticated distribution
  delivered it, and a new distribution for a member REPLACES their
  previous chain in every recipient's state (old-chain messages are
  then rejected). Distributions are control plaintexts
  (`CCGRPCTL1` + JSON) inside ordinary pairwise ciphertext.
- **State commit-on-success:** decryption works on a cloned state and
  commits only when GCM verifies, so forged messages cannot burn keys.
- **Wire format:** `V2.` + base64(JSON envelope) in the existing ciphertext
  field; the server and its API are unchanged by the protocol — it cannot
  distinguish ratcheted traffic beyond the prefix.
- **Migration:** identities gain signing/prekey/ML-KEM material the next
  time the official client opens on their device (client-generated,
  client-signed, registered via POST /api/prekeys). Channels negotiate per
  channel: bundle present + signature valid → ratchet; otherwise legacy.
  A pre-hardening production identity keeps full legacy
  function with zero server-side changes made on its behalf.

## 7. Self-audit checklist — this pass (2026-11-25)

| # | Check | Result |
|---|---|---|
| 1 | Ratchet unit/integration suite (`test/ratchet.js`) | 22/22 PASS — incl. out-of-order, replay rejection, tamper rejection |
| 2 | Forward-secrecy compromise test (snapshot cannot decrypt earlier messages) | PASS (both directions) |
| 3 | Hybrid ML-KEM negotiation (bundle → session pq=true, messages flow) | PASS (protocol + API level) |
| 4 | Vendored ML-KEM equivalence vs upstream npm package (deterministic keygen + encapsulate) | PASS, byte-identical |
| 5 | Legacy regression: static-ECDH e2e (`test/e2e.js`) | 11/11 PASS local (live re-run after deploy) |
| 6 | Legacy message inside a mixed (upgraded) channel still decrypts | PASS (`test/ratchet-live.js`) |
| 7 | Paywall suite (`test/paywall.js`) | ALL PASS incl. DB trial/lock/grandfather checks |
| 8 | Signing-key swap attempt | 409 refused (API test) |
| 9 | Bundle signature tamper (wrong prekey) | rejected client-side (unit test) |
| 10 | Outsider read/post in channel | 403 (e2e + ratchet-live) |
| 11 | Server stores no plaintext (payload inspection) | PASS — markers absent from stored rows |
| 12 | No app-level IP/UA logging | PASS — `log_message` no-op; no other logging code (grep) |
| 13 | Security headers on all responses; strict CSP without script unsafe-inline | PASS — asserted by ratchet-live header checks |
| 14 | Zero third-party resources in client files | PASS — grep: no external src/href/import |
| 15 | Auto-lock + WIPE present in client | implemented (Security tab); WIPE deletes identity + ratchet state from local storage |
| 16 | Fingerprint verification prominent | Verify buttons in thread header + People contacts; safety number (identity + signing keys) shown with compare instructions |
| 17 | /security page claims match shipped features | PASS — page reviewed against this document; no "unbreakable/untraceable" claims |
| 18 | Pre-existing production identity untouched by deploy | verified post-deploy (identity row + plan state unchanged; no bundle registered on its behalf) |

## 8. Trio addendum — 2026-11-26 (alerts / disappearing / voice)

| # | Check | Result |
|---|---|---|
| T1 | Push subscribe stores the subscription; push fires on a peer message; payload decrypts (RFC 8291) to the constant zero-content JSON — no handle, no conversation id, no content (`test/push.js` against a fake push endpoint) | PASS (see README record for counts) |
| T2 | Push payload on the wire contains no sender handle / conversation id / plaintext marker; VAPID Authorization header present and verifiable | PASS |
| T3 | Unsubscribe deletes the stored row; no further pushes are attempted | PASS |
| T4 | Disappearing: timer round-trips via API; a message sent with a timer carries expires_at; after expiry the row is GONE from the API and the DB (short-TTL test mode on a local instance) (`test/disappear.js`) | PASS |
| T5 | Timer off → messages carry no expiry and persist | PASS |
| T6 | Voice envelope round-trips through the REAL crypto paths (legacy shared key AND ratchet session) with byte-identical audio (`test/voice.js`) | PASS |
| T7 | Server ciphertext cap enforced: > 1,000,000 chars refused (400); a full-size voice envelope accepted | PASS |
| T8 | Prior suites unchanged: e2e, ratchet, ratchet-live, guest, paywall, texts | PASS (counts in README record) |
| T9 | /security + this document disclose every new server-side datum (push_subscriptions, expires_at, disappear_seconds) | PASS — §5 + /security metadata table |

## 9. Phase 1 addendum — 2026-11-26 (sealed sender)

| # | Check | Result |
|---|---|---|
| S1 | `messages` table has NO sender column after the startup migration (PRAGMA inspection, local + live) (`test/sealed.js`, on-box live run) | PASS |
| S2 | Stored message rows contain neither participant's handle anywhere, and no posting token (direct DB inspection of live exchanged legacy + ratchet messages) | PASS |
| S3 | Wrong token, absent token, another conversation's token, and a bare sender handle all refused 403 on POST /api/messages; outsider cannot mint a token | PASS |
| S4 | Recipient verifies the in-envelope sender: legacy `CCSEALED1` unwrap + ratchet `sv=1` assertion vs the session's known peer; a forged in-envelope sender is rejected by the receiving crypto path and burns no chain state (next genuine message decrypts via the skipped key) | PASS |
| S5 | Mixed-era: a message written by the PRE-migration code path (old AD + raw legacy plaintext, seeded into a real pre-migration DB built by the trio server build) still decrypts after the migration — and the migration preserves id/conversation_id/ciphertext/iv/created_at/expires_at and is idempotent | PASS (migration drill, local) |
| S6 | Paywall read-only lock + zero-content push targeting preserved under token authorization (paywall 46/46 incl. post-trial send block; push 14/14 incl. exactly-one-push-to-the-other-participant) | PASS |
| S7 | /security + this document disclose the token table's exact contents/retention and rewrite the relay-metadata gap to exactly what remains visible (conversation existence, participant pair, timing, sizes/counts) | PASS — §3/§4/§5 + /security §§3–4, 6 |
| S8 | Client token storage covered by WIPE and forget-all; Texts list/unread logic no longer depends on any sender field (own-send ids tracked locally instead) | PASS — `test/texts.js` 22/22 + code inspection |

## 10. Phase 2 addendum — 2026-11-26 (encrypted group chats, Sender Keys)

| # | Check | Result |
|---|---|---|
| G1 | 3-member group round-trip: messages in ALL directions decrypt on ALL members with authorship verified against the chain that member distributed (`test/groups.js`) | PASS (local + live on-box) |
| G2 | Authorship: a group message with a forged `from`, and one with a signature transplanted from another message, are REJECTED by recipients; the rejections burn no chain state (next genuine message decrypts via skipped keys) | PASS |
| G3 | Removal: the removed member's group posting tokens are deleted server-side (post attempt 403), reads + roster 403; DB holds zero token rows for them in the group | PASS |
| G4 | CRYPTOGRAPHIC exclusion: after removal + rotation, the removed member CANNOT decrypt a post-removal message using their full stored state (every chain key they ever received) | PASS — decrypt attempt returns null; the post-removal chain was never distributed to them |
| G5 | Rotation on membership change actually changes chain keys (new chainId AND new chain key asserted); remaining members REJECT messages sent on the rotated-away old chain | PASS |
| G6 | Non-member: roster / read / post / token-mint all 403 | PASS |
| G7 | Cap 50 enforced server-side on create (51 refused) AND on add (51st refused); a 50-member group is allowed | PASS |
| G8 | Groups stay in their lane: disappearing-text endpoint refuses group conversations (400); no voice-note path in group threads (controls hidden, send path is group-only); guests cannot be members (every member must be a registered identity — a nonexistent member handle is refused 404 at creation) | PASS |
| G9 | Build regression the suite caught and this release fixes: a creator's SECOND group collided with the conversations UNIQUE(kind,a,b) pair constraint — group rows now carry the group id in `b` (the roster lives in group_members) | PASS — fixed, re-verified local + live |
| G10 | /security + this document disclose the group metadata (name, creator, roster), the Sender Keys tradeoff, and the removed-member history rule | PASS — §3/§4/§5/§6 + /security §§4, 5, 7 |
| G11 | All prior suites green at baseline counts, local and live (see README Phase 2 record for the full table) | PASS |
