#!/usr/bin/env python3
"""CryptedChat — encrypted, anonymous messaging platform (standalone, self-hostable).

Zero-knowledge relay: the server stores ONLY ciphertext + IV for messages.
All encryption (ECDH P-256 key exchange + AES-256-GCM) happens in the browser.
No email/phone signup. Identities are anonymous handles + public-key fingerprints.
"""
import base64, hashlib, hmac, json, math, os, re, sqlite3, threading, time, uuid
import urllib.request, urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

# Web Push crypto (VAPID + RFC 8291 payload encryption) uses the
# `cryptography` package when available. If it is missing, push alerts
# disable themselves cleanly (PUSH_ENABLED=False) and everything else —
# messaging, ratchet, guest rooms, paywall — works exactly as before.
try:
    from cryptography.hazmat.primitives.asymmetric import ec as _ec
    from cryptography.hazmat.primitives.asymmetric.utils import (
        decode_dss_signature as _dss_decode, encode_dss_signature as _dss_encode)
    from cryptography.hazmat.primitives import hashes as _hashes, serialization as _ser
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF as _HKDF
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM
    _CRYPTO_OK = True
except Exception:
    _CRYPTO_OK = False

# ---- Plans (founder-approved prices, 2026-11-25) ----
PLANS = {
    "personal":     {"name": "Personal",     "price": 9.99, "seats": 1,   "agents": 1,
                     "audit_view": False, "audit_export": False, "custom_agents": False,
                     "workspace": False, "priority_support": False},
    "business":     {"name": "Business",     "price": 99,  "seats": 10,  "agents": 3,
                     "audit_view": True,  "audit_export": False, "custom_agents": False,
                     "workspace": True,  "priority_support": False},
    "business_pro": {"name": "Business Pro", "price": 249, "seats": 25,  "agents": 8,
                     "audit_view": True,  "audit_export": True,  "custom_agents": False,
                     "workspace": True,  "priority_support": True},
    "workforce":    {"name": "Workforce",    "price": 499, "seats": 100, "agents": 100,
                     "audit_view": True,  "audit_export": True,  "custom_agents": True,
                     "workspace": True,  "priority_support": True},
}
# CONFIG — payment instructions are OPERATOR configuration, never code.
# Set them in the environment (see .env.example); the placeholders below are
# what a fresh self-host shows until the operator configures real details.
PAYMENT_INSTRUCTIONS = {
    "zelle": os.environ.get("VAULT_PAYMENT_ZELLE", "Zelle: <set VAULT_PAYMENT_ZELLE>"),
    "cashapp": os.environ.get("VAULT_PAYMENT_CASHAPP", "Cash App: <set VAULT_PAYMENT_CASHAPP>"),
    "note": ("No card is charged and there is no auto-billing. Your plan activates "
             "when the operator confirms receipt of your payment."),
}
ADMIN_KEY = os.environ.get("VAULT_ADMIN_KEY", "")

# ---- Optional crypto payments via an external payment-link provider ----
# The provider exposes a public payment-link API: POST creates a link for a
# configured payout wallet (a link created WITH a wallet settles on mainnet;
# a link WITHOUT one is a test/simulated link — this code REFUSES to present
# any non-mainnet link to a customer). Activation rule: a plan activates ONLY
# when the provider reports the link PAID *and* the operator confirms in
# /admin. No auto-activation. All provider values are environment config
# (see .env.example): no API base, checkout base or wallet configured =>
# the crypto option is simply not offered.
PAY_API_BASE = os.environ.get("VAULT_PAY_API_BASE", "").rstrip("/")
PAY_CHECKOUT_BASE = os.environ.get("VAULT_PAY_CHECKOUT_BASE", "").rstrip("/")
PAY_PROVIDER_NAME = os.environ.get("VAULT_PAY_PROVIDER_NAME", "Crypto payment provider")
PAY_PUBLIC_URL = os.environ.get("VAULT_PUBLIC_URL", "http://127.0.0.1:3210").rstrip("/")
CRYPTOPAY_ENABLED = os.environ.get("VAULT_CRYPTOPAY", "1").strip().lower() not in ("0", "false", "no", "off")
PAY_RAILS = {
    "usdt_trc20":   {"token": "USDT", "network": "TRON"},
    "usdc_erc20":   {"token": "USDC", "network": "Ethereum"},
    "usdt_polygon": {"token": "USDT", "network": "Polygon"},
    "usdc_solana":  {"token": "USDC", "network": "Solana"},
    "usdt_solana":  {"token": "USDT", "network": "Solana"},
    "btc":          {"token": "BTC",  "network": "Bitcoin"},
}

def _pay_wallets():
    # Payout wallets come ONLY from the environment:
    # VAULT_PAY_WALLETS = JSON object mapping rail -> receiving address.
    # A rail without a configured wallet is never offered, because a link
    # without a wallet would be a TESTNET link, and a test path must never
    # be presented to customers as real money. There is NO default wallet.
    raw = os.environ.get("VAULT_PAY_WALLETS", "")
    if raw:
        try:
            w = json.loads(raw)
            return {k: str(v).strip() for k, v in w.items()
                    if k in PAY_RAILS and str(v).strip()}
        except Exception:
            pass
    return {}

PAY_WALLETS = _pay_wallets()

def pay_http(method, path, payload=None, timeout=15):
    req = urllib.request.Request(
        PAY_API_BASE + path,
        data=json.dumps(payload).encode() if payload is not None else None,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read().decode() or "{}")
        except Exception:
            return e.code, {}
    except Exception as e:
        return 0, {"error": str(e)}

def pay_checkout_url(link_id):
    return PAY_CHECKOUT_BASE + "/" + link_id if PAY_CHECKOUT_BASE else ""

def pay_create_link(amount, order_ref, rail):
    """Create a REAL (mainnet, wallet-verified) payment-provider payment link.
    Returns (link_dict, None) or (None, error_str). Refuses any response
    that is not mainnet — a testnet link is never shown to a customer."""
    wallet = PAY_WALLETS.get(rail)
    if not wallet:
        return None, "no payout wallet configured for rail " + rail
    st, d = pay_http("POST", "/api/public/payment-links", {
        "business": "CryptedChat", "amount": amount,
        "fromCountry": "US", "toCountry": "US", "rail": rail, "wallet": wallet,
        "orderRef": order_ref, "returnUrl": PAY_PUBLIC_URL + "/",
        "webhookUrl": PAY_PUBLIC_URL + "/api/pay/webhook",
        "note": "CryptedChat subscription " + order_ref})
    if st != 201 or not d.get("id"):
        return None, (d.get("error") or ("payment provider link creation failed (HTTP %s)" % st))
    if d.get("network") != "mainnet":
        return None, ( "payment provider did not return a mainnet link (network=%s) — "
                      "refusing to present it as a real payment" % d.get("network"))
    return d, None

def pay_link_status(link_id):
    st, d = pay_http("GET", "/api/public/payment-links/" + link_id, timeout=10)
    return d if st == 200 else None

def refresh_pay_status(conn, row):
    """Poll the payment provider for a crypto request's link status and persist PAID.
    Returns a safe dict (never includes the webhook secret)."""
    res = {"id": row["id"], "pay_method": row["pay_method"],
           "pay_status": row["pay_status"], "pay_ref": row["pay_ref"],
           "pay_link_id": row["pay_link_id"]}
    if row["pay_method"] != "crypto" or not row["pay_link_id"]:
        return res
    d = pay_link_status(row["pay_link_id"])
    if d is None:
        res["pay_check_error"] = "payment provider unreachable — status unchanged"
        return res
    res["pay_network"] = d.get("network")
    res["pay_link_status"] = d.get("status")
    if d.get("status") == "paid":
        if row["pay_status"] != "paid":
            conn.execute("UPDATE upgrade_requests SET pay_status='paid', pay_ref=COALESCE(?,pay_ref) WHERE id=?",
                         (d.get("paymentRef"), row["id"]))
        res["pay_status"] = "paid"
        res["pay_ref"] = d.get("paymentRef") or row["pay_ref"]
    elif row["pay_status"] != "paid":
        res["pay_status"] = "awaiting_payment"
    return res

def crypto_payment_block():
    rails = [{"rail": r, "token": PAY_RAILS[r]["token"],
              "network": PAY_RAILS[r]["network"]} for r in PAY_WALLETS]
    return {"enabled": bool(CRYPTOPAY_ENABLED and rails),
            "provider": PAY_PROVIDER_NAME, "rails": rails,
            "note": ("Crypto via the payment provider: pay from your own wallet (non-custodial — "
                     "the platform never holds your funds). Your plan activates when "
                     "the payment provider verifies the payment on-chain AND the operator confirms "
                     "receipt. / Cripto vía el proveedor de pagos: pagas desde tu propia wallet "
                     "(sin custodia — la plataforma nunca retiene tus fondos). Tu plan se "
                     "activa cuando el proveedor de pagos verifica el pago en la cadena Y el "
                     "fundador confirma la recepción.")}

def payment_block():
    return dict(PAYMENT_INSTRUCTIONS, crypto=crypto_payment_block())

# ---- Personal is PAID (founder decision 2026-11-25: "Personal shall pay
# too", price tapped by founder: $9.99/mo) ----
# Identities created at/after PERSONAL_PAID_CUTOFF get a 7-day free trial
# with full Personal features. After the trial, without an active paid plan
# (Personal included), the account is READ-ONLY: reading/decrypting messages
# and viewing contacts keep working; sending, deploying agents and creating
# channels return the 402 paywall. No data is ever deleted or hidden.
# Identities created BEFORE the cutoff are GRANDFATHERED: free Personal, no
# trial clock, no lock — no ambush on users who were already inside.
# The cutoff is an OPERATOR choice (epoch seconds): identities created
# BEFORE it are grandfathered free. Default 0 = no grandfathering — every
# identity gets the trial. The env override also exists for tests.
PERSONAL_PAID_CUTOFF = float(os.environ.get("VAULT_PERSONAL_CUTOFF", "0"))
TRIAL_SECONDS = 7 * 86400

# ---- Anonymous GUEST ROOMS (founder order 2026-11-25) ----
# No account, no identity: anyone can create a room that lives 24 hours.
# The room key is generated in the creator's browser and travels ONLY in
# the share link's URL fragment (#...), which browsers never send to the
# server — so the server stores ciphertext + IV only, exactly like account
# channels, and can never read a guest room. Rooms + messages are wiped
# server-side at expiry; the creator can burn a room instantly with the
# creator token (kept only in the creator's browser). Guests are a sealed
# sandbox: no contact with accounts, no agents, no account channels.
GUEST_TTL_SECONDS = 24 * 3600
GUEST_MAX_PARTICIPANTS = 20
GUEST_MAX_CIPHERTEXT_CHARS = 65536   # ~48 KB of plaintext per message, base64'd
GUEST_POST_LIMIT = 30                # messages per participant per window
GUEST_POST_WINDOW = 60               # seconds
GUEST_CREATE_LIMIT = 10              # rooms per IP per window
GUEST_CREATE_WINDOW = 3600           # seconds
GUEST_JOIN_LIMIT = 60                # joins per IP per window
GUEST_JOIN_WINDOW = 3600             # seconds
_guest_post_log = {}                 # (room_id, token_hash) -> [timestamps]
_guest_create_log = {}               # ip -> [timestamps]
_guest_join_log = {}                 # ip -> [timestamps]

def _tok_hash(tok):
    return hashlib.sha256((tok or "").encode()).hexdigest()

def _rate_ok(log, key, limit, window):
    now = time.time()
    lst = [t for t in log.get(key, []) if now - t < window]
    if len(lst) >= limit:
        log[key] = lst
        return False
    lst.append(now)
    log[key] = lst
    return True

def sweep_guest_rooms(conn=None):
    """Delete expired guest rooms with all their participants + messages.
    Called at startup, on every guest-route access (on-access sweep), and
    from the plan_info lazy-expiry maintenance path style used elsewhere."""
    own = conn is None
    if own:
        conn = db()
    now = time.time()
    ids = [r[0] for r in conn.execute(
        "SELECT id FROM guest_rooms WHERE expires_at<=?", (now,)).fetchall()]
    for rid in ids:
        conn.execute("DELETE FROM guest_messages WHERE room_id=?", (rid,))
        conn.execute("DELETE FROM guest_participants WHERE room_id=?", (rid,))
        conn.execute("DELETE FROM guest_rooms WHERE id=?", (rid,))
    if ids:
        conn.commit()
    if own:
        conn.close()
    return len(ids)

# ---- TRIO (2026-11-26, founder-approved: sealed-message alerts,
# disappearing texts, sealed voice notes) ----
# Message ciphertext size cap. Text messages are a few hundred bytes; the
# cap exists for VOICE NOTES: a 2-minute opus note is ~360 KB of audio,
# ~500 KB as a base64 envelope inside the encrypted payload, and at most
# ~700 KB of ciphertext once sealed. 1,000,000 chars (~750 KB) leaves
# headroom for the ratchet envelope while keeping abuse bounded. The
# guest-room cap (64 KiB) is separate and untouched.
MAX_MESSAGE_CIPHERTEXT_CHARS = 1000000
# Disappearing-text timers (seconds) a peer conversation may use.
DISAPPEAR_CHOICES = (0, 3600, 86400, 604800)   # Off / 1 hour / 24 hours / 7 days
# Test-only escape hatch: a local test instance may set VAULT_ALLOW_SHORT_TTL=1
# to accept any TTL in [0, 604800] so expiry can be observed in seconds.
# Production never sets it; the UI choices are the four values above.
_ALLOW_SHORT_TTL = os.environ.get("VAULT_ALLOW_SHORT_TTL", "") == "1"
SWEEP_SECONDS = float(os.environ.get("VAULT_SWEEP_SECONDS", "60"))

def sweep_expired_messages(conn=None):
    """Delete account messages whose disappearing-text expiry has passed.
    Same pattern as the guest-room burn: on-access sweeps in the message
    routes plus a periodic in-process sweep (see _sweeper_loop). Deleting
    an already-delivered message's ciphertext is safe for the ratchet —
    its message key was consumed and deleted on first read. An expired
    UNDELIVERED message simply never decrypts; that is the feature."""
    own = conn is None
    if own:
        conn = db()
    cur = conn.execute(
        "DELETE FROM messages WHERE expires_at IS NOT NULL AND expires_at<=?",
        (time.time(),))
    n = cur.rowcount
    if n:
        conn.commit()
    if own:
        conn.close()
    return n

def _sweeper_loop():
    while True:
        time.sleep(SWEEP_SECONDS)
        try:
            sweep_expired_messages()
            sweep_guest_rooms()
        except Exception:
            pass

# ---- Web Push: sealed-message alerts (OPT-IN, zero-content) ----
# A user who turns alerts ON stores ONE thing server-side: their browser's
# push subscription (endpoint URL + the UA's public key + auth secret) in
# push_subscriptions. That row is disclosed in /security and
# security/THREAT-MODEL.md — the push provider (Apple/Google/Mozilla) sees
# delivery timing for that endpoint; the payload itself is content-free by
# construction: PUSH_PAYLOAD names no sender, no conversation, no preview.
# The service worker turns it into the fixed text "You have a sealed
# message". Turning alerts OFF deletes the stored subscription; dead
# endpoints (404/410 from the push service) are deleted on sight.
# VAPID: the application-server keypair lives ONLY in the server env
# (VAULT_VAPID_PRIV = base64url 32-byte private scalar, set in the server
# environment alongside the admin key — never in this repo; see .env.example). No key configured
# => push disabled, the client hides the toggle.
def _b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

def _unb64url(s):
    s = (s or "").strip()
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

VAPID_SUBJECT = os.environ.get("VAULT_VAPID_SUBJECT", "https://example.com/")
_vapid_priv = None
VAPID_PUBLIC_B64 = ""
if _CRYPTO_OK:
    _vp = os.environ.get("VAULT_VAPID_PRIV", "").strip()
    if _vp:
        try:
            _vapid_priv = _ec.derive_private_key(
                int.from_bytes(_unb64url(_vp), "big"), _ec.SECP256R1())
            VAPID_PUBLIC_B64 = _b64url(_vapid_priv.public_key().public_bytes(
                _ser.Encoding.X962, _ser.PublicFormat.UncompressedPoint))
        except Exception:
            _vapid_priv = None
PUSH_ENABLED = _vapid_priv is not None
PUSH_PAYLOAD = json.dumps({"v": 1, "kind": "sealed"}, separators=(",", ":")).encode()

def _hkdf(ikm, salt, info, length):
    return _HKDF(algorithm=_hashes.SHA256(), length=length,
                 salt=salt, info=info).derive(ikm)

def _vapid_jwt(endpoint):
    aud = "{0.scheme}://{0.netloc}".format(urlparse(endpoint))
    head = _b64url(json.dumps({"typ": "JWT", "alg": "ES256"},
                              separators=(",", ":")).encode())
    body = _b64url(json.dumps(
        {"aud": aud, "exp": int(time.time()) + 12 * 3600, "sub": VAPID_SUBJECT},
        separators=(",", ":")).encode())
    der = _vapid_priv.sign((head + "." + body).encode(), _ec.ECDSA(_hashes.SHA256()))
    r, s = _dss_decode(der)
    return head + "." + body + "." + _b64url(r.to_bytes(32, "big") + s.to_bytes(32, "big"))

def _push_encrypt(p256dh_b64, auth_b64, payload):
    """RFC 8291 / RFC 8188 aes128gcm content encoding, single record."""
    ua_pub_bytes = _unb64url(p256dh_b64)
    auth = _unb64url(auth_b64)
    ua_pub = _ec.EllipticCurvePublicKey.from_encoded_point(_ec.SECP256R1(), ua_pub_bytes)
    eph = _ec.generate_private_key(_ec.SECP256R1())
    as_pub_bytes = eph.public_key().public_bytes(
        _ser.Encoding.X962, _ser.PublicFormat.UncompressedPoint)
    secret = eph.exchange(_ec.ECDH(), ua_pub)
    ikm = _hkdf(secret, auth, b"WebPush: info\x00" + ua_pub_bytes + as_pub_bytes, 32)
    salt = os.urandom(16)
    cek = _hkdf(ikm, salt, b"Content-Encoding: aes128gcm\x00", 16)
    nonce = _hkdf(ikm, salt, b"Content-Encoding: nonce\x00", 12)
    record = payload + b"\x02"   # last-record delimiter, no extra padding
    ct = _AESGCM(cek).encrypt(nonce, record, None)
    return salt + (4096).to_bytes(4, "big") + bytes([len(as_pub_bytes)]) + as_pub_bytes + ct

def send_push_to(handle):
    """Fire-and-forget zero-content push to every stored subscription of
    `handle`. Runs in a daemon thread; any failure is swallowed — a push
    problem must never block or fail a message send."""
    if not PUSH_ENABLED:
        return
    def _run():
        try:
            conn = db()
            subs = [dict(r) for r in conn.execute(
                "SELECT * FROM push_subscriptions WHERE handle=?", (handle,)).fetchall()]
            conn.close()
            for sub in subs:
                try:
                    body = _push_encrypt(sub["p256dh"], sub["auth"], PUSH_PAYLOAD)
                    req = urllib.request.Request(
                        sub["endpoint"], data=body, method="POST", headers={
                            "Content-Type": "application/octet-stream",
                            "Content-Encoding": "aes128gcm",
                            "TTL": "3600",
                            "Authorization": "vapid t=" + _vapid_jwt(sub["endpoint"])
                                             + ", k=" + VAPID_PUBLIC_B64})
                    with urllib.request.urlopen(req, timeout=10) as r:
                        r.read()
                except urllib.error.HTTPError as e:
                    if e.code in (404, 410):
                        c2 = db()
                        c2.execute("DELETE FROM push_subscriptions WHERE endpoint=?",
                                   (sub["endpoint"],))
                        c2.commit(); c2.close()
                except Exception:
                    pass
        except Exception:
            pass
    threading.Thread(target=_run, daemon=True).start()


BASE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE, "vault.db")
PUBLIC = os.path.join(BASE, "public")
PORT = int(os.environ.get("VAULT_PORT", "3210"))
_lock = threading.Lock()

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = db()
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS identities(
      handle TEXT PRIMARY KEY, fingerprint TEXT NOT NULL UNIQUE,
      public_key TEXT NOT NULL, created_at REAL NOT NULL);
    CREATE TABLE IF NOT EXISTS contacts(
      owner TEXT NOT NULL, contact TEXT NOT NULL,
      PRIMARY KEY(owner, contact));
    CREATE TABLE IF NOT EXISTS conversations(
      id TEXT PRIMARY KEY, kind TEXT NOT NULL,  -- 'peer' | 'agent'
      a TEXT NOT NULL, b TEXT NOT NULL,        -- participants (handles or agent id)
      created_at REAL NOT NULL,
      UNIQUE(kind, a, b));
    CREATE TABLE IF NOT EXISTS messages(
      id TEXT PRIMARY KEY, conversation_id TEXT NOT NULL,
      ciphertext TEXT NOT NULL, iv TEXT NOT NULL,
      created_at REAL NOT NULL);
    -- 2026-11-26 Phase 1 (sealed sender): conversation-scoped posting
    -- tokens. POST /api/messages authorizes by token, NOT by sender
    -- handle, and message rows record NO sender. Only the token's
    -- SHA-256 hash is stored. The handle column exists for exactly two
    -- behaviors, both disclosed in /security + THREAT-MODEL.md §5:
    -- (1) the paywall read-only lock check on send (the plan belongs to
    -- a handle), and (2) the zero-content Web Push trigger, which must
    -- target the OTHER participant (transient, at post time, never
    -- persisted with the message). Rows are indistinguishable beyond
    -- that mapping: a leaked DB shows who MAY post in a conversation
    -- (already visible from the conversations table), never who wrote
    -- any given message.
    CREATE TABLE IF NOT EXISTS conversation_tokens(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      conversation_id TEXT NOT NULL, handle TEXT NOT NULL,
      token_hash TEXT NOT NULL, created_at REAL NOT NULL,
      UNIQUE(conversation_id, token_hash));
    CREATE TABLE IF NOT EXISTS audit(
      id INTEGER PRIMARY KEY AUTOINCREMENT, event TEXT NOT NULL,
      detail TEXT, created_at REAL NOT NULL);
    CREATE TABLE IF NOT EXISTS plans(
      handle TEXT PRIMARY KEY, plan TEXT NOT NULL DEFAULT 'personal',
      status TEXT NOT NULL DEFAULT 'personal',  -- personal|active|expired
      activated_at REAL, period_end REAL, updated_at REAL NOT NULL);
    CREATE TABLE IF NOT EXISTS upgrade_requests(
      id INTEGER PRIMARY KEY AUTOINCREMENT, handle TEXT NOT NULL,
      plan TEXT NOT NULL, amount INTEGER NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending',  -- pending|activated|cancelled
      created_at REAL NOT NULL, resolved_at REAL);
    CREATE TABLE IF NOT EXISTS custom_agents(
      id TEXT PRIMARY KEY, owner TEXT NOT NULL, name TEXT NOT NULL,
      description TEXT, created_at REAL NOT NULL);
    -- 2026-11-25 hardening: prekey bundles for X3DH-style session setup.
    -- A bundle is PUBLIC key material only (identity signing key, signed
    -- prekey + its signature, optional ML-KEM encapsulation key + its
    -- signature). No private key material ever reaches the server.
    CREATE TABLE IF NOT EXISTS prekeys(
      handle TEXT PRIMARY KEY, signing_pub TEXT NOT NULL,
      spk_pub TEXT NOT NULL, spk_sig TEXT NOT NULL,
      pq_pub TEXT, pq_sig TEXT, updated_at REAL NOT NULL);
    CREATE TABLE IF NOT EXISTS guest_rooms(
      id TEXT PRIMARY KEY, creator_token_hash TEXT NOT NULL,
      created_at REAL NOT NULL, expires_at REAL NOT NULL);
    CREATE TABLE IF NOT EXISTS guest_participants(
      room_id TEXT NOT NULL, token_hash TEXT NOT NULL, name TEXT NOT NULL,
      joined_at REAL NOT NULL,
      PRIMARY KEY(room_id, token_hash));
    CREATE TABLE IF NOT EXISTS guest_messages(
      id TEXT PRIMARY KEY, room_id TEXT NOT NULL,
      sender TEXT NOT NULL, ciphertext TEXT NOT NULL, iv TEXT NOT NULL,
      created_at REAL NOT NULL);
    -- 2026-11-26 trio: Web Push subscriptions for sealed-message alerts.
    -- Stored ONLY for identities who opted in; deleted on unsubscribe and
    -- when the push service reports the endpoint gone (404/410). The
    -- endpoint + UA public key/auth are the minimum a push service needs;
    -- disclosed in /security + security/THREAT-MODEL.md.
    CREATE TABLE IF NOT EXISTS push_subscriptions(
      id INTEGER PRIMARY KEY AUTOINCREMENT, handle TEXT NOT NULL,
      endpoint TEXT NOT NULL UNIQUE, p256dh TEXT NOT NULL,
      auth TEXT NOT NULL, created_at REAL NOT NULL);
    -- 2026-11-26 Phase 2 (Sender Keys group chats): a group is a
    -- conversation of kind 'group' whose roster lives HERE (a = creator
    -- on the conversations row, b = the group id itself, a placeholder
    -- that keeps the pair UNIQUE constraint satisfied per group).
    -- Membership is server-visible
    -- routing metadata — disclosed in /security + THREAT-MODEL.md §5.
    -- Message CONTENT stays ciphertext-only and sender-free exactly as
    -- in 1:1 channels (Phase 1 machinery: posting tokens + sender
    -- asserted inside the encrypted envelope, here the group envelope).
    CREATE TABLE IF NOT EXISTS group_members(
      conversation_id TEXT NOT NULL, handle TEXT NOT NULL,
      joined_at REAL NOT NULL,
      PRIMARY KEY(conversation_id, handle));
    """)
    # identities.signing_pub: set-once binding of the ECDSA signing key that
    # authenticates the identity's prekey bundles (safety-number input).
    cols = [r[1] for r in conn.execute("PRAGMA table_info(identities)").fetchall()]
    if "signing_pub" not in cols:
        conn.execute("ALTER TABLE identities ADD COLUMN signing_pub TEXT")
    # Crypto (payment provider) fields on upgrade requests — additive, 2026-11-25.
    # pay_secret is the per-link HMAC secret returned ONCE by PAY at link
    # creation; it is stored server-side only and NEVER returned by any API.
    ucols = [r[1] for r in conn.execute("PRAGMA table_info(upgrade_requests)").fetchall()]
    for col, ddl in (("pay_method", "TEXT DEFAULT 'zelle'"), ("pay_link_id", "TEXT"),
                     ("pay_secret", "TEXT"), ("pay_status", "TEXT"),
                     ("pay_ref", "TEXT"), ("pay_txid", "TEXT"), ("pay_rail", "TEXT")):
        if col not in ucols:
            conn.execute("ALTER TABLE upgrade_requests ADD COLUMN %s %s" % (col, ddl))
    # Disappearing texts (2026-11-26, additive): per-conversation timer +
    # per-message expiry. NULL expires_at = never expires (the default for
    # every pre-existing and timer-off message — nothing changes for them).
    mcols = [r[1] for r in conn.execute("PRAGMA table_info(messages)").fetchall()]
    if "expires_at" not in mcols:
        conn.execute("ALTER TABLE messages ADD COLUMN expires_at REAL")
    ccols = [r[1] for r in conn.execute("PRAGMA table_info(conversations)").fetchall()]
    if "disappear_seconds" not in ccols:
        conn.execute("ALTER TABLE conversations ADD COLUMN disappear_seconds INTEGER NOT NULL DEFAULT 0")
    # Group chats (2026-11-26, additive): the group's display name lives
    # on the conversation row (server-visible metadata, disclosed like
    # the roster). NULL for every peer/agent conversation.
    if "name" not in ccols:
        conn.execute("ALTER TABLE conversations ADD COLUMN name TEXT")
    # Sealed sender migration (2026-11-26, Phase 1): DROP the sender
    # column from messages via a table rebuild (SQLite cannot drop a
    # column in older versions, and a rebuild is explicit + auditable).
    # Idempotent: runs only while the column exists. Existing rows keep
    # id/conversation_id/ciphertext/iv/created_at/expires_at — authorship
    # of pre-migration rows is simply no longer recorded (clients treat
    # those rows via the legacy decrypt path). Deploy discipline backs
    # up vault.db on the host BEFORE this migration first runs.
    mcols = [r[1] for r in conn.execute("PRAGMA table_info(messages)").fetchall()]
    if "sender" in mcols:
        conn.execute("""
        CREATE TABLE messages_sealed(
          id TEXT PRIMARY KEY, conversation_id TEXT NOT NULL,
          ciphertext TEXT NOT NULL, iv TEXT NOT NULL,
          created_at REAL NOT NULL, expires_at REAL)""")
        conn.execute(
            "INSERT INTO messages_sealed(id,conversation_id,ciphertext,iv,created_at,expires_at) "
            "SELECT id,conversation_id,ciphertext,iv,created_at,expires_at FROM messages")
        conn.execute("DROP TABLE messages")
        conn.execute("ALTER TABLE messages_sealed RENAME TO messages")
    conn.commit(); conn.close()

def issue_posting_token(conn, cid, handle):
    """Mint a conversation-scoped posting token for a participant.
    Returns the plaintext token ONCE (to the participant, over the
    existing participation-checked flow); only its SHA-256 hash is
    stored. Multiple live tokens per participant are allowed (a second
    device/fetch mints a fresh one; old ones keep working)."""
    tok = uuid.uuid4().hex + uuid.uuid4().hex
    conn.execute(
        "INSERT INTO conversation_tokens(conversation_id,handle,token_hash,created_at) VALUES(?,?,?,?)",
        (cid, handle, _tok_hash(tok), time.time()))
    return tok

def posting_token_actor(conn, cid, tok):
    """Resolve a posting token to its participant handle, scoped to ONE
    conversation. A token minted for another conversation, a fabricated
    token, or a missing token all resolve to None (post refused 403).
    The token itself is never logged or persisted anywhere."""
    if not tok:
        return None
    row = conn.execute(
        "SELECT handle FROM conversation_tokens WHERE conversation_id=? AND token_hash=?",
        (cid, _tok_hash(tok))).fetchone()
    return row["handle"] if row else None

# ---- Group chats (2026-11-26, Phase 2: Sender Keys) ----
GROUP_MAX_MEMBERS = 50   # creator included; enforced on create AND add

def group_roster(conn, cid):
    """Ordered member handles of a group conversation (creator first —
    the creator's group_members row is inserted first at creation)."""
    return [r[0] for r in conn.execute(
        "SELECT handle FROM group_members WHERE conversation_id=? ORDER BY joined_at, handle",
        (cid,)).fetchall()]

def is_participant(conn, conv, handle):
    """Participation check that understands every conversation kind:
    peer/agent conversations carry their pair in (a, b); a group's
    roster lives in group_members. Used by reads, token issuance and
    post authorization so a removed group member loses ALL access the
    moment their roster row (and posting tokens) are deleted."""
    if conv["kind"] == "group":
        return conn.execute(
            "SELECT 1 FROM group_members WHERE conversation_id=? AND handle=?",
            (conv["id"], handle)).fetchone() is not None
    return handle in (conv["a"], conv["b"])

def audit(event, detail=""):
    conn = db()
    conn.execute("INSERT INTO audit(event,detail,created_at) VALUES(?,?,?)",
                 (event, detail, time.time()))
    conn.commit(); conn.close()

def guest_room_public(conn, room):
    names = [r[0] for r in conn.execute(
        "SELECT name FROM guest_participants WHERE room_id=? ORDER BY joined_at",
        (room["id"],)).fetchall()]
    return {"roomId": room["id"], "createdAt": room["created_at"],
            "expiresAt": room["expires_at"],
            "secondsLeft": max(0, int(room["expires_at"] - time.time())),
            "participants": names, "count": len(names),
            "maxParticipants": GUEST_MAX_PARTICIPANTS}

def guest_participant(conn, room_id, token):
    if not token:
        return None
    return conn.execute(
        "SELECT * FROM guest_participants WHERE room_id=? AND token_hash=?",
        (room_id, _tok_hash(token))).fetchone()

def burn_guest_room(conn, room_id):
    conn.execute("DELETE FROM guest_messages WHERE room_id=?", (room_id,))
    conn.execute("DELETE FROM guest_participants WHERE room_id=?", (room_id,))
    conn.execute("DELETE FROM guest_rooms WHERE id=?", (room_id,))
    conn.commit()

def lock_error(info):
    """402 paywall body for a read-only (post-trial, unpaid) account."""
    return {
        "error": ("Your 7-day free trial has ended, so this account is read-only. "
                  "Activate Personal ($9.99/mo) or any other plan in Pricing to send "
                  "messages, deploy agents and open new channels again — all your "
                  "messages and contacts are still here; nothing was deleted."),
        "paywall": True, "need": "personal", "plan": info["plan"],
        "read_only": True, "trial_end": info.get("trial_end")}

def plan_info(conn, handle):
    """Effective plan for an identity, with lazy expiry (an expired paid plan
    falls back to Personal — no data/message loss, renewal prompt in UI).
    Personal itself is PAID since 2026-11-25 ($9.99/mo): post-cutoff
    identities get a 7-day trial, then read-only until any plan (Personal
    included) is active; pre-cutoff identities are grandfathered free."""
    row = conn.execute("SELECT * FROM plans WHERE handle=?", (handle,)).fetchone()
    ident = conn.execute("SELECT created_at FROM identities WHERE handle=?", (handle,)).fetchone()
    now = time.time()
    stored = row["plan"] if row else "personal"
    status = row["status"] if row else "personal"
    period_end = row["period_end"] if row else None
    if row and status == "active" and period_end and period_end < now:
        conn.execute("UPDATE plans SET status='expired', updated_at=? WHERE handle=?", (now, handle))
        conn.commit()
        status = "expired"
    expired = (status == "expired")
    effective = stored if status == "active" else "personal"
    # --- Personal paid / trial / grandfathering ---
    created_at = ident["created_at"] if ident else None
    grandfathered = (created_at is not None and created_at < PERSONAL_PAID_CUTOFF)
    trial_end = (created_at + TRIAL_SECONDS) if created_at is not None else None
    paid_personal = (stored == "personal" and status == "active")
    in_trial = (not grandfathered) and effective == "personal" and not paid_personal \
        and trial_end is not None and now < trial_end
    trial_days_left = None
    if not grandfathered and trial_end is not None:
        trial_days_left = max(0, math.ceil((trial_end - now) / 86400))
    read_only = (not grandfathered) and effective == "personal" \
        and not paid_personal and not in_trial
    lim = PLANS[effective]
    used = conn.execute(
        "SELECT COUNT(DISTINCT b) AS n FROM conversations WHERE kind='agent' AND a=?",
        (handle,)).fetchone()["n"]
    pending = conn.execute(
        "SELECT id,plan,amount,status,created_at,pay_method,pay_link_id,pay_status,pay_ref,pay_rail FROM upgrade_requests WHERE handle=? AND status='pending' ORDER BY created_at DESC",
        (handle,)).fetchall()
    pending = [dict(r) for r in pending]
    for r in pending:
        r["pay_url"] = pay_checkout_url(r["pay_link_id"]) if r.get("pay_link_id") else None
    return {
        "handle": handle, "plan": effective, "plan_name": PLANS[effective]["name"],
        "stored_plan": stored, "status": status, "expired": expired,
        "period_end": period_end,
        "created_at": created_at, "grandfathered": grandfathered,
        "in_trial": in_trial, "trial_end": trial_end,
        "trial_days_left": trial_days_left, "read_only": read_only,
        "paid_personal": paid_personal,
        "personal_price": PLANS["personal"]["price"],
        "price": lim["price"], "seats": lim["seats"], "workspace": lim["workspace"],
        "agent_limit": lim["agents"], "agents_used": used,
        "audit_view": lim["audit_view"], "audit_export": lim["audit_export"],
        "custom_agents": lim["custom_agents"], "priority_support": lim["priority_support"],
        "pending_requests": pending,
    }

HANDLE_RE = re.compile(r"^@[a-z0-9][a-z0-9\-_]{2,23}$")

# ---- Security headers (2026-11-25 hardening) ----
# Every response carries the strict header set. For HTML pages the CSP
# script-src is 'self' plus the sha256 of each inline <script> block in the
# served file (computed at serve time, so page edits can never silently
# break — or weaken — the policy). Inline event-handler attributes are not
# used anywhere (the app uses delegated listeners), so no 'unsafe-inline'
# is needed for scripts. style-src keeps 'unsafe-inline' ONLY because the
# pages use pervasive style="" attributes; <style> blocks are hashed too.
# All app resources are same-origin: no CDN, no fonts, no analytics.
def _csp_for_html(html_bytes):
    text = html_bytes.decode("utf-8", "replace")
    def hashes(tag, attr_exclude=None):
        out = []
        for m in re.finditer(r"<%s([^>]*)>(.*?)</%s>" % (tag, tag), text, re.S | re.I):
            if attr_exclude and attr_exclude in m.group(1):
                continue
            digest = base64.b64encode(hashlib.sha256(m.group(2).encode()).digest()).decode()
            out.append("'sha256-%s'" % digest)
        return out
    script_src = ["'self'"] + hashes("script", "src=")
    style_src = ["'unsafe-inline'"] + hashes("style")
    # worker-src 'self' (2026-11-26, was 'none'): the ONLY worker is our own
    # /sw.js service worker for sealed-message alerts — same-origin, no
    # third-party worker is possible under 'self'. Documented minimal change.
    return ("default-src 'none'; script-src %s; style-src %s; "
            "img-src 'self' data:; connect-src 'self'; font-src 'none'; "
            "base-uri 'none'; form-action 'self'; frame-ancestors 'none'; "
            "worker-src 'self'" % (" ".join(script_src), " ".join(style_src)))

_API_CSP = "default-src 'none'; frame-ancestors 'none'"

class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass  # no request logging: no IPs/UAs at app level

    def _send(self, code, obj, ctype="application/json", headers=None, csp=None):
        body = obj if isinstance(obj, (bytes, str)) else json.dumps(obj)
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        # microphone=(self) (2026-11-26, was ()): sealed voice notes record
        # through getUserMedia on THIS origin only — the policy still grants
        # the microphone to no cross-origin frame, and camera stays off.
        self.send_header("Permissions-Policy", "camera=(), microphone=(self), geolocation=(), payment=(), usb=()")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        if csp:
            self.send_header("Content-Security-Policy", csp)
        elif ctype.startswith("text/html"):
            self.send_header("Content-Security-Policy", _csp_for_html(body))
        else:
            self.send_header("Content-Security-Policy", _API_CSP)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _admin_ok(self):
        if not ADMIN_KEY:
            return False
        given = self.headers.get("X-Admin-Key") or ""
        return hmac.compare_digest(given, ADMIN_KEY)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b"{}"
        try: return json.loads(raw or b"{}")
        except Exception: return {}

    def do_GET(self):
        u = urlparse(self.path); q = parse_qs(u.query)
        p = u.path
        try:
            if p == "/" or p == "/index.html":
                # One product, one brand: CryptedChat on every host (2026-11-25
                # rebrand removed the old host-conditional title swap).
                with open(os.path.join(PUBLIC, "index.html"), "rb") as f:
                    data = f.read()
                return self._send(200, data, "text/html; charset=utf-8")
            if p in ("/logo.svg", "/favicon.svg"):
                with open(os.path.join(PUBLIC, p[1:]), "rb") as f:
                    return self._send(200, f.read(), "image/svg+xml")
            if p == "/favicon.png":
                with open(os.path.join(PUBLIC, "favicon.png"), "rb") as f:
                    return self._send(200, f.read(), "image/png")
            if p == "/favicon.ico":
                with open(os.path.join(PUBLIC, "favicon.ico"), "rb") as f:
                    return self._send(200, f.read(), "image/x-icon")
            if p == "/crypto.js":
                with open(os.path.join(PUBLIC, "crypto.js"), "rb") as f:
                    return self._send(200, f.read(), "text/javascript; charset=utf-8")
            if p == "/ratchet.js":
                with open(os.path.join(PUBLIC, "ratchet.js"), "rb") as f:
                    return self._send(200, f.read(), "text/javascript; charset=utf-8")
            if p == "/groups.js":
                with open(os.path.join(PUBLIC, "groups.js"), "rb") as f:
                    return self._send(200, f.read(), "text/javascript; charset=utf-8")
            if p == "/sw.js":
                # Service worker for sealed-message alerts. Its own CSP:
                # it loads nothing, imports nothing, and only ever calls
                # showNotification with fixed zero-content text.
                with open(os.path.join(PUBLIC, "sw.js"), "rb") as f:
                    return self._send(200, f.read(), "text/javascript; charset=utf-8",
                                      csp="default-src 'none'; script-src 'self'")
            if p == "/api/push/vapid":
                return self._send(200, {"enabled": PUSH_ENABLED,
                                        "publicKey": VAPID_PUBLIC_B64 if PUSH_ENABLED else None})
            if p == "/pq.js":
                with open(os.path.join(PUBLIC, "pq.js"), "rb") as f:
                    return self._send(200, f.read(), "text/javascript; charset=utf-8")
            if p == "/vendor/mlkem.js":
                with open(os.path.join(PUBLIC, "vendor", "mlkem.js"), "rb") as f:
                    return self._send(200, f.read(), "text/javascript; charset=utf-8")
            if p == "/vendor/NOTICE.md":
                with open(os.path.join(PUBLIC, "vendor", "NOTICE.md"), "rb") as f:
                    return self._send(200, f.read(), "text/plain; charset=utf-8")
            if p in ("/security", "/security.html"):
                with open(os.path.join(PUBLIC, "security.html"), "rb") as f:
                    return self._send(200, f.read(), "text/html; charset=utf-8")
            if p == "/api/prekeys":
                handle = (q.get("handle") or [""])[0].strip().lower()
                conn = db()
                row = conn.execute("SELECT * FROM prekeys WHERE handle=?", (handle,)).fetchone()
                ident = conn.execute("SELECT signing_pub FROM identities WHERE handle=?", (handle,)).fetchone()
                conn.close()
                if not row:
                    return self._send(404, {"error": "no prekey bundle for that identity", "bundle": False})
                return self._send(200, {"bundle": {
                    "handle": handle,
                    "signing_pub": json.loads(row["signing_pub"]),
                    "directory_signing_pub": json.loads(ident["signing_pub"]) if ident and ident["signing_pub"] else None,
                    "signed_prekey_pub": json.loads(row["spk_pub"]),
                    "spk_signature": row["spk_sig"],
                    "pq_pub": row["pq_pub"],
                    "pq_signature": row["pq_sig"],
                    "updated_at": row["updated_at"]}})
            if re.match(r"^/g/[a-f0-9]{32}$", p):
                # Guest room link target — the room key rides in the URL
                # fragment, which the browser never sends us. Same app shell.
                with open(os.path.join(PUBLIC, "index.html"), "rb") as f:
                    data = f.read()
                return self._send(200, data, "text/html; charset=utf-8")
            gm = re.match(r"^/api/guest/rooms/([a-f0-9]{32})(/messages)?$", p)
            if gm:
                sweep_guest_rooms()
                rid = gm.group(1)
                token = (q.get("token") or [""])[0]
                conn = db()
                room = conn.execute("SELECT * FROM guest_rooms WHERE id=?", (rid,)).fetchone()
                if not room:
                    conn.close(); return self._send(404, {"error": "This guest room has burned or never existed."})
                part = guest_participant(conn, rid, token)
                if not part:
                    conn.close(); return self._send(403, {"error": "Join this room first — open the full room link."})
                if gm.group(2):
                    rows = conn.execute(
                        "SELECT id,sender,ciphertext,iv,created_at FROM guest_messages WHERE room_id=? ORDER BY created_at",
                        (rid,)).fetchall()
                    out = {"messages": [dict(r) for r in rows]}
                    out.update(guest_room_public(conn, room))
                    conn.close()
                    return self._send(200, out)
                out = guest_room_public(conn, room)
                conn.close()
                return self._send(200, out)
            if p == "/api/health":
                return self._send(200, {"ok": True, "service": "cryptedchat"})
            if p == "/api/identities":
                conn = db()
                rows = conn.execute("SELECT handle,fingerprint,public_key,signing_pub,created_at FROM identities ORDER BY created_at").fetchall()
                conn.close()
                return self._send(200, {"identities": [dict(r) for r in rows]})
            if p == "/api/contacts":
                owner = (q.get("owner") or [""])[0]
                conn = db()
                rows = conn.execute(
                    "SELECT i.handle,i.fingerprint,i.public_key FROM contacts c JOIN identities i ON i.handle=c.contact WHERE c.owner=? ORDER BY i.handle",
                    (owner,)).fetchall()
                conn.close()
                return self._send(200, {"contacts": [dict(r) for r in rows]})
            if p == "/api/conversations":
                me = (q.get("participant") or [""])[0]
                conn = db()
                rows = conn.execute(
                    "SELECT * FROM conversations WHERE a=? OR b=? "
                    "OR id IN (SELECT conversation_id FROM group_members WHERE handle=?) "
                    "ORDER BY created_at", (me, me, me)).fetchall()
                out = []
                for r in rows:
                    d = dict(r)
                    if d["kind"] == "group":
                        d["creator"] = d["a"]
                        d["members"] = group_roster(conn, d["id"])
                    out.append(d)
                conn.close()
                return self._send(200, {"conversations": out})
            if p == "/api/groups/roster":
                cid = (q.get("conversationId") or [""])[0]
                me = (q.get("participant") or [""])[0].strip().lower()
                conn = db()
                conv = conn.execute("SELECT * FROM conversations WHERE id=?", (cid,)).fetchone()
                if not conv or conv["kind"] != "group":
                    conn.close(); return self._send(404, {"error": "group not found"})
                if not is_participant(conn, conv, me):
                    conn.close(); return self._send(403, {"error": "You are not a member of this group"})
                out = {"id": cid, "kind": "group", "name": conv["name"],
                       "creator": conv["a"], "members": group_roster(conn, cid),
                       "created_at": conv["created_at"]}
                out["count"] = len(out["members"])
                conn.close()
                return self._send(200, out)
            if p == "/api/messages":
                cid = (q.get("conversationId") or [""])[0]
                me = (q.get("participant") or [""])[0]
                conn = db()
                conv = conn.execute("SELECT * FROM conversations WHERE id=?", (cid,)).fetchone()
                if not conv: conn.close(); return self._send(404, {"error": "channel not found"})
                if not is_participant(conn, conv, me):
                    conn.close(); return self._send(403, {"error": "You are not a participant in this channel"})
                sweep_expired_messages(conn)   # on-access burn of expired texts
                rows = conn.execute(
                    "SELECT id,ciphertext,iv,created_at,expires_at FROM messages "
                    "WHERE conversation_id=? AND (expires_at IS NULL OR expires_at>?) ORDER BY created_at",
                    (cid, time.time())).fetchall()
                conn.close()
                return self._send(200, {"messages": [dict(r) for r in rows]})
            if p in ("/admin", "/admin.html"):
                with open(os.path.join(PUBLIC, "admin.html"), "rb") as f:
                    return self._send(200, f.read(), "text/html; charset=utf-8")
            if p == "/api/plans":
                return self._send(200, {"plans": [
                    dict(key=k, name=v["name"], price=v["price"], seats=v["seats"],
                         agents=v["agents"], audit_view=v["audit_view"],
                         audit_export=v["audit_export"], custom_agents=v["custom_agents"],
                         workspace=v["workspace"], priority_support=v["priority_support"])
                    for k, v in PLANS.items()],
                    "trial_days": TRIAL_SECONDS // 86400,
                    "payment": payment_block()})
            if p == "/api/plan":
                handle = (q.get("handle") or [""])[0].strip().lower()
                conn = db()
                if not conn.execute("SELECT 1 FROM identities WHERE handle=?", (handle,)).fetchone():
                    conn.close(); return self._send(404, {"error": "identity not found"})
                info = plan_info(conn, handle); conn.close()
                return self._send(200, info)
            if p == "/api/agents/custom":
                owner = (q.get("owner") or [""])[0].strip().lower()
                conn = db()
                rows = conn.execute(
                    "SELECT id,name,description,created_at FROM custom_agents WHERE owner=? ORDER BY created_at",
                    (owner,)).fetchall()
                conn.close()
                return self._send(200, {"agents": [dict(r) for r in rows]})
            if p in ("/api/audit", "/api/audit/export"):
                handle = (q.get("handle") or [""])[0].strip().lower()
                conn = db()
                if not conn.execute("SELECT 1 FROM identities WHERE handle=?", (handle,)).fetchone():
                    conn.close(); return self._send(404, {"error": "identity not found"})
                info = plan_info(conn, handle)
                if p == "/api/audit" and not info["audit_view"]:
                    conn.close()
                    return self._send(402, {"error": "Audit log view is a Business plan feature.",
                                            "paywall": True, "need": "business", "plan": info["plan"]})
                if p == "/api/audit/export" and not info["audit_export"]:
                    conn.close()
                    return self._send(402, {"error": "Audit export is a Business Pro / Workforce feature.",
                                            "paywall": True, "need": "business_pro", "plan": info["plan"]})
                rows = conn.execute(
                    "SELECT id,event,detail,created_at FROM audit WHERE detail LIKE ? ORDER BY id DESC LIMIT 500",
                    ("%" + handle + "%",)).fetchall()
                conn.close()
                events = [dict(r) for r in rows]
                if p == "/api/audit/export":
                    payload = json.dumps({"handle": handle, "plan": info["plan"],
                                          "exported_at": time.time(), "events": events}, indent=2)
                    return self._send(200, payload, "application/json",
                                      {"Content-Disposition": "attachment; filename=vault-audit-export.json"})
                return self._send(200, {"events": events, "plan": info["plan"]})
            if p == "/api/admin/requests":
                if not ADMIN_KEY: return self._send(503, {"error": "admin not configured on this server"})
                if not self._admin_ok(): return self._send(403, {"error": "bad admin key"})
                conn = db()
                reqs = [dict(r) for r in conn.execute(
                    "SELECT * FROM upgrade_requests ORDER BY status='pending' DESC, created_at DESC").fetchall()]
                # Live-refresh crypto statuses from the payment provider on admin view
                # (fail-soft: if PAY is unreachable the stored status stands).
                changed = False
                for x in reqs:
                    x.pop("pay_secret", None)  # HMAC secret never leaves the server
                    if x.get("pay_link_id"):
                        x["pay_url"] = pay_checkout_url(x["pay_link_id"])
                    if (x.get("status") == "pending" and x.get("pay_method") == "crypto"
                            and x.get("pay_status") != "paid" and x.get("pay_link_id")):
                        before = x.get("pay_status")
                        rr = refresh_pay_status(conn, x)
                        for k in ("pay_status", "pay_ref", "pay_link_status",
                                  "pay_network", "pay_check_error"):
                            if k in rr:
                                x[k] = rr[k]
                        if x.get("pay_status") != before:
                            changed = True
                if changed:
                    conn.commit()
                pls = conn.execute("SELECT * FROM plans ORDER BY updated_at DESC").fetchall()
                conn.close()
                return self._send(200, {"requests": reqs,
                                        "plans": [dict(r) for r in pls]})
            return self._send(404, {"error": "not found"})
        except Exception as e:
            return self._send(500, {"error": str(e)})

    def _pay_webhook(self):
        """Payment-provider payment.settled webhook. The per-link HMAC-SHA256
        signature (X-Payment-Signature over the raw body, keyed with the
        secret the provider returned once at link creation) is verified BEFORE
        anything is marked — an unsigned or badly-signed call changes
        nothing. A settled webhook only marks the request PAID; activation
        still requires the operator's confirmation in /admin."""
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        try:
            evt = json.loads(raw or b"{}")
        except Exception:
            return self._send(400, {"error": "bad json"})
        link_id = evt.get("linkId") or ""
        conn = db()
        row = conn.execute("SELECT * FROM upgrade_requests WHERE pay_link_id=?",
                           (link_id,)).fetchone()
        if not row or not row["pay_secret"]:
            conn.close(); return self._send(404, {"error": "unknown link"})
        sig = self.headers.get("X-Payment-Signature") or ""
        expect = hmac.new(row["pay_secret"].encode(), raw, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expect):
            conn.close(); return self._send(403, {"error": "bad signature"})
        if evt.get("event") == "payment.settled":
            conn.execute("UPDATE upgrade_requests SET pay_status='paid', pay_ref=?, pay_txid=? WHERE id=?",
                         (evt.get("paymentRef"), evt.get("txid"), row["id"]))
            conn.commit()
            audit("crypto_payment_settled",
                  f"{row['handle']}:{row['plan']}:{evt.get('paymentRef')}")
        conn.close()
        return self._send(200, {"ok": True})

    def do_POST(self):
        u = urlparse(self.path); p = u.path
        if p == "/api/pay/webhook":
            try:
                return self._pay_webhook()
            except Exception as e:
                return self._send(500, {"error": str(e)})
        d = self._body()
        try:
            with _lock:
                conn = db()
                if p == "/api/guest/rooms" or p.startswith("/api/guest/rooms/"):
                    sweep_guest_rooms(conn)
                    ip = self.client_address[0] if self.client_address else "?"
                    if p == "/api/guest/rooms":
                        # CREATE — no account, no identity. The room key is
                        # generated in the creator's browser and NEVER sent
                        # here; we only mint the room id + creator token.
                        if not _rate_ok(_guest_create_log, ip, GUEST_CREATE_LIMIT, GUEST_CREATE_WINDOW):
                            conn.close(); return self._send(429, {"error": "Too many rooms created from this network — try again later."})
                        rid = uuid.uuid4().hex
                        ctok = uuid.uuid4().hex + uuid.uuid4().hex
                        now = time.time()
                        conn.execute("INSERT INTO guest_rooms(id,creator_token_hash,created_at,expires_at) VALUES(?,?,?,?)",
                                     (rid, _tok_hash(ctok), now, now + GUEST_TTL_SECONDS))
                        conn.commit(); conn.close()
                        audit("guest_room_created", rid)
                        return self._send(201, {"roomId": rid, "creatorToken": ctok,
                                                "createdAt": now, "expiresAt": now + GUEST_TTL_SECONDS})
                    gm = re.match(r"^/api/guest/rooms/([a-f0-9]{32})(/join|/messages|/burn)?$", p)
                    if not gm:
                        conn.close(); return self._send(404, {"error": "not found"})
                    rid, action = gm.group(1), gm.group(2)
                    room = conn.execute("SELECT * FROM guest_rooms WHERE id=?", (rid,)).fetchone()
                    if not room:
                        conn.close(); return self._send(404, {"error": "This guest room has burned or never existed."})
                    if action == "/join":
                        if not _rate_ok(_guest_join_log, ip, GUEST_JOIN_LIMIT, GUEST_JOIN_WINDOW):
                            conn.close(); return self._send(429, {"error": "Too many joins from this network — try again later."})
                        cnt = conn.execute("SELECT COUNT(*) AS n FROM guest_participants WHERE room_id=?", (rid,)).fetchone()["n"]
                        if cnt >= GUEST_MAX_PARTICIPANTS:
                            conn.close(); return self._send(403, {"error": f"This guest room is full ({GUEST_MAX_PARTICIPANTS} guests max)."})
                        name = re.sub(r"\s+", " ", (d.get("name") or "").strip())[:24]
                        if not name:
                            name = "Guest-" + uuid.uuid4().hex[:4].upper()
                        ptok = uuid.uuid4().hex + uuid.uuid4().hex
                        conn.execute("INSERT INTO guest_participants(room_id,token_hash,name,joined_at) VALUES(?,?,?,?)",
                                     (rid, _tok_hash(ptok), name, time.time()))
                        conn.commit()
                        out = guest_room_public(conn, room)
                        conn.close()
                        out.update({"participantToken": ptok, "name": name})
                        return self._send(201, out)
                    if action == "/burn":
                        if _tok_hash(d.get("creatorToken") or "") != room["creator_token_hash"]:
                            conn.close(); return self._send(403, {"error": "Only the room creator can burn this room."})
                        burn_guest_room(conn, rid)
                        conn.close()
                        audit("guest_room_burned", rid)
                        return self._send(200, {"burned": True, "roomId": rid})
                    if action == "/messages":
                        part = guest_participant(conn, rid, d.get("token") or "")
                        if not part:
                            conn.close(); return self._send(403, {"error": "Join this room first — open the full room link."})
                        ct = d.get("ciphertext"); iv = d.get("iv")
                        if not ct or not iv:
                            conn.close(); return self._send(400, {"error": "ciphertext and iv required — plaintext is refused"})
                        if len(ct) > GUEST_MAX_CIPHERTEXT_CHARS:
                            conn.close(); return self._send(400, {"error": "Message too large for a guest room."})
                        if not _rate_ok(_guest_post_log, (rid, part["token_hash"]), GUEST_POST_LIMIT, GUEST_POST_WINDOW):
                            conn.close(); return self._send(429, {"error": "You're posting too fast — slow down a little."})
                        mid = uuid.uuid4().hex[:16]
                        conn.execute("INSERT INTO guest_messages(id,room_id,sender,ciphertext,iv,created_at) VALUES(?,?,?,?,?,?)",
                                     (mid, rid, part["name"], ct, iv, time.time()))
                        conn.commit(); conn.close()
                        return self._send(201, {"id": mid})
                    conn.close(); return self._send(404, {"error": "not found"})
                if p == "/api/identities":
                    handle = (d.get("handle") or "").strip().lower()
                    fp = (d.get("fingerprint") or "").strip()
                    pub = d.get("publicKey")
                    if not HANDLE_RE.match(handle):
                        conn.close(); return self._send(400, {"error": "Handle must look like @name (3-24 chars, letters/digits/-/_)"})
                    if not fp or not pub:
                        conn.close(); return self._send(400, {"error": "fingerprint and publicKey required"})
                    if conn.execute("SELECT 1 FROM identities WHERE handle=?", (handle,)).fetchone():
                        conn.close(); return self._send(409, {"error": "That handle is already taken in this vault"})
                    conn.execute("INSERT INTO identities(handle,fingerprint,public_key,created_at) VALUES(?,?,?,?)",
                                 (handle, fp, json.dumps(pub), time.time()))
                    conn.commit(); conn.close()
                    audit("identity_created", handle)
                    return self._send(201, {"handle": handle, "fingerprint": fp})
                if p == "/api/prekeys":
                    handle = (d.get("handle") or "").strip().lower()
                    sign_pub = d.get("signingPub"); spk_pub = d.get("signedPrekeyPub")
                    spk_sig = (d.get("spkSignature") or "").strip()
                    pq_pub = d.get("pqPub"); pq_sig = d.get("pqSignature")
                    ident = conn.execute("SELECT signing_pub FROM identities WHERE handle=?", (handle,)).fetchone()
                    if not ident:
                        conn.close(); return self._send(404, {"error": "identity not found"})
                    if not sign_pub or not spk_pub or not spk_sig:
                        conn.close(); return self._send(400, {"error": "signingPub, signedPrekeyPub and spkSignature required"})
                    # spk_sig is ONE signature over (label || signed-prekey ||
                    # ML-KEM key) — it binds the classical and post-quantum
                    # keys together, so no separate pq_sig is required.
                    # Signing-key binding is SET-ONCE: the first bundle binds
                    # the identity's signing key; later bundles (prekey
                    # rotation) must present the SAME signing key. A different
                    # signing key is refused — silently swapping it would break
                    # the safety-number guarantee. (Recovery from a lost
                    # signing key = new identity; documented on /security.)
                    sign_json = json.dumps(sign_pub)
                    if ident["signing_pub"] and ident["signing_pub"] != sign_json:
                        conn.close(); return self._send(409, {"error": "signing key already bound to this identity and cannot be replaced"})
                    if not ident["signing_pub"]:
                        conn.execute("UPDATE identities SET signing_pub=? WHERE handle=?", (sign_json, handle))
                    conn.execute(
                        "INSERT INTO prekeys(handle,signing_pub,spk_pub,spk_sig,pq_pub,pq_sig,updated_at) VALUES(?,?,?,?,?,?,?) "
                        "ON CONFLICT(handle) DO UPDATE SET signing_pub=excluded.signing_pub, spk_pub=excluded.spk_pub, "
                        "spk_sig=excluded.spk_sig, pq_pub=excluded.pq_pub, pq_sig=excluded.pq_sig, updated_at=excluded.updated_at",
                        (handle, sign_json, json.dumps(spk_pub), spk_sig, pq_pub, pq_sig, time.time()))
                    conn.commit(); conn.close()
                    audit("prekey_bundle_registered", handle)
                    return self._send(201, {"ok": True, "handle": handle, "pq": bool(pq_pub)})
                if p == "/api/contacts":
                    owner = (d.get("owner") or "").strip().lower()
                    contact = (d.get("contactHandle") or "").strip().lower()
                    fp = (d.get("fingerprint") or "").strip()
                    row = conn.execute("SELECT * FROM identities WHERE handle=?", (contact,)).fetchone()
                    if not row: conn.close(); return self._send(404, {"error": "No identity with that handle in this vault"})
                    if row["fingerprint"] != fp:
                        conn.close(); return self._send(400, {"error": "Fingerprint mismatch — this invite does not match that identity. Contact NOT added."})
                    if not conn.execute("SELECT 1 FROM identities WHERE handle=?", (owner,)).fetchone():
                        conn.close(); return self._send(404, {"error": "Your identity was not found"})
                    conn.execute("INSERT OR IGNORE INTO contacts(owner,contact) VALUES(?,?)", (owner, contact))
                    conn.commit(); conn.close()
                    audit("contact_added", f"{owner} -> {contact}")
                    return self._send(201, {"contact": contact, "verified": True})
                if p == "/api/groups":
                    # Create a Sender Keys group. The creator + initial
                    # roster are server-visible routing metadata
                    # (disclosed); all content stays end-to-end encrypted
                    # client-side. Guests have no identities and can
                    # never be members — every member must be a real
                    # identity in the directory.
                    creator = (d.get("creator") or "").strip().lower()
                    gname = re.sub(r"\s+", " ", (d.get("name") or "").strip())[:60]
                    members_in = d.get("members") or []
                    if not conn.execute("SELECT 1 FROM identities WHERE handle=?", (creator,)).fetchone():
                        conn.close(); return self._send(404, {"error": "creator identity not found"})
                    if not gname:
                        conn.close(); return self._send(400, {"error": "A group needs a name"})
                    if not isinstance(members_in, list):
                        conn.close(); return self._send(400, {"error": "members must be a list of handles"})
                    roster = [creator]
                    for h in members_in:
                        h = (h or "").strip().lower()
                        if h and h != creator and h not in roster:
                            roster.append(h)
                    if len(roster) > GROUP_MAX_MEMBERS:
                        conn.close(); return self._send(400, {"error": f"A group holds at most {GROUP_MAX_MEMBERS} members (creator included)"})
                    for h in roster[1:]:
                        if not conn.execute("SELECT 1 FROM identities WHERE handle=?", (h,)).fetchone():
                            conn.close(); return self._send(404, {"error": f"identity {h} not found"})
                    info_g = plan_info(conn, creator)
                    if info_g["read_only"]:
                        conn.close(); return self._send(402, lock_error(info_g))
                    cid = uuid.uuid4().hex[:16]
                    now = time.time()
                    # b carries the group id itself: the roster lives in
                    # group_members, and a constant b would collide with
                    # the conversations UNIQUE(kind,a,b) pair constraint
                    # the moment one creator runs two groups.
                    conn.execute("INSERT INTO conversations(id,kind,a,b,created_at,name) VALUES(?,'group',?,?,?,?)",
                                 (cid, creator, cid, now, gname))
                    for i, h in enumerate(roster):
                        conn.execute("INSERT INTO group_members(conversation_id,handle,joined_at) VALUES(?,?,?)",
                                     (cid, h, now + i * 0.001))
                    tok_g = issue_posting_token(conn, cid, creator)
                    conn.commit(); conn.close()
                    audit("group_created", f"{creator}:{cid}")
                    return self._send(201, {"id": cid, "kind": "group", "a": creator, "b": cid,
                                            "name": gname, "creator": creator, "members": roster,
                                            "created_at": now, "postingToken": tok_g})
                if p == "/api/groups/members":
                    # Creator-only roster changes. REMOVING a member
                    # also DELETES every posting token they hold for
                    # this group (their posts then 403) and drops them
                    # from the roster (reads/roster then 403). Clients
                    # rotate their Sender Keys chains on any roster
                    # change, so post-removal messages are also
                    # cryptographically undecryptable to the removed
                    # member — see public/groups.js + THREAT-MODEL.md.
                    cid = d.get("conversationId")
                    by = (d.get("by") or "").strip().lower()
                    target = (d.get("handle") or "").strip().lower()
                    action = (d.get("action") or "").strip().lower()
                    conv = conn.execute("SELECT * FROM conversations WHERE id=?", (cid,)).fetchone()
                    if not conv or conv["kind"] != "group":
                        conn.close(); return self._send(404, {"error": "group not found"})
                    if by != conv["a"]:
                        conn.close(); return self._send(403, {"error": "Only the group creator can change the roster"})
                    if action not in ("add", "remove"):
                        conn.close(); return self._send(400, {"error": "action must be 'add' or 'remove'"})
                    roster = group_roster(conn, cid)
                    if action == "add":
                        if not conn.execute("SELECT 1 FROM identities WHERE handle=?", (target,)).fetchone():
                            conn.close(); return self._send(404, {"error": f"identity {target} not found"})
                        if target in roster:
                            conn.close(); return self._send(400, {"error": "That identity is already a member"})
                        if len(roster) >= GROUP_MAX_MEMBERS:
                            conn.close(); return self._send(400, {"error": f"A group holds at most {GROUP_MAX_MEMBERS} members (creator included)"})
                        conn.execute("INSERT INTO group_members(conversation_id,handle,joined_at) VALUES(?,?,?)",
                                     (cid, target, time.time()))
                        conn.commit(); conn.close()
                        audit("group_member_added", f"{cid}:{target}")
                        return self._send(200, {"id": cid, "members": roster + [target]})
                    # remove
                    if target == conv["a"]:
                        conn.close(); return self._send(400, {"error": "The group creator cannot be removed"})
                    if target not in roster:
                        conn.close(); return self._send(404, {"error": "That identity is not a member"})
                    conn.execute("DELETE FROM group_members WHERE conversation_id=? AND handle=?",
                                 (cid, target))
                    cur = conn.execute("DELETE FROM conversation_tokens WHERE conversation_id=? AND handle=?",
                                       (cid, target))
                    conn.commit(); conn.close()
                    audit("group_member_removed", f"{cid}:{target}")
                    return self._send(200, {"id": cid,
                                            "members": [h for h in roster if h != target],
                                            "tokens_revoked": cur.rowcount})
                if p == "/api/conversations/token":
                    # Sealed sender: fetch a posting token for a channel
                    # you already participate in (e.g. reopening it from
                    # the conversation list, which carries no token). The
                    # participation check is the same one reads use: the
                    # caller names the conversation + their handle, and
                    # must be a participant who is a real identity (agent
                    # ids never hold tokens — the channel owner posts for
                    # the agent with the owner's token). Conversation ids
                    # are unguessable; the residual weakness is stated in
                    # THREAT-MODEL.md (handles are the client's claim, as
                    # everywhere in this relay's participation checks).
                    cid_t = d.get("conversationId")
                    who_t = (d.get("participant") or "").strip().lower()
                    conv_t = conn.execute("SELECT * FROM conversations WHERE id=?", (cid_t,)).fetchone()
                    if not conv_t: conn.close(); return self._send(404, {"error": "channel not found"})
                    if not is_participant(conn, conv_t, who_t) or not conn.execute(
                            "SELECT 1 FROM identities WHERE handle=?", (who_t,)).fetchone():
                        conn.close(); return self._send(403, {"error": "You are not a participant in this channel"})
                    tok_t = issue_posting_token(conn, cid_t, who_t)
                    conn.commit(); conn.close()
                    return self._send(201, {"postingToken": tok_t, "conversationId": cid_t})
                if p == "/api/conversations":
                    a = (d.get("a") or "").strip().lower()
                    b = (d.get("b") or "").strip().lower()
                    kind = d.get("kind") or "peer"
                    if kind == "group":
                        conn.close(); return self._send(400, {"error": "Groups are created via POST /api/groups (they carry a roster, not a pair)"})
                    if kind not in ("peer", "agent"):
                        conn.close(); return self._send(400, {"error": "kind must be 'peer' or 'agent'"})
                    if kind == "peer":
                        for h in (a, b):
                            if not conn.execute("SELECT 1 FROM identities WHERE handle=?", (h,)).fetchone():
                                conn.close(); return self._send(404, {"error": f"identity {h} not found"})
                        x, y = sorted([a, b])
                    else:
                        x, y = a, b  # agent channel: a = owner handle, b = agent id
                        if not conn.execute("SELECT 1 FROM identities WHERE handle=?", (a,)).fetchone():
                            conn.close(); return self._send(404, {"error": f"identity {a} not found"})
                        if b.startswith("custom-") and not conn.execute(
                                "SELECT 1 FROM custom_agents WHERE id=? AND owner=?", (b, a)).fetchone():
                            conn.close(); return self._send(404, {"error": "custom agent not found for this identity"})
                    row = conn.execute("SELECT * FROM conversations WHERE kind=? AND a=? AND b=?", (kind, x, y)).fetchone()
                    if row:
                        out = dict(row)
                        # Sealed sender: (re)opening a channel hands the
                        # caller (field `a`, the requesting participant) a
                        # posting token for it. Only its hash is stored.
                        if conn.execute("SELECT 1 FROM identities WHERE handle=?", (a,)).fetchone():
                            out["postingToken"] = issue_posting_token(conn, row["id"], a)
                            conn.commit()
                        conn.close(); return self._send(200, out)
                    # Read-only lock: creating a NEW channel (peer or agent) is
                    # blocked for post-trial unpaid accounts. Re-opening an
                    # existing channel (handled above) always works.
                    info = plan_info(conn, a)
                    if info["read_only"]:
                        conn.close()
                        return self._send(402, lock_error(info))
                    if kind == "agent":
                        # Paywall gate on NEW agent deploys only — existing agent
                        # channels (handled above) always keep working.
                        if info["agents_used"] >= info["agent_limit"]:
                            conn.close()
                            return self._send(402, {
                                "error": (f"Your {info['plan_name']} plan includes {info['agent_limit']} "
                                          f"AI agent(s) and you already have {info['agents_used']} deployed. "
                                          "Upgrade to deploy more agents."),
                                "paywall": True, "plan": info["plan"],
                                "agent_limit": info["agent_limit"], "agents_used": info["agents_used"]})
                    cid = uuid.uuid4().hex[:16]
                    conn.execute("INSERT INTO conversations(id,kind,a,b,created_at) VALUES(?,?,?,?,?)",
                                 (cid, kind, x, y, time.time()))
                    tok_new = issue_posting_token(conn, cid, a)
                    conn.commit()
                    row = conn.execute("SELECT * FROM conversations WHERE id=?", (cid,)).fetchone()
                    out = dict(row); out["postingToken"] = tok_new
                    conn.close(); audit("conversation_created", f"{kind}:{x}:{y}")
                    if kind == "agent": audit("agent_deployed", f"{x}:{y}")
                    return self._send(201, out)
                if p == "/api/push/subscribe":
                    # OPT-IN storage for sealed-message alerts. Accepts the
                    # browser's PushSubscription JSON ({endpoint, keys}) or
                    # the flat shape. One endpoint belongs to one handle at
                    # a time (re-subscribing rebinds it).
                    handle = (d.get("handle") or "").strip().lower()
                    sub = d.get("subscription") or d
                    endpoint = (sub.get("endpoint") or "").strip()
                    keys = sub.get("keys") or {}
                    p256dh = (keys.get("p256dh") or sub.get("p256dh") or "").strip()
                    auth = (keys.get("auth") or sub.get("auth") or "").strip()
                    if not conn.execute("SELECT 1 FROM identities WHERE handle=?", (handle,)).fetchone():
                        conn.close(); return self._send(404, {"error": "identity not found"})
                    eu = urlparse(endpoint)
                    if eu.scheme != "https" and not (eu.scheme == "http" and eu.hostname in ("127.0.0.1", "localhost")):
                        conn.close(); return self._send(400, {"error": "push endpoint must be an https URL"})
                    if not p256dh or not auth:
                        conn.close(); return self._send(400, {"error": "subscription keys (p256dh, auth) required"})
                    conn.execute(
                        "INSERT INTO push_subscriptions(handle,endpoint,p256dh,auth,created_at) VALUES(?,?,?,?,?) "
                        "ON CONFLICT(endpoint) DO UPDATE SET handle=excluded.handle, p256dh=excluded.p256dh, auth=excluded.auth",
                        (handle, endpoint, p256dh, auth, time.time()))
                    conn.commit(); conn.close()
                    audit("push_subscribed", handle)
                    return self._send(201, {"ok": True, "alerts": "on"})
                if p == "/api/push/unsubscribe":
                    # Turning alerts OFF deletes the stored subscription —
                    # the server keeps nothing about the device afterward.
                    handle = (d.get("handle") or "").strip().lower()
                    endpoint = (d.get("endpoint") or "").strip()
                    cur = conn.execute("DELETE FROM push_subscriptions WHERE handle=? AND endpoint=?",
                                       (handle, endpoint))
                    conn.commit(); conn.close()
                    return self._send(200, {"ok": True, "alerts": "off", "removed": cur.rowcount})
                if p == "/api/conversations/disappear":
                    # Either participant of a PEER conversation may set or
                    # change its disappearing-text timer. The timer applies
                    # to messages sent AFTER the change; each such message
                    # carries expires_at and the server deletes its
                    # ciphertext row at expiry (sweeps: on-access + periodic).
                    cid = d.get("conversationId")
                    who = (d.get("participant") or "").strip().lower()
                    try:
                        secs = int(d.get("seconds"))
                    except Exception:
                        secs = -1
                    conv = conn.execute("SELECT * FROM conversations WHERE id=?", (cid,)).fetchone()
                    if not conv: conn.close(); return self._send(404, {"error": "channel not found"})
                    if conv["kind"] != "peer":
                        conn.close(); return self._send(400, {"error": "Disappearing texts are for person-to-person conversations"})
                    if who not in (conv["a"], conv["b"]):
                        conn.close(); return self._send(403, {"error": "You are not a participant in this channel"})
                    if _ALLOW_SHORT_TTL:
                        ok_secs = 0 <= secs <= 604800
                    else:
                        ok_secs = secs in DISAPPEAR_CHOICES
                    if not ok_secs:
                        conn.close(); return self._send(400, {"error": "Timer must be one of: off (0), 3600 (1 hour), 86400 (24 hours), 604800 (7 days)"})
                    conn.execute("UPDATE conversations SET disappear_seconds=? WHERE id=?", (secs, cid))
                    conn.commit(); conn.close()
                    audit("disappear_timer_set", f"{cid}:{secs}")
                    return self._send(200, {"id": cid, "disappear_seconds": secs})
                if p == "/api/messages":
                    # SEALED SENDER (2026-11-26, Phase 1): authorization
                    # is by conversation-scoped POSTING TOKEN, never by a
                    # sender handle. The token resolves (via the token
                    # table only) to the participant handle for exactly
                    # two transient purposes: the paywall read-only check
                    # and the push trigger below. NOTHING about the post
                    # — no token, no sender — is written to the messages
                    # table (which no longer has a sender column) or to
                    # any log. A `sender` field in the request body is
                    # ignored entirely; it authorizes nothing.
                    cid = d.get("conversationId")
                    tok = d.get("token") or d.get("postingToken") or ""
                    ct = d.get("ciphertext"); iv = d.get("iv")
                    conv = conn.execute("SELECT * FROM conversations WHERE id=?", (cid,)).fetchone()
                    if not conv: conn.close(); return self._send(404, {"error": "channel not found"})
                    actor = posting_token_actor(conn, cid, tok)
                    if actor is None or not is_participant(conn, conv, actor):
                        conn.close(); return self._send(403, {"error": "A valid posting token for this channel is required"})
                    if not ct or not iv: conn.close(); return self._send(400, {"error": "ciphertext and iv required — plaintext is refused"})
                    if len(ct) > MAX_MESSAGE_CIPHERTEXT_CHARS:
                        conn.close(); return self._send(400, {"error": "Message too large — ciphertext is capped at %d characters (a 2-minute voice note fits comfortably)." % MAX_MESSAGE_CIPHERTEXT_CHARS})
                    # Read-only lock: post-trial unpaid accounts can READ
                    # but not SEND. The actor is the token's handle — for
                    # agent channels that is always the channel owner
                    # (agent ids hold no tokens), exactly as before.
                    info_s = plan_info(conn, actor)
                    if info_s["read_only"]:
                        conn.close(); return self._send(402, lock_error(info_s))
                    mid = uuid.uuid4().hex[:16]
                    now = time.time()
                    ttl = 0
                    if "disappear_seconds" in conv.keys():
                        ttl = conv["disappear_seconds"] or 0
                    expires_at = (now + ttl) if ttl else None
                    conn.execute("INSERT INTO messages(id,conversation_id,ciphertext,iv,created_at,expires_at) VALUES(?,?,?,?,?,?)",
                                 (mid, cid, ct, iv, now, expires_at))
                    conn.commit()
                    push_to = []
                    if conv["kind"] == "peer":
                        other = conv["b"] if actor == conv["a"] else conv["a"]
                        if other != actor:
                            push_to = [other]
                    elif conv["kind"] == "group":
                        # The zero-content alert generalizes cleanly:
                        # every OTHER current member gets the same
                        # constant payload — it still names no sender,
                        # no conversation, no content.
                        push_to = [h for h in group_roster(conn, cid) if h != actor]
                    conn.close()
                    # Sealed-message alert: zero-content push to the other
                    # participant's opted-in subscriptions. Fire-and-forget —
                    # it runs in a daemon thread and can never block or fail
                    # this send.
                    for h in push_to:
                        send_push_to(h)
                    return self._send(201, {"id": mid, "expires_at": expires_at})
                if p == "/api/upgrades":
                    handle = (d.get("handle") or "").strip().lower()
                    plan = (d.get("plan") or "").strip().lower()
                    method = (d.get("method") or "zelle").strip().lower()
                    if plan not in PLANS:
                        conn.close(); return self._send(400, {"error": "Choose a plan: personal, business, business_pro or workforce"})
                    if not conn.execute("SELECT 1 FROM identities WHERE handle=?", (handle,)).fetchone():
                        conn.close(); return self._send(404, {"error": "identity not found"})
                    amount = PLANS[plan]["price"]
                    if method == "crypto":
                        if not CRYPTOPAY_ENABLED:
                            conn.close(); return self._send(503, {"error": "Crypto payments are not enabled on this server."})
                        rail = (d.get("rail") or "usdt_trc20").strip().lower()
                        if rail not in PAY_WALLETS:
                            conn.close(); return self._send(400, {
                                "error": "Crypto rail not available. Available: " + ", ".join(
                                    "%s (%s on %s)" % (r, PAY_RAILS[r]["token"], PAY_RAILS[r]["network"])
                                    for r in PAY_WALLETS)})
                        order_ref = "CC-" + uuid.uuid4().hex[:12].upper()
                        link, err = pay_create_link(amount, order_ref, rail)
                        if err:
                            conn.close(); return self._send(502, {"error": "payment provider: " + err})
                        cur = conn.execute(
                            "INSERT INTO upgrade_requests(handle,plan,amount,status,created_at,pay_method,pay_link_id,pay_secret,pay_status,pay_rail) "
                            "VALUES(?,?,?,'pending',?,'crypto',?,?,'awaiting_payment',?)",
                            (handle, plan, amount, time.time(), link["id"],
                             link.get("secret"), rail))
                        rid = cur.lastrowid
                        conn.commit(); conn.close()
                        audit("upgrade_requested_crypto",
                              f"{handle}:{plan}:${amount}:{rail}:{link['id']}")
                        pay_url = link.get("url") or pay_checkout_url(link["id"])
                        return self._send(201, {
                            "request": {"id": rid, "handle": handle, "plan": plan,
                                        "plan_name": PLANS[plan]["name"], "amount": amount,
                                        "status": "pending", "pay_method": "crypto",
                                        "pay_link_id": link["id"], "pay_rail": rail,
                                        "pay_token": PAY_RAILS[rail]["token"],
                                        "pay_network": PAY_RAILS[rail]["network"],
                                        "pay_status": "awaiting_payment",
                                        "pay_url": pay_url},
                            "payment": payment_block(),
                            "message": (f"Plan request saved as PENDING. Pay ${amount} in "
                                        f"{PAY_RAILS[rail]['token']} ({PAY_RAILS[rail]['network']}) "
                                        f"through the payment provider: {pay_url} — the payment provider verifies "
                                        f"your payment on-chain, and your plan activates when the "
                                        f"founder confirms receipt. Non-custodial: you pay from your "
                                        f"own wallet. / Paga ${amount} en {PAY_RAILS[rail]['token']} "
                                        f"({PAY_RAILS[rail]['network']}) vía el proveedor de pagos: {pay_url} — "
                                        f"el plan se activa cuando el fundador confirma la recepción.")})
                    cur = conn.execute(
                        "INSERT INTO upgrade_requests(handle,plan,amount,status,created_at) VALUES(?,?,?,'pending',?)",
                        (handle, plan, amount, time.time()))
                    rid = cur.lastrowid
                    conn.commit(); conn.close()
                    audit("upgrade_requested", f"{handle}:{plan}:${amount}")
                    return self._send(201, {
                        "request": {"id": rid, "handle": handle, "plan": plan,
                                    "plan_name": PLANS[plan]["name"], "amount": amount,
                                    "status": "pending", "pay_method": "zelle"},
                        "payment": payment_block(),
                        "message": (f"Plan request saved as PENDING. Send ${amount} for "
                                    f"{PLANS[plan]['name']} and include your handle {handle} "
                                    "in the payment note. Your plan activates when the founder "
                                    "confirms receipt — no card charge, no auto-billing.")})
                if p == "/api/agents/custom":
                    owner = (d.get("owner") or "").strip().lower()
                    name = (d.get("name") or "").strip()
                    desc = (d.get("description") or "").strip()
                    if not conn.execute("SELECT 1 FROM identities WHERE handle=?", (owner,)).fetchone():
                        conn.close(); return self._send(404, {"error": "identity not found"})
                    if not name:
                        conn.close(); return self._send(400, {"error": "agent name required"})
                    info = plan_info(conn, owner)
                    if info["read_only"]:
                        conn.close(); return self._send(402, lock_error(info))
                    if not info["custom_agents"]:
                        conn.close()
                        return self._send(402, {"error": "Custom agents are a Workforce plan feature.",
                                                "paywall": True, "need": "workforce", "plan": info["plan"]})
                    aid = "custom-" + uuid.uuid4().hex[:10]
                    conn.execute("INSERT INTO custom_agents(id,owner,name,description,created_at) VALUES(?,?,?,?,?)",
                                 (aid, owner, name, desc, time.time()))
                    conn.commit(); conn.close()
                    audit("custom_agent_created", f"{owner}:{aid}")
                    return self._send(201, {"agent": {"id": aid, "name": name, "description": desc}})
                if p == "/api/admin/check-pay":
                    if not ADMIN_KEY:
                        conn.close(); return self._send(503, {"error": "admin not configured on this server"})
                    if not self._admin_ok():
                        conn.close(); return self._send(403, {"error": "bad admin key"})
                    try:
                        rid = int(d.get("request_id") or 0)
                    except Exception:
                        rid = 0
                    row = conn.execute("SELECT * FROM upgrade_requests WHERE id=?", (rid,)).fetchone()
                    if not row:
                        conn.close(); return self._send(404, {"error": "request not found"})
                    out = refresh_pay_status(conn, row)
                    conn.commit(); conn.close()
                    return self._send(200, out)
                if p in ("/api/admin/activate", "/api/admin/setplan"):
                    if not ADMIN_KEY:
                        conn.close(); return self._send(503, {"error": "admin not configured on this server"})
                    if not self._admin_ok():
                        conn.close(); return self._send(403, {"error": "bad admin key"})
                    handle = (d.get("handle") or "").strip().lower()
                    if not conn.execute("SELECT 1 FROM identities WHERE handle=?", (handle,)).fetchone():
                        conn.close(); return self._send(404, {"error": "identity not found"})
                    _days = d.get("days")
                    days = int(_days) if _days is not None else 30
                    plan = (d.get("plan") or "").strip().lower()
                    if p == "/api/admin/activate" and not plan:
                        r = conn.execute(
                            "SELECT plan FROM upgrade_requests WHERE handle=? AND status='pending' ORDER BY created_at DESC LIMIT 1",
                            (handle,)).fetchone()
                        if not r:
                            conn.close(); return self._send(400, {"error": "no pending upgrade request and no plan given"})
                        plan = r["plan"]
                    if plan not in PLANS:
                        conn.close(); return self._send(400, {"error": "unknown plan"})
                    if p == "/api/admin/activate":
                        # CRYPTO GATE: an activate that would resolve a pending
                        # CRYPTO request is BLOCKED until the payment provider reports
                        # the link PAID (status re-polled live here). The
                        # founder's tap remains the activation — but never
                        # before the money is verified on-chain by PAY.
                        target = conn.execute(
                            "SELECT * FROM upgrade_requests WHERE handle=? AND plan=? AND status='pending' ORDER BY created_at DESC LIMIT 1",
                            (handle, plan)).fetchone()
                        if target and target["pay_method"] == "crypto" and target["pay_status"] != "paid":
                            rr = refresh_pay_status(conn, target)
                            conn.commit()
                            if rr.get("pay_status") != "paid":
                                conn.close()
                                return self._send(409, {
                                    "error": ("Crypto payment for this request has not settled in "
                                              "the payment provider yet (status: %s). Activation unlocks "
                                              "when PAY reports PAID." % rr.get("pay_status")),
                                    "pay_status": rr.get("pay_status"),
                                    "pay_link_id": target["pay_link_id"]})
                    now = time.time()
                    if plan == "personal" and p == "/api/admin/setplan" and days <= 0:
                        # Manual reset to UNPAID Personal (days=0 on setplan):
                        # free for grandfathered identities; post-trial
                        # read-only for post-cutoff ones. Never deletes data.
                        conn.execute(
                            "INSERT INTO plans(handle,plan,status,activated_at,period_end,updated_at) VALUES(?,?,'personal',NULL,NULL,?) "
                            "ON CONFLICT(handle) DO UPDATE SET plan='personal',status='personal',activated_at=NULL,period_end=NULL,updated_at=excluded.updated_at",
                            (handle, plan, now))
                        period_end = None
                    elif plan == "personal":
                        # PAID Personal activation (founder confirmed the
                        # $9.99 payment): active for `days` (default 30).
                        # A renewal while still active EXTENDS from the
                        # current period end instead of restarting the clock.
                        prev = conn.execute("SELECT * FROM plans WHERE handle=?", (handle,)).fetchone()
                        base = now
                        if prev and prev["plan"] == "personal" and prev["status"] == "active" \
                                and prev["period_end"] and prev["period_end"] > now:
                            base = prev["period_end"]
                        period_end = base + days * 86400
                        conn.execute(
                            "INSERT INTO plans(handle,plan,status,activated_at,period_end,updated_at) VALUES(?,?,'active',?,?,?) "
                            "ON CONFLICT(handle) DO UPDATE SET plan=excluded.plan,status='active',activated_at=excluded.activated_at,period_end=excluded.period_end,updated_at=excluded.updated_at",
                            (handle, plan, now, period_end, now))
                        conn.execute(
                            "UPDATE upgrade_requests SET status='activated', resolved_at=? WHERE handle=? AND plan=? AND status='pending'",
                            (now, handle, plan))
                    else:
                        period_end = now + days * 86400
                        conn.execute(
                            "INSERT INTO plans(handle,plan,status,activated_at,period_end,updated_at) VALUES(?,?,'active',?,?,?) "
                            "ON CONFLICT(handle) DO UPDATE SET plan=excluded.plan,status='active',activated_at=excluded.activated_at,period_end=excluded.period_end,updated_at=excluded.updated_at",
                            (handle, plan, now, period_end, now))
                        conn.execute(
                            "UPDATE upgrade_requests SET status='activated', resolved_at=? WHERE handle=? AND plan=? AND status='pending'",
                            (now, handle, plan))
                    conn.commit()
                    info = plan_info(conn, handle)
                    conn.close()
                    audit("plan_activated" if p == "/api/admin/activate" else "plan_set",
                          f"{handle}:{plan}")
                    return self._send(200, {"ok": True, "plan": info})
                conn.close()
                return self._send(404, {"error": "not found"})
        except Exception as e:
            return self._send(500, {"error": str(e)})

if __name__ == "__main__":
    init_db()
    sweep_guest_rooms()
    sweep_expired_messages()
    threading.Thread(target=_sweeper_loop, daemon=True).start()
    srv = ThreadingHTTPServer(("127.0.0.1", PORT), H)
    print(f"cryptedchat listening on 127.0.0.1:{PORT}", flush=True)
    srv.serve_forever()
