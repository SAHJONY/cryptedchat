// Anonymous GUEST ROOM verification for CryptedChat against a live base URL.
// Two independent contexts (A = creator, B = guest via link) share ONLY the
// room key from the link fragment — exactly like two real browsers.
// Usage: node guest.js <baseURL> <tag>
// DB assertions (ciphertext-only storage, expiry sweep) run when
// VAULT_TEST_DB=<path to vault.db> is set, same pattern as paywall.js.
require("../public/crypto.js");
const VC = globalThis.VaultCrypto;
const base = process.argv[2];
const tag = process.argv[3] || "g" + Date.now().toString(36);
let fails = 0;
const check = (name, cond, extra = "") => { console.log((cond ? "PASS" : "FAIL") + "  " + name + (extra ? " — " + extra : "")); if (!cond) fails++; };

async function api(path, method, body) {
  const r = await fetch(base + path, { method, headers: { "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
  const d = await r.json().catch(() => ({}));
  return { status: r.status, d };
}
const TEST_DB = process.env.VAULT_TEST_DB || "";
function dbAll(sql, param) {
  const { execFileSync } = require("child_process");
  const out = execFileSync("python3", ["-c",
    "import sqlite3,sys,json; c=sqlite3.connect(sys.argv[1]); print(json.dumps(c.execute(sys.argv[2],(sys.argv[3],)).fetchall()))",
    TEST_DB, sql, String(param)]).toString();
  return JSON.parse(out);
}
function dbExec(sql, a, b) {
  const { execFileSync } = require("child_process");
  execFileSync("python3", ["-c",
    "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute(sys.argv[2],(float(sys.argv[3]),sys.argv[4])); c.commit()",
    TEST_DB, sql, String(a), String(b)]);
}

(async () => {
  const nowS = Date.now() / 1000;
  // ---- CREATE (no account anywhere in this test) ----
  const rk = await VC.generateRoomKey();
  check("room key generated in the browser context (43-char fragment key)", typeof rk.keyB64 === "string" && rk.keyB64.length === 43);
  let r = await api("/api/guest/rooms", "POST", {});
  check("room created without any account", r.status === 201 && /^[a-f0-9]{32}$/.test(r.d.roomId || ""), r.d.roomId || "");
  const roomId = r.d.roomId, creatorToken = r.d.creatorToken;
  check("expiry is ~24h out", r.d.expiresAt > nowS + 23 * 3600 && r.d.expiresAt < nowS + 24 * 3600 + 120,
    "expiresAt-now=" + Math.round(r.d.expiresAt - nowS) + "s");

  // ---- JOIN via link (room id + fragment key), throwaway names ----
  r = await api("/api/guest/rooms/" + roomId + "/join", "POST", { name: "Guest-CRTR" });
  check("creator joins with a throwaway name", r.status === 201 && !!r.d.participantToken && r.d.name === "Guest-CRTR");
  const tokA = r.d.participantToken;
  r = await api("/api/guest/rooms/" + roomId + "/join", "POST", { name: "" });
  check("second guest joins; blank name auto-suggested (Guest-XXXX)", r.status === 201 && /^Guest-[A-F0-9]{4}$/.test(r.d.name || ""), r.d.name || "");
  const tokB = r.d.participantToken, nameB = r.d.name;

  r = await api("/api/guest/rooms/" + roomId, "GET");
  check("room info refused without a participant token (403)", r.status === 403);
  r = await api("/api/guest/rooms/" + roomId + "?token=deadbeef", "GET");
  check("room info refused with a bogus token (403)", r.status === 403);
  r = await api("/api/guest/rooms/" + roomId + "?token=" + encodeURIComponent(tokB), "GET");
  check("room info shows 2 participants + time left", r.status === 200 && r.d.count === 2 && r.d.secondsLeft > 23 * 3600,
    (r.d.participants || []).join(","));

  // ---- CHAT: A posts sealed, B decrypts with the link key ----
  const marker = "GUEST-SECRET-" + tag + ": meet at the dock at nine";
  const sealed = await VC.encryptText(rk.key, marker);
  check("sealed payload carries no plaintext", !sealed.ciphertext.includes(marker) && sealed.ciphertext.length > 20);
  r = await api("/api/guest/rooms/" + roomId + "/messages", "POST", { token: tokA, ciphertext: sealed.ciphertext, iv: sealed.iv });
  check("guest A posts a sealed message", r.status === 201);
  r = await api("/api/guest/rooms/" + roomId + "/messages", "POST", { token: "deadbeef", ciphertext: sealed.ciphertext, iv: sealed.iv });
  check("posting refused for a non-participant (403)", r.status === 403);
  r = await api("/api/guest/rooms/" + roomId + "/messages", "POST", { token: tokA, ciphertext: "A".repeat(70000), iv: sealed.iv });
  check("oversized message refused (400 size cap)", r.status === 400);

  r = await api("/api/guest/rooms/" + roomId + "/messages?token=" + encodeURIComponent(tokB), "GET");
  const m = (r.d.messages || [])[(r.d.messages || []).length - 1];
  check("guest B fetched ciphertext only from the server", !!m && m.ciphertext === sealed.ciphertext && !JSON.stringify(m).includes(marker));
  const plainB = m && await VC.decryptText(rk.key, m.ciphertext, m.iv);
  check("guest B decrypted with the LINK key", plainB === marker, JSON.stringify(plainB));
  const wrongKey = await VC.generateRoomKey();
  const plainW = m && await VC.decryptText(wrongKey.key, m.ciphertext, m.iv);
  check("a wrong-key client cannot decrypt", plainW === null);

  if (TEST_DB) {
    const rows = dbAll("SELECT ciphertext FROM guest_messages WHERE room_id=?", roomId);
    check("DB holds ciphertext only (plaintext absent at rest)", rows.length === 1 && rows[0][0] === sealed.ciphertext && !rows[0][0].includes(marker));
  } else {
    console.log("SKIP  DB ciphertext-at-rest check (set VAULT_TEST_DB to run it)");
  }

  // ---- BURN ----
  r = await api("/api/guest/rooms/" + roomId + "/burn", "POST", { creatorToken: "wrong-token" });
  check("burn refused with a wrong creator token (403)", r.status === 403);
  r = await api("/api/guest/rooms/" + roomId + "/burn", "POST", { creatorToken });
  check("creator burns the room", r.status === 200 && r.d.burned === true);
  r = await api("/api/guest/rooms/" + roomId + "/messages?token=" + encodeURIComponent(tokA), "GET");
  check("after burn, messages are gone (404)", r.status === 404);
  r = await api("/api/guest/rooms/" + roomId + "/join", "POST", { name: "Guest-LATE" });
  check("after burn, joining is impossible (404)", r.status === 404);
  if (TEST_DB) {
    check("after burn, DB rows are wiped", dbAll("SELECT id FROM guest_messages WHERE room_id=?", roomId).length === 0 &&
      dbAll("SELECT id FROM guest_rooms WHERE id=?", roomId).length === 0);
  }

  // ---- PARTICIPANT CAP (20) ----
  r = await api("/api/guest/rooms", "POST", {});
  const room2 = r.d.roomId;
  let joined = 0;
  for (let i = 0; i < 20; i++) {
    const jr = await api("/api/guest/rooms/" + room2 + "/join", "POST", { name: "Guest-C" + String(i).padStart(2, "0") });
    if (jr.status === 201) joined++;
  }
  check("20 guests can join a room", joined === 20, joined + "/20");
  r = await api("/api/guest/rooms/" + room2 + "/join", "POST", { name: "Guest-C21" });
  check("21st guest refused — room full (403)", r.status === 403, r.d.error || "");

  // ---- EXPIRY: backdated room is inaccessible AND swept ----
  if (TEST_DB) {
    r = await api("/api/guest/rooms", "POST", {});
    const room3 = r.d.roomId, ct3 = r.d.creatorToken;
    const jr = await api("/api/guest/rooms/" + room3 + "/join", "POST", { name: "Guest-OLD1" });
    const tok3 = jr.d.participantToken;
    const sealed3 = await VC.encryptText(rk.key, "GUEST-EXPIRY-" + tag);
    await api("/api/guest/rooms/" + room3 + "/messages", "POST", { token: tok3, ciphertext: sealed3.ciphertext, iv: sealed3.iv });
    dbExec("UPDATE guest_rooms SET expires_at=? WHERE id=?", nowS - 60, room3);
    r = await api("/api/guest/rooms/" + room3 + "?token=" + encodeURIComponent(tok3), "GET");
    check("expired room is inaccessible (404)", r.status === 404);
    check("expired room + its messages are swept from the DB",
      dbAll("SELECT id FROM guest_rooms WHERE id=?", room3).length === 0 &&
      dbAll("SELECT id FROM guest_messages WHERE room_id=?", room3).length === 0 &&
      dbAll("SELECT room_id FROM guest_participants WHERE room_id=?", room3).length === 0);
    void ct3;
  } else {
    console.log("SKIP  expiry/sweep checks (set VAULT_TEST_DB to run them)");
  }

  console.log(fails === 0 ? "ALL GUEST CHECKS PASSED" : fails + " CHECK(S) FAILED");
  process.exit(fails ? 1 : 0);
})().catch(e => { console.error("ERROR", e.message); process.exit(2); });
