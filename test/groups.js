// Sender Keys group chats (Phase 2, 2026-11-26) verification for CryptedChat.
// Against a running instance WITH direct DB access (VAULT_TEST_DB=<path>,
// node:sqlite — same pattern as test/sealed.js). Asserts:
//   - group creation (creator + roster, cap 50 enforced server-side on
//     create AND add), roster endpoint members-only;
//   - chain distributions ride the pairwise channels as CONTROL
//     envelopes and are consumed into each member's receiving state;
//   - 3-member round-trip: messages in ALL directions decrypt on ALL
//     members with verified in-group authorship;
//   - authorship: a group message with a forged `from` (and one with a
//     transplanted signature) is REJECTED by recipients and burns no
//     chain state;
//   - removal: the removed member's posting token is REVOKED (post
//     403), reads + roster 403; remaining members ROTATE (new chainId);
//     the removed member CANNOT decrypt a post-removal message —
//     cryptographic assert against their full stored state — and
//     remaining members REJECT messages on the rotated-away old chain;
//   - non-member 403 on roster / read / post / token-mint;
//   - the disappearing-text endpoint stays peer-only (400 on a group).
// Usage: VAULT_TEST_DB=/tmp/.../vault.db node test/groups.js <baseURL> <tag>
require("../public/crypto.js");
require("../public/ratchet.js");
require("../public/groups.js");
const VC = globalThis.VaultCrypto, VG = globalThis.VaultGroups;
const base = process.argv[2];
const tag = (process.argv[3] || "gr" + Date.now().toString(36)).toLowerCase();
const A = "@ga-" + tag, B = "@gb-" + tag, C = "@gc-" + tag, X = "@gx-" + tag;
let fails = 0;
const check = (name, cond, extra = "") => { console.log((cond ? "PASS" : "FAIL") + "  " + name + (extra ? " — " + extra : "")); if (!cond) fails++; };

async function api(path, method, body, expectErr) {
  const r = await fetch(base + path, { method, headers: { "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
  const d = await r.json().catch(() => ({}));
  if (!expectErr && !r.ok) throw new Error(path + " -> " + r.status + " " + (d.error || ""));
  return { status: r.status, d };
}
async function makeIdentity(handle) {
  const keys = await VC.generateIdentityKeys();
  const fp = await VC.fingerprintOf(keys.pub);
  await api("/api/identities", "POST", { handle, fingerprint: fp, publicKey: keys.pub });
  return { handle, keys, pairSeen: new Set(), groups: {} };
}
async function getToken(cid, handle, expectErr) {
  const t = await api("/api/conversations/token", "POST", { conversationId: cid, participant: handle }, expectErr);
  return t;
}
const members = {};
let gid = null;

function gstate(m) {
  if (!m.groups[gid]) m.groups[gid] = { mine: null, recv: VG.newRecvState(), seen: new Set(), got: {} };
  return m.groups[gid];
}
async function memberRotate(m, roster) {
  const gs = gstate(m);
  gs.mine = await VG.newChain();
  const pt = VG.distributionPlaintext(gs.mine, gid, m.handle);
  VG.registerDistribution(gs.recv, VG.parseDistribution(pt)); // I hold my own chain too
  for (const h of roster) {
    if (h === m.handle) continue;
    const target = members[h];
    const conv = await api("/api/conversations", "POST", { a: m.handle, b: h, kind: "peer" });
    const key = await VC.sharedKey(m.keys.priv, target.keys.pub);
    const sealed = await VC.encryptText(key, VC.wrapSealed(pt, m.handle));
    const tok = (await getToken(conv.d.id, m.handle)).d.postingToken;
    const r = await api("/api/messages", "POST", { conversationId: conv.d.id, token: tok, ciphertext: sealed.ciphertext, iv: sealed.iv });
    if (r.status !== 201) throw new Error("distribution post failed: " + r.status);
  }
}
async function collectDist(fromM, toM) {
  const conv = await api("/api/conversations", "POST", { a: fromM.handle, b: toM.handle, kind: "peer" });
  const key = await VC.sharedKey(toM.keys.priv, fromM.keys.pub);
  const r = await api("/api/messages?conversationId=" + conv.d.id + "&participant=" + encodeURIComponent(toM.handle));
  for (const msg of r.d.messages) {
    if (toM.pairSeen.has(msg.id)) continue;
    toM.pairSeen.add(msg.id);
    const raw = await VC.decryptText(key, msg.ciphertext, msg.iv);
    if (raw === null) continue;
    const un = VC.unwrapSealed(raw);
    const pt = (un && !un.invalid) ? un.body : raw;
    if (VG.isControl(pt)) {
      const dist = VG.parseDistribution(pt);
      if (dist && dist.group === gid) VG.registerDistribution(gstate(toM).recv, dist);
    }
  }
}
async function collectAll() {
  for (const f of Object.values(members)) for (const t of Object.values(members))
    if (f !== t) await collectDist(f, t);
}
async function groupSend(m, text) {
  const gs = gstate(m);
  const env = await VG.groupEncrypt(gs.mine, gid, m.handle, text);
  const tok = (await getToken(gid, m.handle)).d.postingToken;
  const r = await api("/api/messages", "POST", { conversationId: gid, token: tok, ciphertext: VG.envelopeToWire(env), iv: env.iv });
  if (r.status !== 201) throw new Error("group post failed: " + r.status + " " + (r.d.error || ""));
  return r.d.id;
}
async function groupRecvAll(m) {
  const gs = gstate(m);
  const r = await api("/api/messages?conversationId=" + gid + "&participant=" + encodeURIComponent(m.handle));
  for (const msg of r.d.messages) {
    if (gs.seen.has(msg.id) || !VG.isGroupWire(msg.ciphertext)) continue;
    gs.seen.add(msg.id);
    const env = VG.wireToEnvelope(msg.ciphertext);
    gs.got[msg.id] = env ? await VG.groupDecrypt(gs.recv, env, gid) : null;
  }
  return gs.got;
}

(async () => {
  const DB = process.env.VAULT_TEST_DB;
  if (!DB) { console.error("VAULT_TEST_DB env required (DB-inspection assertions are part of this suite)"); process.exit(2); }
  const { DatabaseSync } = require("node:sqlite");
  const db = new DatabaseSync(DB, { readOnly: true });
  const dbAll = (sql, ...ps) => db.prepare(sql).all(...ps);

  const a = await makeIdentity(A), b = await makeIdentity(B), c = await makeIdentity(C), x = await makeIdentity(X);
  members[A] = a; members[B] = b; members[C] = c; members[X] = x;

  /* ---- creation + roster ---- */
  const bad = await api("/api/groups", "POST", { creator: A, name: "Nope", members: [B, "@ghost-" + tag] }, true);
  check("creating a group with a nonexistent member is refused (404)", bad.status === 404);
  const g = await api("/api/groups", "POST", { creator: A, name: "Crew " + tag, members: [B, C] });
  gid = g.d.id;
  check("group created: kind=group, roster = creator + 2, creator got a posting token",
    !!gid && g.d.kind === "group" && JSON.stringify(g.d.members) === JSON.stringify([A, B, C]) &&
    typeof g.d.postingToken === "string" && g.d.postingToken.length === 64);
  const rosterB = await api("/api/groups/roster?conversationId=" + gid + "&participant=" + encodeURIComponent(B));
  check("member can read the roster (3 members, creator named)",
    rosterB.d.count === 3 && rosterB.d.creator === A && rosterB.d.members.includes(C));
  const rosterX = await api("/api/groups/roster?conversationId=" + gid + "&participant=" + encodeURIComponent(X), "GET", null, true);
  check("non-member roster read is 403", rosterX.status === 403);
  const listB = await api("/api/conversations?participant=" + encodeURIComponent(B));
  const gInList = (listB.d.conversations || []).find((v) => v.id === gid);
  check("group appears in a member's conversation list WITH its roster",
    !!gInList && gInList.kind === "group" && (gInList.members || []).length === 3);
  check("DB: group_members holds exactly the roster; messages table still has NO sender column",
    dbAll("SELECT handle FROM group_members WHERE conversation_id=?", gid).length === 3 &&
    !dbAll("PRAGMA table_info(messages)").map((r) => r.name).includes("sender"));

  /* ---- non-member access ---- */
  const readX = await api("/api/messages?conversationId=" + gid + "&participant=" + encodeURIComponent(X), "GET", null, true);
  check("non-member read is 403", readX.status === 403);
  const tokX = await getToken(gid, X, true);
  check("non-member cannot mint a group posting token (403)", tokX.status === 403);
  const postX = await api("/api/messages", "POST", { conversationId: gid, token: "f".repeat(64), ciphertext: "Y2lwaA==", iv: "aXY=" }, true);
  check("non-member post is 403", postX.status === 403);

  /* ---- distributions over the pairwise channels ---- */
  const roster = [A, B, C];
  await memberRotate(a, roster); await memberRotate(b, roster); await memberRotate(c, roster);
  await collectAll();
  check("distributions landed: every member holds all 3 sending chains",
    [a, b, c].every((m) => Object.keys(gstate(m).recv.byMember).length === 3),
    "A:" + Object.keys(gstate(a).recv.byMember).length + " B:" + Object.keys(gstate(b).recv.byMember).length + " C:" + Object.keys(gstate(c).recv.byMember).length);

  /* ---- round-trip in all directions ---- */
  const idA = await groupSend(a, "GRP-A-" + tag);
  const idB = await groupSend(b, "GRP-B-" + tag);
  const idC = await groupSend(c, "GRP-C-" + tag);
  for (const m of [a, b, c]) await groupRecvAll(m);
  const rt = (m, id, body, from) => { const g0 = gstate(m).got[id]; return !!g0 && g0.body === body && g0.from === from; };
  check("round-trip: A's message decrypts with verified authorship on B and C",
    rt(b, idA, "GRP-A-" + tag, A) && rt(c, idA, "GRP-A-" + tag, A));
  check("round-trip: B's message decrypts with verified authorship on A and C",
    rt(a, idB, "GRP-B-" + tag, B) && rt(c, idB, "GRP-B-" + tag, B));
  check("round-trip: C's message decrypts with verified authorship on A and B",
    rt(a, idC, "GRP-C-" + tag, C) && rt(b, idC, "GRP-C-" + tag, C));
  check("round-trip: each sender also reads their own message (own chain held)",
    rt(a, idA, "GRP-A-" + tag, A) && rt(b, idB, "GRP-B-" + tag, B) && rt(c, idC, "GRP-C-" + tag, C));

  /* ---- authorship forgery ---- */
  const gsA = gstate(a);
  const forgedEnv = await VG.groupEncrypt(gsA.mine, gid, A, "FORGED-" + tag);
  const forgedId = await (async () => {
    forgedEnv.from = B; // claim B wrote it — signature + chain binding both break
    const tok = (await getToken(gid, A)).d.postingToken;
    const r = await api("/api/messages", "POST", { conversationId: gid, token: tok, ciphertext: VG.envelopeToWire(forgedEnv), iv: forgedEnv.iv });
    return r.d.id;
  })();
  const transplantEnv = await VG.groupEncrypt(gsA.mine, gid, A, "TRANSPLANT-" + tag);
  const transplantId = await (async () => {
    const donor = await VG.groupEncrypt(gsA.mine, gid, A, "DONOR-" + tag);
    transplantEnv.sig = donor.sig; // a REAL signature — of a different message
    const tok = (await getToken(gid, A)).d.postingToken;
    const r1 = await api("/api/messages", "POST", { conversationId: gid, token: tok, ciphertext: VG.envelopeToWire(transplantEnv), iv: transplantEnv.iv });
    const r2 = await api("/api/messages", "POST", { conversationId: gid, token: tok, ciphertext: VG.envelopeToWire(donor), iv: donor.iv });
    return { t: r1.d.id, dnr: r2.d.id };
  })();
  await groupRecvAll(b);
  check("forged `from` group message is REJECTED by recipients (authorship verification)",
    gstate(b).got[forgedId] === null);
  check("transplanted-signature group message is REJECTED by recipients",
    gstate(b).got[transplantId.t] === null);
  const afterId = await groupSend(a, "AFTER-FORGERY-" + tag);
  await groupRecvAll(b);
  check("rejections burned no chain state — the next genuine message decrypts (skipped keys)",
    rt(b, afterId, "AFTER-FORGERY-" + tag, A) && rt(b, transplantId.dnr, "DONOR-" + tag, A));

  /* ---- disappearing timer stays peer-only ---- */
  const dis = await api("/api/conversations/disappear", "POST", { conversationId: gid, participant: A, seconds: 3600 }, true);
  check("disappearing-text timer refuses group conversations (400, peer-only feature)", dis.status === 400);

  /* ---- removal: token revocation + rotation + cryptographic exclusion ---- */
  const oldChainA = JSON.parse(JSON.stringify(gsA.mine)); // A's pre-rotation chain (full key state)
  const oldChainIdA = gsA.mine.chainId;
  const tokC = (await getToken(gid, C)).d.postingToken;   // C's live token, captured pre-removal
  const remByB = await api("/api/groups/members", "POST", { conversationId: gid, by: B, handle: C, action: "remove" }, true);
  check("non-creator cannot change the roster (403)", remByB.status === 403);
  const rem = await api("/api/groups/members", "POST", { conversationId: gid, by: A, handle: C, action: "remove" });
  check("creator removes a member; their group posting tokens are revoked server-side",
    rem.status === 200 && rem.d.tokens_revoked >= 1 && !rem.d.members.includes(C),
    "tokens_revoked=" + (rem.d.tokens_revoked));
  check("DB: removed member has NO posting-token rows left for the group",
    dbAll("SELECT * FROM conversation_tokens WHERE conversation_id=? AND handle=?", gid, C).length === 0);
  const postC = await api("/api/messages", "POST", { conversationId: gid, token: tokC, ciphertext: "Y2lwaA==", iv: "aXY=" }, true);
  check("removed member's post attempt is 403 (token revoked)", postC.status === 403);
  const readC = await api("/api/messages?conversationId=" + gid + "&participant=" + encodeURIComponent(C), "GET", null, true);
  check("removed member's reads are 403", readC.status === 403);
  const rosterC = await api("/api/groups/roster?conversationId=" + gid + "&participant=" + encodeURIComponent(C), "GET", null, true);
  check("removed member's roster read is 403", rosterC.status === 403);

  // Remaining members rotate on the membership change (roster now [A,B];
  // distributions go ONLY to remaining members — C receives nothing new).
  await memberRotate(a, [A, B]);
  await memberRotate(b, [A, B]);
  await collectDist(a, b); await collectDist(b, a);
  check("rotation on membership change actually changed A's chain (new chainId + key)",
    gstate(a).mine.chainId !== oldChainIdA && gstate(a).mine.ck !== oldChainA.ck);
  const postRemId = await groupSend(a, "POST-REMOVAL-" + tag);
  await groupRecvAll(b);
  check("post-removal message decrypts for a remaining member", rt(b, postRemId, "POST-REMOVAL-" + tag, A));
  // THE headline assert: C tries to decrypt the post-removal message
  // with their FULL stored state (every chain key they ever received).
  const rawForC = await (async () => {
    // fetch the stored row the way any holder of the ciphertext could
    const rows = dbAll("SELECT ciphertext FROM messages WHERE id=?", postRemId);
    return rows.length ? VG.wireToEnvelope(rows[0].ciphertext) : null;
  })();
  const cAttempt = rawForC ? await VG.groupDecrypt(gstate(c).recv, rawForC, gid) : "no-row";
  check("CRYPTOGRAPHIC: removed member CANNOT decrypt the post-removal message with their full stored state",
    cAttempt === null);
  // And remaining members reject messages on A's rotated-away OLD chain.
  const oldEnv = await VG.groupEncrypt(oldChainA, gid, A, "OLD-CHAIN-" + tag);
  const oldId = await (async () => {
    const tok = (await getToken(gid, A)).d.postingToken;
    const r = await api("/api/messages", "POST", { conversationId: gid, token: tok, ciphertext: VG.envelopeToWire(oldEnv), iv: oldEnv.iv });
    return r.d.id;
  })();
  await groupRecvAll(b);
  check("remaining members REJECT messages on the removed/rotated-away old chain",
    gstate(b).got[oldId] === null);

  /* ---- cap 50, enforced on create AND add ---- */
  const capMembers = [];
  for (let i = 0; i < 49; i++) {
    const h = "@cap" + i + "-" + tag;
    const m = await makeIdentity(h);
    members[h] = m; capMembers.push(h);
  }
  const capG = await api("/api/groups", "POST", { creator: A, name: "Cap " + tag, members: capMembers });
  check("a 50-member group (creator + 49) is allowed", capG.status === 201 && (capG.d.members || []).length === 50);
  const capAdd = await api("/api/groups/members", "POST", { conversationId: capG.d.id, by: A, handle: X, action: "add" }, true);
  check("adding a 51st member is refused (400)", capAdd.status === 400);
  const capCreate = await api("/api/groups", "POST", { creator: A, name: "TooBig " + tag, members: capMembers.concat([X]) }, true);
  check("creating a 51-member group is refused (400)", capCreate.status === 400);

  /* ---- client wiring (static) ---- */
  const home = await (await fetch(base + "/")).text();
  check("client ships the group UI (creation card, Sender Keys label, groups.js)",
    home.includes("New group") && home.includes("Sender Keys") && home.includes("/groups.js") && home.includes("vaultGroupsV1"));
  const gjs = await (await fetch(base + "/groups.js")).text();
  check("server serves the Sender Keys module", gjs.includes("VaultGroups") && gjs.includes("CCGRPCTL1"));

  db.close();
  console.log(fails === 0 ? "ALL CHECKS PASSED" : fails + " CHECK(S) FAILED");
  process.exit(fails ? 1 : 0);
})().catch((e) => { console.error("ERROR", e.stack || e.message); process.exit(2); });
