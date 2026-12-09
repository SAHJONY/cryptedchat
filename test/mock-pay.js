// Minimal payment-provider stub for OFFLINE vault tests (not a real provider).
// Implements just the public payment-link surface the vault uses:
//   POST /api/public/payment-links        -> 201 link view + one-time secret
//   GET  /api/public/payment-links/:id    -> link view (status open|paid)
//   POST /__set {id, status, paymentRef}  -> test control: flip a link's status
// Run:  node test/mock-pay.js 8799
// Then start the vault with VAULT_PAY_API_BASE=http://127.0.0.1:8799 and run
// test/paywall.js with the same VAULT_PAY_API_BASE in its environment.
const http = require("http");
const port = parseInt(process.argv[2] || "8799", 10);
const links = new Map();
let n = 0;
const server = http.createServer((req, res) => {
  let raw = "";
  req.on("data", c => raw += c);
  req.on("end", () => {
    const send = (code, obj) => { res.writeHead(code, { "Content-Type": "application/json" }); res.end(JSON.stringify(obj)); };
    let body = {};
    try { body = JSON.parse(raw || "{}"); } catch (e) {}
    const u = new URL(req.url, "http://x");
    if (req.method === "POST" && u.pathname === "/api/public/payment-links") {
      if (!body.business || !body.amount) return send(400, { error: "business + amount required" });
      if (!body.wallet) return send(201, { id: "pl_mock_testnet", status: "open", network: "testnet", mode: "simulated" });
      const id = "pl_mock" + (++n).toString(36) + Date.now().toString(36);
      const link = { id, business: body.business, amount: Number(body.amount), currency: "USD",
        rail: body.rail || "usdt_trc20", status: "open", paymentRef: null,
        wallet: body.wallet, orderRef: body.orderRef || null,
        mode: "verified", network: "mainnet",
        url: "https://example.com/pay/#/pagar/" + id, secret: "mocksecret-" + id };
      links.set(id, link);
      return send(201, link);
    }
    const m = u.pathname.match(/^\/api\/public\/payment-links\/([^/]+)$/);
    if (req.method === "GET" && m) {
      const l = links.get(m[1]);
      if (!l) return send(404, { error: "not found" });
      const { secret, ...view } = l;
      return send(200, view);
    }
    if (req.method === "POST" && u.pathname === "/__set") {
      const l = links.get(body.id);
      if (!l) return send(404, { error: "not found" });
      if (body.status) l.status = body.status;
      if (body.paymentRef) l.paymentRef = body.paymentRef;
      return send(200, { ok: true, id: l.id, status: l.status });
    }
    return send(404, { error: "no route" });
  });
});
server.listen(port, "127.0.0.1", () => console.log("mock-pay listening on 127.0.0.1:" + port));
