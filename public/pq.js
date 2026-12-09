// CryptedChat — post-quantum loader.
// Loads the VENDORED ML-KEM-768 implementation (public/vendor/mlkem.js,
// @noble/post-quantum — see vendor/NOTICE.md) from our own origin only.
// Exposes window.PQKEM = { ready: Promise<boolean>, ok, ml_kem768 }.
// If the module fails to load, ok=false and sessions use classical X3DH only;
// the UI and /security page state the hybrid status honestly.
(function (g) {
  let mod = null;
  const ready = import("/vendor/mlkem.js")
    .then((m) => { mod = m; return !!(m && m.ml_kem768); })
    .catch(() => false);
  g.PQKEM = {
    ready,
    get ok() { return !!mod; },
    get ml_kem768() { return mod ? mod.ml_kem768 : null; },
  };
})(typeof window !== "undefined" ? window : globalThis);
