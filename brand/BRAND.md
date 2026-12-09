# CryptedChat — Brand Source of Truth

## The mark: "The Sealed Safe" (adopted 2026-11-25, founder refinement)

The official CryptedChat logo is **a bank safe, encrypted**:

- **The heavy circular safe door** — a thick gold rim with eight dark bolt studs
  around it: the vault, the bank-grade protection, the product's promise.
- **The wheel** — a gold ring with three spokes on the door face: the safe's
  handle, worked by the workforce inside (La Torre's agents live behind this door).
- **The keyhole at the hub, in negative space** — the encryption seal: the hole
  is *empty* because the key never leaves the customer's device; the server
  holds the door, never the key. This is the product in one shape — ciphertext
  only on the server, keys on device.
- **No chat-bubble tail.** A tail variant was drawn and tested at 24px: at
  small sizes it shrank to an unexplained nub and risked reading as a map pin,
  so it was dropped per the founder brief's own rule. "Chat" is carried by the
  wordmark; the mark stays pure safe + keyhole.

Reads at 24px (favicon: gold ring + dark keyhole slot) and at hero size.

## Files

- `logo.svg` — primary symbol (transparent background). Deployed copy:
  `public/logo.svg`, served at `/logo.svg`.
- `favicon.svg` — the symbol on a deep-charcoal rounded tile. Deployed copy:
  `public/favicon.svg`, served at `/favicon.svg`; `public/favicon.png` /
  `public/favicon.ico` are raster fallbacks of the same tile.
- `lockup.svg` — horizontal lockup: symbol + "CryptedChat" wordmark (gold,
  Avenir Next / system sans, 700). In the app the lockup is built live as
  `<img src="/logo.svg">` + the HTML wordmark; this file is the standalone
  reference for external use (demo, payment provider, social).

## Palette (only these)

- Gold accent: `#f2b33d`
- Door face / card charcoal-navy: `#101623`
- Deep background: `#06080e`
- Text: `#eef1f6`, muted `#93a0b4`, lines `#263248`

## Usage

- Header, gate/onboarding hero, Pricing tab, admin page and footer of the app
  carry the mark (shipped 2026-11-25, backups `*.bak-20261125-logo`).
- La Torre (the tower of agent floors) remains the in-app workforce visual —
  it is NOT the logo. The safe is the brand; the tower is the workforce.
- Never recolor the mark outside the palette, never add the bubble tail back,
  never place the transparent mark on a light background without the tile.
