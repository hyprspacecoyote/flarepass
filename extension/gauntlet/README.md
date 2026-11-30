# Autofill & passkey gauntlet

`npm run gauntlet` builds the extension, then loads the **real** `dist/chrome` MV3 package into
headless Chromium (Playwright, new headless) and runs every fixture in `fixtures.ts`.
`GAUNTLET_ONLY=P03,D63 npm run gauntlet:run` runs a subset; `GAUNTLET_DEBUG=1` prints page
console + DOM on failure. The matrix is written to `gauntlet/last-run.md` (git-ignored).

Nothing in the extension is test-aware:

- The background store hydrates a real encrypted vault (AES-GCM items, session key) and saves
  through a mock Worker API on `127.0.0.1`; Save/Update banners are proven by decrypting the PUT.
- Fixture origins (`https://accounts.acme-bank.com`, `https://evil.github.io`, …) are served by
  request interception, so real origin, PSL and frame rules apply with no network.
- The closed-shadow inline menu and banner are driven with CDP `DOM.getDocument({pierce:true})`
  coordinates and trusted mouse clicks.
- Login fixtures assert the **framework's own state** at submit (React `useState`, Vue `v-model`,
  Svelte `bind:value`, Angular `ngModel`, Lit properties), not DOM `.value`.
- Passkey fixtures verify attestation (rpIdHash, flags, AAGUID, clientData) and ECDSA assertion
  signatures in Node; native fallbacks run against a CDP virtual authenticator.

| Kind | Meaning |
|---|---|
| `positive` | Must detect, fill, save, or sign correctly. |
| `decoy` | Non-login form on a site **with** saved credentials: every field is focused and typed into, a fill is forced, the form is submitted. 0 overlays, 0 changed values, 0 banners. |
| `security` | Look-alike/PSL/punycode hosts, HTTP downgrade, cross-site/clickjacking/sandboxed iframes, bad RP IDs: Flarepass must refuse. |
| `ceiling` | A browser-enforced limit, proven rather than skipped. |

Ceiling: a canvas-rendered login (Flutter CanvasKit style) has no DOM text control in any tree
(light, open/closed shadow, frames), so no content script can fill it; the fixture asserts exactly that.

Policy (not a browser limit): same-site but cross-origin iframes (`login.example.com` inside
`www.example.com`) are not filled, by design.
