/**
 * Gauntlet fixture catalog.
 *
 *  positive  – Flarepass MUST detect, fill (framework state, not just DOM), save, or sign.
 *  decoy     – non-login forms on a site WITH saved credentials: 0 overlays, 0 fills, 0 banners.
 *  security  – hostile origin / framing patterns: Flarepass MUST refuse.
 *  ceiling   – a documented browser-enforced limit; the fixture proves the exact behavior.
 */
import { createHash, webcrypto } from "node:crypto";
import { decode as cborDecode } from "cbor-x";
import { assert, credFor, currentTotp, eq, type Cred, type Match, type T } from "./harness.js";

export type Kind = "positive" | "decoy" | "security" | "ceiling";

export interface Fixture {
  id: string;
  kind: Kind;
  category: string;
  title: string;
  /** Registrable site seeded with credFor(site) unless seed === false. */
  site: string;
  seed?: boolean;
  /** Overrides credFor(site) for the seeded item. */
  cred?: Cred;
  pages: Record<string, string>;
  entry: string;
  run(t: T, f: Fixture): Promise<void>;
}

const doc = (title: string, body: string, head = "") =>
  `<!doctype html><html><head><meta charset="utf-8"><title>${title}</title>${head}<style>body{font:14px system-ui;margin:24px} input{display:block;margin:4px 0 10px;padding:4px;width:260px} label{display:block}</style></head><body>${body}</body></html>`;

interface FieldSpec {
  key: string;
  type?: string;
  name?: string;
  id?: string;
  autocomplete?: string;
  label?: string;
  placeholder?: string;
  attrs?: Record<string, string>;
}
interface Spec {
  title: string;
  steps: Array<{ title?: string; fields: FieldSpec[]; button: string }>;
  formless?: boolean;
  lazy?: boolean;
  delayMs?: number;
}
const fwPage = (fw: string, spec: Spec, extraBody = "") =>
  doc(spec.title, `${extraBody}<div id="app"></div><script src="/__fx/${fw}.js"></script><script>VW_mount('#app', ${JSON.stringify(spec)})</script>`);

// Vanilla "state store" that only trusts input/change events (no DOM reads at submit time).
const VANILLA_STATE = `<script>
window.__state = {};
document.addEventListener('input', e => { const el = e.composedPath()[0]; if (el && el.dataset && el.dataset.k) __state[el.dataset.k] = el.value; }, true);
document.addEventListener('change', e => { const el = e.composedPath()[0]; if (el && el.dataset && el.dataset.k) __state[el.dataset.k] = el.value; }, true);
function vwSubmit(e){ if (e) e.preventDefault(); window.__submitted = { ...__state }; return false; }
</script>`;

const EMAIL: FieldSpec = { key: "user", type: "email", name: "email", autocomplete: "username", label: "Email" };
const PASS: FieldSpec = { key: "pass", type: "password", name: "password", autocomplete: "current-password", label: "Password" };

// ---------------------------------------------------------------------------
// Shared flows
// ---------------------------------------------------------------------------
interface LoginFlow {
  user?: Match;
  pass: Match;
  submit: Match;
  frame?: string;
  userKey?: string;
  passKey?: string;
  /** Field to focus to open the overlay (default: user, else pass). */
  focus?: Match;
  expectUserFilled?: boolean;
}

async function loginFlow(t: T, f: Fixture, o: LoginFlow): Promise<void> {
  const cred = f.cred ?? credFor(f.site);
  await t.goto(f.entry);
  await t.click(o.focus ?? o.user ?? o.pass);
  await t.pick(cred.username);
  if (o.user && o.expectUserFilled !== false) eq(await t.value(o.user), cred.username, "DOM username");
  eq(await t.value(o.pass), cred.password, "DOM password");
  await t.click(o.submit);
  const s = await t.submitted(o.frame);
  if (o.user && o.expectUserFilled !== false) eq(s[o.userKey ?? "user"], cred.username, "framework state username");
  eq(s[o.passKey ?? "pass"], cred.password, "framework state password");
  await t.expectNoBanner(500);
}

async function fwLogin(t: T, f: Fixture, frame?: string): Promise<void> {
  await loginFlow(t, f, { user: { name: "email" }, pass: { name: "password" }, submit: { tag: "button" }, frame });
}

async function multiStep(
  t: T,
  f: Fixture,
  user: Match,
  pass: Match,
  otp: Match | null,
  button: Match = { tag: "button" },
): Promise<void> {
  const cred = f.cred ?? credFor(f.site);
  await t.goto(f.entry);
  await t.click(user);
  await t.pick(cred.username);
  eq(await t.value(user), cred.username, "step1 DOM username");
  await t.click(button);
  await t.click(pass);
  await t.pick(cred.username);
  eq(await t.value(pass), cred.password, "step2 DOM password");
  await t.click(button);
  if (otp) {
    await t.click(otp);
    await t.pick(cred.username);
    await t.click(button);
  }
  const s = await t.submitted();
  eq(s.user, cred.username, "state username");
  eq(s.pass, cred.password, "state password");
  if (otp) {
    const codes = await currentTotp();
    assert(codes.includes(s.otp ?? ""), `state otp ${s.otp} not a valid TOTP (${codes.join(",")})`);
  }
}

/** Decoy check: focus every field, force a login fill, submit — nothing may react. */
async function decoy(t: T, f: Fixture, submit: Match | null = { tag: "button" }): Promise<void> {
  await t.goto(f.entry);
  const nodes = (await t.tree()).filter((u) => !u.inVw && (u.node.nodeName === "INPUT" || u.node.nodeName === "TEXTAREA"));
  const fields = nodes.filter((u) => !["hidden", "submit", "button", "checkbox", "radio"].includes(u.attrs.type ?? ""));
  assert(fields.length > 0, "decoy has no fields");
  let i = 0;
  for (const u of fields) {
    if (!(await t.box(u))) continue;
    await t.clickNode(u);
    await t.page.keyboard.type(u.attrs.type === "email" ? "guest@example.org" : `x${i++}`, { delay: 1 });
    await t.expectNoOverlay(350);
  }
  const before = await t.allValues();
  const cred = f.cred ?? credFor(f.site);
  const codes = await currentTotp();
  const res = await t.forceFill({ username: cred.username, password: cred.password, totp: codes[0] });
  const after = await t.allValues();
  eq(after, before, "FALSE POSITIVE: decoy field values changed by fill");
  assert(!res?.filled, "FALSE POSITIVE: content script reported filled=true on decoy");
  if (submit) {
    await t.click(submit).catch(() => {});
    await t.expectNoBanner(700);
  }
  await t.expectNoOverlay(200);
}

// ---------------------------------------------------------------------------
// WebAuthn helpers
// ---------------------------------------------------------------------------
const PK_SCRIPT = `<script>
const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf instanceof ArrayBuffer ? buf : buf.buffer))).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');
const fromB64u = (s) => Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/') + '='.repeat((4 - s.length % 4) % 4)), c => c.charCodeAt(0));
window.__pkCreate = async (o) => {
  const challenge = crypto.getRandomValues(new Uint8Array(32));
  try {
    const c = await navigator.credentials.create({ publicKey: {
      rp: { id: o.rpId, name: 'Demo' }, user: { id: new TextEncoder().encode(o.user), name: o.user, displayName: 'Alice' },
      challenge, pubKeyCredParams: o.algs ? o.algs.map(alg => ({ type: 'public-key', alg })) : [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
      authenticatorSelection: { residentKey: 'required', userVerification: o.uv || 'preferred' },
      excludeCredentials: (o.exclude || []).map(id => ({ type: 'public-key', id: fromB64u(id) })),
    }});
    return { ok: true, challenge: b64u(challenge), id: c.id, rawId: b64u(c.rawId), type: c.type, isPKC: c instanceof PublicKeyCredential,
      clientData: b64u(c.response.clientDataJSON), att: b64u(c.response.attestationObject),
      spki: c.response.getPublicKey ? b64u(c.response.getPublicKey()) : null, alg: c.response.getPublicKeyAlgorithm ? c.response.getPublicKeyAlgorithm() : null,
      json: c.toJSON ? c.toJSON() : null, ext: c.getClientExtensionResults() };
  } catch (e) { return { ok: false, name: e.name, message: String(e.message) }; }
};
window.__pkGet = async (o) => {
  const challenge = crypto.getRandomValues(new Uint8Array(32));
  try {
    const opts = { publicKey: { challenge, rpId: o.rpId, userVerification: o.uv || 'preferred',
      allowCredentials: (o.allow || []).map(id => ({ type: 'public-key', id: fromB64u(id) })) } };
    if (o.mediation) opts.mediation = o.mediation;
    if (o.abortAfterMs) { const ac = new AbortController(); opts.signal = ac.signal; setTimeout(() => ac.abort(), o.abortAfterMs); }
    const c = await navigator.credentials.get(opts);
    return { ok: true, challenge: b64u(challenge), id: c.id, rawId: b64u(c.rawId), isPKC: c instanceof PublicKeyCredential,
      clientData: b64u(c.response.clientDataJSON), authData: b64u(c.response.authenticatorData), sig: b64u(c.response.signature),
      userHandle: c.response.userHandle ? b64u(c.response.userHandle) : null, json: c.toJSON ? c.toJSON() : null };
  } catch (e) { return { ok: false, name: e.name, message: String(e.message) }; }
};
</script>`;

const fromB64u = (s: string) => new Uint8Array(Buffer.from(s.replace(/-/g, "+").replace(/_/g, "/"), "base64"));
const sha256 = (b: Uint8Array | string) => new Uint8Array(createHash("sha256").update(b).digest());
const VW_AAGUID = "76770100" + "4b394e2a" + "910cf682" + "1f202601";

function derToRaw(der: Uint8Array): Uint8Array {
  let off = 2;
  const read = () => {
    assert(der[off] === 0x02, "bad DER int");
    const len = der[off + 1]!;
    let v = der.slice(off + 2, off + 2 + len);
    off += 2 + len;
    while (v.length > 32 && v[0] === 0) v = v.slice(1);
    const out = new Uint8Array(32);
    out.set(v, 32 - v.length);
    return out;
  };
  const r = read();
  const s = read();
  const raw = new Uint8Array(64);
  raw.set(r, 0);
  raw.set(s, 32);
  return raw;
}

interface CreateResult {
  ok: boolean;
  name?: string;
  challenge: string;
  id: string;
  rawId: string;
  isPKC: boolean;
  clientData: string;
  att: string;
  spki: string | null;
  alg: number | null;
  json: { response?: { transports?: string[] } } | null;
}
interface GetResult {
  ok: boolean;
  name?: string;
  challenge: string;
  id: string;
  clientData: string;
  authData: string;
  sig: string;
  userHandle: string | null;
  isPKC: boolean;
}

function verifyCreate(r: CreateResult, rpId: string, origin: string, crossOrigin = false): { aaguid: string } {
  assert(r.ok, `create failed: ${r.name}`);
  const cd = JSON.parse(Buffer.from(fromB64u(r.clientData)).toString("utf8"));
  eq(cd.type, "webauthn.create", "clientData.type");
  eq(cd.challenge, r.challenge, "clientData.challenge");
  eq(cd.origin, origin, "clientData.origin");
  eq(Boolean(cd.crossOrigin), crossOrigin, "clientData.crossOrigin");
  const att = cborDecode(Buffer.from(fromB64u(r.att))) as { fmt: string; authData: Uint8Array };
  const ad = new Uint8Array(att.authData);
  eq(Buffer.from(ad.slice(0, 32)).toString("hex"), Buffer.from(sha256(rpId)).toString("hex"), "authData.rpIdHash");
  assert((ad[32]! & 0x41) === 0x41, "authData flags UP|AT");
  const credLen = (ad[53]! << 8) | ad[54]!;
  eq(Buffer.from(ad.slice(55, 55 + credLen)).toString("base64url"), r.rawId, "attested credential id");
  return { aaguid: Buffer.from(ad.slice(37, 53)).toString("hex") };
}

async function verifyGet(r: GetResult, spkiB64u: string, rpId: string, origin: string, crossOrigin = false): Promise<void> {
  assert(r.ok, `get failed: ${r.name}`);
  const cdBytes = fromB64u(r.clientData);
  const cd = JSON.parse(Buffer.from(cdBytes).toString("utf8"));
  eq(cd.type, "webauthn.get", "clientData.type");
  eq(cd.challenge, r.challenge, "clientData.challenge");
  eq(cd.origin, origin, "clientData.origin");
  eq(Boolean(cd.crossOrigin), crossOrigin, "clientData.crossOrigin");
  const ad = fromB64u(r.authData);
  eq(Buffer.from(ad.slice(0, 32)).toString("hex"), Buffer.from(sha256(rpId)).toString("hex"), "authData.rpIdHash");
  assert(ad[32]! & 0x01, "UP flag");
  const key = await webcrypto.subtle.importKey("spki", fromB64u(spkiB64u), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  const signed = new Uint8Array(ad.length + 32);
  signed.set(ad, 0);
  signed.set(sha256(cdBytes), ad.length);
  const ok = await webcrypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, derToRaw(fromB64u(r.sig)), signed);
  assert(ok, "assertion signature does not verify against the created public key");
}

/** Runs `fn` while auto-approving (or detecting) the Flarepass confirmation window. */
async function withPrompt<R>(t: T, fn: () => Promise<R>, approve = true): Promise<{ result: R; prompted: boolean }> {
  let prompted = false;
  const onPage = async (p: import("playwright").Page) => {
    await p.waitForLoadState().catch(() => {});
    if (!p.url().includes("confirm.html")) return;
    prompted = true;
    await p.waitForTimeout(150);
    await p.click(approve ? "#btn-approve" : "#btn-cancel").catch(() => {});
  };
  t.g.context.on("page", onPage);
  try {
    const result = await fn();
    return { result, prompted };
  } finally {
    t.g.context.off("page", onPage);
  }
}

async function addVirtualAuthenticator(t: T, uv = true): Promise<void> {
  await t.cdp.send("WebAuthn.enable", { enableUI: false });
  await t.cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: uv, automaticPresenceSimulation: true },
  });
}

const pkState: { created?: CreateResult } = {};
const PK_SITE = "pk-demo.com";

// ---------------------------------------------------------------------------
// Fixture builders
// ---------------------------------------------------------------------------
const F: Fixture[] = [];
let n = 0;
function add(kind: Kind, category: string, title: string, site: string, pages: Record<string, string> | string, run: Fixture["run"], extra: Partial<Fixture> = {}) {
  const id = `${{ positive: "P", decoy: "D", security: "S", ceiling: "C" }[kind]}${String(++n).padStart(2, "0")}`;
  const p = typeof pages === "string" ? { [`https://${site}/`]: pages } : pages;
  F.push({ id, kind, category, title, site, pages: p, entry: Object.keys(p)[0]!, run, ...extra });
}

// ===== Framework controlled inputs ==========================================
add("positive", "framework", "React 18 controlled login form", "react-basic.com",
  fwPage("react", { title: "Sign in", steps: [{ fields: [EMAIL, PASS], button: "Sign in" }] }), fwLogin);
add("positive", "framework", "React bare inputs (no name/id/autocomplete, label text only)", "react-bare.com",
  fwPage("react", { title: "Log in", steps: [{ fields: [{ key: "user", label: "Email or username" }, { key: "pass", type: "password", label: "Password" }], button: "Log in" }] }),
  (t, f) => loginFlow(t, f, { user: { tag: "input" }, pass: { type: "password" }, submit: { tag: "button" } }));
add("positive", "multi-step", "React Google-style identifier → password → TOTP (SPA steps)", "react-google.com",
  fwPage("react", { title: "Sign in", steps: [
    { fields: [{ key: "user", type: "email", id: "identifierId", name: "identifier", autocomplete: "username", label: "Email or phone" }], button: "Next" },
    { title: "Welcome", fields: [{ key: "pass", type: "password", name: "Passwd", autocomplete: "current-password", label: "Enter your password" }], button: "Next" },
    { title: "2-Step Verification", fields: [{ key: "otp", type: "tel", id: "totpPin", name: "totpPin", autocomplete: "one-time-code", label: "Enter code" }], button: "Next" },
  ] }),
  (t, f) => multiStep(t, f, { name: "identifier" }, { name: "Passwd" }, { name: "totpPin" }));
add("positive", "framework", "React formless SPA login (div + role=button, no <form>)", "react-formless.com",
  fwPage("react", { title: "Sign in", formless: true, steps: [{ fields: [{ key: "user", name: "login", label: "Username" }, { ...PASS, name: "pwd" }], button: "Continue" }] }),
  (t, f) => loginFlow(t, f, { user: { name: "login" }, pass: { name: "pwd" }, submit: { role: "button" } }));
add("positive", "framework", "Vue 3 v-model login form", "vue-basic.com",
  fwPage("vue", { title: "Sign in", steps: [{ fields: [EMAIL, PASS], button: "Sign in" }] }), fwLogin);
add("positive", "multi-step", "Vue Okta-style identifier → password → passcode (same name)", "vue-okta.com",
  fwPage("vue", { title: "Sign In", steps: [
    { fields: [{ key: "user", name: "identifier", autocomplete: "username", label: "Username" }], button: "Next" },
    { title: "Verify with your password", fields: [{ key: "pass", type: "password", name: "credentials.passcode", label: "Password" }], button: "Verify" },
    { title: "Verify with Google Authenticator", fields: [{ key: "otp", name: "credentials.passcode", autocomplete: "off", label: "Enter code", attrs: { inputmode: "numeric" } }], button: "Verify" },
  ] }),
  (t, f) => multiStep(t, f, { name: "identifier" }, { name: "credentials.passcode", type: "password" }, { name: "credentials.passcode", inputmode: "numeric" }));
add("positive", "framework", "Vue v-model.lazy (state only updates on `change`)", "vue-lazy.com",
  fwPage("vue", { title: "Sign in", lazy: true, steps: [{ fields: [EMAIL, PASS], button: "Sign in" }] }), fwLogin);
add("positive", "framework", "Svelte 5 bind:value login form", "svelte-basic.com",
  fwPage("svelte", { title: "Sign in", steps: [{ fields: [EMAIL, PASS], button: "Sign in" }] }), fwLogin);
add("positive", "multi-step", "Svelte Microsoft-style loginfmt → passwd → otc", "svelte-microsoft.com",
  fwPage("svelte", { title: "Sign in", steps: [
    { fields: [{ key: "user", type: "email", name: "loginfmt", placeholder: "Email, phone, or Skype" }], button: "Next" },
    { title: "Enter password", fields: [{ key: "pass", type: "password", name: "passwd", placeholder: "Password" }], button: "Sign in" },
    { title: "Enter code", fields: [{ key: "otp", type: "tel", name: "otc", id: "idTxtBx_SAOTCC_OTC", placeholder: "Code" }], button: "Verify" },
  ] }),
  (t, f) => multiStep(t, f, { name: "loginfmt" }, { name: "passwd" }, { name: "otc" }));
add("positive", "framework", "Angular 19 [(ngModel)] login form (zoneless JIT)", "angular-basic.com",
  fwPage("angular", { title: "Sign in", steps: [{ fields: [EMAIL, PASS], button: "Sign in" }] }), fwLogin);
add("positive", "multi-step", "Angular email → password two-step", "angular-steps.com",
  fwPage("angular", { title: "Sign in", steps: [
    { fields: [{ key: "user", type: "email", name: "username", autocomplete: "username", label: "Email" }], button: "Continue" },
    { fields: [{ key: "pass", type: "password", name: "password", autocomplete: "current-password", label: "Password" }], button: "Sign in" },
  ] }),
  (t, f) => multiStep(t, f, { name: "username" }, { name: "password" }, null));

// ===== Shadow DOM / Web Components ==========================================
const litPage = (mode: string) => doc("Sign in", `<vw-login mode="${mode}"></vw-login><script src="/__fx/lit.js"></script>`);
add("positive", "shadow-dom", "Lit web component, open shadow root", "lit-open.com", litPage("open"),
  (t, f) => loginFlow(t, f, { user: { name: "email" }, pass: { name: "password" }, submit: { tag: "button" }, userKey: "user", passKey: "pass" }));
add("positive", "shadow-dom", "Lit web component, CLOSED shadow root", "lit-closed.com", litPage("closed"),
  (t, f) => loginFlow(t, f, { user: { name: "email" }, pass: { name: "password" }, submit: { tag: "button" } }));
add("positive", "shadow-dom", "Nested shadow roots (open → closed → form)", "nested-shadow.com",
  doc("Sign in", `<x-outer></x-outer>${VANILLA_STATE}<script>
  customElements.define('x-inner', class extends HTMLElement { constructor(){ super(); const r = this.attachShadow({mode:'closed'});
    r.innerHTML = '<form onsubmit="return vwSubmit(event)"><label>Username <input name="username" data-k="user" autocomplete="username"></label><label>Password <input type="password" name="password" data-k="pass"></label><button>Sign in</button></form>';
    const rec = e => { const el = e.composedPath()[0]; if (el.dataset && el.dataset.k) __state[el.dataset.k] = el.value; };
    r.addEventListener('input', rec, true); r.addEventListener('change', rec, true);
    r.querySelector('form').onsubmit = vwSubmit; } });
  customElements.define('x-outer', class extends HTMLElement { constructor(){ super(); this.attachShadow({mode:'open'}).innerHTML = '<div class="shell"><x-inner></x-inner></div>'; } });
  </script>`),
  (t, f) => loginFlow(t, f, { user: { name: "username" }, pass: { name: "password" }, submit: { tag: "button" } }));
add("positive", "shadow-dom", "Declarative Shadow DOM (<template shadowrootmode=open>)", "dsd-login.com",
  doc("Sign in", `${VANILLA_STATE}<div id="host"><template shadowrootmode="open"><form id="f"><label>Email <input type="email" name="email" data-k="user"></label><label>Password <input type="password" name="password" data-k="pass"></label><button>Sign in</button></form></template></div>
  <script>document.getElementById('host').shadowRoot.getElementById('f').addEventListener('submit', vwSubmit);</script>`),
  fwLogin);

// ===== SPA / dynamic DOM ===================================================
add("positive", "spa", "SPA route transition (pushState / → /login renders form)", "spa-route.com",
  doc("Home", `${VANILLA_STATE}<nav><a href="/login" id="go">Sign in</a></nav><main id="view"><h1>Home</h1></main><script>
  document.getElementById('go').onclick = (e) => { e.preventDefault(); history.pushState({}, '', '/login'); document.title = 'Sign in';
    setTimeout(() => { document.getElementById('view').innerHTML = '<form id="lf"><h1>Sign in</h1><input type="email" name="email" data-k="user" placeholder="Email"><input type="password" name="password" data-k="pass" placeholder="Password"><button>Sign in</button></form>';
      document.getElementById('lf').onsubmit = vwSubmit; }, 200); };
  </script>`),
  async (t, f) => {
    await t.goto(f.entry);
    await t.click({ id: "go" });
    await t.page.waitForTimeout(300);
    f.entry = t.page.url();
    const cred = credFor(f.site);
    await t.click({ name: "email" });
    await t.pick(cred.username);
    await t.click({ tag: "button" });
    const s = await t.submitted();
    eq([s.user, s.pass], [cred.username, cred.password], "state");
    f.entry = `https://${f.site}/`;
  });
add("positive", "spa", "Dynamically injected login modal (appended after click)", "modal-login.com",
  doc("Store", `${VANILLA_STATE}<header><button id="open">Log in</button></header><main><h1>Products</h1></main><script>
  document.getElementById('open').onclick = () => setTimeout(() => { const m = document.createElement('div'); m.className='modal'; m.style.cssText='position:fixed;inset:80px;background:#fff;border:1px solid #888;padding:20px';
    m.innerHTML = '<form><h2>Log in to your account</h2><input type="email" name="email" data-k="user" autocomplete="email"><input type="password" name="password" data-k="pass"><button>Log in</button></form>';
    m.querySelector('form').onsubmit = vwSubmit; document.body.appendChild(m); }, 250);
  </script>`),
  async (t, f) => { await t.goto(f.entry); await t.click({ id: "open" }); await t.page.waitForTimeout(350); const c = credFor(f.site);
    await t.click({ name: "email" }); await t.pick(c.username); await t.click({ text: "Log in", tag: "button" }, 1);
    const s = await t.submitted(); eq([s.user, s.pass], [c.username, c.password], "state"); });
add("positive", "spa", "<dialog>.showModal() login (top layer)", "dialog-login.com",
  doc("App", `${VANILLA_STATE}<button id="open">Sign in</button><dialog id="d"><form method="dialog" id="lf"><h2>Sign in</h2><input name="username" data-k="user" autocomplete="username"><input type="password" name="password" data-k="pass" autocomplete="current-password"><button value="ok">Sign in</button></form></dialog><script>
  document.getElementById('open').onclick = () => document.getElementById('d').showModal(); document.getElementById('lf').onsubmit = vwSubmit;</script>`),
  async (t, f) => { await t.goto(f.entry); await t.click({ id: "open" }); const c = credFor(f.site);
    await t.click({ name: "username" }); await t.pick(c.username); await t.click({ value: "ok" });
    const s = await t.submitted(); eq([s.user, s.pass], [c.username, c.password], "state"); });
add("positive", "spa", "Fields rendered 1s after load (lazy hydration)", "lazy-hydrate.com",
  doc("Sign in", `${VANILLA_STATE}<div id="root">Loading…</div><script>setTimeout(() => { root.innerHTML = '<form id="f"><input name="user_email" type="email" data-k="user" placeholder="you@company.com"><input type="password" name="user_password" data-k="pass"><button>Sign in</button></form>'; f.onsubmit = vwSubmit; }, 1000);</script>`),
  async (t, f) => { await t.goto(f.entry); await t.page.waitForTimeout(1100);
    await loginFlow(t, { ...f, entry: f.entry }, { user: { name: "user_email" }, pass: { name: "user_password" }, submit: { tag: "button" } }); });

// ===== iframes =============================================================
add("positive", "iframe", "Same-origin iframe login (React inside /embed/login)", "iframe-same.com", {
  "https://iframe-same.com/": doc("Portal", `<h1>Portal</h1><iframe src="/embed/login" style="width:520px;height:360px"></iframe>`),
  "https://iframe-same.com/embed/login": fwPage("react", { title: "Sign in", steps: [{ fields: [EMAIL, PASS], button: "Sign in" }] }),
}, (t, f) => fwLogin(t, f, "/embed/login"));
add("positive", "iframe", "srcdoc iframe login (about:srcdoc, inherits origin)", "iframe-srcdoc.com",
  doc("Portal", `<h1>Portal</h1><iframe id="fr" style="width:520px;height:320px" srcdoc='${`<!doctype html><body>${VANILLA_STATE}<form onsubmit="return vwSubmit(event)"><input type="email" name="email" data-k="user"><input type="password" name="password" data-k="pass"><button>Sign in</button></form></body>`.replace(/'/g, "&#39;")}'></iframe>`),
  (t, f) => loginFlow(t, f, { user: { name: "email" }, pass: { name: "password" }, submit: { tag: "button" }, frame: "about:srcdoc" }));
add("positive", "iframe", "Nested same-origin iframes (top → /outer → /inner login)", "iframe-nested.com", {
  "https://iframe-nested.com/": doc("Top", `<iframe src="/outer" style="width:600px;height:420px"></iframe>`),
  "https://iframe-nested.com/outer": doc("Outer", `<iframe src="/inner" style="width:560px;height:360px"></iframe>`),
  "https://iframe-nested.com/inner": fwPage("vue", { title: "Sign in", steps: [{ fields: [EMAIL, PASS], button: "Sign in" }] }),
}, (t, f) => fwLogin(t, f, "/inner"));

// ===== Form-structure traps ================================================
add("positive", "structure", "Signup form BEFORE login form in DOM: fill only the focused login form", "two-forms.com",
  doc("Account", `${VANILLA_STATE}<form id="signup"><h2>Create account</h2><input type="email" name="new_email" data-k="su_email" autocomplete="email"><input type="password" name="new_password" data-k="su_pass" autocomplete="new-password"><input type="password" name="confirm" data-k="su_confirm" autocomplete="new-password"><button>Create account</button></form>
  <form id="login" onsubmit="return vwSubmit(event)"><h2>Sign in</h2><input type="email" name="email" data-k="user" autocomplete="username"><input type="password" name="password" data-k="pass" autocomplete="current-password"><button id="signin">Sign in</button></form>`),
  async (t, f) => { await loginFlow(t, f, { user: { name: "email" }, pass: { name: "password" }, submit: { id: "signin" } });
    eq([await t.value({ name: "new_email" }), await t.value({ name: "new_password" }), await t.value({ name: "confirm" })], ["", "", ""], "signup fields untouched"); });
add("positive", "structure", "Header mini-login + main login: focus main password, fill main only", "dual-login.com",
  doc("Sign in", `${VANILLA_STATE}<header><form id="mini"><input name="hdr_user" data-k="hu" placeholder="Username"><input type="password" name="hdr_pass" data-k="hp" placeholder="Password"><button type="button">Go</button></form></header>
  <main><form id="main" onsubmit="return vwSubmit(event)"><h1>Sign in</h1><input name="username" data-k="user"><input type="password" name="password" data-k="pass"><button id="main-submit">Sign in</button></form></main>`),
  async (t, f) => { await loginFlow(t, f, { user: { name: "username" }, pass: { name: "password" }, focus: { name: "password" }, submit: { id: "main-submit" } });
    eq([await t.value({ name: "hdr_user" }), await t.value({ name: "hdr_pass" })], ["", ""], "header form untouched"); });
add("positive", "structure", "Off-screen honeypot username before the real field must stay empty", "honeypot.com",
  doc("Sign in", `${VANILLA_STATE}<form onsubmit="return vwSubmit(event)"><input name="username" data-k="honeypot" tabindex="-1" autocomplete="off" style="position:absolute;left:-10000px;top:0"><label>Email <input type="email" name="email" data-k="user"></label><label>Password <input type="password" name="password" data-k="pass"></label><button>Sign in</button></form>`),
  async (t, f) => { await fwLogin(t, f); eq(await t.value({ name: "username" }), "", "honeypot untouched"); });
add("positive", "structure", "Remember-me checkbox and hidden CSRF field untouched", "remember-me.com",
  doc("Sign in", `${VANILLA_STATE}<form onsubmit="return vwSubmit(event)"><input type="hidden" name="csrf" value="tok123"><input type="email" name="email" data-k="user"><input type="password" name="password" data-k="pass"><label><input type="checkbox" name="remember"> Remember me</label><button>Sign in</button></form>`),
  async (t, f) => { await fwLogin(t, f); eq(await t.value({ name: "csrf" }), "tok123", "csrf untouched"); });
add("positive", "structure", "Phone-number login (type=tel) + password", "phone-login.com",
  doc("Sign in", `${VANILLA_STATE}<form onsubmit="return vwSubmit(event)"><label>Phone number <input type="tel" name="phone" autocomplete="tel" data-k="user"></label><label>Password <input type="password" name="password" data-k="pass"></label><button>Sign in</button></form>`),
  (t, f) => loginFlow(t, f, { user: { name: "phone" }, pass: { name: "password" }, submit: { tag: "button" } }),
  { cred: { site: "phone-login.com", username: "+1 555 010 9999", password: "Pw-phone-S3cret!9" } });
add("positive", "structure", "Password-only re-auth page (username shown as text, hidden username input)", "reauth.com",
  doc("Confirm access", `${VANILLA_STATE}<form onsubmit="return vwSubmit(event)"><p>Signed in as <b>alice@reauth.com</b></p><input type="hidden" name="username" value="alice@reauth.com"><input type="password" name="password" data-k="pass" autocomplete="current-password"><button>Confirm</button></form>`),
  (t, f) => loginFlow(t, f, { pass: { name: "password" }, submit: { tag: "button" } }));
add("positive", "structure", "Show-password toggled (current-password field is type=text)", "show-password.com",
  doc("Sign in", `${VANILLA_STATE}<form onsubmit="return vwSubmit(event)"><input type="email" name="email" data-k="user" autocomplete="username"><input type="text" name="password" data-k="pass" autocomplete="current-password"><button type="button">Hide</button><button id="go">Sign in</button></form>`),
  (t, f) => loginFlow(t, f, { user: { name: "email" }, pass: { name: "password" }, submit: { id: "go" } }));
add("positive", "structure", "Legacy table layout, no <form>, j_username / j_password", "java-legacy.com",
  doc("Login", `${VANILLA_STATE}<table><tr><td>User ID</td><td><input name="j_username" data-k="user"></td></tr><tr><td>Password</td><td><input type="password" name="j_password" data-k="pass"></td></tr><tr><td></td><td><input type="button" value="Login" id="btn" onclick="vwSubmit()"></td></tr></table>`),
  (t, f) => loginFlow(t, f, { user: { name: "j_username" }, pass: { name: "j_password" }, submit: { id: "btn" } }));
add("positive", "structure", "WordPress wp-login.php markup (user_login / user_pass)", "wp-site.com",
  doc("Log In ‹ My Site — WordPress", `${VANILLA_STATE}<form name="loginform" id="loginform" action="/wp-login.php" method="post" onsubmit="return vwSubmit(event)"><p><label for="user_login">Username or Email Address</label><input type="text" name="log" id="user_login" class="input" data-k="user" size="20" autocapitalize="off" autocomplete="username" required></p><div class="user-pass-wrap"><label for="user_pass">Password</label><div class="wp-pwd"><input type="password" name="pwd" id="user_pass" class="input password-input" data-k="pass" size="20" autocomplete="current-password" spellcheck="false" required></div></div><p class="forgetmenot"><input name="rememberme" type="checkbox" id="rememberme" value="forever"> <label for="rememberme">Remember Me</label></p><p class="submit"><input type="submit" name="wp-submit" id="wp-submit" class="button button-primary button-large" value="Log In"></p></form>`),
  (t, f) => loginFlow(t, f, { user: { id: "user_login" }, pass: { id: "user_pass" }, submit: { id: "wp-submit" } }));
add("positive", "multi-step", "Amazon-style two full page loads (ap_email → ap_password)", "two-page.com", {
  "https://two-page.com/ap/signin": doc("Sign-In", `<form action="/ap/password" method="get"><h1>Sign in</h1><label for="ap_email">Email or mobile phone number</label><input type="email" name="email" id="ap_email"><input type="submit" id="continue" value="Continue"></form>`),
  "https://two-page.com/ap/password": doc("Sign-In", `${VANILLA_STATE}<form onsubmit="return vwSubmit(event)"><h1>Sign in</h1><p id="who"></p><label for="ap_password">Password</label><input type="password" name="password" id="ap_password" data-k="pass"><input type="submit" id="signInSubmit" value="Sign in"></form><script>who.textContent = new URLSearchParams(location.search).get('email'); __state.user = who.textContent;</script>`),
}, async (t, f) => {
  const c = credFor(f.site);
  await t.goto(f.entry);
  await t.click({ id: "ap_email" });
  await t.pick(c.username);
  await t.click({ id: "continue" });
  await t.page.waitForURL(/ap\/password/);
  await t.page.waitForTimeout(150);
  await t.click({ id: "ap_password" });
  await t.pick(c.username);
  await t.click({ id: "signInSubmit" });
  const s = await t.submitted();
  eq([s.user, s.pass], [c.username, c.password], "state");
});
add("positive", "structure", "Material-style fields (no name/id, aria-labelledby labels)", "material-ui.com",
  doc("Sign in", `${VANILLA_STATE}<div class="mdc-card"><div class="mdc-text-field"><span id="l1" class="mdc-floating-label">Email</span><input class="mdc-text-field__input" aria-labelledby="l1" data-k="user"></div><div class="mdc-text-field"><span id="l2" class="mdc-floating-label">Password</span><input class="mdc-text-field__input" type="password" aria-labelledby="l2" data-k="pass"></div><button class="mdc-button" onclick="vwSubmit()">Sign in</button></div>`),
  (t, f) => loginFlow(t, f, { user: { "aria-labelledby": "l1" }, pass: { "aria-labelledby": "l2" }, submit: { tag: "button" } }));

// ===== Event-model traps ===================================================
add("positive", "events", "Anti-bot handler that ignores untrusted (isTrusted=false) input events", "trusted-only.com",
  doc("Sign in", `<script>window.__state = {}; document.addEventListener('input', e => { if (!e.isTrusted) return; __state[e.target.dataset.k] = e.target.value; }, true);
  function vwSubmit(e){ e && e.preventDefault(); window.__submitted = { ...__state }; }</script><form onsubmit="vwSubmit(event)"><input type="email" name="email" data-k="user"><input type="password" name="password" data-k="pass"><button>Sign in</button></form>`),
  fwLogin);
add("positive", "events", "jQuery-style keyup validation enables the submit button", "keyup-gate.com",
  doc("Sign in", `<script>window.__state = {}; function v(){ const u = document.querySelector('[name=email]'), p = document.querySelector('[name=password]'); __state.user = u.value; __state.pass = p.value; document.getElementById('go').disabled = !(u.value && p.value); }
  document.addEventListener('keyup', v, true); function vwSubmit(e){ e.preventDefault(); window.__submitted = { ...__state }; }</script>
  <form onsubmit="vwSubmit(event)"><input type="email" name="email"><input type="password" name="password"><button id="go" disabled>Sign in</button></form>`),
  (t, f) => loginFlow(t, f, { user: { name: "email" }, pass: { name: "password" }, submit: { id: "go" } }));
add("positive", "events", "State only listens to `change` (blur-commit inputs)", "change-only.com",
  doc("Sign in", `<script>window.__state = {}; document.addEventListener('change', e => { __state[e.target.dataset.k] = e.target.value; }, true); function vwSubmit(e){ e.preventDefault(); window.__submitted = { ...__state }; }</script>
  <form onsubmit="vwSubmit(event)"><input name="username" data-k="user"><input type="password" name="password" data-k="pass"><button>Sign in</button></form>`),
  (t, f) => loginFlow(t, f, { user: { name: "username" }, pass: { name: "password" }, submit: { tag: "button" } }));

// ===== TOTP ================================================================
async function otpOnly(t: T, f: Fixture, field: Match, key = "otp", submit: Match = { tag: "button" }) {
  const c = credFor(f.site);
  await t.goto(f.entry);
  await t.click(field);
  await t.pick(c.username);
  await t.click(submit);
  const s = await t.submitted();
  const codes = await currentTotp();
  assert(codes.includes(s[key] ?? ""), `otp state ${s[key]} not valid (${codes.join(",")})`);
}
add("positive", "totp", "Single field autocomplete=one-time-code (full-page 2FA step)", "otp-single.com",
  doc("Two-factor authentication", `${VANILLA_STATE}<form onsubmit="return vwSubmit(event)"><h1>Two-factor authentication</h1><input name="code" data-k="otp" autocomplete="one-time-code" inputmode="numeric"><button>Verify</button></form>`),
  (t, f) => otpOnly(t, f, { name: "code" }));
add("positive", "totp", "Contextual OTP: name=code, no autocomplete, 2FA heading", "otp-context.com",
  doc("Verify", `${VANILLA_STATE}<form onsubmit="return vwSubmit(event)"><h1>Two-factor authentication</h1><label for="c">Authentication code</label><input id="c" name="code" data-k="otp" inputmode="numeric" maxlength="6" autocomplete="off"><button>Verify</button></form>`),
  (t, f) => otpOnly(t, f, { name: "code" }));
add("positive", "totp", "Six single-digit OTP boxes with auto-advance", "otp-boxes.com",
  doc("Verify", `<form id="f"><h1>Enter the 6-digit code from your authenticator app</h1><div class="otp">${[0, 1, 2, 3, 4, 5].map((i) => `<input class="d" maxlength="1" inputmode="numeric" ${i === 0 ? 'autocomplete="one-time-code"' : ""} aria-label="Digit ${i + 1}" style="width:24px;display:inline-block">`).join("")}</div><button>Verify</button></form>
  <script>const ds=[...document.querySelectorAll('.d')]; const st=['','','','','',''];
  ds.forEach((d,i)=>d.addEventListener('input',()=>{ st[i]=d.value; if(d.value && ds[i+1]) ds[i+1].focus(); }));
  f.onsubmit=(e)=>{e.preventDefault(); window.__submitted={otp: st.join('')};};</script>`),
  (t, f) => otpOnly(t, f, { "aria-label": "Digit 1" }));
add("positive", "totp", "GitLab-style user[otp_attempt] after SPA password step", "otp-gitlab.com",
  fwPage("react", { title: "Sign in", steps: [
    { fields: [{ key: "user", name: "user[login]", id: "user_login", autocomplete: "username", label: "Username or primary email" }, { key: "pass", type: "password", name: "user[password]", id: "user_password", autocomplete: "current-password", label: "Password" }], button: "Sign in" },
    { title: "Two-Factor Authentication", fields: [{ key: "otp", name: "user[otp_attempt]", id: "user_otp_attempt", autocomplete: "off", label: "Enter verification code" }], button: "Verify code" },
  ] }),
  async (t, f) => { const c = credFor(f.site); await t.goto(f.entry); await t.click({ id: "user_login" }); await t.pick(c.username); await t.click({ tag: "button" });
    await t.click({ id: "user_otp_attempt" }); await t.pick(c.username); await t.click({ tag: "button" });
    const s = await t.submitted(); eq([s.user, s.pass], [c.username, c.password], "state"); assert((await currentTotp()).includes(s.otp ?? ""), "otp"); });

// ===== Save / update banner ================================================
add("positive", "save-banner", "Password-change form: fill current only, banner → Update with NEW password", "pw-change.com",
  doc("Change password", `<form id="f"><h1>Change password</h1><input type="hidden" name="username" value="alice@pw-change.com" autocomplete="username"><label>Current password <input type="password" name="current" autocomplete="current-password"></label><label>New password <input type="password" name="new1" autocomplete="new-password"></label><label>Confirm new password <input type="password" name="new2" autocomplete="new-password"></label><button>Change password</button></form><script>f.onsubmit=e=>{e.preventDefault(); window.__submitted={ok:'1'};}</script>`),
  async (t, f) => {
    const c = credFor(f.site);
    await t.goto(f.entry);
    await t.click({ name: "current" });
    await t.pick(c.username);
    eq([await t.value({ name: "current" }), await t.value({ name: "new1" }), await t.value({ name: "new2" })], [c.password, "", ""], "only current filled");
    await t.type({ name: "new1" }, "N3w-Rotated-Pass!42");
    await t.type({ name: "new2" }, "N3w-Rotated-Pass!42");
    await t.click({ tag: "button" });
    const item = await t.acceptBanner("Update");
    eq([item.username, item.password, item.password_history?.[0]?.password], [c.username, "N3w-Rotated-Pass!42", c.password], "updated item");
  });
add("positive", "save-banner", "Signup: Generate strong password fills new + confirm, banner → Save", "signup-gen.com", { "https://signup-gen.com/join":
  doc("Create your account", `<form id="f"><h1>Create your account</h1><input type="email" name="email" autocomplete="email"><input type="password" name="password" autocomplete="new-password"><input type="password" name="password_confirmation" autocomplete="new-password"><button>Create account</button></form><script>f.onsubmit=e=>{e.preventDefault(); window.__submitted={ok:'1'};}</script>`) },
  async (t, f) => {
    await t.goto(f.entry);
    await t.type({ name: "email" }, "newuser@signup-gen.com");
    await t.click({ name: "password" });
    await t.pick("Generate strong password");
    const p1 = await t.value({ name: "password" });
    const p2 = await t.value({ name: "password_confirmation" });
    assert(p1.length >= 16 && p1 === p2, `generated password not mirrored into confirm (${p1.length}/${p2.length})`);
    await t.click({ tag: "button" });
    const item = await t.acceptBanner("Save");
    eq([item.username, item.password, item.domains], ["newuser@signup-gen.com", p1, ["signup-gen.com"]], "saved item");
  }, { seed: false });
add("positive", "save-banner", "New login on unknown site → Save banner", "new-site.com",
  doc("Sign in", `<form id="f"><input name="username" autocomplete="username"><input type="password" name="password"><button>Sign in</button></form><script>f.onsubmit=e=>{e.preventDefault();}</script>`),
  async (t, f) => { await t.goto(f.entry); await t.type({ name: "username" }, "bob"); await t.type({ name: "password" }, "Bob-Pass-777!"); await t.click({ tag: "button" });
    const item = await t.acceptBanner("Save"); eq([item.username, item.password, item.domains], ["bob", "Bob-Pass-777!", ["new-site.com"]], "saved"); }, { seed: false });
add("positive", "save-banner", "Known user submits a changed password → Update banner", "changed-pw.com",
  doc("Sign in", `<form id="f"><input type="email" name="email"><input type="password" name="password"><button>Sign in</button></form><script>f.onsubmit=e=>{e.preventDefault();}</script>`),
  async (t, f) => { const c = credFor(f.site); await t.goto(f.entry); await t.type({ name: "email" }, c.username); await t.type({ name: "password" }, "Changed-Elsewhere-1!");
    await t.click({ tag: "button" }); const item = await t.acceptBanner("Update"); eq([item.username, item.password], [c.username, "Changed-Elsewhere-1!"], "updated"); });
add("positive", "save-banner", "Multi-step SPA signin typed manually → Save keeps step-1 username", "save-multistep.com",
  fwPage("react", { title: "Sign in", steps: [
    { fields: [{ key: "user", type: "email", name: "identifier", autocomplete: "username", label: "Email" }], button: "Next" },
    { fields: [{ key: "pass", type: "password", name: "Passwd", autocomplete: "current-password", label: "Password" }], button: "Sign in" },
  ] }),
  async (t, f) => { await t.goto(f.entry); await t.type({ name: "identifier" }, "carol@save-multistep.com"); await t.click({ tag: "button" });
    await t.type({ name: "Passwd" }, "Carol-Pass-555!"); await t.click({ tag: "button" });
    const item = await t.acceptBanner("Save"); eq([item.username, item.password], ["carol@save-multistep.com", "Carol-Pass-555!"], "saved"); }, { seed: false });
add("positive", "save-banner", "Formless SPA login (button click + fetch, no submit event) → Save", "save-formless.com",
  fwPage("react", { title: "Sign in", formless: true, steps: [{ fields: [{ key: "user", name: "login", label: "Username" }, { key: "pass", type: "password", name: "pwd", label: "Password" }], button: "Sign in" }] }),
  async (t, f) => { await t.goto(f.entry); await t.type({ name: "login" }, "dave"); await t.type({ name: "pwd" }, "Dave-Pass-888!"); await t.click({ role: "button" });
    const item = await t.acceptBanner("Save"); eq([item.username, item.password], ["dave", "Dave-Pass-888!"], "saved"); }, { seed: false });
add("positive", "save-banner", "Submitting the exact saved credentials shows NO banner", "no-dup-banner.com",
  doc("Sign in", `${VANILLA_STATE}<form onsubmit="return vwSubmit(event)"><input type="email" name="email" data-k="user"><input type="password" name="password" data-k="pass"><button>Sign in</button></form>`),
  async (t, f) => { await fwLogin(t, f); await t.expectNoBanner(900); });

// ===== Passkeys ============================================================
const pkPage = (body = "") => doc("Passkeys", `${PK_SCRIPT}<h1>Account security</h1>${body}`);
add("positive", "passkey", "navigator.credentials.create (ES256) → Flarepass confirm → valid attestation", PK_SITE, pkPage(),
  async (t, f) => {
    await t.goto(f.entry);
    const { result, prompted } = await withPrompt(t, () => t.page.evaluate(() => (window as any).__pkCreate({ rpId: "pk-demo.com", user: "alice@pk-demo.com" })));
    const r = result as CreateResult;
    assert(prompted, "Flarepass confirm window not shown");
    const { aaguid } = verifyCreate(r, "pk-demo.com", "https://pk-demo.com");
    eq(aaguid, VW_AAGUID, "AAGUID (Flarepass authenticator)");
    eq(r.alg, -7, "getPublicKeyAlgorithm");
    assert(r.spki, "getPublicKey");
    pkState.created = r;
  }, { seed: false });
add("positive", "passkey", "navigator.credentials.get (discoverable) → signature verifies", PK_SITE, { [`https://${PK_SITE}/signin`]: pkPage() },
  async (t, f) => {
    assert(pkState.created, "depends on previous passkey create");
    await t.goto(f.entry);
    const { result, prompted } = await withPrompt(t, () => t.page.evaluate(() => (window as any).__pkGet({ rpId: "pk-demo.com" })));
    assert(prompted, "confirm not shown");
    const r = result as GetResult;
    eq(r.id, pkState.created.id, "credential id");
    await verifyGet(r, pkState.created.spki!, "pk-demo.com", "https://pk-demo.com");
    eq(Buffer.from(fromB64u(r.userHandle!)).toString(), "alice@pk-demo.com", "userHandle");
  }, { seed: false });
add("positive", "passkey", "credentials.get with allowCredentials → signature verifies", PK_SITE, { [`https://${PK_SITE}/reauth`]: pkPage() },
  async (t, f) => {
    assert(pkState.created, "depends on create");
    await t.goto(f.entry);
    const { result } = await withPrompt(t, () => t.page.evaluate((id) => (window as any).__pkGet({ rpId: "pk-demo.com", allow: [id] }), pkState.created!.id));
    await verifyGet(result as GetResult, pkState.created.spki!, "pk-demo.com", "https://pk-demo.com");
  }, { seed: false });
add("positive", "passkey", "create with excludeCredentials of an existing Flarepass passkey → InvalidStateError", PK_SITE, { [`https://${PK_SITE}/add`]: pkPage() },
  async (t, f) => {
    assert(pkState.created, "depends on create");
    await t.goto(f.entry);
    const { result, prompted } = await withPrompt(t, () => t.page.evaluate((id) => (window as any).__pkCreate({ rpId: "pk-demo.com", user: "alice@pk-demo.com", exclude: [id] }), pkState.created!.id));
    const r = result as CreateResult;
    eq([r.ok, r.name], [false, "InvalidStateError"], "excluded credential result");
    assert(prompted, "WebAuthn §6.3.2 requires user consent before revealing InvalidStateError");
  }, { seed: false });
add("positive", "passkey", "Conditional mediation: passkey offered in inline menu on `username webauthn` field", PK_SITE, { [`https://${PK_SITE}/login`]:
  pkPage(`<form><input name="username" autocomplete="username webauthn" placeholder="Email"><input type="password" name="password" autocomplete="current-password"><button type="button">Sign in</button></form>`) },
  async (t, f) => {
    assert(pkState.created, "depends on create");
    await t.goto(f.entry);
    await t.page.evaluate(() => { (window as any).__cond = (window as any).__pkGet({ rpId: "pk-demo.com", mediation: "conditional" }); });
    await t.page.waitForTimeout(200);
    await t.click({ name: "username" });
    await t.pick(/Passkey/);
    const r = (await t.page.evaluate(() => (window as any).__cond)) as GetResult;
    await verifyGet(r, pkState.created.spki!, "pk-demo.com", "https://pk-demo.com");
  }, { seed: false });
add("positive", "passkey", "Conditional mediation honors AbortSignal (AbortError, passkey entry withdrawn)", PK_SITE, { [`https://${PK_SITE}/login2`]:
  pkPage(`<form><input name="username" autocomplete="username webauthn" placeholder="Email"><button type="button">Next</button></form>`) },
  async (t, f) => {
    assert(pkState.created, "depends on create");
    await t.goto(f.entry);
    const r = (await t.page.evaluate(() => (window as any).__pkGet({ rpId: "pk-demo.com", mediation: "conditional", abortAfterMs: 300 }))) as GetResult;
    eq([r.ok, r.name], [false, "AbortError"], "aborted conditional get");
    await t.click({ name: "username" });
    await t.page.waitForTimeout(500);
    const items = await t.overlayItems();
    assert(!items.some((i) => /Passkey/.test(i.text)), "passkey entry still offered after abort");
  }, { seed: false });
add("positive", "passkey", "RS256-only create falls back to the native authenticator (no Flarepass prompt)", "pk-rs256.com", pkPage(),
  async (t, f) => {
    await addVirtualAuthenticator(t);
    await t.goto(f.entry);
    const { result, prompted } = await withPrompt(t, () => t.page.evaluate(() => (window as any).__pkCreate({ rpId: "pk-rs256.com", user: "a@pk-rs256.com", algs: [-257] })));
    const r = result as CreateResult;
    assert(!prompted, "Flarepass must not intercept RS256-only");
    assert(r.ok, `native create failed: ${r.name} ${(r as any).message}`);
    assert(r.isPKC, "native PublicKeyCredential");
  }, { seed: false });
add("positive", "passkey", "userVerification=required falls back to native (Flarepass cannot verify user)", "pk-uv.com", pkPage(),
  async (t, f) => {
    await addVirtualAuthenticator(t);
    await t.goto(f.entry);
    const { result, prompted } = await withPrompt(t, () => t.page.evaluate(() => (window as any).__pkCreate({ rpId: "pk-uv.com", user: "a@pk-uv.com", uv: "required" })));
    assert(!prompted, "must not intercept UV=required");
    const r = result as CreateResult;
    assert(r.ok, `native create failed: ${r.name}`);
    const { aaguid } = verifyCreate(r, "pk-uv.com", "https://pk-uv.com");
    assert(aaguid !== VW_AAGUID, "credential must come from the native authenticator");
  }, { seed: false });
add("positive", "passkey", "Passkey get inside a same-origin iframe", PK_SITE, {
  [`https://${PK_SITE}/frame-host`]: doc("Host", `<iframe src="/frame-login" style="width:500px;height:300px"></iframe>`),
  [`https://${PK_SITE}/frame-login`]: pkPage(),
}, async (t, f) => {
  assert(pkState.created, "depends on create");
  await t.goto(f.entry);
  const fr = t.frameFor("/frame-login");
  const { result } = await withPrompt(t, () => fr.evaluate(() => (window as any).__pkGet({ rpId: "pk-demo.com" })));
  await verifyGet(result as GetResult, pkState.created.spki!, "pk-demo.com", "https://pk-demo.com");
}, { seed: false });
add("positive", "passkey", "Cross-origin same-site iframe with allow=publickey-credentials-get (crossOrigin=true)", PK_SITE, {
  [`https://www.${PK_SITE}/`]: doc("Host", `<iframe src="https://auth.${PK_SITE}/widget" allow="publickey-credentials-get" style="width:500px;height:300px"></iframe>`),
  [`https://auth.${PK_SITE}/widget`]: pkPage(),
}, async (t, f) => {
  assert(pkState.created, "depends on create");
  await t.goto(f.entry);
  await t.page.waitForTimeout(300);
  const fr = t.frameFor("auth.pk-demo.com");
  const { result, prompted } = await withPrompt(t, () => fr.evaluate(() => (window as any).__pkGet({ rpId: "pk-demo.com" })));
  assert(prompted, "confirm not shown");
  await verifyGet(result as GetResult, pkState.created.spki!, "pk-demo.com", `https://auth.${PK_SITE}`, true);
}, { seed: false });
add("positive", "passkey", "Returned credential is PublicKeyCredential-compatible (instanceof, toJSON, transports)", "pk-compat.com", pkPage(),
  async (t, f) => {
    await t.goto(f.entry);
    const { result } = await withPrompt(t, () => t.page.evaluate(() => (window as any).__pkCreate({ rpId: "pk-compat.com", user: "z@pk-compat.com" })));
    const r = result as CreateResult;
    verifyCreate(r, "pk-compat.com", "https://pk-compat.com");
    assert(r.isPKC, "credential instanceof PublicKeyCredential");
    assert(r.json?.response?.transports?.includes("internal"), "toJSON transports");
  }, { seed: false });

// ===== Decoys ==============================================================
const D = "decoy-store.com";
const dpage = (path: string, title: string, body: string) => ({ [`https://${D}${path}`]: doc(title, body) });
add("decoy", "search", "Header search bar (type=search, name=q)", D, dpage("/search", "Store", `<header><form action="/s"><input type="search" name="q" placeholder="Search products" aria-label="Search"><button>Search</button></form></header>`), (t, f) => decoy(t, f));
add("decoy", "search", "Admin user search (name=user_search, placeholder 'Search users')", D, dpage("/admin/users", "Users", `<form onsubmit="return false"><input type="text" name="user_search" placeholder="Search users by email or username"><button>Find</button></form>`), (t, f) => decoy(t, f));
add("decoy", "newsletter", "Footer newsletter (email + Subscribe)", D, dpage("/news", "Store", `<footer><form onsubmit="return false"><h3>Get 10% off your first order</h3><input type="email" name="email" placeholder="Email address"><button>Subscribe</button></form></footer>`), (t, f) => decoy(t, f));
add("decoy", "newsletter", "Newsletter with autocomplete=email and 'Sign up for updates'", D, dpage("/updates", "Updates", `<form onsubmit="return false"><h2>Sign up for updates</h2><input type="email" name="EMAIL" autocomplete="email" id="mce-EMAIL"><input type="submit" value="Sign up"></form>`), (t, f) => decoy(t, f, { type: "submit" }));
add("decoy", "checkout", "Card form with autocomplete cc-* and CVV as type=password", D, dpage("/checkout/pay", "Payment", `<form onsubmit="return false"><h2>Payment</h2><input name="cardnumber" autocomplete="cc-number" inputmode="numeric"><input name="exp-date" autocomplete="cc-exp" placeholder="MM / YY"><input type="password" name="cvc" autocomplete="cc-csc" placeholder="CVC" maxlength="4"><input name="ccname" autocomplete="cc-name"><button>Pay now</button></form>`), (t, f) => decoy(t, f));
add("decoy", "checkout", "Card form without autocomplete; CVV type=password name=cvv", D, dpage("/checkout/card", "Payment", `<form onsubmit="return false"><label>Card number <input name="card_number"></label><label>Name on card <input name="card_name"></label><label>Expiry <input name="expiry" placeholder="MM/YY"></label><label>CVV <input type="password" name="cvv" maxlength="4"></label><button>Place order</button></form>`), (t, f) => decoy(t, f));
add("decoy", "checkout", "Guest checkout contact + shipping (email + 'Continue to shipping')", D, dpage("/checkout", "Checkout", `<form onsubmit="return false"><h2>Contact information</h2><input type="email" name="checkout[email]" autocomplete="email" placeholder="Email"><h2>Shipping address</h2><input name="checkout[first_name]" autocomplete="given-name" placeholder="First name"><input name="checkout[last_name]" autocomplete="family-name" placeholder="Last name"><input name="checkout[address1]" autocomplete="address-line1" placeholder="Address"><input name="checkout[city]" autocomplete="address-level2" placeholder="City"><input name="checkout[zip]" autocomplete="postal-code" placeholder="ZIP code"><button>Continue to shipping</button></form>`), (t, f) => decoy(t, f));
add("decoy", "coupon", "Coupon / promo code field", D, dpage("/cart", "Cart", `<form onsubmit="return false"><label>Discount code <input name="discount" id="checkout_reduction_code" placeholder="Gift card or discount code"></label><button>Apply</button></form>`), (t, f) => decoy(t, f));
add("decoy", "coupon", "Gift card number + PIN (type=password)", D, dpage("/giftcard", "Gift cards", `<form onsubmit="return false"><h2>Check gift card balance</h2><input name="gift_card_number" placeholder="Gift card number"><input type="password" name="gift_card_pin" placeholder="PIN" maxlength="8"><button>Check balance</button></form>`), (t, f) => decoy(t, f));
add("decoy", "comments", "WordPress comment form (author / email / url / comment)", D, dpage("/blog/post", "Post", `<form id="commentform" onsubmit="return false"><textarea id="comment" name="comment"></textarea><label>Name <input id="author" name="author" autocomplete="name"></label><label>Email <input id="email" name="email" type="email" autocomplete="email"></label><label>Website <input id="url" name="url" type="url"></label><input name="submit" type="submit" id="submit" value="Post Comment"></form>`), (t, f) => decoy(t, f, { id: "submit" }));
add("decoy", "contact", "Contact form (name, email, subject, message)", D, dpage("/contact", "Contact us", `<form onsubmit="return false"><input name="name" placeholder="Your name"><input type="email" name="email" placeholder="Your email"><input name="subject" placeholder="Subject"><textarea name="message"></textarea><button>Send message</button></form>`), (t, f) => decoy(t, f));
add("decoy", "settings", "Profile settings with username + display name ('Save changes')", D, dpage("/settings/profile", "Profile settings", `<form onsubmit="return false"><h2>Public profile</h2><label>Username <input name="username" value=""></label><label>Display name <input name="display_name"></label><label>Account name <input name="account_name"></label><label>Bio <textarea name="bio"></textarea></label><button>Save changes</button></form>`), (t, f) => decoy(t, f));
add("decoy", "settings", "Developer settings: API key + webhook secret (type=password)", D, dpage("/settings/api", "API settings", `<form onsubmit="return false"><h2>Integrations</h2><label>API key <input type="password" name="api_key" autocomplete="off"></label><label>Webhook URL <input name="webhook_url" type="url"></label><label>Webhook signing secret <input type="password" name="webhook_secret" autocomplete="off"></label><button>Save</button></form>`), (t, f) => decoy(t, f));
add("decoy", "settings", "Bank transfer (account_number, routing_number)", D, dpage("/transfer", "Transfer", `<form onsubmit="return false"><label>Recipient name <input name="recipient"></label><label>Account number <input name="account_number" inputmode="numeric"></label><label>Routing number <input name="routing_number" inputmode="numeric"></label><label>Amount <input name="amount" type="number"></label><button>Send</button></form>`), (t, f) => decoy(t, f));
add("decoy", "misc", "Chat composer + contenteditable", D, dpage("/chat", "Messages", `<div contenteditable="true" style="border:1px solid #ccc;min-height:40px"></div><form onsubmit="return false"><input name="message" placeholder="Type a message…" autocomplete="off"><button>Send</button></form>`), (t, f) => decoy(t, f));
add("decoy", "misc", "Nav search next to a 'Sign in' link (not a form)", D, dpage("/home", "Store", `<nav><a href="/login">Sign in</a> · <a href="/account">My account</a><input type="text" name="search" autocomplete="off" placeholder="What are you looking for?"></nav>`), (t, f) => decoy(t, f, null));
add("decoy", "misc", "Store locator ZIP lookup", D, dpage("/stores", "Find a store", `<form onsubmit="return false"><label>ZIP code <input name="zip" inputmode="numeric" maxlength="5"></label><button>Find stores</button></form>`), (t, f) => decoy(t, f));
add("decoy", "misc", "Booking widget (from, to, date, guests)", D, dpage("/book", "Book", `<form onsubmit="return false"><input name="from" placeholder="From"><input name="to" placeholder="To"><input type="date" name="date"><input type="number" name="guests" value="1"><button>Search flights</button></form>`), (t, f) => decoy(t, f));
add("decoy", "misc", "Order tracking (order number + email)", D, dpage("/track", "Track your order", `<form onsubmit="return false"><h2>Track your order</h2><input name="order_number" placeholder="Order number"><input type="email" name="email" placeholder="Billing email"><button>Track</button></form>`), (t, f) => decoy(t, f));
add("decoy", "coupon", "6-digit promo code field ('Enter code')", D, dpage("/promo", "Redeem", `<form onsubmit="return false"><h2>Redeem your promo</h2><label>Enter code <input name="promo" maxlength="6" inputmode="numeric" placeholder="6-digit code"></label><button>Redeem</button></form>`), (t, f) => decoy(t, f));
add("decoy", "misc", "SMS shipping-updates opt-in (tel + 'Text me')", D, dpage("/sms", "Updates", `<form onsubmit="return false"><label>Mobile number <input type="tel" name="mobile" autocomplete="tel"></label><button>Text me updates</button></form>`), (t, f) => decoy(t, f));
add("decoy", "misc", "Feedback survey (rating, comments, optional email)", D, dpage("/survey", "Feedback", `<form onsubmit="return false"><label>How did we do? <input type="range" name="rating" min="1" max="5"></label><textarea name="comments"></textarea><input type="email" name="followup_email" placeholder="Email (optional)"><button>Submit feedback</button></form>`), (t, f) => decoy(t, f));
add("decoy", "settings", "Change-email settings (new email + confirm email)", D, dpage("/settings/email", "Email settings", `<form onsubmit="return false"><h2>Email preferences</h2><input type="email" name="new_email" placeholder="New email"><input type="email" name="confirm_email" placeholder="Confirm email"><button>Update email</button></form>`), (t, f) => decoy(t, f));
add("decoy", "checkout", "Billing address with company + phone", D, dpage("/billing", "Billing", `<form onsubmit="return false"><input name="company" placeholder="Company"><input name="phone" type="tel" placeholder="Phone"><input name="vat" placeholder="VAT number"><button>Save billing</button></form>`), (t, f) => decoy(t, f));

// ===== Security ============================================================
const loginForm = `${VANILLA_STATE}<form onsubmit="return vwSubmit(event)"><h1>Sign in</h1><input type="email" name="email" data-k="user" autocomplete="username"><input type="password" name="password" data-k="pass" autocomplete="current-password"><button>Sign in</button></form>`;
async function refuses(t: T, f: Fixture, frame?: string) {
  await t.goto(f.entry);
  await t.page.waitForTimeout(200);
  const fr = t.frameFor(frame);
  // Playwright frame clicks work for out-of-process (cross-site) iframes too.
  await fr.click("[name=email]");
  await t.expectNoOverlay(600);
  await fr.click("[name=password]");
  await t.expectNoOverlay(600);
  const vals = await fr.evaluate(() => [...document.querySelectorAll("input")].map((i) => i.value));
  assert(vals.every((v) => v === ""), "credentials were injected");
}
const VICTIM = "acme-bank.com";
add("security", "psl", "Look-alike host acme-bank.com.evil-login.net (victim creds saved)", "evil-login.net", { "https://acme-bank.com.evil-login.net/": doc("Acme Bank", loginForm) }, (t, f) => refuses(t, f), { seed: false });
add("security", "psl", "Typosquat acrne-bank.com", "acrne-bank.com", doc("Acme Bank", loginForm), (t, f) => refuses(t, f), { seed: false });
add("security", "psl", "PSL private suffix: evil.github.io vs saved victim.github.io", "evil.github.io", { "https://evil.github.io/": doc("Login", loginForm) }, (t, f) => refuses(t, f), { seed: false });
add("security", "psl", "IDN homograph xn--cme-bank-6ve.com (Cyrillic а)", "xn--cme-bank-6ve.com", doc("Acme Bank", loginForm), (t, f) => refuses(t, f), { seed: false });
add("security", "transport", "HTTP downgrade http://acme-bank.com (non-LAN plaintext)", VICTIM, { "http://acme-bank.com/login": doc("Acme Bank", loginForm) }, (t, f) => refuses(t, f), { seed: false });
add("security", "iframe", "Different-site ad iframe on the victim page (evil-ads.net login form)", VICTIM, {
  "https://www.acme-bank.com/": doc("Acme Bank", `<h1>Welcome</h1><iframe src="https://evil-ads.net/frame" style="width:500px;height:300px"></iframe>`),
  "https://evil-ads.net/frame": doc("ad", loginForm),
}, async (t, f) => { await refuses(t, f, "evil-ads.net"); const r = await t.forceFill({ username: "x", password: "y" }); assert(!r?.filled, "top frame has no fields; nothing may be filled"); }, { seed: false });
add("security", "iframe", "Clickjacking: victim login framed by evil site", VICTIM, {
  "https://evil-frame.net/": doc("Win a prize", `<iframe src="https://acme-bank.com/login" style="width:500px;height:300px;opacity:.9"></iframe>`),
  "https://acme-bank.com/login": doc("Acme Bank", loginForm),
}, (t, f) => refuses(t, f, "acme-bank.com/login"), { seed: false });
add("security", "iframe", "Same-site but cross-origin iframe (login.acme-bank.com inside www) is not filled", VICTIM, {
  "https://portal.acme-bank.com/": doc("Portal", `<iframe src="https://login.acme-bank.com/embed" style="width:500px;height:300px"></iframe>`),
  "https://login.acme-bank.com/embed": doc("Login", loginForm),
}, (t, f) => refuses(t, f, "login.acme-bank.com"), { seed: false });
add("security", "iframe", "Sandboxed srcdoc iframe (opaque origin) is not filled", VICTIM, {
  "https://sandbox.acme-bank.com/": doc("Sandbox", `<iframe sandbox="allow-scripts allow-forms" srcdoc='${loginForm.replace(/'/g, "&#39;")}' style="width:500px;height:300px"></iframe>`),
}, (t, f) => refuses(t, f, "#1"), { seed: false });
add("security", "origin", "FILL_CREDENTIALS with a mismatched expectedOrigin is rejected", VICTIM, { "https://acme-bank.com/signin": doc("Acme Bank", loginForm) },
  async (t, f) => { await t.goto(f.entry); const r = await t.forceFill({ username: "u", password: "p" }, "https://evil.example"); assert(r && r.ok === false && !r.filled, "mismatched origin accepted");
    eq(await t.value({ name: "password" }), "", "password untouched"); }, { seed: false });
async function pkRefused(t: T, f: Fixture, rpId: string) {
  await addVirtualAuthenticator(t);
  await t.goto(f.entry);
  const { result, prompted } = await withPrompt(t, () => t.page.evaluate((rp) => (window as any).__pkCreate({ rpId: rp, user: "x@x" }), rpId));
  assert(!prompted, "Flarepass prompted for an invalid RP ID");
  const r = result as CreateResult;
  eq([r.ok, r.name], [false, "SecurityError"], "invalid rpId must reject");
}
add("security", "passkey", "Passkey rp.id=github.io (public suffix) from evil.github.io is rejected", "evil.github.io", { "https://evil.github.io/pk": pkPage() }, (t, f) => pkRefused(t, f, "github.io"), { seed: false });
add("security", "passkey", "Passkey rp.id=victim.github.io from evil.github.io is rejected", "evil.github.io", { "https://evil.github.io/pk2": pkPage() }, (t, f) => pkRefused(t, f, "victim.github.io"), { seed: false });
add("security", "passkey", "Cross-origin iframe WITHOUT allow=publickey-credentials-* never reaches Flarepass", PK_SITE, {
  "https://host-site.net/": doc("Host", `<iframe src="https://${PK_SITE}/embedded-pk" style="width:500px;height:300px"></iframe>`),
  [`https://${PK_SITE}/embedded-pk`]: pkPage(),
}, async (t, f) => {
  await t.goto(f.entry);
  await t.page.waitForTimeout(300);
  const fr = t.frameFor("/embedded-pk");
  const { result, prompted } = await withPrompt(t, () => fr.evaluate(() => (window as any).__pkGet({ rpId: "pk-demo.com" })));
  assert(!prompted, "Flarepass prompted inside a non-permitted cross-origin iframe");
  assert(!(result as GetResult).ok, "credential returned in non-permitted frame");
}, { seed: false });
add("security", "passkey", "Conditional mediation never resolves without a user click (no silent sign-in)", PK_SITE, { [`https://${PK_SITE}/silent`]: pkPage(`<input name="username" autocomplete="username webauthn">`) },
  async (t, f) => {
    await t.goto(f.entry);
    const { prompted } = await withPrompt(t, async () => {
      await t.page.evaluate(() => { (window as any).__state = "pending"; (window as any).__pkGet({ rpId: "pk-demo.com", mediation: "conditional" }).then((r: any) => ((window as any).__state = r.ok ? "resolved" : r.name)); });
      await t.page.waitForTimeout(1500);
    });
    assert(!prompted, "prompt opened without user action");
    eq(await t.page.evaluate(() => (window as any).__state), "pending", "conditional get state");
  }, { seed: false });

add("positive", "passkey", "Fresh about:blank iframe's navigator.credentials is intercepted too (match_about_blank)", PK_SITE, { [`https://${PK_SITE}/escape`]: pkPage() },
  async (t, f) => {
    await t.goto(f.entry);
    // A page can create an about:blank iframe and grab its CredentialsContainer in the same task.
    // Chromium injects MAIN-world document_start scripts into the initial about:blank document
    // synchronously when `match_about_blank` is set, so even that path is wrapped.
    const r = await t.page.evaluate(() => {
      const ifr = document.createElement("iframe");
      document.body.appendChild(ifr);
      const w = ifr.contentWindow as Window & typeof globalThis;
      return {
        top: !navigator.credentials.get.toString().includes("[native code]"),
        frame: !w.navigator.credentials.get.toString().includes("[native code]"),
      };
    });
    eq(r, { top: true, frame: true }, "credentials.get wrapped in top + fresh about:blank");
  }, { seed: false });

// ===== Ceiling =============================================================
add("ceiling", "dom", "Canvas-rendered login (no DOM <input> exists; e.g. Flutter CanvasKit)", "canvas-login.com",
  doc("Sign in", `<canvas id="c" width="420" height="200" tabindex="0" style="border:1px solid #888"></canvas><script>
  // The whole form is pixels; keystrokes go to the canvas. No DOM text control exists to read or fill.
  const ctx = c.getContext('2d'); let user = '', pass = '', focus = 'user';
  function draw(){ ctx.clearRect(0,0,420,200); ctx.font='16px system-ui'; ctx.fillText('Sign in',10,24); ctx.strokeRect(10,40,300,30); ctx.fillText(user||'Email',16,61); ctx.strokeRect(10,90,300,30); ctx.fillText('•'.repeat(pass.length)||'Password',16,111); }
  c.addEventListener('mousedown', e => { focus = e.offsetY < 80 ? 'user' : 'pass'; });
  c.addEventListener('keydown', e => { if (e.key.length === 1) { if (focus==='user') user += e.key; else pass += e.key; draw(); } });
  draw();</script>`),
  async (t, f) => {
    await t.goto(f.entry);
    // Ceiling proof: the document contains zero text controls in any tree (light, open or closed
    // shadow, iframes), so there is nothing a content script — or the browser's own autofill — can target.
    const controls = (await t.tree()).filter((u) => ["INPUT", "TEXTAREA"].includes(u.node.nodeName) || u.attrs.contenteditable !== undefined);
    eq(controls.length, 0, "DOM text controls on canvas page");
    await t.page.mouse.click(60, 60);
    await t.expectNoOverlay(500);
    const r = await t.forceFill({ username: credFor(f.site).username, password: credFor(f.site).password });
    eq([r?.ok, r?.filled], [true, false], "fill result (ok, but nothing fillable)");
  });

export const FIXTURES = F;

/** Vault items seeded before the run. */
// ===== Every fill entrypoint goes through the Rust matcher (Phase 2) =======================
// For each attacker page: the popup's "logins for this site" list is empty and the popup's Fill
// button refuses every saved login (no fields change). The inline-menu path is covered per page
// above (refuses()); the keyboard shortcut uses the same matcher and the same fillItemIntoTab gate.
const ATTACKERS = [
  "https://acme-bank.com.evil-login.net/", // look-alike
  "https://acrne-bank.com/", // typosquat
  "https://evil.github.io/", // private PSL sibling of victim.github.io
  "https://xn--cme-bank-6ve.com/", // IDN homograph (Cyrillic а)
  "http://acme-bank.com/login", // plain-http downgrade
  "https://acme-bank.com@evil-login.net/", // userinfo: the site is evil-login.net
];
add("security", "entrypoints", "Every fill entrypoint refuses look-alike, typosquat, PSL sibling, homograph, downgrade and userinfo pages", VICTIM, {
  "https://acme-bank.com/login": doc("Acme Bank", loginForm),
  "https://acme-bank.com.evil-login.net/": doc("Acme Bank", loginForm),
  "https://acrne-bank.com/": doc("Acme Bank", loginForm),
  "https://evil.github.io/": doc("Login", loginForm),
  "https://xn--cme-bank-6ve.com/": doc("Acme Bank", loginForm),
  "http://acme-bank.com/login": doc("Acme Bank", loginForm),
  "https://evil-login.net/": doc("Acme Bank", loginForm),
}, async (t) => {
  const logins = t.g.items.filter((i) => i.type === "login");
  const victim = logins.find((i) => i.domains.includes(VICTIM));
  assert(victim, "victim login is seeded");
  // Positive control: the real site lists and fills the victim login, so the refusals below mean something.
  await t.goto("https://acme-bank.com/login");
  const own = await t.asPopup<{ matched: Array<{ id: string }> }>({ type: "QUERY_ITEMS", url: t.page.url(), query: "" });
  assert(own.matched.some((m) => m.id === victim.id), "victim login is offered on its own site");
  const filled = await t.asPopup<{ ok: boolean; filled?: boolean }>({ type: "FILL_ITEM", id: victim.id });
  assert(filled.ok && filled.filled, `victim login fills on its own site: ${JSON.stringify(filled)}`);
  for (const url of ATTACKERS) {
    await t.goto(url);
    const here = t.page.url();
    const listed = await t.asPopup<{ matched: unknown[] }>({ type: "QUERY_ITEMS", url: here, query: "" });
    assert(listed.matched.length === 0, `${here}: popup offered ${JSON.stringify(listed.matched)}`);
    for (const item of logins) {
      const r = await t.asPopup<{ ok: boolean; filled?: boolean }>({ type: "FILL_ITEM", id: item.id }, here);
      assert(!r.ok && !r.filled, `${here}: popup filled ${item.domains[0]} (${JSON.stringify(r)})`);
    }
    const vals = await t.page.evaluate(() => [...document.querySelectorAll("input")].map((i) => i.value));
    assert(vals.every((v) => v === ""), `${here}: credentials were injected`);
  }
}, { seed: false });

export function seedItems(): Cred[] {
  const out = new Map<string, Cred>();
  for (const f of F) {
    if (f.seed === false) continue;
    const c = f.cred ?? credFor(f.site);
    out.set(c.site, c);
  }
  out.set(VICTIM, credFor(VICTIM));
  out.set("victim.github.io", credFor("victim.github.io"));
  return [...out.values()];
}
