import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

type ItemType = "login" | "note" | "card" | "api_key" | "identity" | "ssh_key";
type UriMatchMode = "base_domain" | "host" | "starts_with" | "exact" | "regex" | "never";
type AgentPolicy = "prompt" | "allow" | "deny";

interface UriRule { uri: string; match_mode: UriMatchMode }
interface CustomField { label: string; value: string; hidden: boolean }
interface AttachmentMeta { id: string; filename: string; mime_type: string; size_bytes: number; created_at: string }

interface VaultItem {
  id: string;
  type: ItemType;
  title: string;
  domains: string[];
  uris?: UriRule[];
  username?: string;
  password?: string;
  password_history?: Array<{ password: string; changed_at: string }>;
  totp?: { secret: string; digits: number; period: number; algorithm: string };
  passkeys?: Array<{ credential_id: string; rp_id: string; user_name: string }>;
  card?: Record<string, string | undefined>;
  identity?: Record<string, string | undefined>;
  ssh_key?: Record<string, string | undefined>;
  attachments?: AttachmentMeta[];
  favorite: boolean;
  preferred_for_domain: boolean;
  tags?: string[];
  agent_policy: AgentPolicy;
  notes?: string;
  custom_fields?: CustomField[];
  trashed_at?: string | null;
  created_at: string;
  updated_at: string;
}

interface VaultItemSummary {
  id: string;
  type: ItemType;
  title: string;
  domains: string[];
  username?: string;
  favorite: boolean;
  preferred_for_domain: boolean;
  trashed_at?: string | null;
}

interface DesktopSettings {
  auto_lock_minutes: number;
  biometric_unlock_enabled: boolean;
  pin_unlock_enabled: boolean;
  pin_require_master_on_restart: boolean;
  lock_on_sleep: boolean;
  lock_on_screen_lock: boolean;
  clipboard_clear_seconds: number;
  concealed_clipboard_enabled: boolean;
  totp_rollover_seconds: number;
  quick_access_enabled: boolean;
  trash_retention_days: number;
}

interface TotpResponse {
  code: string;
  next_code: string;
  effective_code: string;
  rolled_over: boolean;
  remaining_seconds: number;
}

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;

// Compact declarative DOM builders
function h<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  props?: Omit<Partial<HTMLElementTagNameMap[K]>, "style"> & { class?: string; style?: string },
  ...children: Array<Node | string | null | undefined | false>
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (props) {
    for (const [k, v] of Object.entries(props)) {
      if (k === "class") node.className = String(v);
      else if (k === "style") node.setAttribute("style", String(v));
      else if (v !== undefined) (node as Record<string, unknown>)[k] = v;
    }
  }
  for (const c of children) if (c) node.append(c);
  return node;
}

const btn = (text: string, cls: string, onclick: () => void, type: "button" | "submit" = "button") =>
  h("button", { type, class: cls, textContent: text, onclick });

const field = (label: string, value = "", type = "text", placeholder = "") => {
  const input = h("input", { type, value, placeholder });
  return { wrap: h("label", { class: "field" }, h("span", { textContent: label }), input), input };
};

const selectField = <T extends string | number>(
  label: string,
  current: T,
  options: ReadonlyArray<readonly [T, string]>,
  onchange?: (val: string) => void,
) => {
  const sel = h(
    "select",
    onchange ? { onchange: () => onchange(sel.value) } : undefined,
    ...options.map(([v, t]) => h("option", { value: String(v), textContent: t, selected: v === current })),
  );
  return { wrap: h("label", { class: "field" }, h("span", { textContent: label }), sel), sel };
};

const toggle = (label: string, checked: boolean) => {
  const input = h("input", { type: "checkbox", checked });
  return { wrap: h("label", { class: "check-row" }, input, label), input };
};

const section = (title: string, action?: Node, ...body: Node[]) =>
  h("div", { class: "section-box" },
    h("div", { class: "row space-between" }, h("span", { class: "section-title", textContent: title }), action),
    ...body,
  );

const unlockScreen = $("unlock-screen");
const workspace = $("workspace");
const unlockServer = $<HTMLInputElement>("unlock-server");
const unlockError = $("unlock-error");
const searchInput = $<HTMLInputElement>("search-input");
const itemListEl = $("item-list");
const tagListEl = $("tag-list");
const detailPane = $("detail-pane");
const modalBackdrop = $("modal-backdrop");
const modalCard = $("modal-card");
const toastEl = $("toast");
const emptyTrashBtn = $<HTMLButtonElement>("btn-empty-trash");

let activeView = "all";
let activeTag: string | null = null;
let selectedId: string | null = null;
let selectedItemCache: VaultItem | null = null;
let currentSettings: DesktopSettings | null = null;
let totpTimer: number | null = null;
let toastTimer: number | null = null;

function toast(msg: string) {
  toastEl.textContent = msg;
  toastEl.hidden = false;
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => (toastEl.hidden = true), 2200);
}

async function copySecret(text: string, label = "Copied") {
  await invoke("copy_secret", { text });
  toast(label);
}

function closeModal() {
  modalBackdrop.hidden = true;
  modalCard.replaceChildren();
}

function openModal(title: string | null, ...children: Node[]) {
  const head = title ? h("div", { class: "row space-between" }, h("strong", { textContent: title }), btn("Close", "btn-ghost", closeModal)) : null;
  modalCard.replaceChildren(h("div", { class: "stack" }, head, ...children));
  modalBackdrop.hidden = false;
}

modalBackdrop.onclick = (e) => { if (e.target === modalBackdrop) closeModal(); };

function renderItemRow(s: VaultItemSummary, cls: string, onclick: () => void) {
  return h("div", { class: cls, onclick },
    h("div", { class: "item-row-title", textContent: s.title }),
    h("div", { class: "item-row-sub", textContent: s.username ?? s.domains[0] ?? s.type }),
  );
}

async function refresh(): Promise<void> {
  emptyTrashBtn.hidden = activeView !== "trash";
  const [items, tags] = await Promise.all([
    invoke<VaultItemSummary[]>("list_items", { view: activeView, query: searchInput.value, tag: activeTag }),
    invoke<Array<{ tag: string; count: number }>>("list_tags"),
  ]);

  tagListEl.replaceChildren(
    ...tags.map((tc) =>
      btn(`#${tc.tag} (${tc.count})`, `nav-item${activeTag === tc.tag ? " active" : ""}`, () => {
        activeTag = activeTag === tc.tag ? null : tc.tag;
        void refresh();
      }),
    ),
  );
  itemListEl.replaceChildren(
    ...items.map((s) =>
      renderItemRow(s, `item-row${s.preferred_for_domain ? " preferred" : ""}${s.id === selectedId ? " selected" : ""}`, () => void selectItem(s.id)),
    ),
  );
}

async function selectItem(id: string) {
  selectedId = id;
  const full = await invoke<VaultItem>("get_item", { id });
  selectedItemCache = full;
  await renderDetail(full);
  await refresh();
}

const ITEM_TYPES = [
  ["login", "Login"], ["card", "Card"], ["identity", "Identity"],
  ["ssh_key", "SSH Key"], ["api_key", "API Key"], ["note", "Secure Note"],
] as const;

const URI_MODES = [
  ["base_domain", "Base domain"], ["host", "Host:Port"], ["starts_with", "Starts with"],
  ["exact", "Exact"], ["regex", "Regex"], ["never", "Never"],
] as const;

type FieldSpec = readonly [key: string, label: string, type?: string, placeholder?: string];
const TYPE_SCHEMAS: Partial<Record<ItemType, { prop: "card" | "identity" | "ssh_key"; grid: boolean; fields: FieldSpec[] }>> = {
  card: {
    prop: "card", grid: true,
    fields: [
      ["cardholder_name", "Cardholder"], ["number", "Number"], ["exp_month", "Exp Month", "text", "MM"],
      ["exp_year", "Exp Year", "text", "YYYY"], ["code", "CVV", "password"], ["brand", "Brand"],
    ],
  },
  identity: {
    prop: "identity", grid: true,
    fields: [
      ["full_name", "Full Name"], ["email", "Email"], ["phone", "Phone"], ["company", "Company"],
      ["address1", "Address 1"], ["city", "City"], ["state", "State"], ["postal_code", "Postal Code"],
    ],
  },
  ssh_key: {
    prop: "ssh_key", grid: false,
    fields: [["public_key", "Public Key"], ["private_key", "Private Key", "password"], ["fingerprint", "Fingerprint"]],
  },
};

async function renderDetail(item: VaultItem): Promise<void> {
  if (totpTimer !== null) { clearInterval(totpTimer); totpTimer = null; }
  detailPane.replaceChildren();

  const titleF = field("Title", item.title);
  const typeSel = selectField("Type", item.type, ITEM_TYPES, (v) => {
    item.type = v as ItemType;
    void renderDetail(item);
  });

  const userF = field("Username", item.username ?? "");
  const pwF = field("Password", item.password ?? "", "password");
  const totpF = field("TOTP Secret (Base32)", item.totp?.secret ?? "");
  const uriRules: UriRule[] = item.uris?.length
    ? item.uris.map((u) => ({ ...u }))
    : item.domains.map((d) => ({ uri: d, match_mode: "base_domain" }));

  const form = h("form", { class: "stack" }, h("div", { class: "grid-2" }, titleF.wrap, typeSel.wrap));

  if (item.type === "login" || item.type === "api_key") {
    const pwBtns = h("div", { class: "row" },
      btn("Generate", "btn-ghost", async () => {
        const gen = await invoke<{ value: string }>("generate_secret", { mode: "password" });
        pwF.input.value = gen.value;
        pwF.input.type = "text";
      }),
      btn("Copy PW", "btn-ghost", () => { if (pwF.input.value) void copySecret(pwF.input.value, "Password copied (concealed)"); }),
    );
    form.append(h("div", { class: "grid-2" }, userF.wrap, h("div", { class: "stack" }, pwF.wrap, pwBtns)));

    // Per-URI match rules
    const uriList = h("div", { class: "stack" });
    const renderUris = () => uriList.replaceChildren(
      ...uriRules.map((rule, idx) => {
        const inp = h("input", { type: "text", value: rule.uri, placeholder: "https://192.168.1.50:8096 or github.com", style: "flex:1", oninput: () => { rule.uri = inp.value; } });
        const sel = h("select", { onchange: () => { rule.match_mode = sel.value as UriMatchMode; } },
          ...URI_MODES.map(([m, ml]) => h("option", { value: m, textContent: ml, selected: rule.match_mode === m })),
        );
        return h("div", { class: "row" }, inp, sel, btn("×", "btn-ghost", () => { uriRules.splice(idx, 1); renderUris(); }));
      }),
    );
    renderUris();
    form.append(section("URIs & Match Rules", btn("+ URI", "btn-ghost", () => { uriRules.push({ uri: "", match_mode: "base_domain" }); renderUris(); }), uriList), totpF.wrap);

    // Live Ente-style TOTP box
    if (item.totp) {
      const codeEl = h("span", { class: "totp-code mono" });
      const nextEl = h("span", { class: "item-row-sub mono" });
      const copyTotp = btn("Copy 2FA", "btn-ghost", () => {});
      const updateTotp = async () => {
        try {
          const t = await invoke<TotpResponse>("get_totp", { id: item.id });
          codeEl.textContent = `${t.code} (${t.remaining_seconds}s)`;
          nextEl.textContent = t.rolled_over ? `→ copying next: ${t.next_code}` : `next: ${t.next_code}`;
          copyTotp.onclick = () => void copySecret(t.effective_code, t.rolled_over ? `Copied next 2FA (${t.next_code})` : "2FA copied");
        } catch {
          codeEl.textContent = "Invalid TOTP";
        }
      };
      void updateTotp();
      totpTimer = window.setInterval(() => void updateTotp(), 1000);
      form.append(h("div", { class: "totp-box" }, codeEl, nextEl, copyTotp));
    }

    // Password history
    if (item.password_history?.length) {
      form.append(section(`Password History (${item.password_history.length})`, undefined,
        ...item.password_history.slice(0, 5).map((entry) =>
          h("div", { class: "row space-between" },
            h("span", { class: "item-row-sub mono", textContent: `${entry.changed_at.slice(0, 10)} · ••••••••` }),
            btn("Copy", "btn-ghost", () => void copySecret(entry.password, "Historical password copied")),
          ),
        ),
      ));
    }
  }

  // Schema-driven type editors (Card, Identity, SSH Key)
  const schema = TYPE_SCHEMAS[item.type];
  const schemaInputs: Record<string, HTMLInputElement> = {};
  if (schema) {
    const src = item[schema.prop] ?? {};
    const wraps = schema.fields.map(([k, lbl, t, ph]) => {
      const f = field(lbl, src[k] ?? "", t, ph);
      schemaInputs[k] = f.input;
      return f.wrap;
    });
    form.append(schema.grid ? h("div", { class: "grid-2" }, ...wraps) : h("div", { class: "stack" }, ...wraps));
  }

  // Custom fields
  const customFields: CustomField[] = (item.custom_fields ?? []).map((f) => ({ ...f }));
  const cfList = h("div", { class: "stack" });
  const renderCf = () => cfList.replaceChildren(
    ...customFields.map((f, idx) => {
      const l = h("input", { placeholder: "Field name", value: f.label, style: "flex:1", oninput: () => { f.label = l.value; } });
      const v = h("input", { type: f.hidden ? "password" : "text", placeholder: "Value", value: f.value, style: "flex:1", oninput: () => { f.value = v.value; } });
      const hid = h("input", { type: "checkbox", checked: f.hidden, title: "Hidden", onchange: () => { f.hidden = hid.checked; v.type = f.hidden ? "password" : "text"; } });
      return h("div", { class: "row" }, l, v, hid, btn("×", "btn-ghost", () => { customFields.splice(idx, 1); renderCf(); }));
    }),
  );
  renderCf();
  form.append(section("Custom Fields", btn("+ Field", "btn-ghost", () => { customFields.push({ label: "", value: "", hidden: false }); renderCf(); }), cfList));

  // Encrypted Attachments
  const attInput = h("input", {
    type: "file", style: "max-width:170px",
    onchange: async () => {
      const file = attInput.files?.[0];
      if (!file) return;
      const bytes = new Uint8Array(await file.arrayBuffer());
      let bin = "";
      for (const b of bytes) bin += String.fromCharCode(b);
      await invoke("upload_attachment", { itemId: item.id, filename: file.name, mimeType: file.type || "application/octet-stream", dataB64: btoa(bin) });
      toast(`Uploaded ${file.name}`);
      await selectItem(item.id);
    },
  });
  form.append(section(`Encrypted Attachments (${item.attachments?.length ?? 0})`, attInput,
    ...(item.attachments ?? []).map((att) =>
      h("div", { class: "row space-between" },
        h("span", { class: "item-row-sub mono", textContent: `${att.filename} (${Math.ceil(att.size_bytes / 1024)} KB)` }),
        h("div", { class: "row" },
          btn("Download", "btn-ghost", async () => {
            const b64 = await invoke<string>("download_attachment", { itemId: item.id, attId: att.id });
            const blob = new Blob([Uint8Array.from(atob(b64), (c) => c.charCodeAt(0))], { type: "application/octet-stream" });
            const url = URL.createObjectURL(blob);
            h("a", { href: url, download: att.filename }).click();
            setTimeout(() => URL.revokeObjectURL(url), 1000);
          }),
          btn("×", "btn-ghost danger", async () => {
            await invoke("delete_attachment", { itemId: item.id, attId: att.id });
            await selectItem(item.id);
          }),
        ),
      ),
    ),
  ));

  // Tags, Notes, Policy, Flags
  const tagsF = field("Tags (comma-separated)", (item.tags ?? []).join(", "));
  const notesArea = h("textarea", { rows: 3, value: item.notes ?? "" });
  const policySel = selectField("Agent MCP Policy", item.agent_policy, [["prompt", "prompt"], ["allow", "allow"], ["deny", "deny"]]);
  const favT = toggle("Favorite", item.favorite);
  const prefT = toggle("Preferred for site", item.preferred_for_domain);

  const runItemAction = async (cmd: string, msg: string, empty: string) => {
    await invoke(cmd, { id: item.id });
    toast(msg);
    detailPane.replaceChildren(h("div", { class: "empty-state", textContent: empty }));
    await refresh();
  };
  const rightBtns = item.trashed_at
    ? [
        btn("Restore", "btn-ghost", () => void runItemAction("restore_item", "Restored from Trash", "Item restored.")),
        btn("Delete Permanently", "btn-ghost danger", () => void runItemAction("delete_item_permanently", "Permanently deleted", "Deleted.")),
      ]
    : [btn("Move to Trash", "btn-ghost danger", () => void runItemAction("trash_item", "Moved to Trash", "Moved to Trash."))];

  form.append(
    tagsF.wrap,
    h("label", { class: "field" }, h("span", { textContent: "Notes" }), notesArea),
    policySel.wrap,
    h("div", { class: "row" }, favT.wrap, prefT.wrap),
    h("div", { class: "row space-between" }, btn("Save Changes", "btn-primary", () => {}, "submit"), h("div", { class: "row" }, ...rightBtns)),
  );

  form.onsubmit = async (e) => {
    e.preventDefault();
    const cleanedUris = uriRules.filter((u) => u.uri.trim().length > 0);
    const domains = cleanedUris.map((u) => u.uri.replace(/^https?:\/\//i, "").split("/")[0]?.split(":")[0] ?? "").filter(Boolean);
    const updated: VaultItem = {
      ...item,
      type: typeSel.sel.value as ItemType,
      title: titleF.input.value.trim() || "Untitled",
      domains,
      uris: cleanedUris,
      username: userF.input.value.trim() || undefined,
      password: pwF.input.value || undefined,
      totp: totpF.input.value.trim()
        ? { ...(item.totp ?? { digits: 6, period: 30, algorithm: "SHA1" }), secret: totpF.input.value.trim() }
        : undefined,
      custom_fields: customFields.filter((f) => f.label.trim().length > 0),
      tags: tagsF.input.value.split(",").map((s) => s.trim()).filter(Boolean),
      notes: notesArea.value.trim() || undefined,
      agent_policy: policySel.sel.value as AgentPolicy,
      favorite: favT.input.checked,
      preferred_for_domain: prefT.input.checked,
    };
    if (schema) {
      const nextObj: Record<string, string | undefined> = { ...(item[schema.prop] ?? {}) };
      for (const [k] of schema.fields) nextObj[k] = schemaInputs[k]?.value.trim() || undefined;
      updated[schema.prop] = nextObj;
    }
    await invoke("save_item", { item: updated });
    toast("Saved");
    await selectItem(updated.id);
  };
  detailPane.append(form);
}

// ---------------------------------------------------------------------------
// Modals: Generator, Health (+ HIBP), Settings, Quick-Access Palette
// ---------------------------------------------------------------------------
async function openGeneratorModal() {
  let mode: "password" | "passphrase" = "password";
  let lastVal = "";
  const entSpan = h("span", { class: "item-row-sub mono", style: "margin-left:auto" });
  const outCode = h("code", { class: "mono", style: "word-break:break-all" });
  const lenF = field("Length (6-128)", "20", "number");
  const wordsF = field("Words (3-12)", "5", "number");
  const sepF = field("Separator", "-");
  const unambigT = toggle("Exclude ambiguous (0/O/l/1)", false);
  const optsWrap = h("div", { class: "stack" });
  const histList = h("div", { class: "stack" });

  const renderHistory = async () => {
    const hist = await invoke<Array<{ value: string }>>("get_generator_history");
    histList.replaceChildren(
      ...hist.slice(0, 8).map((e) =>
        h("div", { class: "row space-between" },
          h("span", { class: "item-row-sub mono", style: "overflow:hidden;text-overflow:ellipsis", textContent: e.value }),
          btn("Copy", "btn-ghost", () => void copySecret(e.value, "Copied from history")),
        ),
      ),
    );
  };

  const run = async () => {
    const res = await invoke<{ value: string; entropy_bits: number; score: number }>("generate_secret", {
      mode,
      passwordOpts: mode === "password"
        ? { length: Number(lenF.input.value) || 20, uppercase: true, lowercase: true, digits: true, symbols: true, min_digits: 2, min_symbols: 2, exclude_ambiguous: unambigT.input.checked }
        : null,
      passphraseOpts: mode === "passphrase"
        ? { word_count: Number(wordsF.input.value) || 5, separator: sepF.input.value, capitalize: true, include_number: true }
        : null,
    });
    lastVal = res.value;
    outCode.textContent = res.value;
    entSpan.textContent = `${res.entropy_bits} bits · ${res.score}/4`;
    await renderHistory();
  };

  const setMode = (next: "password" | "passphrase") => {
    mode = next;
    pwBtn.className = next === "password" ? "btn-primary-sm" : "btn-ghost";
    phBtn.className = next === "passphrase" ? "btn-primary-sm" : "btn-ghost";
    optsWrap.replaceChildren(...(next === "password" ? [lenF.wrap, unambigT.wrap] : [wordsF.wrap, sepF.wrap]));
    void run();
  };
  const pwBtn = btn("Password", "btn-primary-sm", () => setMode("password"));
  const phBtn = btn("Passphrase", "btn-ghost", () => setMode("passphrase"));

  openModal("Password & Passphrase Generator",
    h("div", { class: "row" }, pwBtn, phBtn, entSpan),
    h("div", { class: "section-box" }, outCode, h("div", { class: "row" },
      btn("Regenerate", "btn-ghost", () => void run()),
      btn("Copy", "btn-primary-sm", () => void copySecret(lastVal, "Copied (concealed)")),
    )),
    optsWrap,
    h("div", { class: "row space-between" },
      h("span", { class: "section-title", textContent: "Recent History" }),
      btn("Clear", "btn-ghost", async () => { await invoke("clear_generator_history"); await renderHistory(); }),
    ),
    histList,
  );
  setMode("password");
}

async function openHealthModal() {
  const report = await invoke<{ weak_password_ids: string[]; reused_password_groups: string[][]; no_2fa_ids: string[] }>("get_health");
  const breachedEl = h("strong", { textContent: "—" });
  const tile = (val: string | Node, lbl: string) =>
    h("div", { class: "stat-tile" }, typeof val === "string" ? h("strong", { textContent: val }) : val, h("span", { textContent: lbl }));
  const statusEl = h("p", { class: "item-row-sub mono" });
  const hibpBtn = btn("Check Breaches (HIBP k-Anonymity)", "btn-primary", async () => {
    hibpBtn.disabled = true;
    statusEl.textContent = "Checking 5-char SHA-1 prefixes…";
    try {
      const count = Object.keys(await invoke<Record<string, number>>("check_breaches_hibp")).length;
      breachedEl.textContent = String(count);
      statusEl.textContent = count === 0 ? "0 breached passwords found." : `${count} password(s) found in known breaches.`;
    } catch (err) {
      statusEl.textContent = String(err);
    } finally {
      hibpBtn.disabled = false;
    }
  });
  openModal("Vault Health",
    h("div", { class: "health-stats" },
      tile(String(report.weak_password_ids.length), "Weak"),
      tile(String(report.reused_password_groups.flat().length), "Reused"),
      tile(String(report.no_2fa_ids.length), "No 2FA"),
      tile(breachedEl, "Breached"),
    ),
    hibpBtn,
    statusEl,
  );
}

async function openSettingsModal() {
  const s = await invoke<DesktopSettings>("get_settings");
  currentSettings = s;
  const lockSel = selectField("Auto-Lock Timeout", s.auto_lock_minutes, [[1, "1 minute"], [5, "5 minutes"], [15, "15 minutes"], [30, "30 minutes"], [60, "1 hour"], [240, "4 hours"], [0, "Until quit"]]);
  const clipSel = selectField("Clipboard Auto-Clear", s.clipboard_clear_seconds, [[10, "10 seconds"], [30, "30 seconds"], [60, "60 seconds"], [120, "2 minutes"], [0, "Disabled"]]);
  const totpSel = selectField("TOTP Smart Rollover (Ente-style)", s.totp_rollover_seconds, [[5, "5 seconds (next code)"], [3, "3 seconds"], [8, "8 seconds"], [0, "Disabled"]]);
  const toggles = {
    biometric_unlock_enabled: toggle("Touch ID / Biometric unlock", s.biometric_unlock_enabled),
    lock_on_sleep: toggle("Lock on OS sleep / lid close", s.lock_on_sleep),
    lock_on_screen_lock: toggle("Lock on OS screen lock", s.lock_on_screen_lock),
    concealed_clipboard_enabled: toggle("Concealed clipboard (hide from Raycast/Win+V)", s.concealed_clipboard_enabled),
    quick_access_enabled: toggle("Quick-Access palette (⌘⇧Space)", s.quick_access_enabled),
    pin_require_master_on_restart: toggle("PIN requires master password after restart", s.pin_require_master_on_restart),
  };
  const pinInput = h("input", { type: "password", placeholder: "Set Quick-Unlock PIN (4+ chars)", style: "flex:1" });
  const pinRow = h("div", { class: "row" }, pinInput,
    btn("Set PIN", "btn-ghost", async () => {
      try {
        await invoke("setup_pin", { pin: pinInput.value });
        s.pin_unlock_enabled = true;
        pinInput.value = "";
        toast("Quick-Unlock PIN enabled");
      } catch (err) { toast(String(err)); }
    }),
    btn("Disable PIN", "btn-ghost", async () => {
      await invoke("clear_pin");
      s.pin_unlock_enabled = false;
      toast("PIN disabled");
    }),
  );
  const sessionsList = h("div", { class: "stack" });
  const loadSessions = async () => {
    try {
      const list = await invoke<Array<{ id: string; device_label: string; created_at: number; is_current: boolean }>>("list_sessions");
      sessionsList.replaceChildren(
        ...list.map((sess) =>
          h("div", { class: "row" },
            h("span", { style: "flex:1;font-size:12px", textContent: `${sess.device_label}${sess.is_current ? " (This device)" : ""} · ${new Date(sess.created_at * 1000).toLocaleDateString()}` }),
            ...(sess.is_current ? [] : [btn("Revoke", "btn-ghost", async () => {
              await invoke("revoke_session", { sessionId: sess.id });
              toast("Session revoked");
              await loadSessions();
            })]),
          ),
        ),
      );
    } catch { sessionsList.replaceChildren(); }
  };
  void loadSessions();

  const bwFile = h("input", { type: "file", accept: ".json", style: "display:none", onchange: async () => {
    const f = bwFile.files?.[0]; if (!f) return;
    try { const n = await invoke<number>("import_bitwarden", { json: await f.text() }); toast(`Imported ${n} Bitwarden items`); await refresh(); }
    catch (err) { toast(String(err)); }
  } });
  const enteFile = h("input", { type: "file", accept: ".txt", style: "display:none", onchange: async () => {
    const f = enteFile.files?.[0]; if (!f) return;
    try { toast(await invoke<string>("import_ente", { text: await f.text() })); await refresh(); }
    catch (err) { toast(String(err)); }
  } });
  const backupRow = h("div", { class: "row" },
    btn("Export Encrypted Backup", "btn-ghost", async () => {
      try {
        const json = await invoke<string>("export_backup");
        const url = URL.createObjectURL(new Blob([json], { type: "application/json" }));
        const a = h("a", { href: url, download: `flarepass-backup-${new Date().toISOString().slice(0, 10)}.json` });
        a.click();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
        toast("Encrypted backup downloaded");
      } catch (err) { toast(String(err)); }
    }),
    btn("Import Bitwarden", "btn-ghost", () => bwFile.click()),
    btn("Import Ente", "btn-ghost", () => enteFile.click()),
    bwFile, enteFile,
  );

  const curPw = h("input", { type: "password", placeholder: "Current master password", style: "flex:1" });
  const newPw = h("input", { type: "password", placeholder: "New master password (12+)", style: "flex:1" });
  const acctTotp = h("input", { type: "text", placeholder: "TOTP code (if enabled)", style: "flex:1" });
  const totpSec = h("input", { type: "text", placeholder: "2FA Base32 secret", style: "flex:1" });
  const rotateRow = h("div", { class: "row" }, curPw, newPw);
  const rotateActRow = h("div", { class: "row" }, acctTotp,
    btn("Rotate Password", "btn-ghost", async () => {
      try {
        await invoke("rotate_master_password", { currentPassword: curPw.value, newPassword: newPw.value, totpCode: acctTotp.value.trim() || null });
        curPw.value = ""; newPw.value = "";
        toast("Master password rotated");
      } catch (err) { toast(String(err)); }
    }),
  );
  const totpRow = h("div", { class: "row" }, totpSec,
    btn("Gen 2FA", "btn-ghost", () => {
      const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
      const bytes = crypto.getRandomValues(new Uint8Array(20));
      let b32 = "", bits = 0, val = 0;
      for (const b of bytes) { val = (val << 8) | b; bits += 8; while (bits >= 5) { b32 += alpha[(val >>> (bits - 5)) & 31]; bits -= 5; } }
      if (bits > 0) b32 += alpha[(val << (5 - bits)) & 31];
      totpSec.value = b32;
      toast("Add secret to authenticator, enter code above, then Enable");
    }),
    btn("Enable 2FA", "btn-ghost", async () => {
      try {
        await invoke("update_vault_totp", { currentPassword: curPw.value, totpSecretB32: totpSec.value.trim(), totpCode: acctTotp.value.trim() });
        curPw.value = ""; toast("Vault login 2FA enabled");
      } catch (err) { toast(String(err)); }
    }),
    btn("Disable 2FA", "btn-ghost", async () => {
      try {
        await invoke("update_vault_totp", { currentPassword: curPw.value, totpSecretB32: null, totpCode: acctTotp.value.trim() || null });
        curPw.value = ""; toast("Vault login 2FA disabled");
      } catch (err) { toast(String(err)); }
    }),
  );

  openModal("Security & Unlock Settings",
    lockSel.wrap, clipSel.wrap, totpSel.wrap,
    ...Object.values(toggles).map((t) => t.wrap),
    pinRow,
    h("div", { class: "row" },
      h("strong", { style: "flex:1;font-size:12px", textContent: "Active Sessions" }),
      btn("Revoke Other Devices", "btn-ghost", async () => {
        const n = await invoke<number>("revoke_other_sessions");
        toast(`Revoked ${n} other session(s)`);
        await loadSessions();
      }),
    ),
    sessionsList,
    backupRow,
    rotateRow, rotateActRow, totpRow,
    btn("Save Settings", "btn-primary", async () => {
      currentSettings = await invoke<DesktopSettings>("update_settings", {
        settings: {
          ...s,
          auto_lock_minutes: Number(lockSel.sel.value),
          clipboard_clear_seconds: Number(clipSel.sel.value),
          totp_rollover_seconds: Number(totpSel.sel.value),
          biometric_unlock_enabled: toggles.biometric_unlock_enabled.input.checked,
          lock_on_sleep: toggles.lock_on_sleep.input.checked,
          lock_on_screen_lock: toggles.lock_on_screen_lock.input.checked,
          concealed_clipboard_enabled: toggles.concealed_clipboard_enabled.input.checked,
          quick_access_enabled: toggles.quick_access_enabled.input.checked,
          pin_require_master_on_restart: toggles.pin_require_master_on_restart.input.checked,
        },
      });
      toast("Settings saved");
      closeModal();
    }),
  );
}

function openQuickAccessPalette() {
  if (currentSettings && !currentSettings.quick_access_enabled) return;
  let matches: VaultItemSummary[] = [];
  let idx = 0;
  const list = h("div", { class: "stack" });
  const copySelected = async (target: VaultItemSummary, mode: "pw" | "user" | "totp") => {
    if (mode === "totp") {
      const t = await invoke<TotpResponse>("get_totp", { id: target.id });
      await copySecret(t.effective_code, t.rolled_over ? `Copied next 2FA (${t.next_code})` : `Copied 2FA for ${target.title}`);
    } else {
      const full = await invoke<VaultItem>("get_item", { id: target.id });
      if (mode === "user" && full.username) await copySecret(full.username, `Copied username for ${full.title}`);
      else if (full.password) await copySecret(full.password, `Copied password for ${full.title}`);
    }
    closeModal();
  };
  const render = async () => {
    matches = (await invoke<VaultItemSummary[]>("list_items", { view: "all", query: inp.value, tag: null })).slice(0, 7);
    idx = Math.min(idx, Math.max(0, matches.length - 1));
    list.replaceChildren(...matches.map((m, i) => renderItemRow(m, `item-row${i === idx ? " selected" : ""}`, () => void copySelected(m, "pw"))));
  };
  const inp = h("input", {
    type: "search",
    placeholder: "Quick Access: Enter = Password · ⇧Enter = User · ⌘Enter = 2FA",
    oninput: () => { idx = 0; void render(); },
    onkeydown: async (e) => {
      if (e.key === "Escape") closeModal();
      else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
        e.preventDefault();
        idx = e.key === "ArrowDown" ? Math.min(idx + 1, Math.max(0, matches.length - 1)) : Math.max(0, idx - 1);
        void render();
      } else if (e.key === "Enter" && matches[idx]) {
        e.preventDefault();
        await copySelected(matches[idx]!, e.metaKey || e.ctrlKey ? "totp" : e.shiftKey ? "user" : "pw");
      }
    },
  });
  openModal(null, inp, list);
  inp.focus();
  void render();
}

// ---------------------------------------------------------------------------
// Shortcuts, Event Wiring & Boot
// ---------------------------------------------------------------------------
window.addEventListener("keydown", (e) => {
  if (workspace.hidden) return;
  if (e.key === "Escape" && !modalBackdrop.hidden) return closeModal();
  const mod = e.metaKey || e.ctrlKey;
  if (!mod) return;
  const k = e.key.toLowerCase();
  if (e.shiftKey && e.code === "Space") { e.preventDefault(); openQuickAccessPalette(); }
  else if (k === "k") { e.preventDefault(); searchInput.focus(); searchInput.select(); }
  else if (k === "n") { e.preventDefault(); $("btn-new").click(); }
  else if (k === "l") { e.preventDefault(); $("btn-lock").click(); }
  else if (k === ",") { e.preventDefault(); void openSettingsModal(); }
  else if (e.shiftKey && k === "c" && selectedItemCache?.password) { e.preventDefault(); void copySecret(selectedItemCache.password, "Password copied (concealed)"); }
  else if (e.shiftKey && k === "u" && selectedItemCache?.username) { e.preventDefault(); void copySecret(selectedItemCache.username, "Username copied"); }
  else if (e.shiftKey && k === "t" && selectedItemCache?.totp) {
    e.preventDefault();
    void invoke<TotpResponse>("get_totp", { id: selectedItemCache.id }).then((t) => copySecret(t.effective_code, t.rolled_over ? "Next 2FA copied" : "2FA copied"));
  }
});

document.querySelectorAll<HTMLButtonElement>("#smart-views .nav-item").forEach((b) => {
  b.onclick = () => {
    document.querySelectorAll("#smart-views .nav-item").forEach((x) => x.classList.remove("active"));
    b.classList.add("active");
    activeView = b.dataset.view ?? "all";
    activeTag = null;
    void refresh();
  };
});

searchInput.oninput = () => void refresh();
$("btn-sync").onclick = async () => { await invoke("sync_vault"); toast("Synced"); await refresh(); };
$("btn-gen-modal").onclick = () => void openGeneratorModal();
$("btn-health-modal").onclick = () => void openHealthModal();
$("btn-settings-modal").onclick = () => void openSettingsModal();
emptyTrashBtn.onclick = async () => {
  toast(`Emptied ${await invoke<number>("empty_trash", { expiredOnly: false })} item(s) from Trash`);
  await refresh();
};

function wipeFrontendOnLock() {
  if (totpTimer !== null) { clearInterval(totpTimer); totpTimer = null; }
  selectedId = null;
  selectedItemCache = null;
  closeModal();
  itemListEl.replaceChildren();
  detailPane.replaceChildren(h("div", { class: "empty-state", textContent: "Vault locked." }));
  workspace.hidden = true;
  unlockScreen.hidden = false;
}

$("btn-lock").onclick = async () => { await invoke("lock_vault"); wipeFrontendOnLock(); await boot(); };
void listen("vault-locked", () => { wipeFrontendOnLock(); void boot(); });

$("btn-new").onclick = () => {
  const now = new Date().toISOString();
  const fresh: VaultItem = { id: crypto.randomUUID(), type: "login", title: "New Item", domains: [], uris: [], favorite: false, preferred_for_domain: false, agent_policy: "prompt", created_at: now, updated_at: now };
  selectedId = fresh.id;
  selectedItemCache = fresh;
  void renderDetail(fresh);
};

async function runUnlock(fn: () => Promise<void>, purgeTrash = false) {
  unlockError.hidden = true;
  try {
    await fn();
    unlockScreen.hidden = true;
    workspace.hidden = false;
    if (purgeTrash) await invoke("empty_trash", { expiredOnly: true }).catch(() => {});
    await refresh();
  } catch (err) {
    unlockError.textContent = String(err);
    unlockError.hidden = false;
  }
}

// Connect flow: enter the server, then Flarepass asks it whether to create or unlock a vault.
type AuthMode = "connect" | "unlock" | "init";
let authMode: AuthMode = "connect";
let totpRequired = false;
const authBtn = $<HTMLButtonElement>("btn-unlock-submit");
const AUTH_LABEL: Record<AuthMode, string> = { connect: "Continue", unlock: "Unlock", init: "Create Vault" };

function setAuthMode(mode: AuthMode, setupToken = false) {
  authMode = mode;
  const pw = $<HTMLInputElement>("unlock-password");
  $("field-password").hidden = mode === "connect";
  pw.required = mode !== "connect";
  $("label-password").textContent = mode === "init" ? "New Master Password" : "Master Password";
  $("field-confirm-password").hidden = mode !== "init";
  $("field-setup-token").hidden = !(mode === "init" && setupToken);
  $("field-totp").hidden = !(mode === "unlock" && totpRequired);
  authBtn.textContent = AUTH_LABEL[mode];
  unlockError.hidden = true;
  if (mode !== "connect") pw.focus();
}

unlockServer.oninput = () => { if (authMode !== "connect") setAuthMode("connect"); };

async function probeServer(): Promise<void> {
  const res = await invoke<{ origin: string; initialized: boolean; totp_required: boolean; setup_token_required: boolean }>(
    "probe_server", { serverUrl: unlockServer.value },
  );
  unlockServer.value = res.origin;
  totpRequired = res.totp_required;
  setAuthMode(res.initialized ? "unlock" : "init", res.setup_token_required);
}

$<HTMLFormElement>("unlock-form").onsubmit = async (e) => {
  e.preventDefault();
  unlockError.hidden = true;
  const pw = $<HTMLInputElement>("unlock-password");
  authBtn.disabled = true;
  try {
    if (authMode === "connect") {
      authBtn.textContent = "Connecting…";
      await probeServer().catch((err) => { unlockError.textContent = String(err); unlockError.hidden = false; });
    } else if (authMode === "init") {
      const confirmPw = $<HTMLInputElement>("unlock-password-confirm");
      const setupToken = $<HTMLInputElement>("unlock-setup-token");
      if (pw.value.length < 12 || pw.value !== confirmPw.value) {
        unlockError.textContent = pw.value.length < 12 ? "Use at least 12 characters." : "Passwords don't match.";
        unlockError.hidden = false;
        return;
      }
      authBtn.textContent = "Creating…";
      await runUnlock(async () => {
        await invoke("init_vault", { serverUrl: unlockServer.value, setupToken: setupToken.value.trim(), password: pw.value });
        pw.value = "";
        confirmPw.value = "";
        setupToken.value = "";
      }, false);
    } else {
      authBtn.textContent = "Unlocking…";
      await runUnlock(async () => {
        await invoke("unlock", { serverUrl: unlockServer.value, password: pw.value, totpCode: $<HTMLInputElement>("unlock-totp").value.trim() || null });
        pw.value = "";
      }, true);
    }
  } finally {
    authBtn.disabled = false;
    authBtn.textContent = AUTH_LABEL[authMode];
  }
};
$("btn-bio-unlock").onclick = () => void runUnlock(() => invoke("unlock_with_biometrics"));
$("btn-pin-unlock").onclick = () => {
  const pinInput = $<HTMLInputElement>("unlock-pin");
  void runUnlock(async () => { await invoke("unlock_with_pin", { pin: pinInput.value }); pinInput.value = ""; });
};

async function boot() {
  const status = await invoke<{ unlocked: boolean; server_url: string; has_pin: boolean; settings: DesktopSettings }>("vault_status");
  currentSettings = status.settings;
  if (status.server_url) {
    unlockServer.value = status.server_url;
    setAuthMode("unlock");
    if (!status.unlocked) void probeServer().catch(() => {});
  }
  const showBio = status.settings.biometric_unlock_enabled;
  $("quick-unlock-box").hidden = !showBio && !status.has_pin;
  $("btn-bio-unlock").hidden = !showBio;
  $("pin-unlock-row").hidden = !status.has_pin;
  if (status.unlocked) {
    unlockScreen.hidden = true;
    workspace.hidden = false;
    await refresh();
  }
}

void boot();
