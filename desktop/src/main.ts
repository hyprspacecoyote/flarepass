import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { CATEGORIES, detectCategory } from "../../ui/categories.js";
import { ITEM_SYMBOLS, iconSvg, itemBadge, monogram, setIcon, type IconName } from "../../ui/components.js";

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
  icon?: string;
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
  tags?: string[];
  uris?: string[];
  icon?: string | null;
  has_totp?: boolean;
  passkey_count?: number;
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
  const input = h("input", { type: "checkbox", class: "switch", checked });
  return { wrap: h("label", { class: "set-row" }, h("span", { textContent: label }), input), input };
};

/** Label + control row inside a grouped panel (same look as the extension's settings rows). */
const formRow = (label: string, control: Node, ...actions: Node[]) =>
  h("div", { class: "form-row" }, h("span", { class: "label", textContent: label }), control, actions.length ? h("div", { class: "actions" }, ...actions) : h("span"));

const group = (...rows: Array<Node | null | false>) => h("div", { class: "group" }, ...rows.filter((r): r is Node => Boolean(r)));

const sectionEl = (label: string, ...children: Array<Node | null | false>) =>
  h("section", undefined, h("h3", { class: "section-label", textContent: label }), ...children);

const iconAction = (icon: IconName, label: string, onclick: () => void, cls = "icon-chip") => {
  const b = h("button", { type: "button", class: cls, onclick });
  setIcon(b, icon, label);
  return b;
};

const section = (title: string, action?: Node, ...body: Node[]) =>
  h("section", undefined,
    h("div", { class: "row space-between" }, h("h3", { class: "section-label", textContent: title }), action),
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

/** Copies `text`; `usedId` (the item it came from) records a use, which ranks that item first. */
async function copySecret(text: string, label = "Copied", usedId?: string) {
  await invoke("copy_secret", { text });
  toast(label);
  if (usedId) void invoke("mark_used", { id: usedId }).catch(() => {});
}

function closeModal() {
  modalBackdrop.hidden = true;
  modalCard.replaceChildren();
}

function openModal(title: string | null, ...children: Node[]) {
  const head = title ? h("div", { class: "modal-head" }, h("h2", { textContent: title }), iconAction("x", "Close", closeModal, "icon-chip")) : null;
  modalCard.replaceChildren(h("div", { class: "stack" }, head, ...children));
  modalBackdrop.hidden = false;
}

modalBackdrop.onclick = (e) => { if (e.target === modalBackdrop) closeModal(); };

function renderItemRow(s: VaultItemSummary, cls: string, onclick: () => void) {
  const row = h("div", { class: cls.replace("item-row", "item-card"), onclick, tabIndex: 0 },
    itemBadge({ title: s.title, icon: s.icon, domains: s.domains, uris: (s.uris ?? []).map((uri) => ({ uri })) }),
    h("div", { class: "item-meta" },
      h("div", { class: "item-title", textContent: s.title }),
      h("div", { class: "item-sub", textContent: s.username || s.domains[0] || s.type }),
    ),
  );
  if (s.favorite) {
    const star = h("span", { class: "icon-chip star on" });
    setIcon(star, "star", "Favorite");
    row.append(star);
  }
  return row;
}

/** Folder (first tag) if set, otherwise the detected category. */
const groupOfSummary = (s: VaultItemSummary) =>
  s.tags?.[0]?.trim() || detectCategory({ title: s.title, domains: s.domains, uris: (s.uris ?? []).map((uri) => ({ uri })) });

async function refresh(): Promise<void> {
  emptyTrashBtn.hidden = activeView !== "trash";
  const [items, all] = await Promise.all([
    invoke<VaultItemSummary[]>("list_items", { view: activeView, query: searchInput.value, tag: null }),
    invoke<VaultItemSummary[]>("list_items", { view: "all", query: "", tag: null }),
  ]);

  // Sidebar: folders and detected categories with counts, like the extension's filter row.
  const counts = new Map<string, number>();
  for (const s of all) counts.set(groupOfSummary(s), (counts.get(groupOfSummary(s)) ?? 0) + 1);
  const groups = [...counts.keys()].sort((a, b) =>
    a === "Other" ? 1 : b === "Other" ? -1 : (counts.get(b)! - counts.get(a)!) || a.localeCompare(b));
  if (activeTag && !counts.has(activeTag)) activeTag = null;
  tagListEl.replaceChildren(
    ...groups.map((g) => {
      const b = h("button", { type: "button", class: `nav-item${activeTag === g ? " active" : ""}` },
        h("span", { textContent: g }), h("span", { class: "count", textContent: String(counts.get(g)) }));
      b.onclick = () => {
        activeTag = activeTag === g ? null : g;
        if (activeTag) setActiveView("all", false);
        void refresh();
      };
      return b;
    }),
  );
  const countFor = (k: string, n: number) => { const el = document.querySelector(`[data-count-for="${k}"]`); if (el) el.textContent = String(n); };
  countFor("all", all.length);
  countFor("favorites", all.filter((s) => s.favorite).length);
  document.querySelectorAll<HTMLButtonElement>("#smart-views .nav-item, #more-views .nav-item").forEach((b) =>
    b.classList.toggle("active", !activeTag && b.dataset.view === activeView));

  const shown = activeTag ? items.filter((s) => groupOfSummary(s) === activeTag) : items;
  itemListEl.replaceChildren(
    ...(shown.length
      ? shown.map((s) => renderItemRow(s, `item-row${s.preferred_for_domain ? " preferred" : ""}${s.id === selectedId ? " selected" : ""}`, () => void selectItem(s.id)))
      : [h("div", { class: "empty-state", textContent: searchInput.value ? "No matches" : activeView === "trash" ? "Trash is empty" : "Nothing here" })]),
  );
}

function setActiveView(view: string, clearTag = true) {
  activeView = view;
  if (clearTag) activeTag = null;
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

/** Port numbers in an item's addresses (for "Only on port N"). */
function portsIn(rules: UriRule[]): string[] {
  const ports = new Set<string>();
  for (const r of rules) {
    try {
      const u = new URL(r.uri.includes("://") ? r.uri : `http://${r.uri}`);
      if (u.port) ports.add(u.port);
    } catch { /* not a URL */ }
  }
  return [...ports];
}

async function renderDetail(item: VaultItem): Promise<void> {
  if (totpTimer !== null) { clearInterval(totpTimer); totpTimer = null; }
  detailPane.replaceChildren();

  const inputEl = (value: string, type = "text", placeholder = "") => h("input", { type, value, placeholder });
  const titleIn = h("input", { type: "text", class: "title-input", value: item.title, placeholder: "Title" });
  titleIn.setAttribute("aria-label", "Title");
  const badgeSlot = h("span");
  const renderBadge = () => badgeSlot.replaceChildren(itemBadge({ title: titleIn.value || item.title, icon: item.icon, domains: item.domains, uris: item.uris }, "lg"));
  renderBadge();
  titleIn.addEventListener("input", renderBadge);

  const userIn = inputEl(item.username ?? "", "text", "Username or email");
  const pwIn = inputEl(item.password ?? "", "password", "Password");
  const totpIn = inputEl(item.totp?.secret ?? "", "text", "Secret key or otpauth:// link");
  const uriRules: UriRule[] = item.uris?.length
    ? item.uris.map((u) => ({ ...u }))
    : item.domains.map((d) => ({ uri: d, match_mode: "base_domain" as UriMatchMode }));
  // A new login starts with one empty website row to fill in.
  if (uriRules.length === 0 && (item.type === "login" || item.type === "api_key")) uriRules.push({ uri: "", match_mode: "base_domain" });
  const customFields: CustomField[] = (item.custom_fields ?? []).map((f) => ({ ...f }));
  const isLogin = item.type === "login" || item.type === "api_key";

  const head = h("div", { class: "detail-head" }, badgeSlot, titleIn);

  const sections: Node[] = [head];

  // Login: username, password, 2FA code, websites
  if (isLogin) {
    const reveal = iconAction("eye", "Show password", () => { pwIn.type = pwIn.type === "password" ? "text" : "password"; });
    const genPw = iconAction("wand", "Generate password", async () => {
      const gen = await invoke<{ value: string }>("generate_secret", { mode: "password" });
      pwIn.value = gen.value;
      pwIn.type = "text";
    });
    const rows: Array<Node | null> = [
      formRow("Username", userIn, iconAction("copy", "Copy username", () => void copySecret(userIn.value, "Username copied", item.id))),
      formRow("Password", pwIn, reveal, genPw, iconAction("copy", "Copy password", () => { if (pwIn.value) void copySecret(pwIn.value, "Password copied", item.id); })),
    ];
    if (item.totp) {
      const codeEl = h("span", { class: "totp-value" });
      const metaEl = h("span", { class: "totp-meta" });
      const copyTotp = iconAction("copy", "Copy 2FA code", () => {});
      const updateTotp = async () => {
        try {
          const tt = await invoke<TotpResponse>("get_totp", { id: item.id });
          codeEl.textContent = tt.code;
          metaEl.textContent = tt.rolled_over ? ` next ${tt.next_code}` : ` ${tt.remaining_seconds}s`;
          copyTotp.onclick = () => void copySecret(tt.effective_code, tt.rolled_over ? "Next 2FA code copied" : "2FA code copied", item.id);
        } catch {
          codeEl.textContent = "—";
        }
      };
      void updateTotp();
      totpTimer = window.setInterval(() => void updateTotp(), 1000);
      rows.push(formRow("2FA code", h("div", undefined, codeEl, metaEl), copyTotp));
    }
    sections.push(sectionEl("Login", group(...rows)));

    const uriList = h("div", { class: "group" });
    const renderUris = () => uriList.replaceChildren(
      ...uriRules.map((rule, idx) => {
        const inp = h("input", { type: "text", value: rule.uri, placeholder: "github.com or 192.168.1.50:8096", oninput: () => { rule.uri = inp.value; renderPorts(); } });
        return h("div", { class: "form-row" }, h("span", { class: "label", textContent: idx === 0 ? "Website" : "" }), inp,
          h("div", { class: "actions" }, iconAction("x", "Remove website", () => { uriRules.splice(idx, 1); renderUris(); renderPorts(); })));
      }),
      h("div", { class: "form-row" }, h("span"), h("span"), h("div", { class: "actions" },
        btn("Add website", "btn-ghost", () => { uriRules.push({ uri: "", match_mode: "base_domain" }); renderUris(); }))),
    );
    renderUris();
    sections.push(sectionEl("Websites", uriList));
  }

  // Type-specific fields (card, identity, SSH key)
  const schema = TYPE_SCHEMAS[item.type];
  const schemaInputs: Record<string, HTMLInputElement> = {};
  if (schema) {
    const src = item[schema.prop] ?? {};
    sections.push(sectionEl(ITEM_TYPES.find(([v]) => v === item.type)?.[1] ?? "Details", group(
      ...schema.fields.map(([k, lbl, ty, ph]) => {
        const inp = inputEl(src[k] ?? "", ty ?? "text", ph ?? "");
        schemaInputs[k] = inp;
        return formRow(lbl, inp);
      }),
    )));
  }

  // Organize: favorite, icon, folder, port scope (same controls as the extension's login sheet)
  const favT = toggle("Favorite", item.favorite);
  const iconWrap = h("div", { class: "icon-choices" });
  iconWrap.setAttribute("role", "group");
  iconWrap.setAttribute("aria-label", "Icon");
  let chosenIcon: string | undefined = item.icon;
  const renderIcons = () => iconWrap.replaceChildren(
    ...[[undefined, "Monogram"], ["site", "Site icon"], ...ITEM_SYMBOLS.map((s) => [s, s])].map(([value, label]) => {
      const b = h("button", { type: "button", class: `icon-choice${chosenIcon === value ? " active" : ""}`, title: String(label) });
      b.setAttribute("aria-label", String(label));
      if (value === undefined) b.append(h("span", { class: "mono-text", textContent: monogram(titleIn.value || item.title) }));
      else b.innerHTML = iconSvg((value === "site" ? "globe" : value) as IconName);
      b.onclick = () => { chosenIcon = value; item.icon = value; renderIcons(); renderBadge(); };
      return b;
    }),
  );
  renderIcons();
  const folderSel = h("select") as HTMLSelectElement;
  const knownFolders = [...new Set((await invoke<Array<{ tag: string; count: number }>>("list_tags")).map((tg) => tg.tag))];
  const currentFolder = item.tags?.[0]?.trim() || "";
  const detected = detectCategory({ title: item.title, domains: item.domains, uris: item.uris });
  const opt = (value: string, label: string) => h("option", { value, textContent: label, selected: value === currentFolder });
  folderSel.replaceChildren(opt("", `Automatic · ${detected}`), ...[...new Set([...CATEGORIES, ...knownFolders])].map((f) => opt(f, f)), opt("__new", "New folder…"));
  const newFolderIn = h("input", { type: "text", placeholder: "Folder name", maxLength: 40 });
  const newFolderRow = formRow("New folder", newFolderIn);
  newFolderRow.hidden = true;
  folderSel.onchange = () => { newFolderRow.hidden = folderSel.value !== "__new"; if (!newFolderRow.hidden) newFolderIn.focus(); };
  const portT = toggle("Only on this port", uriRules.some((r) => r.match_mode === "host"));
  const portRow = portT.wrap;
  const renderPorts = () => {
    const ports = portsIn(uriRules);
    portRow.hidden = !isLogin || ports.length === 0;
    (portRow.firstChild as HTMLElement).textContent = `Only on port ${ports.join(", ")}`;
  };
  renderPorts();
  sections.push(sectionEl("Organize", group(
    favT.wrap,
    h("div", { class: "set-row icon-row" }, h("span", { textContent: "Icon" }), iconWrap),
    formRow("Folder", folderSel),
    newFolderRow,
    portRow,
  )));

  // Notes
  const notesArea = h("textarea", { rows: 4, value: item.notes ?? "", placeholder: "Notes" });
  sections.push(sectionEl("Notes", h("div", { class: "group" }, h("div", { class: "form-row stacked" }, notesArea))));

  // More: rarely changed settings, folded away
  const typeSel = h("select", { onchange: () => { item.type = typeSel.value as ItemType; void renderDetail(item); } },
    ...ITEM_TYPES.map(([v, l]) => h("option", { value: v, textContent: l, selected: v === item.type })));
  const policySel = h("select", undefined,
    ...([["prompt", "Ask each time"], ["allow", "Allow"], ["deny", "Never"]] as const).map(([v, l]) => h("option", { value: v, textContent: l, selected: v === item.agent_policy })));
  const prefT = toggle("Preferred login for this site", item.preferred_for_domain);
  const cfList = h("div", { class: "group" });
  const renderCf = () => cfList.replaceChildren(
    ...customFields.map((f, idx) => {
      const l = h("input", { placeholder: "Name", value: f.label, oninput: () => { f.label = l.value; } });
      const v = h("input", { type: f.hidden ? "password" : "text", placeholder: "Value", value: f.value, oninput: () => { f.value = v.value; } });
      return h("div", { class: "form-row" }, l, v, h("div", { class: "actions" },
        iconAction("eye", f.hidden ? "Show" : "Hide", () => { f.hidden = !f.hidden; v.type = f.hidden ? "password" : "text"; }),
        iconAction("x", "Remove field", () => { customFields.splice(idx, 1); renderCf(); })));
    }),
    h("div", { class: "form-row" }, h("span"), h("span"), h("div", { class: "actions" },
      btn("Add field", "btn-ghost", () => { customFields.push({ label: "", value: "", hidden: false }); renderCf(); }))),
  );
  renderCf();
  const attInput = h("input", {
    type: "file",
    onchange: async () => {
      const file = attInput.files?.[0];
      if (!file) return;
      const bytes = new Uint8Array(await file.arrayBuffer());
      let bin = "";
      for (const b of bytes) bin += String.fromCharCode(b);
      await invoke("upload_attachment", { itemId: item.id, filename: file.name, mimeType: file.type || "application/octet-stream", dataB64: btoa(bin) });
      toast(`Attached ${file.name}`);
      await selectItem(item.id);
    },
  });
  const attachments = group(
    ...(item.attachments ?? []).map((att) => formRow(att.filename, h("span", { class: "totp-meta", textContent: `${Math.ceil(att.size_bytes / 1024)} KB` }),
      iconAction("copy", "Save a copy", async () => {
        const b64 = await invoke<string>("download_attachment", { itemId: item.id, attId: att.id });
        const blob = new Blob([Uint8Array.from(atob(b64), (c) => c.charCodeAt(0))], { type: "application/octet-stream" });
        const url = URL.createObjectURL(blob);
        h("a", { href: url, download: att.filename }).click();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      }),
      iconAction("x", "Delete attachment", async () => { await invoke("delete_attachment", { itemId: item.id, attId: att.id }); await selectItem(item.id); }))),
    h("div", { class: "form-row" }, h("span"), h("span"), h("div", { class: "actions" }, h("label", { class: "btn-ghost file-btn" }, "Attach file", attInput))),
  );
  const historyRows = (item.password_history ?? []).slice(0, 5).map((entry) =>
    formRow(entry.changed_at.slice(0, 10), h("span", { class: "totp-meta", textContent: "••••••••" }),
      iconAction("copy", "Copy old password", () => void copySecret(entry.password, "Old password copied"))));
  const more = h("details", { class: "disclosure" },
    h("summary", { class: "section-label", textContent: "More" }),
    h("div", { class: "stack-lg" },
      group(
        formRow("Type", typeSel),
        isLogin ? formRow("2FA secret", totpIn) : null,
        formRow("AI agent access", policySel),
        isLogin ? prefT.wrap : null,
      ),
      sectionEl("Custom fields", cfList),
      sectionEl("Attachments", attachments),
      historyRows.length ? sectionEl("Password history", group(...historyRows)) : null,
    ),
  );
  sections.push(more);

  const runItemAction = async (cmd: string, msg: string) => {
    await invoke(cmd, { id: item.id });
    toast(msg);
    selectedId = null;
    detailPane.replaceChildren(h("div", { class: "pane-empty", textContent: "No login selected" }));
    await refresh();
  };
  const saveBtn = btn("Save", "btn-primary", () => {}, "submit");
  const sideBtns = item.trashed_at
    ? [btn("Restore", "btn-secondary", () => void runItemAction("restore_item", "Restored")),
       btn("Delete forever", "btn-ghost danger", () => void runItemAction("delete_item_permanently", "Deleted"))]
    : [btn("Move to trash", "btn-ghost danger", () => void runItemAction("trash_item", "Moved to trash"))];
  sections.push(h("div", { class: "detail-actions" }, saveBtn, h("div", { class: "row" }, ...sideBtns)));

  const form = h("form", { class: "detail" }, ...sections);
  form.onsubmit = async (e) => {
    e.preventDefault();
    const cleanedUris = uriRules.filter((u) => u.uri.trim().length > 0).map((u) => {
      // "Only on this port" applies to addresses that have a port; others keep their rule.
      if (!portsIn([u]).length || !(u.match_mode === "base_domain" || u.match_mode === "host")) return u;
      return { ...u, match_mode: (portT.input.checked ? "host" : "base_domain") as UriMatchMode };
    });
    const domains = cleanedUris.map((u) => u.uri.replace(/^https?:\/\//i, "").split("/")[0]?.split(":")[0] ?? "").filter(Boolean);
    let folder = folderSel.value === "__new" ? newFolderIn.value.trim() : folderSel.value;
    folder = folder.slice(0, 40);
    const otherTags = (item.tags ?? []).slice(currentFolder ? 1 : 0).filter((tg) => tg !== folder);
    const updated: VaultItem = {
      ...item,
      type: typeSel.value as ItemType,
      title: titleIn.value.trim() || "Untitled",
      domains,
      uris: cleanedUris,
      username: userIn.value.trim() || undefined,
      password: pwIn.value || undefined,
      totp: totpIn.value.trim()
        ? { ...(item.totp ?? { digits: 6, period: 30, algorithm: "SHA1" }), secret: totpIn.value.trim() }
        : undefined,
      custom_fields: customFields.filter((f) => f.label.trim().length > 0),
      tags: folder ? [folder, ...otherTags] : otherTags,
      notes: notesArea.value.trim() || undefined,
      agent_policy: policySel.value as AgentPolicy,
      favorite: favT.input.checked,
      preferred_for_domain: prefT.input.checked,
      icon: chosenIcon,
    };
    if (!updated.icon) delete updated.icon;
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
  const entSpan = h("span", { class: "totp-meta", style: "margin-left:auto" });
  const outCode = h("code", { class: "gen-output" });
  const lenIn = h("input", { type: "range", min: "8", max: "64", value: "20" });
  const lenVal = h("span", { class: "totp-meta", textContent: "20" });
  const wordsIn = h("input", { type: "range", min: "3", max: "10", value: "5" });
  const wordsVal = h("span", { class: "totp-meta", textContent: "5" });
  const sepIn = h("input", { type: "text", value: "-", maxLength: 3, style: "width:60px" });
  const unambigT = toggle("Avoid look-alike characters", false);
  const optsWrap = h("div", { class: "group" });
  const histList = h("div", { class: "item-list" });

  const renderHistory = async () => {
    const hist = await invoke<Array<{ value: string }>>("get_generator_history");
    histList.replaceChildren(
      ...hist.slice(0, 8).map((e) =>
        h("div", { class: "item-card" },
          h("div", { class: "item-meta" }, h("div", { class: "item-sub", textContent: e.value })),
          iconAction("copy", "Copy", () => void copySecret(e.value, "Copied")),
        ),
      ),
    );
  };

  const run = async () => {
    lenVal.textContent = lenIn.value;
    wordsVal.textContent = wordsIn.value;
    const res = await invoke<{ value: string; entropy_bits: number; score: number }>("generate_secret", {
      mode,
      passwordOpts: mode === "password"
        ? { length: Number(lenIn.value) || 20, uppercase: true, lowercase: true, digits: true, symbols: true, min_digits: 2, min_symbols: 2, exclude_ambiguous: unambigT.input.checked }
        : null,
      passphraseOpts: mode === "passphrase"
        ? { word_count: Number(wordsIn.value) || 5, separator: sepIn.value, capitalize: true, include_number: true }
        : null,
    });
    lastVal = res.value;
    outCode.textContent = res.value;
    entSpan.textContent = `${Math.round(res.entropy_bits)} bits`;
    await renderHistory();
  };
  lenIn.oninput = wordsIn.oninput = sepIn.oninput = () => void run();
  unambigT.input.onchange = () => void run();

  const pwBtn = btn("Password", "active", () => setMode("password"));
  const phBtn = btn("Passphrase", "", () => setMode("passphrase"));
  const setMode = (next: "password" | "passphrase") => {
    mode = next;
    pwBtn.classList.toggle("active", next === "password");
    phBtn.classList.toggle("active", next === "passphrase");
    optsWrap.replaceChildren(...(next === "password"
      ? [formRow("Length", lenIn, lenVal), unambigT.wrap]
      : [formRow("Words", wordsIn, wordsVal), formRow("Separator", sepIn)]));
    void run();
  };

  openModal("Generator",
    h("div", { class: "row" }, h("div", { class: "segmented" }, pwBtn, phBtn), entSpan),
    h("div", { class: "group" }, h("div", { class: "form-row stacked" }, outCode,
      h("div", { class: "row space-between" },
        iconAction("sync", "New password", () => void run(), "icon-btn"),
        btn("Copy", "btn-primary", () => void copySecret(lastVal, "Copied")),
      ))),
    optsWrap,
    h("div", { class: "row space-between" },
      h("h3", { class: "section-label", textContent: "Recent" }),
      btn("Clear", "btn-ghost", async () => { await invoke("clear_generator_history"); await renderHistory(); }),
    ),
    histList,
  );
  setMode("password");
}

async function openHealthModal() {
  const report = await invoke<{ weak_password_ids: string[]; reused_password_groups: string[][]; no_2fa_ids: string[] }>("get_health");
  const tile = (n: number | null, lbl: string, tone: "warn" | "bad") => {
    const v = h("span", { textContent: n === null ? "—" : String(n) });
    const box = h("div", { class: `stat-box${n === 0 ? " zero" : n ? ` ${tone}` : ""}` }, v, h("small", { textContent: lbl }));
    return { box, v };
  };
  const breached = tile(null, "Breached", "bad");
  const statusEl = h("p", { class: "status-text" });
  const hibpBtn = btn("Check for breached passwords", "btn-primary", async () => {
    hibpBtn.disabled = true;
    statusEl.textContent = "Checking…";
    try {
      const count = Object.keys(await invoke<Record<string, number>>("check_breaches_hibp")).length;
      breached.v.textContent = String(count);
      breached.box.className = `stat-box ${count ? "bad" : "zero"}`;
      statusEl.textContent = count === 0 ? "No breached passwords found." : `${count} password${count === 1 ? "" : "s"} found in known breaches.`;
    } catch (err) {
      statusEl.textContent = String(err);
    } finally {
      hibpBtn.disabled = false;
    }
  });
  openModal("Health",
    h("div", { class: "health-stats" },
      tile(report.weak_password_ids.length, "Weak", "warn").box,
      tile(report.reused_password_groups.flat().length, "Reused", "warn").box,
      tile(report.no_2fa_ids.length, "No 2FA", "warn").box,
      breached.box,
    ),
    hibpBtn,
    statusEl,
  );
}

async function openSettingsModal() {
  const s = await invoke<DesktopSettings>("get_settings");
  currentSettings = s;
  // Changes apply immediately, like the browser extension's settings.
  const save = async (patch: Partial<DesktopSettings>) => {
    Object.assign(s, patch);
    currentSettings = await invoke<DesktopSettings>("update_settings", { settings: s });
  };
  const selRow = <T extends number>(label: string, key: keyof DesktopSettings, options: ReadonlyArray<readonly [T, string]>) => {
    const sel = h("select", { onchange: () => void save({ [key]: Number(sel.value) } as Partial<DesktopSettings>) },
      ...options.map(([v, l]) => h("option", { value: String(v), textContent: l, selected: v === s[key] })));
    return h("label", { class: "set-row" }, h("span", { textContent: label }), sel);
  };
  const switchRow = (label: string, key: keyof DesktopSettings) => {
    const tg = toggle(label, Boolean(s[key]));
    tg.input.onchange = () => void save({ [key]: tg.input.checked } as Partial<DesktopSettings>).catch((err) => {
      tg.input.checked = !tg.input.checked;
      toast(String(err));
    });
    return tg.wrap;
  };

  const pinInput = h("input", { type: "password", placeholder: "Quick-unlock PIN" });
  const pinRow = h("div", { class: "set-row" }, pinInput,
    btn("Set", "btn-secondary", async () => {
      try { await invoke("setup_pin", { pin: pinInput.value }); s.pin_unlock_enabled = true; pinInput.value = ""; toast("PIN set"); }
      catch (err) { toast(String(err)); }
    }),
    btn("Remove", "btn-ghost", async () => { await invoke("clear_pin"); s.pin_unlock_enabled = false; toast("PIN removed"); }),
  );

  const sessionsList = h("div", { class: "item-list" });
  const revokeOthers = btn("Sign out other devices", "btn-ghost danger", async () => {
    const n = await invoke<number>("revoke_other_sessions");
    toast(`Signed out ${n} device${n === 1 ? "" : "s"}`);
    await loadSessions();
  });
  const loadSessions = async () => {
    try {
      const list = await invoke<Array<{ id: string; device_label: string; created_at: number; is_current: boolean }>>("list_sessions");
      list.sort((a, b) => Number(b.is_current) - Number(a.is_current));
      revokeOthers.hidden = list.length <= 1;
      sessionsList.replaceChildren(
        ...list.map((sess) =>
          h("div", { class: "item-card" },
            h("div", { class: "item-meta" },
              h("div", { class: "item-title", textContent: sess.is_current ? `${sess.device_label} · this device` : sess.device_label }),
              h("div", { class: "item-sub", textContent: new Date(sess.created_at * 1000).toLocaleDateString() })),
            ...(sess.is_current ? [] : [btn("Sign out", "btn-ghost danger", async () => {
              await invoke("revoke_session", { sessionId: sess.id });
              await loadSessions();
            })]),
          ),
        ),
      );
    } catch { sessionsList.replaceChildren(); }
  };
  void loadSessions();

  const fileBtn = (label: string, accept: string, onfile: (f: File) => Promise<void>) => {
    const input = h("input", { type: "file", accept, onchange: () => { const f = input.files?.[0]; if (f) void onfile(f).catch((err) => toast(String(err))); } });
    return h("label", { class: "btn-secondary file-btn" }, label, input);
  };
  const importGrid = h("div", { class: "grid-2" },
    fileBtn("Bitwarden", ".json", async (f) => {
      const r = await invoke<{ imported: number; skipped: number }>("import_bitwarden", { json: await f.text() });
      toast(r.skipped > 0 ? `Imported ${r.imported} items; ${r.skipped} were already in the vault` : `Imported ${r.imported} items`);
      await refresh();
    }),
    fileBtn("Ente Auth", ".txt", async (f) => { toast(await invoke<string>("import_ente", { text: await f.text() })); await refresh(); }),
  );
  const backupBtn = btn("Download encrypted backup", "btn-secondary wide", async () => {
    try {
      const json = await invoke<string>("export_backup");
      const url = URL.createObjectURL(new Blob([json], { type: "application/json" }));
      h("a", { href: url, download: `flarepass-backup-${new Date().toISOString().slice(0, 10)}.json` }).click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      toast("Backup downloaded");
    } catch (err) { toast(String(err)); }
  });

  const curPw = h("input", { type: "password", placeholder: "Current master password" });
  const acctTotp = h("input", { type: "text", inputMode: "numeric", maxLength: 6, placeholder: "Current 2FA code (if on)" });
  const newPw = h("input", { type: "password", placeholder: "New master password" });
  const totpSec = h("input", { type: "text", placeholder: "2FA secret" });
  const account = h("details", { class: "disclosure" },
    h("summary", { class: "section-label", textContent: "Master password & 2FA" }),
    h("div", { class: "stack" },
      curPw, acctTotp,
      h("div", { class: "row" }, newPw, btn("Change", "btn-secondary", async () => {
        try {
          await invoke("rotate_master_password", { currentPassword: curPw.value, newPassword: newPw.value, totpCode: acctTotp.value.trim() || null });
          curPw.value = ""; newPw.value = "";
          toast("Master password changed");
        } catch (err) { toast(String(err)); }
      })),
      h("div", { class: "row" }, totpSec, btn("Generate", "btn-ghost", () => {
        const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        const bytes = crypto.getRandomValues(new Uint8Array(20));
        let b32 = "", bits = 0, val = 0;
        for (const b of bytes) { val = (val << 8) | b; bits += 8; while (bits >= 5) { b32 += alpha[(val >>> (bits - 5)) & 31]; bits -= 5; } }
        if (bits > 0) b32 += alpha[(val << (5 - bits)) & 31];
        totpSec.value = b32;
      })),
      h("div", { class: "row" },
        btn("Turn on 2FA", "btn-secondary", async () => {
          try { await invoke("update_vault_totp", { currentPassword: curPw.value, totpSecretB32: totpSec.value.trim(), totpCode: acctTotp.value.trim() }); curPw.value = ""; toast("2FA is on"); }
          catch (err) { toast(String(err)); }
        }),
        btn("Turn off", "btn-ghost danger", async () => {
          try { await invoke("update_vault_totp", { currentPassword: curPw.value, totpSecretB32: null, totpCode: acctTotp.value.trim() || null }); curPw.value = ""; toast("2FA is off"); }
          catch (err) { toast(String(err)); }
        }),
      ),
    ),
  );

  openModal("Settings",
    h("div", { class: "stack-lg" },
      sectionEl("Security", group(
        selRow("Auto-lock", "auto_lock_minutes", [[1, "1 minute"], [5, "5 minutes"], [15, "15 minutes"], [30, "30 minutes"], [60, "1 hour"], [240, "4 hours"], [0, "When I quit"]] as const),
        switchRow("Lock when the computer sleeps", "lock_on_sleep"),
        switchRow("Lock when the screen locks", "lock_on_screen_lock"),
        // Biometric unlock is implemented for macOS (Touch ID) only.
        navigator.platform.startsWith("Mac") ? switchRow("Touch ID", "biometric_unlock_enabled") : null,
        switchRow("Master password after restart", "pin_require_master_on_restart"),
        pinRow,
      )),
      sectionEl("Clipboard", group(
        selRow("Clear clipboard", "clipboard_clear_seconds", [[10, "After 10 s"], [30, "After 30 s"], [60, "After 1 min"], [120, "After 2 min"], [0, "Never"]] as const),
        switchRow("Keep copies out of clipboard history", "concealed_clipboard_enabled"),
        selRow("Use next 2FA code in last", "totp_rollover_seconds", [[3, "3 s"], [5, "5 s"], [8, "8 s"], [0, "Off"]] as const),
      )),
      sectionEl("Quick access", group(switchRow(`Search from anywhere (${navigator.platform.startsWith("Mac") ? "⌘⇧Space" : "Ctrl+Shift+Space"})`, "quick_access_enabled"))),
      h("section", undefined, h("h3", { class: "section-label", textContent: "Devices" }), sessionsList, revokeOthers),
      sectionEl("Import & backup", importGrid, backupBtn),
      account,
    ),
  );
}

function openQuickAccessPalette() {
  if (currentSettings && !currentSettings.quick_access_enabled) return;
  let matches: VaultItemSummary[] = [];
  let idx = 0;
  const list = h("div", { class: "item-list palette-list" });
  const copySelected = async (target: VaultItemSummary, mode: "pw" | "user" | "totp") => {
    if (mode === "totp") {
      const t = await invoke<TotpResponse>("get_totp", { id: target.id });
      await copySecret(t.effective_code, t.rolled_over ? `Copied next 2FA (${t.next_code})` : `Copied 2FA for ${target.title}`, target.id);
    } else {
      const full = await invoke<VaultItem>("get_item", { id: target.id });
      if (mode === "user" && full.username) await copySecret(full.username, `Copied username for ${full.title}`, full.id);
      else if (full.password) await copySecret(full.password, `Copied password for ${full.title}`, full.id);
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
    placeholder: "Search to copy a password",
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
  else if (e.shiftKey && k === "c" && selectedItemCache?.password) { e.preventDefault(); void copySecret(selectedItemCache.password, "Password copied (concealed)", selectedItemCache.id); }
  else if (e.shiftKey && k === "u" && selectedItemCache?.username) { e.preventDefault(); void copySecret(selectedItemCache.username, "Username copied", selectedItemCache.id); }
  else if (e.shiftKey && k === "t" && selectedItemCache?.totp) {
    e.preventDefault();
    const id = selectedItemCache.id;
    void invoke<TotpResponse>("get_totp", { id }).then((t) => copySecret(t.effective_code, t.rolled_over ? "Next 2FA copied" : "2FA copied", id));
  }
});

document.querySelectorAll<HTMLButtonElement>("#smart-views .nav-item, #more-views .nav-item").forEach((b) => {
  b.onclick = () => {
    setActiveView(b.dataset.view ?? "all");
    void refresh();
  };
});

searchInput.oninput = () => void refresh();
searchInput.placeholder = `Search  ${navigator.platform.startsWith("Mac") ? "⌘K" : "Ctrl+K"}`;
setIcon($("btn-gen-modal"), "wand", "Generator");
setIcon($("btn-health-modal"), "heart", "Health");
setIcon($("btn-settings-modal"), "gear", "Settings");
setIcon($("btn-sync"), "sync", "Sync");
setIcon($("btn-lock"), "lock", "Lock");
$("btn-sync").onclick = async () => {
  const b = $("btn-sync");
  b.classList.add("spinning");
  try { await invoke("sync_vault"); toast("Synced"); } finally { b.classList.remove("spinning"); }
  await refresh();
};
// Any command that fails (offline, locked, server error) says so instead of failing silently.
window.addEventListener("unhandledrejection", (e) => {
  const msg = e.reason instanceof Error ? e.reason.message : String(e.reason);
  toast(msg.length > 140 ? `${msg.slice(0, 140)}…` : msg);
});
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
  const fresh: VaultItem = { id: crypto.randomUUID(), type: "login", title: "New login", domains: [], uris: [], favorite: false, preferred_for_domain: false, agent_policy: "prompt", created_at: now, updated_at: now };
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
