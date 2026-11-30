export {};

const promptId = new URLSearchParams(window.location.search).get("id") ?? "";
const $ = (id: string) => document.getElementById(id)!;
let selectedCredentialId: string | undefined;

async function decide(approved: boolean) {
  await chrome.runtime.sendMessage({ type: "PASSKEY_PROMPT_DECISION", promptId, approved, ...(approved ? { selectedCredentialId } : {}) });
  window.close();
}

const approveBtn = $("btn-approve") as HTMLButtonElement;
const cancelBtn = $("btn-cancel") as HTMLButtonElement;
let readyAt = 0;

function armCooldown() {
  readyAt = Date.now() + 300;
  approveBtn.disabled = true;
  setTimeout(() => {
    if (Date.now() >= readyAt) approveBtn.disabled = false;
  }, 310);
}
armCooldown();
window.addEventListener("focus", armCooldown);
document.addEventListener("visibilitychange", () => {
  if (!document.hidden) armCooldown();
});

approveBtn.onclick = () => {
  if (Date.now() < readyAt) return;
  void decide(true);
};
cancelBtn.onclick = () => void decide(false);

(async () => {
  const res = await chrome.runtime.sendMessage({ type: "PASSKEY_PROMPT_INFO", promptId });
  if (!res?.ok || !res.prompt) return window.close();
  const p = res.prompt as {
    kind: "create" | "get" | "fill";
    rpId: string;
    origin: string;
    userName?: string;
    fieldsSummary?: string;
    candidates?: Array<{ credentialId: string; title: string; userName: string }>;
  };
  if (p.kind === "fill") {
    $("prompt-heading").textContent = "Confirm Autofill";
    const safeTitle = (p.rpId || "Item").slice(0, 64);
    const safeFields = (p.fieldsSummary || "form fields").slice(0, 120);
    $("prompt-summary").textContent = `Origin: ${p.origin}\nItem: ${safeTitle}\nFields: ${safeFields}`;
    $("prompt-summary").style.whiteSpace = "pre-line";
    approveBtn.textContent = "Fill";
    return;
  }
  $("prompt-heading").textContent = p.kind === "create" ? "Create Passkey" : "Sign In with Passkey";
  const safeUser = (p.userName || "account").slice(0, 64);
  $("prompt-summary").textContent = p.kind === "create"
    ? `Origin: ${p.origin}\nRP ID: ${p.rpId}\nAccount: ${safeUser}`
    : `Origin: ${p.origin}\nRP ID: ${p.rpId}`;
  $("prompt-summary").style.whiteSpace = "pre-line";

  if (!p.candidates?.length) return;
  const list = $("candidate-list");
  selectedCredentialId = p.candidates[0]!.credentialId;
  list.replaceChildren(
    ...p.candidates.map((c) => {
      const card = document.createElement("div");
      card.className = `item-card${c.credentialId === selectedCredentialId ? " preferred" : ""}`;
      card.style.cursor = "pointer";
      const meta = document.createElement("div");
      meta.className = "item-meta";
      const t = document.createElement("div"), s = document.createElement("div");
      t.className = "item-title"; t.textContent = c.title;
      s.className = "item-sub"; s.textContent = c.userName || c.credentialId.slice(0, 12);
      meta.append(t, s);
      card.append(meta);
      card.onclick = () => {
        selectedCredentialId = c.credentialId;
        for (const el of list.children) el.classList.remove("preferred");
        card.classList.add("preferred");
      };
      return card;
    }),
  );
})();
