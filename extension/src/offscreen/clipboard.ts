// Offscreen document for reliable MV3 clipboard writes & auto-clear after popup closes.
function execCopyText(text: string): boolean {
  const el = document.getElementById("vw-clip") as HTMLTextAreaElement | null;
  if (!el) return false;
  el.value = text.length > 0 ? text : " ";
  el.select();
  const handler = (e: ClipboardEvent) => { e.clipboardData?.setData("text/plain", text); e.preventDefault(); };
  document.addEventListener("copy", handler, { once: true });
  try { return document.execCommand("copy"); } catch { document.removeEventListener("copy", handler); return false; }
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg?.target !== "offscreen-clipboard") return;
  if (msg.type === "WRITE_CLIPBOARD") {
    const text = String(msg.text ?? "");
    if (execCopyText(text)) return sendResponse({ ok: true });
    navigator.clipboard.writeText(text).then(() => sendResponse({ ok: true })).catch((e) => sendResponse({ ok: false, error: String(e) }));
    return true;
  }
  if (msg.type === "CLEAR_CLIPBOARD") { execCopyText(""); sendResponse({ ok: true }); }
});
