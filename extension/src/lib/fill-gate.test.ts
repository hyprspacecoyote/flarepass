// Phase 2: the extension can fill a saved login only through flarepass-core's matcher.
// These checks read the shipped sources, so a new fill path that skips the matcher fails here;
// the gauntlet (gauntlet/fixtures.ts, "every fill entrypoint") proves the same at runtime.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const SRC = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const read = (rel: string) => fs.readFileSync(path.join(SRC, rel), "utf8");
const sources = ["background/index.ts", "content/autofill.ts", "content/passkey-bridge.ts", "content/passkey-main.ts", "popup/main.ts", "popup/confirm.ts", "lib/vault.ts", "lib/core.ts"];

/** The text of `async function name(...) { ... }` (brace-matched). */
function fnBody(src: string, name: string): string {
  const start = src.indexOf(`async function ${name}(`);
  expect(start, `${name} not found`).toBeGreaterThanOrEqual(0);
  let depth = 0;
  // The body opens with the first "{" that ends a line (return types are written on one line).
  for (let i = src.indexOf("{\n", start); i < src.length; i++) {
    if (src[i] === "{") depth++;
    if (src[i] === "}" && --depth === 0) return src.slice(start, i + 1);
  }
  throw new Error(`unbalanced ${name}`);
}

describe("fill gate", () => {
  const bg = read("background/index.ts");

  it("FILL_CREDENTIALS is sent from exactly one function and received only by the autofill content script", () => {
    const senders = sources.filter((f) => read(f).includes('"FILL_CREDENTIALS"'));
    expect(senders.sort()).toEqual(["background/index.ts", "content/autofill.ts"]);
    const fill = fnBody(bg, "fillItemIntoTab");
    expect(bg.split('"FILL_CREDENTIALS"').length - 1).toBe(fill.split('"FILL_CREDENTIALS"').length - 1);
    expect(bg.includes("executeScript")).toBe(false);
  });

  it("fillItemIntoTab asks the Rust matcher before anything reaches the page", () => {
    const fill = fnBody(bg, "fillItemIntoTab");
    const gate = fill.indexOf("store.offers(item.id, tabUrl");
    const send = fill.indexOf("chrome.tabs.sendMessage(");
    expect(gate).toBeGreaterThan(0);
    expect(send).toBeGreaterThan(gate);
    // store.offers is the Rust session's matcher and nothing else.
    expect(read("lib/vault.ts")).toMatch(/offers\(itemId: string, url: string, neverFillDomains: string\[\] = \[\]\): boolean \{\n\s+return Boolean\(this\.vault\) && this\.session\.match\(url, neverFillDomains\)\.includes\(itemId\);/);
  });

  it("the only bypass is the toolbar popup's explicit 'Fill anyway', from a trusted extension page", () => {
    const uses = bg.split("USER_FORCED_FILL").length - 1;
    expect(uses).toBe(4); // declaration, parameter type, gate check, the popup-forced call
    expect(fnBody(bg, "authorizeAndFillItem")).toContain("opts.fromPopup && opts.forceDomainMismatch ? USER_FORCED_FILL : undefined");
    const fillItem = bg.indexOf('case "FILL_ITEM"');
    expect(fillItem).toBeGreaterThan(bg.indexOf("if (!isTrustedExtensionPage(sender)) {"));
    expect(bg.slice(fillItem, fillItem + 600)).toContain("fromPopup: true");
    // Content scripts can only ask for INLINE_FILL, which never forces.
    expect(fnBody(bg, "handleContentAutofillMessage")).not.toContain("forceDomainMismatch");
  });

  it("content scripts never decide what matches: no vault logic, no item data", () => {
    for (const f of ["content/autofill.ts", "content/passkey-bridge.ts", "content/passkey-main.ts"]) {
      const src = read(f);
      expect(src, f).not.toMatch(/from "\.\.\/lib\/(core|vault|domain)\.js"/);
      expect(src, f).not.toMatch(/\.domains\b|\.uris\b|siteGroupKey|matchItems/);
    }
    // The content script fills only into its own origin, as stated by the background.
    expect(read("content/autofill.ts")).toContain("window.origin !== msg.expectedOrigin");
  });
});
