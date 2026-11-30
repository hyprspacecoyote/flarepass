import { describe, expect, it } from "vitest";
import { detectCategory } from "../../../ui/categories.js";
import { matchItemsForUrl } from "./domain.js";
import { folderOf, groupOf, isPortScoped, portsOf, withFolder, withPortScope } from "./item-meta.js";
import type { VaultItem } from "./types.js";

const item = (over: Partial<VaultItem>): VaultItem => ({
  id: over.title ?? "x", type: "login", title: "x", domains: [], favorite: false,
  preferred_for_domain: false, agent_policy: "prompt", created_at: "", updated_at: "", ...over,
});

describe("categories, folders and port scope", () => {
  it("detects a small set of categories from domains and titles", () => {
    expect(detectCategory(item({ domains: ["chase.com"] }))).toBe("Finance");
    expect(detectCategory(item({ domains: ["www.amazon.co.uk"] }))).toBe("Shopping");
    expect(detectCategory(item({ domains: ["github.com"] }))).toBe("Dev");
    expect(detectCategory(item({ domains: ["disneyplus.com"] }))).toBe("Media");
    expect(detectCategory(item({ uris: [{ uri: "http://192.168.8.10:8096/web", match_mode: "base_domain" }] }))).toBe("Home");
    expect(detectCategory(item({ title: "My Credit Union" }))).toBe("Finance");
    expect(detectCategory(item({ domains: ["example.org"], title: "Example" }))).toBe("Other");
  });

  it("uses the first tag as the folder and keeps other tags when moving", () => {
    const a = item({ domains: ["chase.com"], tags: ["Bills", "joint"] });
    expect(folderOf(a)).toBe("Bills");
    expect(groupOf(a)).toBe("Bills");
    expect(withFolder(a, "Banks").tags).toEqual(["Banks", "joint"]);
    expect(withFolder(a, null).tags).toEqual(["joint"]);
    expect(groupOf(withFolder(item({ domains: ["chase.com"] }), null))).toBe("Finance");
  });

  it("only-on-this-port stops a LAN login from appearing on other ports of the same IP", () => {
    const jelly = item({ title: "Jellyfin", uris: [{ uri: "http://192.168.8.10:8096/web", match_mode: "base_domain" }] });
    expect(portsOf(jelly)).toEqual(["8096"]);
    expect(isPortScoped(jelly)).toBe(false);
    expect(matchItemsForUrl([jelly], "http://192.168.8.10:9000/")).toHaveLength(1);

    const scoped = withPortScope(jelly, true);
    expect(isPortScoped(scoped)).toBe(true);
    expect(matchItemsForUrl([scoped], "http://192.168.8.10:9000/")).toHaveLength(0);
    expect(matchItemsForUrl([scoped], "http://192.168.8.10:8096/web/index.html")).toHaveLength(1);

    const unscoped = withPortScope(scoped, false);
    expect(matchItemsForUrl([unscoped], "http://192.168.8.10:9000/")).toHaveLength(1);

    // Items saved with only a domain list get a rule created from it.
    const domainOnly = withPortScope(item({ domains: ["192.168.8.10:8989"] }), true);
    expect(matchItemsForUrl([domainOnly], "http://192.168.8.10:8989/")).toHaveLength(1);
    expect(matchItemsForUrl([domainOnly], "http://192.168.8.10:7878/")).toHaveLength(0);
  });
});
