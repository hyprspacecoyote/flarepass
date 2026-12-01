# Extension speed on a 10,000-item vault

`extension/bench/perf.e2e.ts` loads the real `dist/chrome` build into headless Chromium
(Playwright), serves a 10,000-login vault from a local mock Worker, and times three things.
Nothing in the extension is benchmark-aware, so the same script times any build:

```bash
cd extension
npm run bench                                    # this checkout
BENCH_EXT_DIR=<other>/extension/dist/chrome npm run bench:run   # any other build
```

| What | How it is timed |
| --- | --- |
| **(a)** popup opened → item list usable | a fresh popup document (what a toolbar click creates), from navigation start to the first rows of the list being drawn; service worker running and vault unlocked; 300 ms between opens |
| **(b)** master password → unlocked, without Argon2id | from the login request reaching the server (it is sent right after the KDF) to the popup's unlock reply; local cache warm, nothing new on the server |
| **(c)** search keystroke → results | from the input event to the list being replaced, over 38 keystrokes: growing prefixes, clearing the box, and queries with no results. Each keystroke differs from the one before it, so the per-query memo is never hit |

## Results (median, MacBook Air M5, Chromium headless)

| | 73b505f | this branch | target | |
| --- | ---: | ---: | ---: | --- |
| (a) popup → list | 87 ms (p90 91) | **24 ms** (p90 26–74 over runs: an occasional slow popup start) | < 50 ms | 3.6× |
| (b) unlock, excluding Argon2id | 167 ms (p90 168) | **121 ms** (p90 127) | < 300 ms | 1.4× |
| (c) search keystroke | 58 ms (p90 64, max 85) | **11.6 ms** (p90 17–18, max 26–38 over runs) | < 16 ms | 5× |
| before the login request: Argon2id (64 MiB, 3 passes, 1 lane) + HKDF | 101 ms (hash-wasm) | 79 ms (Rust in WebAssembly) | params unchanged | |

**Where a keystroke's time goes.** (c) meets the target at the median but not at p90. A query
that matches most of the vault (one letter, say) costs about 9 ms in the service worker:
ranking 10,000 items in Rust (2–2.5 ms, including moving the id list out of WebAssembly),
mapping the ids to cached summaries and counting folders (about 2 ms), and the message to the
popup and back. Drawing the first rows takes about 5 ms more. A narrow query costs 2.6 ms
round trip. The p90 and max are the broad queries; going further means computing folder
counts and paging inside Rust, so only one page of ids leaves WebAssembly.

The first version of this bench typed each query three times in a row. On this branch two of
those three are served from the per-query memo, which flattered (c): the reported 2.8 ms was
really 12 ms for a fresh query. Review round 1 caught it, and the numbers above use the fixed
method.

Phase 1 alone (Rust core, same popup) made (a) and (c) slower: 174 ms vs 142 ms and 88 ms vs
57 ms, timed before the bench paused between popup opens. Each
summary computed its host and ports through WebAssembly, and the popup still received all
10,000 summaries. Phase 3 fixed that:

- **One page, not the vault.** `QUERY_ITEMS` returns 24 rows (about two screens) plus the
  counts the filter row needs, with the filter applied in the background. More rows arrive
  only when the list is scrolled near its end; before, the popup drew all 10,000 in chunks
  on every open and every keystroke.
- **Summaries cached per item.** A WeakMap keyed by the item object: the store replaces an
  item's object whenever it changes, so the cache cannot go stale.
- **The ranked list memoized per query** until the vault changes (`store.version`), so scroll
  pages don't search again.
- **STATUS without waiting on storage.** Settings are kept in memory and dropped when the
  stored value changes. STATUS's other two reads run concurrently, and the popup asks for its
  first page together with STATUS.
- **Search, matching and decryption in Rust.** Search over 10,000 items is 2–2.5 ms
  in WebAssembly, URL matching 1.4 ms (site index).

## Invariants kept

- Argon2id parameters are stored per vault and never lowered: at least 64 MiB / 3 passes for
  every vault. The task's 4-lane floor holds for every vault created from now on, which gets
  the Rust default of 4 lanes. Existing vaults made by the old extension keep their 1 lane until
  the master password is next changed (rotation derives with the new default). The bench vault
  uses 1 lane to match the baseline; (b) excludes the KDF either way.
- The master password is never cached. The vault key lives in the Rust session; as before,
  the extension also keeps it in `chrome.storage.session` (memory only), and on disk only
  when the user chooses "Never lock".
