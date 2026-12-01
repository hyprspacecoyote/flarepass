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
| **(c)** search keystroke → results | from the input event to the list being replaced, over 12 queries × 3 |

## Results (median, MacBook Air M5, Chromium headless)

| | 73b505f | this branch | target | |
| --- | ---: | ---: | ---: | --- |
| (a) popup → list | 86 ms (p90 91) | **24.5 ms** (p90 26) | < 50 ms | 3.5× |
| (b) unlock, excluding Argon2id | 167 ms (p90 172) | **124 ms** (p90 125) | < 300 ms | 1.35× |
| (c) search keystroke | 57 ms (p90 66) | **2.8 ms** (p90 15) | < 16 ms | 20× |
| before the login request: Argon2id (64 MiB, 3 passes, 1 lane) + HKDF | 101 ms (hash-wasm) | 79 ms (Rust in WebAssembly) | params unchanged | |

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

- Argon2id parameters are untouched for existing vaults, still at least 64 MiB / 3 passes.
  New vaults now get the Rust default of 4 lanes (the old extension used 1).
- The master password is never cached. The vault key lives in the Rust session; as before,
  the extension also keeps it in `chrome.storage.session` (memory only), and on disk only
  when the user chooses "Never lock".
