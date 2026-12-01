# Cross-runtime behaviour corpus

Two frozen files hold what Flarepass did before its vault logic was collapsed into one Rust
core. Every client must keep reproducing them.

| File | Cases | What it pins down |
| --- | ---: | --- |
| `corpus-v1.jsonl.gz` | 6,010 | KDF outputs and policy, HKDF split, wrapped vault keys, item / tombstone / attachment / pending-op / PIN envelopes (including tampering), UUIDs, TOTP codes at boundary timestamps, `otpauth://` parsing, base32, host normalisation, URI rule tiers, never-fill, login ranking, WebAuthn RP IDs, search, generator entropy, Bitwarden / 1Password / CSV / Ente imports |
| `psl-v1.tsv` | 31,528 | `site_group_key` for every rule of the Public Suffix List (2026-11-29, commit a41d764): each rule's bare suffix plus one and two labels below it, wildcard and exception rules included |

## How it is enforced

`extension/src/lib/differential.oracle.test.ts` replays every line of both files on all three
builds of the single Rust core: native (`core/examples/vw_oracle.rs`), WebAssembly (what the
extension ships) and Swift through UniFFI (`ios/Oracle`, what the iOS app links). It runs in
`check.sh` step 3.

## Provenance

Recorded at baseline `73b505f` by the `corpus recorder` suite added in commit `ddc49fb`
(`extension/src/lib/differential.oracle.test.ts` at that commit, seed `0x434f5250`; the
TypeScript and Swift implementations it called were deleted afterwards), which drove three
implementations side by side:

- **rust**: `flarepass-core` through `bridge::call` (`core/examples/vw_oracle.rs`)
- **ts**: the extension's `crypto.ts`, `domain.ts`, `totp.ts`, `generator.ts`, `importers.ts`, `webauthn.ts`
- **swift**: the iOS package's `VaultCrypto`, `DomainMatcher`, `PublicSuffixRules`, `TotpGenerator` (crypto, TOTP and domain ops only; it never had Argon2id, importers or a generator)

Envelopes (vault keys, items, tombstones, attachments) were *made* by all three runtimes in
rotation (`req.made_by`) and then decrypted by all three, so the corpus proves that blobs
written by any pre-collapse client still open. Pending-op and PIN blobs were made by the
extension, the only client that wrote them.

## Line format (`corpus-v1.jsonl.gz`)

```json
{"cat": "item_envelope", "req": {"op": "decrypt_entry", ...}, "expect": {"ok": true, "result": {...}},
 "agree": ["rust", "ts", "swift"], "diverge": {"ts": {...}}}
```

`req` is a `bridge::call` request verbatim. `expect` is compared after the projection named
by `cat`, with objects canonicalised: keys sorted, and `null`,
missing and empty-array members treated alike. Errors compare by `ok: false` only, since the
three runtimes never shared error wording. Random outputs (password generator) are pinned by
entropy and length, never by value.

## Where the runtimes disagreed, and what the single core now does

The recorder ran against the untouched baseline first. The table lists every disagreement
that run found (counts are from that run), with the decision taken. "Rust" below means the
behaviour every client has now. The committed corpus was then re-recorded with the fixes in
place and smaller attachment and search payloads; `corpus-v1.summary.tsv` has its counts,
where the only remaining dissent is the decided cases (18 search orderings, 35 Bitwarden
imports where TS kept less, 3 Argon2id, 2 KDF policy, 35 Swift `otpauth://`).

| Area | Disagreement at 73b505f | Cases | Decision |
| --- | --- | ---: | --- |
| Public Suffix List | TS (`tldts` 6.1.86) and Swift (`PublicSuffixRules.swift`) used a stale list: e.g. `*.bd` instead of `bd`, and no `api.br`, `ia.bo`, `social.br`. They grouped `a.b.api.br` under `api.br`, so autofill offered `x.api.br` logins on `y.api.br`. Rust (`psl` 2.1.267) missed only `deed.page` and `deepdynamic.space`. | 2,098 TS / 2,098 Swift / 4 Rust | Upgraded `psl` to 2.1.268. Rust now matches the PSL algorithm on all 31,528 hosts. |
| Search | Rust lower-cased only ASCII, so `CAFÉ` never found `café`; Rust's `trim` kept U+FEFF while JS stripped it. | 24 | Fixed in Rust: Unicode lower-casing, JS trim semantics. |
| Search order | TS broke ties with `localeCompare` (depends on the browser's locale); an empty query in Rust ranks favourites, then most recently used, then title. TS skipped the recency step. | 41 | Rust: code-point order is identical on every device; recently used first is the desktop app's existing order. |
| Bitwarden import | Rust rejected whole exports containing an item with no `name`. | 12 | Fixed in Rust: such items are titled "Untitled", as in TS. |
| Bitwarden import | Rust keeps each URI with its Bitwarden match mode (`host`, `starts_with`, `exact`, `regex`, `never`) and warns about unknown item types; TS dropped the match modes and was silent. | 29 | Rust (keeps more of the user's data). |
| Argon2id | `hash-wasm` refused an empty password; Rust derives a key. The UI requires 12+ characters (4+ for a PIN), so no user could reach this. | 3 | Rust. |
| KDF policy | TS accepted salts longer than 64 bytes; Rust and Swift capped salts at 64 bytes. | 2 | Rust (the stricter bound, already enforced by Swift). |
| `otpauth://` | Swift accepted malformed percent-escapes (`%ZZ`) and raw spaces that Rust and TS reject. | 32 | Rust / TS. |
| Generator | None. Entropy and length agreed for every option set, including out-of-range lengths and word counts. | 0 | — |

Every other category (6 of 10 crypto categories, all TOTP generation, all domain
normalisation, URI rules, never-fill, login ranking, RP IDs, 1Password, CSV and Ente
imports) agreed bit for bit across all runtimes that implement it.

`corpus-v1.summary.tsv` lists the final per-category counts. Each case that still differs
from `expect` names the dissenting runtime in `diverge`, so the old behaviour stays on
record.

## Superseded cases

`corpus-v1.superseded.json` replaces the expectation of individual corpus lines where the
pre-collapse behaviour was a bug, with the reason. Each is also a vector in
`autofill-regressions.jsonl`. Today: 17 lines.
- 2 are the Phase 2 counterexample in which a `regex` rule filled a plain-`http://` page.
- 15 come from review round 1: every pre-collapse runtime normalized `www.co.uk` to `co.uk`, a
  different registrable domain (so a login for one was offered on the other).

Every pre-collapse runtime had both bugs.
