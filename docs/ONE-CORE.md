# One vault core

All vault logic lives in `core/` (Rust). The browser extension runs it as WebAssembly
(`bindings/wasm`), the iOS app and AutoFill extension link it through UniFFI
(`bindings/ffi`), and the desktop app and CLI link it directly. Non-Rust clients make one
call, `bridge::call(json)`, and `core/src/bridge.rs` lists every operation. Typed wrappers:
`extension/src/lib/core.ts` and `ios/Shared/Core.swift`.

What lives in the core: Argon2id and HKDF, AES-GCM envelopes, wrapped vault keys, PIN blobs,
the offline-queue envelope, the item model, the unlocked vault (`session.rs`: server state,
queued edits, site index), sync-pull validation, password history (`VaultItem::set_password`) and the
offline-queue flush plan (`SyncEngine::plan_flush`: push the edit if the server has not moved
since it was queued, otherwise `resolve_conflict`'s three-way merge or conflict copy; desktop's
`plan_pushes` and the extension's session both call it),
host normalisation and the Public Suffix List, login matching, never-fill, WebAuthn RP IDs,
search, vault health, HIBP hashing, TOTP, the generator, and the Bitwarden, 1Password, CSV and
Ente importers.

Before the TypeScript and Swift copies were deleted, a corpus of 6,010 cases and every Public
Suffix List rule were recorded from all three implementations and replayed against the core on
each runtime, with every difference resolved or documented. That data was only needed for the
switch and is not in the repository. What remains is the differential oracle
(`extension/src/lib/differential.oracle.test.ts`: native Rust, WebAssembly and Swift must agree
byte for byte on 12,000+ generated cases) and the autofill regression vectors.

## What stays outside the core, and why

| Piece | Where | Why it is not in the core |
| --- | --- | --- |
| Passkey creation and ES256 signing | `extension/src/lib/webauthn.ts` | Only one implementation exists (WebCrypto ECDSA P-256 plus CTAP2 CBOR), so nothing is duplicated. RP-ID validation, the security decision, is in the core. |
| Argon2id cost | — | No measured reason to keep `hash-wasm`: Rust in WebAssembly takes 93 ms against `hash-wasm`'s 96 ms at 64 MiB / 3 passes (Node), and 79 ms against 101 ms before the login request in Chromium (`docs/PERFORMANCE.md`). It was removed. |
| The WebAssembly module in the MV3 service worker | — | 4.1 MB, initialised in under 3 ms (V8 compiles it lazily). The Chromium (99/99) and Firefox/Zen (11/11) gauntlets run against it. No native fallback was needed. |
| iOS AutoFill memory | — | The AutoFill extension never runs Argon2id (the vault key comes from the Keychain). Opening a 10,000-item vault through UniFFI peaked at 119 MB RSS, against 105 MB for native Rust given the same 9.6 MB request; the Swift layer adds about 14 MB. Typical vaults (hundreds of items) use a small fraction of that. |
| Folder/category labels for display | `ui/categories.ts` | Shared by the extension popup and the desktop frontend, and synchronous in both. It has its own small host helper (`hostname` minus `www.`), used only to pick a display category, never to decide a fill. |
| Port-scope toggles in the popup | `extension/src/lib/item-meta.ts` | UI editing of an item's `uris`; it reads hosts and ports through the core. |
| Type declarations | `extension/src/lib/types.ts`, `ios/Shared/VaultModels.swift` | Shapes of the JSON the bridge returns, with no logic (the Swift models are plain `Codable` views with no decoding defaults of their own). The Rust model types zeroize on drop, which rules out generating them with UniFFI. |
| The Worker | `worker/` | The server is out of scope: it stores opaque ciphertext and has no client-side vault logic. |

## Notes

- The bridge still has operations that take or return raw master, wrap or vault keys
  (`split_master_key`, `unlock_from_master`, `wrap_vault_key`, `unwrap_vault_key`). The
  differential oracle and the extension's and Swift's own tests call them to pin the format.
  App code uses the `key_*` operations (`MasterKey` in `core.ts`), which keep the master and
  wrap keys inside Rust.
- An item envelope whose JSON no longer fits the item model (for example a passkey with no
  `rp_id`, which the old TypeScript importer could write) is skipped on unlock and fails an
  all-or-nothing pull. The desktop app behaves the same.
- A queued edit made while an earlier edit of the same item was being pushed continues from
  what landed (`SyncEngine::rebase_queued`). If the earlier edit was merged with another
  device's change, the newer one is merged again rather than pushed over it. A queued delete in
  that position keeps the merged content as a conflict copy, as any delete of an item changed
  elsewhere does. If the earlier edit was itself saved as a conflict copy (another device had
  deleted the item), a delete queued behind it deletes the copy too
  (`SyncEngine::copies_to_delete`): the user deleted what they saw.
- Before the last write of a queued edit goes out, the extension and desktop record what the
  edit will land as, sealed like the queue, and mark the record confirmed as soon as the
  server accepts (that step needs no key). If the vault locks before the edit is settled, the
  next flush settles it from the record, so an edit queued behind it still continues from
  what landed.
- Uses (a fill, a copied password, username or 2FA code, a passkey sign-in) rank matches and
  the list, most recent first. Each device keeps its own (item id and time only: extension
  storage, the desktop database, the iOS App Group) and hands them to the core after unlock
  (`VaultSession::note_use`). They are never written into an item, so they are not synced:
  the server does not learn when an item is used, and a use never conflicts with an edit or a
  delete made on another device. A `last_used_at` already in an item still counts.
- A Bitwarden, 1Password or CSV import gives every item a new id, so it never overwrites
  anything, and leaves out items identical to a live item already in the vault or repeated in
  the file
  (`import_export::skip_items_already_in_vault`; only the id and times may differ). An item
  changed in the vault since the file was made is a different item, so the file's version is
  added next to it.
- Titles sort without their accents (`model::title_sort_key`), so "Écoute" sorts with the E's.

## Building

- **Extension:** `npm run build`, `npm test` and `npm run typecheck` build the WebAssembly core
  first (`extension/scripts/build-core.mjs`, git-ignored output in `extension/src/core-wasm/`).
- **iOS:** run `ios/build-core.sh` (git-ignored output in `ios/CoreFFI/`) before `swift test`
  or an Xcode build. It builds arm64 slices only (Apple Silicon Mac, iPhone, simulator on Apple
  Silicon); an Intel Mac would need an `x86_64-apple-darwin` slice added.
