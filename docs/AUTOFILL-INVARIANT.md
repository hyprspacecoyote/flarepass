# Autofill never fills the wrong site

## The invariant

A saved login is **offered** on a page (listed in the popup or inline menu, filled by the
keyboard shortcut, chosen by iOS AutoFill) **if and only if**:

1. the page is an `http`/`https` URL,
2. its host is not on the never-fill list (the entry's host or any subdomain of it; an entry
   with a port blocks only that host and port),
3. the login is not in Trash, and
4. at least one of its rules matches the page. A login's rules are its `uris`, or its
   `domains` read as `base_domain` rules when it has no `uris`:

| Mode | Matches when |
| --- | --- |
| `base_domain` | same host, or same registrable domain (eTLD+1) |
| `host` | same host and port |
| `starts_with` | same origin (scheme, host, port) and the URL starts with the rule |
| `exact` | the same URL (a trailing `/` ignored) |
| `regex` | the user's pattern matches (ReDoS-guarded: no backreferences or nested quantifiers, ≤ 160 chars) |
| `never` | never |

and no rule ever matches:

- **across a PSL boundary.** Registrable domains come from the Public Suffix List with its
  private section, so `alice.github.io` never matches `bob.github.io`, and `bank.co.uk`
  never matches `evil.co.uk`. A login saved for a bare suffix (`co.uk`) matches only that
  exact host.
- **between an IP address and a hostname**, or two different IPs. IPs and `localhost` have no
  registrable domain, so only the identical host matches (other spellings of the same IPv4
  address, such as `0x7f000001`, are the same host).
- **across an IDN homograph.** Hosts are compared in their ASCII (Punycode) form, so `раypal.com`
  with a Cyrillic `а` is `xn--ypal-43da.com`, a different site.
- **on a scheme downgrade.** A plain-`http://` page only matches a rule written with
  `http://`, or a page on loopback, a private LAN (`10/8`, `172.16/12`, `192.168/16`,
  `100.64/10`) or a `.local`, `.lan` or `.home.arpa` host. This holds for every mode,
  `regex` and `exact` included.
- **through userinfo, trailing dots, case or `www.`.** `https://bank.com@evil.net/` is
  `evil.net`; `Bank.COM.` is `bank.com`. One leading `www.` is ignored only where it is a label
  inside a site (`www.github.com` is `github.com`). Under a public suffix, `www` is the
  registrable label itself, so `www.github.io` and `www.co.uk` are their own sites, never
  `github.io` or `co.uk`.

`core/src/spec.rs` states the same invariant as executable properties (`check_rule`,
`check_item`). The spec takes only input acceptance (is this a web page?) from the code under
test. It derives hosts itself (URL parsing, ASCII, lower case, no `www.` handling), computes
registrable domains with `psl` directly, and computes the expected answer for every rule mode
except `regex`, which remains the user's own pattern. Every case is also run through the
session's site index (the path the extension and iOS actually use), which must agree with the
stateless matcher.

## The proof

| Check | Size | Result |
| --- | ---: | --- |
| Property test over generated (login, page, never-fill) cases (`core/tests/autofill_invariant.rs`) | 500,000 (release run); 50,000 in every `check.sh` | 0 violations |
| cargo-fuzz `autofill` target, same properties (`fuzz/`) | 12,000,000 executions (8 × 1.5M, libFuzzer, no sanitizer) + 1,000,000 under AddressSanitizer, hosts from every PSL rule | 0 crashes, 0 violations |
| Every Public Suffix List rule: a login under it is never offered on a sibling registrable domain or on `www.<suffix>`, and is offered on its own host | 10,525 rules (PSL 2026-12-01, `psl` 2.1.269); 50 sample rules in every `check.sh` | 0 violations |
| Regression vectors, replayed on native Rust, WebAssembly and Swift/UniFFI (`test-vectors/autofill-regressions.jsonl`) | 34 | pass on all three |
| Browser gauntlet, inline menu: look-alike, typosquat, private-suffix sibling, IDN homograph, http downgrade, iframes, bad passkey RP IDs | S83–S96 | refused |
| Browser gauntlet, every other entrypoint: the popup's site list and the popup's Fill button for every saved login, on six attacker pages, with a positive control | S99 | refused (mutation-tested: forcing the bypass makes S99 fail) |

The generator draws hosts from Public Suffix List rules (each rule, and one and two labels below
it): a built-in sample of 50 rules covering ICANN and private-section, wildcard, exception and
IDN rules, or every rule of the list when `FLAREPASS_PSL_FILE` points at a copy of it. It then
mutates them into subdomains, siblings under the same suffix, Cyrillic homoglyphs, upper case,
stacked `www.` prefixes,
trailing dots, unrelated hosts, IPv4 spellings (`127.1`, `0x7f000001`, `2130706433`), IPv6
(`[::1]`, `[0:0:0:0:0:0:0:1]`), `localhost`, and userinfo in both directions. Scheme, port and
path are chosen independently.

## Counterexamples found

| What | Where it came from | Fix | Vectors |
| --- | --- | --- | --- |
| A `regex` rule filled a plain-`http://` page, e.g. the Bitwarden-style `^https?://bank\.example\.com/`, or an unanchored `x.com` on `http://money.x.com/login`. All three pre-collapse implementations (Rust, TypeScript, Swift) did this. | property test, first run | The downgrade check moved to the top of `match_uri_rule`, so it applies to every mode; rules also never match non-web pages (`javascript:`, `data:`). | 8 vectors |
| `www.` stripping crossed a public-suffix boundary. A login for `github.io` or `co.uk` was offered on `www.github.io` / `www.co.uk`, and on `www.www.github.io`, because `site_group_key` normalized an already-normalized host a second time. Every pre-collapse implementation normalized `www.co.uk` to `co.uk`. | review round 1 (both reviewers). The first spec reused `normalize_host` for its hosts and so could not see it; the spec now derives hosts independently and the generator stacks `www.` | `www.` is stripped only when the registrable domain stays the same; registrable domains are computed once from the normalized host | 7 vectors |

## Only one code path decides

**Extension.** `fillItemIntoTab` in `background/index.ts` is the only function that sends
`FILL_CREDENTIALS` to a page, and it asks the Rust session (`store.offers` →
`session_match`) right before sending. The content script never sees item data until it is
told to fill, and fills only into its own origin. `src/lib/fill-gate.test.ts` checks this
structure on every `check.sh`; gauntlet S99 checks it at runtime. The popup's Fill button now
matches against the tab's current URL, not the URL the popup saw when it opened.

**iOS.** The AutoFill extension chooses only through `UnlockedVault.autofillLogin`, which
asks the same Rust matcher; `swiftAutoFillChoosesOnlyThroughTheCoreMatcher` checks both the
behaviour and the extension's source. QuickType suggestions never fill silently:
`provideCredentialWithoutUserInteraction` always asks for user interaction.

## Deliberate exceptions

- **The extension is stricter on plain http.** Before anything else, it refuses to fill any
  plain-`http://` page except `localhost`, `127/8`, `10/8`, `172.16/12`, `192.168/16` and
  `100.64/10` (`isAllowedWebProtocol` in `background/index.ts`). So a login on
  `http://nas.local` that the core would offer is still not filled by the extension. This
  check only ever refuses, and predates this branch.

- **"Fill anyway (this site doesn't match)"** in the toolbar popup fills a login the matcher
  did not offer. Only a click in the extension's own popup can trigger it (a trusted
  extension page; content scripts cannot send `FILL_ITEM`), and the content script still
  fills only into the tab's current origin.
- **Cards and identities** are not tied to a site. They always need a click in extension UI,
  and on engines without IntersectionObserver v2 an extension-window confirmation.
- **`regex` and `starts_with` rules** match what the user wrote. `starts_with` stays within one
  origin; a `regex` can name any site, but never a plain-http one.

## Re-running the proof against the whole list

```bash
curl -o /tmp/public_suffix_list.dat https://publicsuffix.org/list/public_suffix_list.dat
cd core
FLAREPASS_PSL_FILE=/tmp/public_suffix_list.dat FLAREPASS_SPEC_CASES=500000 \
  cargo test --release --test autofill_invariant -- --nocapture
```

The test fails if the list has a rule the bundled `psl` crate does not know: the matcher uses
that crate, so such a suffix's tenants would count as one site. Update the crate when it does.

## Re-running the fuzzer

```bash
cd fuzz
export FLAREPASS_PSL_FILE=/tmp/public_suffix_list.dat   # optional: hosts from every rule, not the sample
cargo +nightly fuzz build -s none autofill
# 8 workers × 1.5M executions; -entropic=0 keeps libFuzzer's own bookkeeping small
target/aarch64-apple-darwin/release/autofill -runs=1500000 -max_len=64 -entropic=0 -jobs=8 -workers=8
# AddressSanitizer run (needs more memory than libFuzzer's 2 GB default when started from an empty corpus)
cargo +nightly fuzz run autofill -- -runs=1000000 -max_len=64 -entropic=0 -rss_limit_mb=4096
```
