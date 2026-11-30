import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// Cross-platform domain normalization, Public Suffix List grouping, and URI rule matching.
/// Matches `Flarepass/core` (Rust) and `Flarepass/extension` (TypeScript) bit-for-bit.
public enum DomainMatcher {
    private static let maxRegexLen = 160
    private static let maxRegexTargetChars = 512

    private struct ParsedWebURL {
        let scheme: String
        let rawHost: String      // canonical lowercase punycode/IPv4/[IPv6], no trailing dots, BEFORE www. strip
        let port: UInt16?        // explicit non-default port (nil if default 80/443 or omitted)
        let origin: String       // canonical WHATWG origin (scheme://rawHost[:port])
        let canonicalHref: String
    }

    /// Parses an `http://`, `https://`, or bare web host/URL into canonical WHATWG-aligned components.
    private static func parseWebURL(_ input: String, allowBareHost: Bool) -> ParsedWebURL? {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        let candidate: String
        if let range = trimmed.range(of: "://") {
            let scheme = trimmed[..<range.lowerBound].lowercased()
            guard scheme == "http" || scheme == "https" else { return nil }
            candidate = trimmed
        } else {
            guard allowBareHost else { return nil }
            if trimmed.contains("@") {
                return nil
            }
            if trimmed.contains(":") && !trimmed.hasPrefix("[") {
                guard let colonIdx = trimmed.firstIndex(of: ":") else { return nil }
                let afterColon = trimmed[trimmed.index(after: colonIdx)...]
                let portPart = afterColon.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? ""
                guard !portPart.isEmpty,
                      portPart.allSatisfy({ $0 >= "0" && $0 <= "9" }),
                      UInt16(portPart) != nil else {
                    return nil
                }
            }
            candidate = "https://\(trimmed)"
        }

        // Reject control characters or raw whitespace inside URL authority.
        if candidate.unicodeScalars.contains(where: { $0.value < 0x20 || $0.value == 0x7f }) {
            return nil
        }

        guard let url = URL(string: candidate),
              let schemeRaw = url.scheme?.lowercased(),
              (schemeRaw == "http" || schemeRaw == "https") else {
            return nil
        }

        // Extract raw host (Foundation.URL applies UTS #46 / Punycode to Unicode hosts).
        guard var host = url.host(percentEncoded: false) else {
            return nil
        }
        host = host.lowercased()

        // Validate port bounds if present.
        var explicitPort: UInt16? = nil
        if let rawPort = url.port {
            guard rawPort >= 0 && rawPort <= 65535 else { return nil }
            let p = UInt16(rawPort)
            let isDefault = (schemeRaw == "http" && p == 80) || (schemeRaw == "https" && p == 443)
            if !isDefault {
                explicitPort = p
            }
        }

        // Handle IPv6 (Foundation strips brackets from `url.host`).
        if host.contains(":") {
            guard let canonicalV6 = canonicalizeIPv6(host) else { return nil }
            host = "[\(canonicalV6)]"
        } else {
            // Strip trailing dots BEFORE rejecting interior `..` (matches WHATWG URL `example.com...` -> `example.com`).
            let withoutTrailingDots = trimTrailingDots(host)
            guard !withoutTrailingDots.isEmpty else { return nil }
            if withoutTrailingDots.contains("%") || withoutTrailingDots.contains(" ") || withoutTrailingDots.contains("@") || withoutTrailingDots.contains("..") {
                return nil
            }

            if let ipv4 = parseWhatwgIPv4(host) {
                host = ipv4
            } else {
                // Reject hosts with forbidden domain code points.
                guard isValidAsciiDomainHost(withoutTrailingDots) else { return nil }
                host = withoutTrailingDots
            }
        }

        let origin: String
        if let p = explicitPort {
            origin = "\(schemeRaw)://\(host):\(p)"
        } else {
            origin = "\(schemeRaw)://\(host)"
        }

        // Build canonical href matching WHATWG `url.href` for origin + path + query + fragment.
        let path: String
        if let comps = URLComponents(url: url, resolvingAgainstBaseURL: false) {
            let p = comps.percentEncodedPath
            let normPath = p.isEmpty ? "/" : p
            let query = comps.percentEncodedQuery.map { "?\($0)" } ?? ""
            let frag = comps.percentEncodedFragment.map { "#\($0)" } ?? ""
            path = "\(normPath)\(query)\(frag)"
        } else {
            path = "/"
        }

        return ParsedWebURL(
            scheme: schemeRaw,
            rawHost: host,
            port: explicitPort,
            origin: origin,
            canonicalHref: "\(origin)\(path)"
        )
    }

    private static func trimTrailingDots(_ s: String) -> String {
        var end = s.endIndex
        while end > s.startIndex && s[s.index(before: end)] == "." {
            end = s.index(before: end)
        }
        return String(s[..<end])
    }

    private static func stripLeadingWww(_ host: String) -> String {
        if host.hasPrefix("www.") {
            let rest = String(host.dropFirst(4))
            // Only strip `www.` when remainder still has a dot (prevents `www.com` -> `com`).
            if rest.contains(".") {
                return rest
            }
        }
        return host
    }

    private static func isValidAsciiDomainHost(_ host: String) -> Bool {
        for b in host.utf8 {
            let ok =
                (b >= UInt8(ascii: "a") && b <= UInt8(ascii: "z")) ||
                (b >= UInt8(ascii: "0") && b <= UInt8(ascii: "9")) ||
                b == UInt8(ascii: "-") ||
                b == UInt8(ascii: ".") ||
                b == UInt8(ascii: "_")
            if !ok { return false }
        }
        if host.hasPrefix(".") { return false }
        return true
    }

    private static func canonicalizeIPv6(_ raw: String) -> String? {
        let stripped = raw.hasPrefix("[") && raw.hasSuffix("]")
            ? String(raw.dropFirst().dropLast())
            : raw
        var addr = in6_addr()
        let ok = stripped.withCString { inet_pton(AF_INET6, $0, &addr) }
        guard ok == 1 else { return nil }

        // WHATWG URL IPv6 serializer (always pure 8-piece hex with longest zero-run > 1 compressed).
        let bytes = withUnsafeBytes(of: &addr) { Array($0) }
        guard bytes.count == 16 else { return nil }
        var pieces: [UInt16] = []
        pieces.reserveCapacity(8)
        for i in stride(from: 0, to: 16, by: 2) {
            pieces.append((UInt16(bytes[i]) << 8) | UInt16(bytes[i + 1]))
        }

        // Find longest run of 0s with length > 1.
        var bestStart = -1
        var bestLen = 1
        var curStart = -1
        var curLen = 0
        for i in 0..<8 {
            if pieces[i] == 0 {
                if curStart == -1 { curStart = i }
                curLen += 1
                if curLen > bestLen {
                    bestLen = curLen
                    bestStart = curStart
                }
            } else {
                curStart = -1
                curLen = 0
            }
        }

        var out = ""
        var i = 0
        while i < 8 {
            if i == bestStart {
                out += "::"
                i += bestLen
                continue
            }
            if !out.isEmpty && !out.hasSuffix(":") {
                out += ":"
            }
            out += String(pieces[i], radix: 16)
            i += 1
        }
        return out
    }

    /// WHATWG URL IPv4 parser (handles dotted quad, shorthand like `127.1`, hex `0x...`, octal `0...`).
    /// Returns canonical dotted-quad string if `host` is an IPv4 address, or `nil` if it's a domain name.
    private static func parseWhatwgIPv4(_ host: String) -> String? {
        var parts = host.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        if parts.last == "" {
            parts.removeLast()
        }
        guard !parts.isEmpty, parts.count <= 4 else { return nil }
        // In WHATWG, a host ends in a number iff its last non-empty label parses as an IPv4 number.
        guard parseIPv4Number(parts.last!) != nil else { return nil }

        var numbers: [UInt64] = []
        for p in parts {
            guard let n = parseIPv4Number(p) else { return nil }
            numbers.append(n)
        }
        for i in 0..<(numbers.count - 1) {
            if numbers[i] > 255 { return nil }
        }
        let lastLimit: UInt64 = 1 << UInt64(8 * (5 - numbers.count))
        guard numbers.last! < lastLimit else { return nil }

        var ipv4: UInt64 = numbers.removeLast()
        for (idx, n) in numbers.enumerated() {
            ipv4 += n << UInt64(8 * (3 - idx))
        }
        let a = (ipv4 >> 24) & 0xff
        let b = (ipv4 >> 16) & 0xff
        let c = (ipv4 >> 8) & 0xff
        let d = ipv4 & 0xff
        return "\(a).\(b).\(c).\(d)"
    }

    private static func parseIPv4Number(_ part: String) -> UInt64? {
        guard !part.isEmpty else { return nil }
        let s = part.lowercased()
        if s.hasPrefix("0x") {
            let digits = String(s.dropFirst(2))
            if digits.isEmpty { return 0 }
            guard digits.allSatisfy({ ($0 >= "0" && $0 <= "9") || ($0 >= "a" && $0 <= "f") }) else { return nil }
            return UInt64(digits, radix: 16)
        }
        if s.hasPrefix("0") && s.count > 1 {
            guard s.allSatisfy({ $0 >= "0" && $0 <= "7" }) else { return nil }
            return UInt64(s, radix: 8)
        }
        guard s.allSatisfy({ $0 >= "0" && $0 <= "9" }) else { return nil }
        return UInt64(s, radix: 10)
    }

    private static func isIPAddress(_ host: String) -> Bool {
        if host.hasPrefix("[") && host.hasSuffix("]") {
            return true
        }
        var addr4 = in_addr()
        return host.withCString { inet_pton(AF_INET, $0, &addr4) } == 1
    }

    private static func hasExplicitPort(_ normalizedHostWithPort: String) -> Bool {
        if normalizedHostWithPort.hasPrefix("[") {
            return normalizedHostWithPort.contains("]:")
        }
        return normalizedHostWithPort.contains(":")
    }

    /// Normalizes an `http://`, `https://`, or bare web hostname into a lowercase ASCII/punycode host
    /// (stripping scheme, port, path, trailing dots, and leading `www.` when not collapsing a TLD).
    public static func normalizeHost(_ input: String) -> String? {
        guard let parsed = parseWebURL(input, allowBareHost: true) else { return nil }
        return stripLeadingWww(parsed.rawHost)
    }

    /// Normalizes host while preserving explicit non-default port (e.g. `192.168.1.50:8096`).
    public static func normalizeHostWithPort(_ input: String) -> String? {
        guard let parsed = parseWebURL(input, allowBareHost: true) else { return nil }
        let host = stripLeadingWww(parsed.rawHost)
        if let port = parsed.port {
            return "\(host):\(port)"
        }
        return host
    }

    /// Computes the grouping key (eTLD+1) using the Mozilla Public Suffix List (ICANN + Private).
    /// Falls back to normalized host for IPs, `localhost`, or bare public suffixes.
    public static func siteGroupKey(_ input: String) -> String? {
        guard let host = normalizeHost(input) else { return nil }
        if host == "localhost" || isIPAddress(host) {
            return host
        }
        return PublicSuffixList.registrableDomain(for: host) ?? host
    }

    /// Rejects long patterns, backreferences, or nested quantifiers to prevent ReDoS.
    private static func isSafeRegexPattern(_ raw: String) -> Bool {
        guard raw.count <= maxRegexLen else { return false }
        // Reject backreferences `\1`..`\9`
        let scalars = Array(raw.unicodeScalars)
        for i in 0..<scalars.count {
            if scalars[i] == "\\" && i + 1 < scalars.count {
                let next = scalars[i + 1].value
                if next >= UInt32(UInt8(ascii: "1")) && next <= UInt32(UInt8(ascii: "9")) {
                    return false
                }
            }
        }
        // Reject nested quantifiers matching `/\([^)]*[+*][^)]*\)[+*?{]/`
        if let nestedRe = try? NSRegularExpression(pattern: "\\([^)]*[+*][^)]*\\)[+*?{]") {
            let ns = raw as NSString
            if nestedRe.firstMatch(in: raw, range: NSRange(location: 0, length: ns.length)) != nil {
                return false
            }
        }
        return true
    }

    private static func isLocalOrLanHost(_ host: String) -> Bool {
        if host == "localhost" || host == "127.0.0.1" || host == "[::1]"
            || host.hasSuffix(".local") || host.hasSuffix(".lan") || host.hasSuffix(".home.arpa")
        {
            return true
        }
        let parts = host.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return false }
        let nums = parts.compactMap { p -> Int? in
            guard !p.isEmpty, p.allSatisfy(\.isASCII), p.allSatisfy(\.isNumber), let n = Int(p), n >= 0, n <= 255 else {
                return nil
            }
            return n
        }
        guard nums.count == 4 else { return false }
        let (a, b) = (nums[0], nums[1])
        return a == 10 || a == 127
            || (a == 192 && b == 168)
            || (a == 172 && b >= 16 && b <= 31)
            || (a == 100 && b >= 64 && b <= 127)
    }

    private static func isSchemeCompatible(_ storedRaw: String, targetRaw: String, targetHost: String) -> Bool {
        if targetRaw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().hasPrefix("http://") {
            let storedHttp = storedRaw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().hasPrefix("http://")
            return storedHttp || isLocalOrLanHost(targetHost)
        }
        return true
    }

    /// Evaluates a single `UriRule` against `targetUrl`.
    /// Returns tier (Exact=5, StartsWith/Regex=4, Host=3, ExactHostBaseDomain=2, eTLD+1=1) or 0 if no match.
    public static func matchUriRule(_ rule: UriRule, targetUrl: String) -> Int {
        let raw = rule.uri.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !raw.isEmpty else { return 0 }

        switch rule.matchMode {
        case .never:
            return 0
        case .exact:
            let a = trimTrailingSlashes(targetUrl.trimmingCharacters(in: .whitespacesAndNewlines))
            let b = trimTrailingSlashes(raw)
            return a == b ? 5 : 0
        case .startsWith:
            guard let ruleParsed = parseWebURL(raw, allowBareHost: false),
                  let targetParsed = parseWebURL(targetUrl, allowBareHost: false) else {
                return 0
            }
            guard ruleParsed.origin == targetParsed.origin else { return 0 }
            let prefix = trimTrailingSlashes(ruleParsed.canonicalHref)
            return targetParsed.canonicalHref.hasPrefix(prefix) ? 4 : 0
        case .regex:
            guard isSafeRegexPattern(raw) else { return 0 }
            guard let re = try? NSRegularExpression(pattern: raw) else { return 0 }
            let truncated = String(targetUrl.prefix(maxRegexTargetChars))
            let ns = truncated as NSString
            return re.firstMatch(in: truncated, range: NSRange(location: 0, length: ns.length)) != nil ? 4 : 0
        case .host:
            guard let th = normalizeHost(targetUrl),
                  isSchemeCompatible(raw, targetRaw: targetUrl, targetHost: th),
                  let rhp = normalizeHostWithPort(raw),
                  let thp = normalizeHostWithPort(targetUrl) else {
                return 0
            }
            return rhp == thp ? 3 : 0
        case .baseDomain:
            guard let rh = normalizeHost(raw),
                  let th = normalizeHost(targetUrl),
                  isSchemeCompatible(raw, targetRaw: targetUrl, targetHost: th) else {
                return 0
            }
            if rh == th { return 2 }
            guard let rg = siteGroupKey(rh),
                  let tg = siteGroupKey(th) else {
                return 0
            }
            return rg == tg ? 1 : 0
        }
    }

    private static func trimTrailingSlashes(_ s: String) -> String {
        var end = s.endIndex
        while end > s.startIndex && s[s.index(before: end)] == "/" {
            end = s.index(before: end)
        }
        return String(s[..<end])
    }

    /// Returns true if `targetUrl` matches any entry in the global never-fill blocklist.
    public static func isNeverFillUrl(_ targetUrl: String, neverFillDomains: [String]) -> Bool {
        guard let targetHost = normalizeHost(targetUrl) else { return false }
        let targetHp = normalizeHostWithPort(targetUrl)
        return neverFillDomains.contains { entry in
            let trimmed = entry.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { return false }
            if let hp = normalizeHostWithPort(trimmed), hasExplicitPort(hp) {
                return targetHp == hp
            }
            if let h = normalizeHost(trimmed) {
                return h == targetHost || targetHost.hasSuffix(".\(h)")
            }
            return false
        }
    }

    /// Lexicographic UTF-8 byte comparison (locale-independent, matches Rust `Ord` and JS code-unit compare).
    private static func compareStringsLex(_ a: String, _ b: String) -> Int {
        let ab = Array(a.utf8)
        let bb = Array(b.utf8)
        let n = min(ab.count, bb.count)
        for i in 0..<n {
            if ab[i] != bb[i] {
                return ab[i] < bb[i] ? -1 : 1
            }
        }
        if ab.count != bb.count {
            return ab.count < bb.count ? -1 : 1
        }
        return 0
    }

    /// Finds and ranks all matching non-trashed vault items for a target browser URL.
    public static func matchItemsForUrl(
        _ items: [VaultItem],
        targetUrl: String,
        neverFillDomains: [String] = []
    ) -> [VaultItem] {
        if isNeverFillUrl(targetUrl, neverFillDomains: neverFillDomains) {
            return []
        }
        guard let targetHost = normalizeHost(targetUrl) else {
            return []
        }
        let targetGroup = siteGroupKey(targetHost)

        var scored: [(tier: Int, item: VaultItem)] = []
        for item in items {
            if item.trashedAt != nil { continue }
            var bestTier = 0
            if let uris = item.uris, !uris.isEmpty {
                for rule in uris {
                    bestTier = max(bestTier, matchUriRule(rule, targetUrl: targetUrl))
                }
            } else {
                for raw in item.domains {
                    guard isSchemeCompatible(raw, targetRaw: targetUrl, targetHost: targetHost),
                          let h = normalizeHost(raw) else { continue }
                    if h == targetHost {
                        bestTier = max(bestTier, 2)
                    } else if let tg = targetGroup, siteGroupKey(h) == tg {
                        bestTier = max(bestTier, 1)
                    }
                }
            }
            if bestTier > 0 {
                scored.append((bestTier, item))
            }
        }

        scored.sort { a, b in
            if a.tier != b.tier { return a.tier > b.tier }
            if a.item.preferredForDomain != b.item.preferredForDomain {
                return a.item.preferredForDomain && !b.item.preferredForDomain
            }
            if a.item.favorite != b.item.favorite {
                return a.item.favorite && !b.item.favorite
            }
            let luA = a.item.lastUsedAt ?? ""
            let luB = b.item.lastUsedAt ?? ""
            let luCmp = compareStringsLex(luB, luA)
            if luCmp != 0 { return luCmp < 0 }
            let upCmp = compareStringsLex(b.item.updatedAt, a.item.updatedAt)
            if upCmp != 0 { return upCmp < 0 }
            return compareStringsLex(a.item.id, b.item.id) < 0
        }

        return scored.map(\.item)
    }
}
