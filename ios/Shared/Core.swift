import Foundation
import FlarepassFFI

/// An error reported by flarepass-core, worded for display.
public struct CoreError: Error, Equatable, CustomStringConvertible {
    public let description: String
}

/// Swift's only route into vault logic: typed wrappers over `flarepass_core::bridge` (Rust,
/// linked through UniFFI). Crypto, the vault format, sync validation, login matching, search
/// and TOTP all live in Rust; this file only converts arguments and results.
public enum Core {
    static let encoder: JSONEncoder = {
        let e = JSONEncoder()
        e.keyEncodingStrategy = .convertToSnakeCase
        return e
    }()

    static let decoder: JSONDecoder = {
        let d = JSONDecoder()
        d.keyDecodingStrategy = .convertFromSnakeCase
        return d
    }()

    /// Raw `bridge::call`: one JSON request in, one JSON response out (the differential oracle uses this).
    public static func callJSON(_ request: String) -> String {
        FlarepassFFI.call(requestJson: request)
    }

    private struct Response<R: Decodable>: Decodable {
        let ok: Bool
        let result: R?
        let error: String?
    }

    /// Calls `op` with `fields` (keys in the bridge's snake_case) and decodes the result.
    public static func call<R: Decodable>(_ op: String, _ fields: [String: any Encodable] = [:]) throws -> R {
        var request: [String: Any] = ["op": op]
        for (key, value) in fields {
            request[key] = try JSONSerialization.jsonObject(with: encoder.encode(value), options: .fragmentsAllowed)
        }
        let json = String(decoding: try JSONSerialization.data(withJSONObject: request), as: UTF8.self)
        let response = try decoder.decode(Response<R>.self, from: Data(callJSON(json).utf8))
        guard response.ok, let result = response.result else {
            throw CoreError(description: response.error ?? "flarepass-core returned no result")
        }
        return result
    }

    struct Empty: Codable {}

    // MARK: Domains

    private struct Host: Decodable {
        let host: String?
        let hostWithPort: String?
        let siteGroupKey: String?
    }

    private static func host(_ input: String) -> Host? {
        try? call("domain_normalize", ["input": input])
    }

    /// Lower-case host of an http(s) URL or bare host, `www.` and trailing dots removed.
    public static func normalizeHost(_ input: String) -> String? { host(input)?.host }
    /// Like `normalizeHost`, keeping an explicit non-default port.
    public static func normalizeHostWithPort(_ input: String) -> String? { host(input)?.hostWithPort }
    /// eTLD+1 by the Public Suffix List (the host itself for IPs, localhost and bare suffixes).
    public static func siteGroupKey(_ input: String) -> String? { host(input)?.siteGroupKey }

    /// Canonical origin of a Flarepass server address.
    public static func normalizeServerOrigin(_ url: String) throws -> String {
        struct R: Decodable { let origin: String }
        return try (call("normalize_server_origin", ["url": url]) as R).origin
    }

    // MARK: TOTP

    public struct TotpNow: Decodable, Equatable, Sendable {
        public let code: String
        public let nextCode: String
        public let remainingSeconds: UInt64
        public let period: UInt64
        /// The code to fill or copy: `nextCode` within the rollover window before the step changes.
        public let effectiveCode: String
        public let rolledOver: Bool
    }

    public static func totpNow(
        _ config: TotpConfig,
        rolloverSeconds: UInt64 = 5,
        at unixSeconds: UInt64 = UInt64(max(0, Date().timeIntervalSince1970))
    ) throws -> TotpNow {
        try call("totp_generate", ["config": config, "unix_seconds": unixSeconds, "rollover_threshold": rolloverSeconds])
    }

    public static func parseOtpauthUri(_ uri: String) throws -> TotpConfig {
        struct R: Decodable { let config: TotpConfig }
        return try (call("totp_parse_uri", ["uri": uri]) as R).config
    }
}

/// The unlocked vault: a Rust session (vault key, server-confirmed state, site index) plus a
/// read-only mirror of its items for SwiftUI. Deinit drops the Rust session, zeroizing its key.
public final class UnlockedVault {
    public private(set) var items: [String: VaultItem] = [:]
    private let handle: UInt64

    private func call<R: Decodable>(_ op: String, _ fields: [String: any Encodable] = [:]) throws -> R {
        var fields = fields
        fields["handle"] = handle
        return try Core.call(op, fields)
    }

    private struct Changes: Decodable {
        let upserted: [VaultItem]
        let removed: [String]
    }

    private struct Loaded: Decodable {
        let changes: Changes
        let failed: [String]
    }

    private struct Ids: Decodable { let ids: [String] }

    /// Opens the vault with its 32-byte key and the locally cached envelopes. Envelopes that do
    /// not decrypt are skipped (the next sync replaces them).
    public init(vaultKey: Data, cached: [EncryptedItem], lastSyncSeq: UInt64 = 0) throws {
        guard vaultKey.count == 32 else { throw CoreError(description: "vault key must be 32 bytes") }
        struct Opened: Decodable { let handle: UInt64 }
        handle = (try Core.call("session_open", ["vault_key_b64": vaultKey.base64EncodedString()]) as Opened).handle
        let loaded: Loaded = try call("session_load", ["entries": cached, "last_sync_seq": lastSyncSeq])
        mirror(loaded.changes)
    }

    deinit {
        let _: Core.Empty? = try? call("session_close")
    }

    private func mirror(_ changes: Changes) {
        for id in changes.removed { items[id] = nil }
        for item in changes.upserted { items[item.id] = item }
    }

    /// Hands the session the uses recorded on this device (item id → ISO 8601 time) for ranking:
    /// each item ranks by the later of that and its own `last_used_at`. Never part of an item and
    /// never sent.
    public func noteUses(_ uses: [String: String]) {
        let _: [String: Int]? = try? call("session_note_uses", ["uses": uses])
    }

    /// Validates and applies a server pull all-or-nothing (no rollback, no resurrected tombstones).
    public func applyPull(_ pull: SyncPullResponse) throws {
        struct R: Decodable { let changes: Changes }
        mirror((try call("session_apply_pull", ["pull": pull]) as R).changes)
    }

    /// Logins to offer on `url`, best first. The Rust matcher decides; nothing else does.
    public func logins(for url: String, neverFill: [String] = []) throws -> [VaultItem] {
        let found: Ids = try call("session_match", ["url": url, "never_fill": neverFill])
        return found.ids.compactMap { items[$0] }
    }

    /// Items matching `query`, ranked; all items (favourites first) for an empty query.
    public func search(_ query: String, includeTrashed: Bool = false) throws -> [VaultItem] {
        let found: Ids = try call("session_search", ["query": query, "include_trashed": includeTrashed])
        return found.ids.compactMap { items[$0] }
    }

    /// The login iOS AutoFill fills for the sites the system names: whatever flarepass-core's
    /// matcher offers on each (a bare domain identifier is read as https://), preferred login
    /// first. Nothing else chooses; the AutoFill extension calls only this.
    public func autofillLogin(serviceIdentifiers: [(identifier: String, isURL: Bool)]) -> VaultItem? {
        var seen = Set<String>()
        var matched: [VaultItem] = []
        for (identifier, isURL) in serviceIdentifiers {
            let raw = identifier.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !raw.isEmpty else { continue }
            let url = isURL || raw.contains("://") ? raw : "https://\(raw)"
            for item in (try? logins(for: url)) ?? [] where seen.insert(item.id).inserted {
                matched.append(item)
            }
        }
        return matched.first(where: \.preferredForDomain) ?? matched.first
    }
}
