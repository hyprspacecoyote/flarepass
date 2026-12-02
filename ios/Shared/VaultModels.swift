import Foundation

// Swift views of flarepass-core's types, decoded from the bridge's JSON (`Core.decoder` maps
// snake_case). Rust owns the schema, defaults and validation; iOS only reads items, so
// `VaultItem` carries just the fields the app and AutoFill show.

public enum ItemType: String, Codable, Sendable {
    case login, note, card, apiKey = "api_key", identity, sshKey = "ssh_key"
}

public enum TotpAlgorithm: String, Codable, Sendable {
    case sha1 = "SHA1", sha256 = "SHA256", sha512 = "SHA512"
}

public struct TotpConfig: Codable, Equatable, Hashable, Sendable {
    public var secret: String
    public var issuer: String?
    public var account: String?
    public var digits: Int
    public var period: UInt64
    public var algorithm: TotpAlgorithm

    public init(secret: String, issuer: String? = nil, account: String? = nil, digits: Int = 6, period: UInt64 = 30, algorithm: TotpAlgorithm = .sha1) {
        (self.secret, self.issuer, self.account, self.digits, self.period, self.algorithm) = (secret, issuer, account, digits, period, algorithm)
    }
}

public struct VaultItem: Codable, Identifiable, Hashable, Sendable {
    public var id: String
    public var type: ItemType
    public var title: String
    public var domains: [String]
    public var username: String?
    public var password: String?
    public var totp: TotpConfig?
    public var notes: String?
    public var favorite: Bool
    public var preferredForDomain: Bool
    public var trashedAt: String?
    /// Only set by older versions, which synced uses; this device's uses live in `item-uses.json`
    /// and affect ranking only.
    public var lastUsedAt: String?
}

public struct EncryptedItem: Codable, Equatable, Sendable {
    public var id: String
    public var revision: UInt64
    public var version: String
    public var nonceB64: String
    public var ciphertextB64: String
    public var deleted: Bool
    public var updatedAt: String
}

public struct SyncPullResponse: Codable, Equatable, Sendable {
    public var latestSyncSeq: UInt64
    public var items: [EncryptedItem]

    public init(latestSyncSeq: UInt64, items: [EncryptedItem]) {
        (self.latestSyncSeq, self.items) = (latestSyncSeq, items)
    }
}

extension TotpConfig: CustomDebugStringConvertible {
    public var debugDescription: String {
        "TotpConfig(secret: [REDACTED], issuer: \(String(describing: issuer)), digits: \(digits), period: \(period))"
    }
}

extension VaultItem: CustomDebugStringConvertible {
    public var debugDescription: String {
        "VaultItem(id: \(id), title: \(title), password: [REDACTED])"
    }
}

public struct KdfParams: Codable, Equatable, Sendable {
    public var algorithm: String
    public var memoryKib: UInt32
    public var iterations: UInt32
    public var parallelism: UInt32
    public var saltB64: String
}

public struct WrappedVaultKey: Codable, Equatable, Sendable {
    public var version: String
    public var nonceB64: String
    public var ciphertextB64: String
}
