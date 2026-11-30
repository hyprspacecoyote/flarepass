import CryptoKit
import Foundation
#if canImport(AuthenticationServices) && os(iOS)
import AuthenticationServices
#endif

public struct VaultMetaPublic: Codable, Equatable, Sendable {
    public var initialized: Bool
    public var version: String
    public var kdf: KdfParams?
    public var totpRequired: Bool

    enum CodingKeys: String, CodingKey {
        case initialized, version, kdf
        case totpRequired = "totp_required"
    }
}

public struct VaultMetadata: Codable, Equatable, Sendable {
    public var version: String
    public var kdf: KdfParams
    public var wrappedVaultKey: WrappedVaultKey
    public var latestSyncSeq: UInt64

    enum CodingKeys: String, CodingKey {
        case version, kdf
        case wrappedVaultKey = "wrapped_vault_key"
        case latestSyncSeq = "latest_sync_seq"
    }
}

public struct AuthSessionResponse: Codable, Equatable, Sendable {
    public var token: String
    public var expiresAt: UInt64
    public var metadata: VaultMetadata

    enum CodingKeys: String, CodingKey {
        case token, metadata
        case expiresAt = "expires_at"
    }
}

public enum WorkerSyncError: Error {
    case invalidServerUrl
    case httpStatus(Int)
    case syncRollback
}

/// Async URLSession sync client for Cloudflare Workers + D1 (`*.workers.dev` or custom domain).
public final class WorkerSyncClient: Sendable {
    public let baseURL: URL
    public let token: String?

    public init(serverUrl: String, token: String? = nil) throws {
        guard let url = URL(string: serverUrl.trimmingCharacters(in: .whitespacesAndNewlines)),
              let host = url.host else {
            throw WorkerSyncError.invalidServerUrl
        }
        let isLocal = host == "localhost" || host == "127.0.0.1"
        guard url.scheme == "https" || (isLocal && url.scheme == "http") else {
            throw WorkerSyncError.invalidServerUrl
        }
        self.baseURL = url
        self.token = token
    }

    public func fetchMeta() async throws -> VaultMetaPublic {
        let (data, res) = try await URLSession.shared.data(from: baseURL.appendingPathComponent("api/meta"))
        guard let http = res as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            throw WorkerSyncError.httpStatus((res as? HTTPURLResponse)?.statusCode ?? 0)
        }
        return try JSONDecoder().decode(VaultMetaPublic.self, from: data)
    }

    public func syncPull(since: UInt64) async throws -> SyncPullResponse {
        var comps = URLComponents(url: baseURL.appendingPathComponent("api/sync"), resolvingAgainstBaseURL: false)!
        comps.queryItems = [URLQueryItem(name: "since", value: String(since))]
        var req = URLRequest(url: comps.url!)
        if let token {
            req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        let (data, res) = try await URLSession.shared.data(for: req)
        guard let http = res as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            throw WorkerSyncError.httpStatus((res as? HTTPURLResponse)?.statusCode ?? 0)
        }
        let pull = try JSONDecoder().decode(SyncPullResponse.self, from: data)
        if pull.latestSyncSeq < since {
            throw WorkerSyncError.syncRollback
        }
        return pull
    }

    /// Saves encrypted items to the App Group cache so the AutoFill extension reads them instantly.
    public static func saveEncryptedCache(_ items: [EncryptedItem], store: KeychainVaultStore = KeychainVaultStore()) throws {
        guard let url = store.cacheFileURL() else { return }
        let data = try JSONEncoder().encode(items)
        try data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }

    #if canImport(AuthenticationServices) && os(iOS)
    /// Registers decrypted logins with iOS QuickType AutoFill (`ASCredentialIdentityStore`).
    public static func registerAutoFillIdentities(_ items: [VaultItem]) async {
        let identities: [ASPasswordCredentialIdentity] = items.flatMap { item -> [ASPasswordCredentialIdentity] in
            guard item.trashedAt == nil, let username = item.username, !username.isEmpty else { return [] }
            return item.domains.map { domain in
                ASPasswordCredentialIdentity(
                    serviceIdentifier: ASCredentialServiceIdentifier(identifier: domain, type: .domain),
                    user: username,
                    recordIdentifier: item.id
                )
            }
        }
        try? await ASCredentialIdentityStore.shared.replaceCredentialIdentities(with: identities)
    }
    #endif
}
