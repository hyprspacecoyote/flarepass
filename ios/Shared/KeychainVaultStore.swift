import CryptoKit
import Foundation
import Security

/// Keychain & App Group cache bridge shared between the iOS app and AutoFill Credential Provider.
/// Caching the unwrapped `VaultKey` behind a biometric Keychain ACL avoids running 64 MiB Argon2id
/// inside the AutoFill extension's tight memory budget.
public final class KeychainVaultStore: Sendable {
    public static let appGroupId = "group.48bf5183109e5584.1"
    public static let keychainGroup = "YW5M82G2AW.app.flarepass"
    private static let service = "app.flarepass.ios"
    private static let vaultKeyAccount = "vault_key"

    public init() {}

    public func saveVaultKey(_ key: SymmetricKey, requireBiometry: Bool = true) throws {
        var data = key.withUnsafeBytes { Data($0) }
        defer { data.resetBytes(in: 0..<data.count) }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: Self.vaultKeyAccount,
            kSecAttrAccessGroup as String: Self.keychainGroup,
        ]
        SecItemDelete(query as CFDictionary)

        var add = query
        add[kSecValueData as String] = data
        #if os(iOS)
        if requireBiometry {
            var accessError: Unmanaged<CFError>?
            guard let access = SecAccessControlCreateWithFlags(
                nil,
                kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                .biometryCurrentSet,
                &accessError
            ) else {
                throw accessError?.takeRetainedValue() ?? NSError(domain: NSOSStatusErrorDomain, code: Int(errSecAuthFailed))
            }
            add[kSecAttrAccessControl as String] = access
        } else {
            add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        }
        #else
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        #endif
        let status = SecItemAdd(add as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(status))
        }
    }

    public func loadVaultKey() -> SymmetricKey? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: Self.vaultKeyAccount,
            kSecAttrAccessGroup as String: Self.keychainGroup,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, var data = result as? Data, data.count == 32 else {
            return nil
        }
        defer { data.resetBytes(in: 0..<data.count) }
        return SymmetricKey(data: data)
    }

    public func cacheFileURL() -> URL? {
        FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: Self.appGroupId)?
            .appendingPathComponent("encrypted-cache.json")
    }

    /// Opens the unlocked vault from the App Group cache with `key` (nil when there is no cache),
    /// with the uses recorded on this device applied.
    public func openCachedVault(using key: SymmetricKey) -> UnlockedVault? {
        let cached = cacheFileURL()
            .flatMap { try? Data(contentsOf: $0) }
            .flatMap { try? Core.decoder.decode([EncryptedItem].self, from: $0) } ?? []
        let vault = try? UnlockedVault(vaultKey: key.withUnsafeBytes { Data($0) }, cached: cached)
        vault?.noteUses(loadUses())
        return vault
    }

    // MARK: Uses on this device

    // Uses are kept by each device and never synced (the browser extension and desktop app do the
    // same): item id → time of the last use here (no names, sites or secrets). They only rank
    // recently used logins first.

    private static let maxUses = 2000

    public func usesFileURL() -> URL? {
        FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: Self.appGroupId)?
            .appendingPathComponent("item-uses.json")
    }

    /// Item id → ISO 8601 time of its last use on this device.
    public func loadUses() -> [String: String] {
        usesFileURL()
            .flatMap { try? Data(contentsOf: $0) }
            .flatMap { try? JSONDecoder().decode([String: String].self, from: $0) } ?? [:]
    }

    /// Records a use of `itemId` at `date` (the most recent uses are kept).
    public func recordUse(itemId: String, at date: Date = Date()) {
        guard let url = usesFileURL() else { return }
        var uses = loadUses()
        let iso = ISO8601DateFormatter()
        iso.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        uses[itemId] = iso.string(from: date)
        if uses.count > Self.maxUses {
            uses = Dictionary(uniqueKeysWithValues: uses.sorted { $0.value > $1.value }.prefix(Self.maxUses).map { ($0.key, $0.value) })
        }
        guard let data = try? JSONEncoder().encode(uses) else { return }
        try? data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }
}
