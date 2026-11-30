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

    public func loadCachedItems(using key: SymmetricKey) -> [VaultItem] {
        guard let url = cacheFileURL(),
              let data = try? Data(contentsOf: url),
              let encrypted = try? JSONDecoder().decode([EncryptedItem].self, from: data) else {
            return []
        }
        return encrypted.compactMap { enc in
            guard let entry = try? VaultCrypto.decryptEntry(enc, vaultKey: key),
                  case let .item(item) = entry else {
                return nil
            }
            return item
        }
    }
}
