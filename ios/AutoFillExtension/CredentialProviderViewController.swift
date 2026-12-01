#if canImport(AuthenticationServices) && os(iOS)
import AuthenticationServices
import UIKit
import FlarepassShared

/// System-wide iOS AutoFill Credential Provider Extension.
/// Enforces exact-host or strict registrable-domain suffix matching (never substring matching)
/// and always completes or cancels the request so the AutoFill sheet never hangs.
final class CredentialProviderViewController: ASCredentialProviderViewController {
    private let store = KeychainVaultStore()

    private static func serviceTargetUrl(from identifier: ASCredentialServiceIdentifier) -> String? {
        let raw = identifier.identifier.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !raw.isEmpty else { return nil }
        if identifier.type == .URL || raw.contains("://") {
            return raw
        }
        return "https://\(raw)"
    }

    override func provideCredentialWithoutUserInteraction(
        for credentialIdentity: ASPasswordCredentialIdentity
    ) {
        // Require interactive Face ID / biometric authentication before releasing credentials.
        extensionContext.cancelRequest(
            withError: NSError(
                domain: ASExtensionErrorDomain,
                code: ASExtensionError.userInteractionRequired.rawValue
            )
        )
    }

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        guard let key = store.loadVaultKey() else {
            extensionContext.cancelRequest(
                withError: NSError(domain: ASExtensionErrorDomain, code: ASExtensionError.userCanceled.rawValue)
            )
            return
        }
        let vault = store.openCachedVault(using: key)
        let targetUrls = serviceIdentifiers.compactMap(Self.serviceTargetUrl)
        var seen = Set<String>()
        var matched: [VaultItem] = []
        for url in targetUrls {
            // flarepass-core decides what matches (the same matcher the extension uses).
            for item in (try? vault?.logins(for: url)) ?? [] {
                if seen.insert(item.id).inserted {
                    matched.append(item)
                }
            }
        }
        if let preferred = matched.first(where: { $0.preferredForDomain }) ?? matched.first,
           let username = preferred.username,
           let password = preferred.password {
            let credential = ASPasswordCredential(user: username, password: password)
            extensionContext.completeRequest(withSelectedCredential: credential, completionHandler: nil)
            return
        }
        extensionContext.cancelRequest(
            withError: NSError(
                domain: ASExtensionErrorDomain,
                code: ASExtensionError.credentialIdentityNotFound.rawValue
            )
        )
    }
}
#endif
