#if canImport(AuthenticationServices) && os(iOS)
import AuthenticationServices
import UIKit
import FlarepassShared

/// System-wide iOS AutoFill Credential Provider Extension.
/// Fills only what flarepass-core's matcher offers (`UnlockedVault.autofillLogin`) and always
/// completes or cancels the request so the AutoFill sheet never hangs.
final class CredentialProviderViewController: ASCredentialProviderViewController {
    private let store = KeychainVaultStore()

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
        // flarepass-core decides what matches (UnlockedVault.autofillLogin; the extension's matcher).
        let chosen = store.openCachedVault(using: key)?.autofillLogin(
            serviceIdentifiers: serviceIdentifiers.map { ($0.identifier, $0.type == .URL) }
        )
        if let chosen, let username = chosen.username, let password = chosen.password {
            store.recordUse(itemId: chosen.id)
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
