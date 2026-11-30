import CryptoKit
import Foundation

public enum VaultCryptoError: Error, Equatable {
    case unsupportedVersion(String)
    case invalidBase64
    case invalidNonceLength
    case invalidCiphertext
    case invalidItemId
    case idMismatch
    case kdfPolicyViolation(String)
    case syncIntegrityViolation(String)
}

public extension KdfParams {
    static let minMemoryKib: UInt32 = 65_536
    static let maxMemoryKib: UInt32 = 262_144
    static let minIterations: UInt32 = 3
    static let maxIterations: UInt32 = 20
    static let minParallelism: UInt32 = 1
    static let maxParallelism: UInt32 = 4
    static let minSaltLen = 16
    static let maxSaltLen = 64

    func validate() throws {
        guard algorithm == "argon2id" else {
            throw VaultCryptoError.kdfPolicyViolation("unsupported KDF algorithm: \(algorithm)")
        }
        guard (Self.minMemoryKib...Self.maxMemoryKib).contains(memoryKib) else {
            throw VaultCryptoError.kdfPolicyViolation("memory_kib out of bounds")
        }
        guard (Self.minIterations...Self.maxIterations).contains(iterations) else {
            throw VaultCryptoError.kdfPolicyViolation("iterations out of bounds")
        }
        guard (Self.minParallelism...Self.maxParallelism).contains(parallelism) else {
            throw VaultCryptoError.kdfPolicyViolation("parallelism out of bounds")
        }
        guard let salt = Data(base64Encoded: saltB64),
              (Self.minSaltLen...Self.maxSaltLen).contains(salt.count) else {
            throw VaultCryptoError.kdfPolicyViolation("salt must be 16..=64 bytes")
        }
    }

    static func assertNoDowngrade(pinned: KdfParams, incoming: KdfParams) throws {
        try incoming.validate()
        if incoming.memoryKib < pinned.memoryKib || incoming.iterations < pinned.iterations {
            throw VaultCryptoError.kdfPolicyViolation("server attempted KDF downgrade below pinned params")
        }
    }
}

public struct LocalVaultState: Sendable {
    public var lastSyncSeq: UInt64 = 0
    public var revisions: [String: UInt64] = [:]
    public var items: [String: VaultItem] = [:]
    public var tombstoned: Set<String> = []

    public init() {}
}

/// Wire-compatible `vw-v1` crypto layer using Apple CryptoKit (AES-256-GCM + HKDF-SHA256).
/// Matches `Flarepass/core` and `Flarepass/extension` byte-for-byte.
public enum VaultCrypto {
    public static let envelopeVersion = "vw-v1"
    private static let authKeyInfo = Data("vaultworker-v1-auth-key".utf8)
    private static let wrapKeyInfo = Data("vaultworker-v1-wrap-key".utf8)
    private static let vaultKeyAAD = Data("vw-v1:vault-key".utf8)

    /// Validates canonical 36-character hyphenated UUIDs (`8-4-4-4-12` hex), matching Rust, TS, and Worker.
    public static func isValidUuid(_ id: String) -> Bool {
        let bytes = Array(id.utf8)
        guard bytes.count == 36 else { return false }
        for (idx, b) in bytes.enumerated() {
            if idx == 8 || idx == 13 || idx == 18 || idx == 23 {
                if b != UInt8(ascii: "-") { return false }
            } else {
                let isHex =
                    (b >= UInt8(ascii: "0") && b <= UInt8(ascii: "9")) ||
                    (b >= UInt8(ascii: "a") && b <= UInt8(ascii: "f")) ||
                    (b >= UInt8(ascii: "A") && b <= UInt8(ascii: "F"))
                if !isHex { return false }
            }
        }
        return true
    }

    public static func splitMasterKey(_ masterKey: SymmetricKey) -> (authKey: SymmetricKey, wrapKey: SymmetricKey) {
        let authKey = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: masterKey,
            salt: Data(),
            info: authKeyInfo,
            outputByteCount: 32
        )
        let wrapKey = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: masterKey,
            salt: Data(),
            info: wrapKeyInfo,
            outputByteCount: 32
        )
        return (authKey, wrapKey)
    }

    public static func wrapVaultKey(_ vaultKey: SymmetricKey, wrapKey: SymmetricKey) throws -> WrappedVaultKey {
        let rawVaultKey = vaultKey.withUnsafeBytes { Data($0) }
        guard rawVaultKey.count == 32 else {
            throw VaultCryptoError.invalidCiphertext
        }
        let (nonceB64, ctB64) = try encryptAesGcm(key: wrapKey, plaintext: rawVaultKey, aad: vaultKeyAAD)
        return WrappedVaultKey(version: envelopeVersion, nonceB64: nonceB64, ciphertextB64: ctB64)
    }

    public static func unwrapVaultKey(_ wrapped: WrappedVaultKey, wrapKey: SymmetricKey) throws -> SymmetricKey {
        guard wrapped.version == envelopeVersion else {
            throw VaultCryptoError.unsupportedVersion(wrapped.version)
        }
        var raw = try decryptAesGcm(
            key: wrapKey,
            nonceB64: wrapped.nonceB64,
            ciphertextB64: wrapped.ciphertextB64,
            aad: vaultKeyAAD
        )
        defer { raw.resetBytes(in: 0..<raw.count) }
        guard raw.count == 32 else {
            throw VaultCryptoError.invalidCiphertext
        }
        return SymmetricKey(data: raw)
    }

    public static func encryptItem(
        _ item: VaultItem,
        revision: UInt64,
        vaultKey: SymmetricKey,
        envelopeUpdatedAt: String
    ) throws -> EncryptedItem {
        guard isValidUuid(item.id) else {
            throw VaultCryptoError.invalidItemId
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.withoutEscapingSlashes]
        var plaintext = try encoder.encode(item)
        defer { plaintext.resetBytes(in: 0..<plaintext.count) }
        let aad = itemAAD(id: item.id, revision: revision, deleted: false)
        let (nonceB64, ctB64) = try encryptAesGcm(key: vaultKey, plaintext: plaintext, aad: aad)
        return EncryptedItem(
            id: item.id,
            revision: revision,
            version: envelopeVersion,
            nonceB64: nonceB64,
            ciphertextB64: ctB64,
            deleted: false,
            updatedAt: envelopeUpdatedAt
        )
    }

    public static func encryptTombstone(
        itemId: String,
        revision: UInt64,
        vaultKey: SymmetricKey,
        deletedAt: String
    ) throws -> EncryptedItem {
        guard isValidUuid(itemId) else {
            throw VaultCryptoError.invalidItemId
        }
        let tomb = Tombstone(id: itemId, deletedAt: deletedAt)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.withoutEscapingSlashes]
        var plaintext = try encoder.encode(tomb)
        defer { plaintext.resetBytes(in: 0..<plaintext.count) }
        let aad = itemAAD(id: itemId, revision: revision, deleted: true)
        let (nonceB64, ctB64) = try encryptAesGcm(key: vaultKey, plaintext: plaintext, aad: aad)
        return EncryptedItem(
            id: itemId,
            revision: revision,
            version: envelopeVersion,
            nonceB64: nonceB64,
            ciphertextB64: ctB64,
            deleted: true,
            updatedAt: deletedAt
        )
    }

    public enum DecryptedEntry: Equatable, Sendable {
        case item(VaultItem)
        case tombstone(Tombstone)
    }

    public static func decryptEntry(_ enc: EncryptedItem, vaultKey: SymmetricKey) throws -> DecryptedEntry {
        guard enc.version == envelopeVersion else {
            throw VaultCryptoError.unsupportedVersion(enc.version)
        }
        guard isValidUuid(enc.id) else {
            throw VaultCryptoError.invalidItemId
        }
        let aad = itemAAD(id: enc.id, revision: enc.revision, deleted: enc.deleted)
        var plaintext = try decryptAesGcm(
            key: vaultKey,
            nonceB64: enc.nonceB64,
            ciphertextB64: enc.ciphertextB64,
            aad: aad
        )
        defer { plaintext.resetBytes(in: 0..<plaintext.count) }
        let decoder = JSONDecoder()
        if enc.deleted {
            let tomb = try decoder.decode(Tombstone.self, from: plaintext)
            guard tomb.id == enc.id else { throw VaultCryptoError.idMismatch }
            return .tombstone(tomb)
        } else {
            let item = try decoder.decode(VaultItem.self, from: plaintext)
            guard item.id == enc.id else { throw VaultCryptoError.idMismatch }
            return .item(item)
        }
    }

    public static func encryptAttachment(
        attId: String,
        itemId: String,
        plaintext: Data,
        vaultKey: SymmetricKey
    ) throws -> (nonceB64: String, ciphertextB64: String) {
        guard isValidUuid(attId), isValidUuid(itemId) else {
            throw VaultCryptoError.invalidItemId
        }
        let aad = attachmentAAD(attId: attId, itemId: itemId)
        return try encryptAesGcm(key: vaultKey, plaintext: plaintext, aad: aad)
    }

    public static func decryptAttachment(
        attId: String,
        itemId: String,
        nonceB64: String,
        ciphertextB64: String,
        vaultKey: SymmetricKey
    ) throws -> Data {
        guard isValidUuid(attId), isValidUuid(itemId) else {
            throw VaultCryptoError.invalidItemId
        }
        let aad = attachmentAAD(attId: attId, itemId: itemId)
        return try decryptAesGcm(key: vaultKey, nonceB64: nonceB64, ciphertextB64: ciphertextB64, aad: aad)
    }

    /// Applies a `SyncPullResponse` atomically (all-or-nothing), rejecting sync_seq rollbacks,
    /// invalid revision 0, intra-batch non-monotonic duplicates, cross-pull rollbacks, and
    /// tombstone resurrections.
    public static func applyPull(
        _ pull: SyncPullResponse,
        to state: inout LocalVaultState,
        vaultKey: SymmetricKey
    ) throws {
        if pull.latestSyncSeq < state.lastSyncSeq {
            throw VaultCryptoError.syncIntegrityViolation("sync_seq regressed")
        }
        var seen: [String: (rev: UInt64, deleted: Bool)] = [:]
        var staged: [(String, UInt64, DecryptedEntry)] = []
        staged.reserveCapacity(pull.items.count)

        for enc in pull.items {
            if enc.revision == 0 {
                throw VaultCryptoError.syncIntegrityViolation("invalid revision 0")
            }
            if let prev = seen[enc.id], enc.revision <= prev.rev {
                throw VaultCryptoError.syncIntegrityViolation("non-monotonic duplicate in batch")
            }
            let priorLocalRev = state.revisions[enc.id]
            let priorLocalTomb = state.tombstoned.contains(enc.id)
                || (priorLocalRev != nil && state.items[enc.id] == nil)
            let effectiveRev = seen[enc.id]?.rev ?? priorLocalRev
            let effectiveTomb = priorLocalTomb || (seen[enc.id]?.deleted ?? false)

            if let localRev = effectiveRev, enc.revision < localRev {
                throw VaultCryptoError.syncIntegrityViolation("revision rollback")
            }
            if effectiveTomb && !enc.deleted {
                throw VaultCryptoError.syncIntegrityViolation("tombstone resurrection")
            }
            let entry = try decryptEntry(enc, vaultKey: vaultKey)
            seen[enc.id] = (enc.revision, enc.deleted || effectiveTomb)
            staged.append((enc.id, enc.revision, entry))
        }

        for (id, rev, entry) in staged {
            state.revisions[id] = rev
            switch entry {
            case .item(let item):
                state.items[id] = item
            case .tombstone:
                state.items.removeValue(forKey: id)
                state.tombstoned.insert(id)
            }
        }
        state.lastSyncSeq = pull.latestSyncSeq
    }

    private static func itemAAD(id: String, revision: UInt64, deleted: Bool) -> Data {
        let del = deleted ? 1 : 0
        return Data("\(envelopeVersion):item:\(id):rev:\(revision):del:\(del)".utf8)
    }

    private static func attachmentAAD(attId: String, itemId: String) -> Data {
        Data("\(envelopeVersion):att:\(attId):item:\(itemId)".utf8)
    }

    public static func encryptAesGcm(key: SymmetricKey, plaintext: Data, aad: Data) throws -> (String, String) {
        let nonce = AES.GCM.Nonce()
        let sealed = try AES.GCM.seal(plaintext, using: key, nonce: nonce, authenticating: aad)
        let combinedCt = sealed.ciphertext + sealed.tag
        return (Data(nonce).base64EncodedString(), combinedCt.base64EncodedString())
    }

    public static func decryptAesGcm(
        key: SymmetricKey,
        nonceB64: String,
        ciphertextB64: String,
        aad: Data
    ) throws -> Data {
        guard let nonceData = Data(base64Encoded: nonceB64),
              let ctAndTag = Data(base64Encoded: ciphertextB64) else {
            throw VaultCryptoError.invalidBase64
        }
        guard nonceData.count == 12 else {
            throw VaultCryptoError.invalidNonceLength
        }
        guard ctAndTag.count >= 16 else {
            throw VaultCryptoError.invalidCiphertext
        }
        let nonce = try AES.GCM.Nonce(data: nonceData)
        let ct = ctAndTag.prefix(ctAndTag.count - 16)
        let tag = ctAndTag.suffix(16)
        let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ct, tag: tag)
        return try AES.GCM.open(box, using: key, authenticating: aad)
    }
}
