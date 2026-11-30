import CryptoKit
import Foundation
import FlarepassShared

struct Envelope: Decodable {
    let op: String
}

struct SplitMasterKeyReq: Decodable {
    let master_key_b64: String
}

struct WrapVaultKeyReq: Decodable {
    let wrap_key_b64: String
    let vault_key_b64: String
}

struct UnwrapVaultKeyReq: Decodable {
    let wrap_key_b64: String
    let wrapped: WrappedVaultKey
}

struct EncryptItemReq: Decodable {
    let vault_key_b64: String
    let item: VaultItem
    let revision: UInt64
    let updated_at: String
}

struct EncryptTombstoneReq: Decodable {
    let vault_key_b64: String
    let item_id: String
    let revision: UInt64
    let deleted_at: String
}

struct DecryptEntryReq: Decodable {
    let vault_key_b64: String
    let encrypted: EncryptedItem
}

struct EncryptAttachmentReq: Decodable {
    let vault_key_b64: String
    let att_id: String
    let item_id: String
    let plaintext_b64: String
}

struct DecryptAttachmentReq: Decodable {
    let vault_key_b64: String
    let att_id: String
    let item_id: String
    let nonce_b64: String
    let ciphertext_b64: String
}

struct TotpGenerateReq: Decodable {
    let config: TotpConfig
    let unix_seconds: UInt64
    let rollover_threshold: UInt64
}

struct TotpParseUriReq: Decodable {
    let uri: String
}

struct DomainNormalizeReq: Decodable {
    let input: String
}

struct DomainMatchRuleReq: Decodable {
    let rule: UriRule
    let target_url: String
}

struct DomainNeverFillReq: Decodable {
    let target_url: String
    let never_fill_domains: [String]
}

struct DomainMatchItemsReq: Decodable {
    let items: [VaultItem]
    let target_url: String
    let never_fill_domains: [String]
}

struct OkResponse<T: Encodable>: Encodable {
    let ok = true
    let result: T
}

struct ErrResponse: Encodable {
    let ok = false
    let error: String
}

struct SplitMasterKeyRes: Encodable {
    let auth_key_b64: String
    let wrap_key_b64: String
}

struct WrapVaultKeyRes: Encodable {
    let wrapped: WrappedVaultKey
}

struct UnwrapVaultKeyRes: Encodable {
    let vault_key_b64: String
}

struct EncryptedItemRes: Encodable {
    let encrypted: EncryptedItem
}

struct Utf8BytesRes: Encodable {
    let title: String
    let username: String?
    let password: String?
    let notes: String?

    enum CodingKeys: String, CodingKey {
        case title, username, password, notes
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(title, forKey: .title)
        if let username { try c.encode(username, forKey: .username) } else { try c.encodeNil(forKey: .username) }
        if let password { try c.encode(password, forKey: .password) } else { try c.encodeNil(forKey: .password) }
        if let notes { try c.encode(notes, forKey: .notes) } else { try c.encodeNil(forKey: .notes) }
    }
}

struct DecryptItemRes: Encodable {
    let kind = "item"
    let item: VaultItem
    let utf8_b64: Utf8BytesRes
}

struct DecryptTombstoneRes: Encodable {
    let kind = "tombstone"
    let tombstone: Tombstone
}

struct EncryptAttachmentRes: Encodable {
    let nonce_b64: String
    let ciphertext_b64: String
}

struct DecryptAttachmentRes: Encodable {
    let plaintext_b64: String
}

struct TotpGenerateRes: Encodable {
    let code: String
    let next_code: String
    let remaining_seconds: UInt64
    let period: UInt64
    let effective_code: String
    let rolled_over: Bool
}

struct TotpParseUriRes: Encodable {
    let config: TotpConfig
}

struct DomainNormalizeRes: Encodable {
    let host: String?
    let host_with_port: String?
    let site_group_key: String?

    enum CodingKeys: String, CodingKey {
        case host, host_with_port, site_group_key
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        if let host { try c.encode(host, forKey: .host) } else { try c.encodeNil(forKey: .host) }
        if let host_with_port { try c.encode(host_with_port, forKey: .host_with_port) } else { try c.encodeNil(forKey: .host_with_port) }
        if let site_group_key { try c.encode(site_group_key, forKey: .site_group_key) } else { try c.encodeNil(forKey: .site_group_key) }
    }
}

struct DomainMatchRuleRes: Encodable {
    let tier: Int
}

struct DomainNeverFillRes: Encodable {
    let blocked: Bool
}

struct DomainMatchItemsRes: Encodable {
    let ids: [String]
}

enum OracleError: Error {
    case invalidKey
    case invalidBase64
    case unknownOp(String)
}

func decodeKey32(_ b64: String) throws -> SymmetricKey {
    guard let data = Data(base64Encoded: b64), data.count == 32 else {
        throw OracleError.invalidKey
    }
    return SymmetricKey(data: data)
}

func encodeKey(_ key: SymmetricKey) -> String {
    key.withUnsafeBytes { Data($0).base64EncodedString() }
}

func utf8B64(_ s: String) -> String {
    Data(s.utf8).base64EncodedString()
}

let decoder = JSONDecoder()
let encoder = JSONEncoder()
encoder.outputFormatting = [.withoutEscapingSlashes, .sortedKeys]

func emit<T: Encodable>(_ value: T) {
    if let data = try? encoder.encode(value) {
        FileHandle.standardOutput.write(data)
        FileHandle.standardOutput.write(Data([0x0a]))
    }
}

while let line = readLine(strippingNewline: true) {
    let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
    if trimmed.isEmpty { continue }
    let data = Data(trimmed.utf8)
    do {
        let env = try decoder.decode(Envelope.self, from: data)
        switch env.op {
        case "split_master_key":
            let req = try decoder.decode(SplitMasterKeyReq.self, from: data)
            let mk = try decodeKey32(req.master_key_b64)
            let (auth, wrap) = VaultCrypto.splitMasterKey(mk)
            emit(OkResponse(result: SplitMasterKeyRes(
                auth_key_b64: encodeKey(auth),
                wrap_key_b64: encodeKey(wrap)
            )))
        case "wrap_vault_key":
            let req = try decoder.decode(WrapVaultKeyReq.self, from: data)
            let wrap = try decodeKey32(req.wrap_key_b64)
            let vk = try decodeKey32(req.vault_key_b64)
            let wrapped = try VaultCrypto.wrapVaultKey(vk, wrapKey: wrap)
            emit(OkResponse(result: WrapVaultKeyRes(wrapped: wrapped)))
        case "unwrap_vault_key":
            let req = try decoder.decode(UnwrapVaultKeyReq.self, from: data)
            let wrap = try decodeKey32(req.wrap_key_b64)
            let vk = try VaultCrypto.unwrapVaultKey(req.wrapped, wrapKey: wrap)
            emit(OkResponse(result: UnwrapVaultKeyRes(vault_key_b64: encodeKey(vk))))
        case "encrypt_item":
            let req = try decoder.decode(EncryptItemReq.self, from: data)
            let vk = try decodeKey32(req.vault_key_b64)
            let enc = try VaultCrypto.encryptItem(req.item, revision: req.revision, vaultKey: vk, envelopeUpdatedAt: req.updated_at)
            emit(OkResponse(result: EncryptedItemRes(encrypted: enc)))
        case "encrypt_tombstone":
            let req = try decoder.decode(EncryptTombstoneReq.self, from: data)
            let vk = try decodeKey32(req.vault_key_b64)
            let enc = try VaultCrypto.encryptTombstone(itemId: req.item_id, revision: req.revision, vaultKey: vk, deletedAt: req.deleted_at)
            emit(OkResponse(result: EncryptedItemRes(encrypted: enc)))
        case "decrypt_entry":
            let req = try decoder.decode(DecryptEntryReq.self, from: data)
            let vk = try decodeKey32(req.vault_key_b64)
            let entry = try VaultCrypto.decryptEntry(req.encrypted, vaultKey: vk)
            switch entry {
            case .item(let item):
                emit(OkResponse(result: DecryptItemRes(
                    item: item,
                    utf8_b64: Utf8BytesRes(
                        title: utf8B64(item.title),
                        username: item.username.map(utf8B64),
                        password: item.password.map(utf8B64),
                        notes: item.notes.map(utf8B64)
                    )
                )))
            case .tombstone(let tomb):
                emit(OkResponse(result: DecryptTombstoneRes(tombstone: tomb)))
            }
        case "encrypt_attachment":
            let req = try decoder.decode(EncryptAttachmentReq.self, from: data)
            let vk = try decodeKey32(req.vault_key_b64)
            guard let pt = Data(base64Encoded: req.plaintext_b64) else { throw OracleError.invalidBase64 }
            let (nonce, ct) = try VaultCrypto.encryptAttachment(attId: req.att_id, itemId: req.item_id, plaintext: pt, vaultKey: vk)
            emit(OkResponse(result: EncryptAttachmentRes(nonce_b64: nonce, ciphertext_b64: ct)))
        case "decrypt_attachment":
            let req = try decoder.decode(DecryptAttachmentReq.self, from: data)
            let vk = try decodeKey32(req.vault_key_b64)
            let pt = try VaultCrypto.decryptAttachment(attId: req.att_id, itemId: req.item_id, nonceB64: req.nonce_b64, ciphertextB64: req.ciphertext_b64, vaultKey: vk)
            emit(OkResponse(result: DecryptAttachmentRes(plaintext_b64: pt.base64EncodedString())))
        case "totp_generate":
            let req = try decoder.decode(TotpGenerateReq.self, from: data)
            let res = try TotpGenerator.generate(config: req.config, unixSeconds: req.unix_seconds)
            let eff = res.effectiveCode(rolloverThreshold: req.rollover_threshold)
            emit(OkResponse(result: TotpGenerateRes(
                code: res.code,
                next_code: res.nextCode,
                remaining_seconds: res.remainingSeconds,
                period: res.period,
                effective_code: eff.code,
                rolled_over: eff.rolledOver
            )))
        case "totp_parse_uri":
            let req = try decoder.decode(TotpParseUriReq.self, from: data)
            let cfg = try TotpGenerator.parseOtpauthUri(req.uri)
            emit(OkResponse(result: TotpParseUriRes(config: cfg)))
        case "domain_normalize":
            let req = try decoder.decode(DomainNormalizeReq.self, from: data)
            emit(OkResponse(result: DomainNormalizeRes(
                host: DomainMatcher.normalizeHost(req.input),
                host_with_port: DomainMatcher.normalizeHostWithPort(req.input),
                site_group_key: DomainMatcher.siteGroupKey(req.input)
            )))
        case "domain_match_rule":
            let req = try decoder.decode(DomainMatchRuleReq.self, from: data)
            emit(OkResponse(result: DomainMatchRuleRes(
                tier: DomainMatcher.matchUriRule(req.rule, targetUrl: req.target_url)
            )))
        case "domain_never_fill":
            let req = try decoder.decode(DomainNeverFillReq.self, from: data)
            emit(OkResponse(result: DomainNeverFillRes(
                blocked: DomainMatcher.isNeverFillUrl(req.target_url, neverFillDomains: req.never_fill_domains)
            )))
        case "domain_match_items":
            let req = try decoder.decode(DomainMatchItemsReq.self, from: data)
            let matched = DomainMatcher.matchItemsForUrl(req.items, targetUrl: req.target_url, neverFillDomains: req.never_fill_domains)
            emit(OkResponse(result: DomainMatchItemsRes(ids: matched.map(\.id))))
        default:
            throw OracleError.unknownOp(env.op)
        }
    } catch {
        emit(ErrResponse(error: String(describing: error)))
    }
}
