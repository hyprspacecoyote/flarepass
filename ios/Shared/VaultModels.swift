import Foundation

public enum ItemType: String, Codable, Sendable {
    case login, note, card, apiKey = "api_key", identity, sshKey = "ssh_key"
}

public enum AgentPolicy: String, Codable, Sendable {
    case prompt, allow, deny
}

public enum TotpAlgorithm: String, Codable, Sendable {
    case sha1 = "SHA1"
    case sha256 = "SHA256"
    case sha512 = "SHA512"
}

public struct TotpConfig: Codable, Equatable, Sendable {
    public var secret: String
    public var issuer: String?
    public var account: String?
    public var digits: Int
    public var period: UInt64
    public var algorithm: TotpAlgorithm

    public init(
        secret: String,
        issuer: String? = nil,
        account: String? = nil,
        digits: Int = 6,
        period: UInt64 = 30,
        algorithm: TotpAlgorithm = .sha1
    ) {
        self.secret = secret
        self.issuer = issuer
        self.account = account
        self.digits = digits
        self.period = period
        self.algorithm = algorithm
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.secret = try c.decode(String.self, forKey: .secret)
        self.issuer = try c.decodeIfPresent(String.self, forKey: .issuer)
        self.account = try c.decodeIfPresent(String.self, forKey: .account)
        self.digits = try c.decodeIfPresent(Int.self, forKey: .digits) ?? 6
        self.period = try c.decodeIfPresent(UInt64.self, forKey: .period) ?? 30
        self.algorithm = try c.decodeIfPresent(TotpAlgorithm.self, forKey: .algorithm) ?? .sha1
    }
}

public struct PasskeyPrivateKey: Codable, Equatable, Sendable {
    public var format: String
    public var value: String

    public init(format: String, value: String) {
        self.format = format
        self.value = value
    }
}

public struct PasskeyRecord: Codable, Equatable, Sendable {
    public var credentialId: String
    public var rpId: String
    public var rpName: String?
    public var userHandle: String
    public var userName: String
    public var userDisplayName: String?
    public var privateKey: PasskeyPrivateKey
    public var signCount: UInt32
    public var createdAt: String

    public init(
        credentialId: String,
        rpId: String,
        rpName: String? = nil,
        userHandle: String,
        userName: String,
        userDisplayName: String? = nil,
        privateKey: PasskeyPrivateKey,
        signCount: UInt32 = 0,
        createdAt: String
    ) {
        self.credentialId = credentialId
        self.rpId = rpId
        self.rpName = rpName
        self.userHandle = userHandle
        self.userName = userName
        self.userDisplayName = userDisplayName
        self.privateKey = privateKey
        self.signCount = signCount
        self.createdAt = createdAt
    }

    enum CodingKeys: String, CodingKey {
        case credentialId = "credential_id"
        case rpId = "rp_id"
        case rpName = "rp_name"
        case userHandle = "user_handle"
        case userName = "user_name"
        case userDisplayName = "user_display_name"
        case privateKey = "private_key"
        case signCount = "sign_count"
        case createdAt = "created_at"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.credentialId = try c.decode(String.self, forKey: .credentialId)
        self.rpId = try c.decode(String.self, forKey: .rpId)
        self.rpName = try c.decodeIfPresent(String.self, forKey: .rpName)
        self.userHandle = try c.decode(String.self, forKey: .userHandle)
        self.userName = try c.decode(String.self, forKey: .userName)
        self.userDisplayName = try c.decodeIfPresent(String.self, forKey: .userDisplayName)
        self.privateKey = try c.decode(PasskeyPrivateKey.self, forKey: .privateKey)
        self.signCount = try c.decodeIfPresent(UInt32.self, forKey: .signCount) ?? 0
        self.createdAt = try c.decode(String.self, forKey: .createdAt)
    }
}

public struct CardDetails: Codable, Equatable, Sendable {
    public var cardholderName: String?
    public var number: String?
    public var brand: String?
    public var expMonth: String?
    public var expYear: String?
    public var code: String?

    public init(
        cardholderName: String? = nil,
        number: String? = nil,
        brand: String? = nil,
        expMonth: String? = nil,
        expYear: String? = nil,
        code: String? = nil
    ) {
        self.cardholderName = cardholderName
        self.number = number
        self.brand = brand
        self.expMonth = expMonth
        self.expYear = expYear
        self.code = code
    }

    enum CodingKeys: String, CodingKey {
        case cardholderName = "cardholder_name"
        case number, brand
        case expMonth = "exp_month"
        case expYear = "exp_year"
        case code
    }
}

public enum UriMatchMode: String, Codable, Sendable {
    case baseDomain = "base_domain"
    case host
    case startsWith = "starts_with"
    case exact
    case regex
    case never
}

public struct UriRule: Codable, Equatable, Sendable {
    public var uri: String
    public var matchMode: UriMatchMode

    public init(uri: String, matchMode: UriMatchMode = .baseDomain) {
        self.uri = uri
        self.matchMode = matchMode
    }

    enum CodingKeys: String, CodingKey {
        case uri
        case matchMode = "match_mode"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.uri = try c.decode(String.self, forKey: .uri)
        self.matchMode = try c.decodeIfPresent(UriMatchMode.self, forKey: .matchMode) ?? .baseDomain
    }
}

public struct IdentityDetails: Codable, Equatable, Sendable {
    public var fullName: String?
    public var email: String?
    public var phone: String?
    public var company: String?
    public var address1: String?
    public var address2: String?
    public var city: String?
    public var state: String?
    public var postalCode: String?
    public var country: String?

    public init(
        fullName: String? = nil,
        email: String? = nil,
        phone: String? = nil,
        company: String? = nil,
        address1: String? = nil,
        address2: String? = nil,
        city: String? = nil,
        state: String? = nil,
        postalCode: String? = nil,
        country: String? = nil
    ) {
        self.fullName = fullName
        self.email = email
        self.phone = phone
        self.company = company
        self.address1 = address1
        self.address2 = address2
        self.city = city
        self.state = state
        self.postalCode = postalCode
        self.country = country
    }

    enum CodingKeys: String, CodingKey {
        case fullName = "full_name"
        case email, phone, company, address1, address2, city, state
        case postalCode = "postal_code"
        case country
    }
}

public struct SshKeyDetails: Codable, Equatable, Sendable {
    public var publicKey: String?
    public var privateKey: String?
    public var fingerprint: String?

    public init(publicKey: String? = nil, privateKey: String? = nil, fingerprint: String? = nil) {
        self.publicKey = publicKey
        self.privateKey = privateKey
        self.fingerprint = fingerprint
    }

    enum CodingKeys: String, CodingKey {
        case publicKey = "public_key"
        case privateKey = "private_key"
        case fingerprint
    }
}

public struct PasswordHistoryEntry: Codable, Equatable, Sendable {
    public var password: String
    public var changedAt: String

    public init(password: String, changedAt: String) {
        self.password = password
        self.changedAt = changedAt
    }

    enum CodingKeys: String, CodingKey {
        case password
        case changedAt = "changed_at"
    }
}

public struct AttachmentMeta: Codable, Equatable, Sendable {
    public var id: String
    public var filename: String
    public var mimeType: String
    public var sizeBytes: UInt64
    public var createdAt: String

    public init(id: String, filename: String, mimeType: String, sizeBytes: UInt64, createdAt: String) {
        self.id = id
        self.filename = filename
        self.mimeType = mimeType
        self.sizeBytes = sizeBytes
        self.createdAt = createdAt
    }

    enum CodingKeys: String, CodingKey {
        case id, filename
        case mimeType = "mime_type"
        case sizeBytes = "size_bytes"
        case createdAt = "created_at"
    }
}

public struct CustomField: Codable, Equatable, Sendable {
    public var label: String
    public var value: String
    public var hidden: Bool

    public init(label: String, value: String, hidden: Bool = false) {
        self.label = label
        self.value = value
        self.hidden = hidden
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.label = try c.decode(String.self, forKey: .label)
        self.value = try c.decode(String.self, forKey: .value)
        self.hidden = try c.decodeIfPresent(Bool.self, forKey: .hidden) ?? false
    }
}

public struct VaultItem: Codable, Identifiable, Equatable, Sendable {
    public var id: String
    public var type: ItemType
    public var title: String
    public var domains: [String]
    public var uris: [UriRule]?
    public var appIds: [String]?
    public var username: String?
    public var password: String?
    public var passwordHistory: [PasswordHistoryEntry]?
    public var totp: TotpConfig?
    public var passkeys: [PasskeyRecord]?
    public var card: CardDetails?
    public var identity: IdentityDetails?
    public var sshKey: SshKeyDetails?
    public var attachments: [AttachmentMeta]?
    public var favorite: Bool
    public var preferredForDomain: Bool
    public var tags: [String]?
    public var agentPolicy: AgentPolicy
    public var notes: String?
    public var customFields: [CustomField]?
    public var icon: String?
    public var trashedAt: String?
    public var lastUsedAt: String?
    public var createdAt: String
    public var updatedAt: String

    public init(
        id: String,
        type: ItemType,
        title: String,
        domains: [String] = [],
        uris: [UriRule]? = nil,
        appIds: [String]? = nil,
        username: String? = nil,
        password: String? = nil,
        passwordHistory: [PasswordHistoryEntry]? = nil,
        totp: TotpConfig? = nil,
        passkeys: [PasskeyRecord]? = nil,
        card: CardDetails? = nil,
        identity: IdentityDetails? = nil,
        sshKey: SshKeyDetails? = nil,
        attachments: [AttachmentMeta]? = nil,
        favorite: Bool = false,
        preferredForDomain: Bool = false,
        tags: [String]? = nil,
        agentPolicy: AgentPolicy = .prompt,
        notes: String? = nil,
        customFields: [CustomField]? = nil,
        icon: String? = nil,
        trashedAt: String? = nil,
        lastUsedAt: String? = nil,
        createdAt: String,
        updatedAt: String
    ) {
        self.id = id
        self.type = type
        self.title = title
        self.domains = domains
        self.uris = uris
        self.appIds = appIds
        self.username = username
        self.password = password
        self.passwordHistory = passwordHistory
        self.totp = totp
        self.passkeys = passkeys
        self.card = card
        self.identity = identity
        self.sshKey = sshKey
        self.attachments = attachments
        self.favorite = favorite
        self.preferredForDomain = preferredForDomain
        self.tags = tags
        self.agentPolicy = agentPolicy
        self.notes = notes
        self.customFields = customFields
        self.icon = icon
        self.trashedAt = trashedAt
        self.lastUsedAt = lastUsedAt
        self.createdAt = createdAt
        self.updatedAt = updatedAt
    }

    enum CodingKeys: String, CodingKey {
        case id, type, title, domains, uris, username, password, totp, passkeys, card, identity, attachments, favorite, tags, notes, icon
        case appIds = "app_ids"
        case passwordHistory = "password_history"
        case sshKey = "ssh_key"
        case preferredForDomain = "preferred_for_domain"
        case agentPolicy = "agent_policy"
        case customFields = "custom_fields"
        case trashedAt = "trashed_at"
        case lastUsedAt = "last_used_at"
        case createdAt = "created_at"
        case updatedAt = "updated_at"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try c.decode(String.self, forKey: .id)
        self.type = try c.decode(ItemType.self, forKey: .type)
        self.title = try c.decode(String.self, forKey: .title)
        self.domains = try c.decodeIfPresent([String].self, forKey: .domains) ?? []
        self.uris = try c.decodeIfPresent([UriRule].self, forKey: .uris)
        self.appIds = try c.decodeIfPresent([String].self, forKey: .appIds)
        self.username = try c.decodeIfPresent(String.self, forKey: .username)
        self.password = try c.decodeIfPresent(String.self, forKey: .password)
        self.passwordHistory = try c.decodeIfPresent([PasswordHistoryEntry].self, forKey: .passwordHistory)
        self.totp = try c.decodeIfPresent(TotpConfig.self, forKey: .totp)
        self.passkeys = try c.decodeIfPresent([PasskeyRecord].self, forKey: .passkeys)
        self.card = try c.decodeIfPresent(CardDetails.self, forKey: .card)
        self.identity = try c.decodeIfPresent(IdentityDetails.self, forKey: .identity)
        self.sshKey = try c.decodeIfPresent(SshKeyDetails.self, forKey: .sshKey)
        self.attachments = try c.decodeIfPresent([AttachmentMeta].self, forKey: .attachments)
        self.favorite = try c.decodeIfPresent(Bool.self, forKey: .favorite) ?? false
        self.preferredForDomain = try c.decodeIfPresent(Bool.self, forKey: .preferredForDomain) ?? false
        self.tags = try c.decodeIfPresent([String].self, forKey: .tags)
        self.agentPolicy = try c.decodeIfPresent(AgentPolicy.self, forKey: .agentPolicy) ?? .prompt
        self.notes = try c.decodeIfPresent(String.self, forKey: .notes)
        self.customFields = try c.decodeIfPresent([CustomField].self, forKey: .customFields)
        self.icon = try c.decodeIfPresent(String.self, forKey: .icon)
        self.trashedAt = try c.decodeIfPresent(String.self, forKey: .trashedAt)
        self.lastUsedAt = try c.decodeIfPresent(String.self, forKey: .lastUsedAt)
        self.createdAt = try c.decode(String.self, forKey: .createdAt)
        self.updatedAt = try c.decode(String.self, forKey: .updatedAt)
    }
}

public struct KdfParams: Codable, Equatable, Sendable {
    public var algorithm: String
    public var memoryKib: UInt32
    public var iterations: UInt32
    public var parallelism: UInt32
    public var saltB64: String

    public init(algorithm: String, memoryKib: UInt32, iterations: UInt32, parallelism: UInt32, saltB64: String) {
        self.algorithm = algorithm
        self.memoryKib = memoryKib
        self.iterations = iterations
        self.parallelism = parallelism
        self.saltB64 = saltB64
    }

    enum CodingKeys: String, CodingKey {
        case algorithm
        case memoryKib = "memory_kib"
        case iterations, parallelism
        case saltB64 = "salt_b64"
    }
}

public struct WrappedVaultKey: Codable, Equatable, Sendable {
    public var version: String
    public var nonceB64: String
    public var ciphertextB64: String

    public init(version: String, nonceB64: String, ciphertextB64: String) {
        self.version = version
        self.nonceB64 = nonceB64
        self.ciphertextB64 = ciphertextB64
    }

    enum CodingKeys: String, CodingKey {
        case version
        case nonceB64 = "nonce_b64"
        case ciphertextB64 = "ciphertext_b64"
    }
}

public struct EncryptedItem: Codable, Equatable, Sendable {
    public var id: String
    public var revision: UInt64
    public var version: String
    public var nonceB64: String
    public var ciphertextB64: String
    public var deleted: Bool
    public var updatedAt: String

    public init(
        id: String,
        revision: UInt64,
        version: String,
        nonceB64: String,
        ciphertextB64: String,
        deleted: Bool,
        updatedAt: String
    ) {
        self.id = id
        self.revision = revision
        self.version = version
        self.nonceB64 = nonceB64
        self.ciphertextB64 = ciphertextB64
        self.deleted = deleted
        self.updatedAt = updatedAt
    }

    enum CodingKeys: String, CodingKey {
        case id, revision, version, deleted
        case nonceB64 = "nonce_b64"
        case ciphertextB64 = "ciphertext_b64"
        case updatedAt = "updated_at"
    }
}

public struct Tombstone: Codable, Equatable, Sendable {
    public var id: String
    public var deletedAt: String

    public init(id: String, deletedAt: String) {
        self.id = id
        self.deletedAt = deletedAt
    }

    enum CodingKeys: String, CodingKey {
        case id
        case deletedAt = "deleted_at"
    }
}

public struct SyncPullResponse: Codable, Equatable, Sendable {
    public var latestSyncSeq: UInt64
    public var items: [EncryptedItem]

    public init(latestSyncSeq: UInt64, items: [EncryptedItem]) {
        self.latestSyncSeq = latestSyncSeq
        self.items = items
    }

    enum CodingKeys: String, CodingKey {
        case latestSyncSeq = "latest_sync_seq"
        case items
    }
}

extension TotpConfig: CustomDebugStringConvertible {
    public var debugDescription: String {
        "TotpConfig(secret: [REDACTED], issuer: \(String(describing: issuer)), digits: \(digits), period: \(period))"
    }
}

extension PasskeyPrivateKey: CustomDebugStringConvertible {
    public var debugDescription: String {
        "PasskeyPrivateKey(format: \(format), value: [REDACTED])"
    }
}

extension CardDetails: CustomDebugStringConvertible {
    public var debugDescription: String {
        "CardDetails(brand: \(String(describing: brand)), number: [REDACTED], code: [REDACTED])"
    }
}

extension SshKeyDetails: CustomDebugStringConvertible {
    public var debugDescription: String {
        "SshKeyDetails(fingerprint: \(String(describing: fingerprint)), privateKey: [REDACTED])"
    }
}

extension PasswordHistoryEntry: CustomDebugStringConvertible {
    public var debugDescription: String {
        "PasswordHistoryEntry(password: [REDACTED], changedAt: \(changedAt))"
    }
}

extension VaultItem: CustomDebugStringConvertible {
    public var debugDescription: String {
        "VaultItem(id: \(id), type: \(type.rawValue), title: \(title), domains: \(domains), password: [REDACTED], notes: [REDACTED], agentPolicy: \(agentPolicy.rawValue))"
    }
}
