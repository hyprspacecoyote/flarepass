import CryptoKit
import Foundation
import Testing
@testable import FlarepassShared

@Test func swiftCryptoRoundtripAndDeletedAADProtection() throws {
    let vaultKey = SymmetricKey(size: .bits256)
    let item = VaultItem(
        id: "11111111-1111-4111-8111-111111111111",
        type: .login,
        title: "GitHub",
        domains: ["github.com"],
        appIds: nil,
        username: "nick",
        password: "super-secret-password",
        totp: nil,
        passkeys: nil,
        card: nil,
        favorite: true,
        preferredForDomain: true,
        tags: ["Dev"],
        agentPolicy: .prompt,
        notes: nil,
        customFields: nil,
        lastUsedAt: nil,
        createdAt: "2026-11-29T00:00:00Z",
        updatedAt: "2026-11-29T00:00:00Z"
    )

    let enc = try VaultCrypto.encryptItem(item, revision: 1, vaultKey: vaultKey, envelopeUpdatedAt: "2026-11-29T00:01:00Z")
    let dec = try VaultCrypto.decryptEntry(enc, vaultKey: vaultKey)
    #expect(dec == .item(item))

    // Flipping `deleted` flag must fail AES-GCM AAD authentication.
    var tampered = enc
    tampered.deleted = true
    #expect(throws: Error.self) {
        _ = try VaultCrypto.decryptEntry(tampered, vaultKey: vaultKey)
    }
}

@Test func swiftTotpMatchesRFC6238Vector() throws {
    let cfg = TotpConfig(
        secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        digits: 8,
        period: 30,
        algorithm: .sha1
    )
    let res = try TotpGenerator.generate(config: cfg, unixSeconds: 59)
    #expect(res.code == "94287082")
    #expect(res.remainingSeconds == 1)
}

@Test func swiftDecryptsSharedGoldenVector() throws {
    struct Golden: Decodable {
        let master_key_b64: String
        let expected_auth_key_b64: String
        let wrapped_vault_key: WrappedVaultKey
        let encrypted_item: EncryptedItem
        let expected_title: String
        let expected_password: String
    }

    let url = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent() // Tests/
        .deletingLastPathComponent() // ios/
        .deletingLastPathComponent() // Flarepass/
        .appendingPathComponent("test-vectors/vw-v1-golden.json")
    let data = try Data(contentsOf: url)
    let g = try JSONDecoder().decode(Golden.self, from: data)

    let masterKey = SymmetricKey(data: Data(base64Encoded: g.master_key_b64)!)
    let (authKey, wrapKey) = VaultCrypto.splitMasterKey(masterKey)
    let authB64 = authKey.withUnsafeBytes { Data($0).base64EncodedString() }
    #expect(authB64 == g.expected_auth_key_b64)

    let vaultKey = try VaultCrypto.unwrapVaultKey(g.wrapped_vault_key, wrapKey: wrapKey)
    let entry = try VaultCrypto.decryptEntry(g.encrypted_item, vaultKey: vaultKey)
    guard case let .item(item) = entry else {
        Issue.record("Expected decrypted item")
        return
    }
    #expect(item.title == g.expected_title)
    #expect(item.password == g.expected_password)
}

@Test func swiftHistoricalRegressionsCryptoTotpDomainAndSyncClient() throws {
    // 683217dd: unwrapVaultKey rejects unwrapped keys whose length != 32 bytes
    let wrapKey = SymmetricKey(size: .bits256)
    let (badNonce, badCt) = try VaultCrypto.encryptAesGcm(
        key: wrapKey,
        plaintext: Data(repeating: 0xab, count: 16),
        aad: Data("vw-v1:vault-key".utf8)
    )
    #expect(throws: VaultCryptoError.invalidCiphertext) {
        _ = try VaultCrypto.unwrapVaultKey(
            WrappedVaultKey(version: "vw-v1", nonceB64: badNonce, ciphertextB64: badCt),
            wrapKey: wrapKey
        )
    }

    // Canonical 36-char UUID enforcement + tombstone & attachment AAD binding
    let vaultKey = SymmetricKey(size: .bits256)
    let itemId = "11111111-1111-4111-8111-111111111111"
    let otherItemId = "22222222-2222-4222-8222-222222222222"
    let attId = "33333333-3333-4333-8333-333333333333"

    #expect(VaultCrypto.isValidUuid(itemId))
    #expect(!VaultCrypto.isValidUuid("11111111111141118111111111111111"))
    #expect(!VaultCrypto.isValidUuid("{\(itemId)}"))

    let tomb = try VaultCrypto.encryptTombstone(itemId: itemId, revision: 2, vaultKey: vaultKey, deletedAt: "2026-11-29T00:00:00Z")
    let decTomb = try VaultCrypto.decryptEntry(tomb, vaultKey: vaultKey)
    #expect(decTomb == .tombstone(Tombstone(id: itemId, deletedAt: "2026-11-29T00:00:00Z")))
    var flipped = tomb
    flipped.deleted = false
    #expect(throws: Error.self) { _ = try VaultCrypto.decryptEntry(flipped, vaultKey: vaultKey) }

    let payload = Data("recovery-codes-🔐".utf8)
    let (attNonce, attCt) = try VaultCrypto.encryptAttachment(attId: attId, itemId: itemId, plaintext: payload, vaultKey: vaultKey)
    #expect(try VaultCrypto.decryptAttachment(attId: attId, itemId: itemId, nonceB64: attNonce, ciphertextB64: attCt, vaultKey: vaultKey) == payload)
    #expect(throws: Error.self) {
        _ = try VaultCrypto.decryptAttachment(attId: attId, itemId: otherItemId, nonceB64: attNonce, ciphertextB64: attCt, vaultKey: vaultKey)
    }

    // 683217dd + differential fixes: TOTP CRLF/NBSP whitespace, Unicode ß/ſ rejection, UInt64.max saturating counter, + in otpauth query
    let crlfCfg = TotpConfig(secret: "JBSW Y3DP\r\nEHPK 3PXP\u{00A0}====", digits: 6, period: 30, algorithm: .sha1)
    let stdCfg = TotpConfig(secret: "JBSWY3DPEHPK3PXP", digits: 6, period: 30, algorithm: .sha1)
    #expect(try TotpGenerator.generate(config: crlfCfg, unixSeconds: 59) == TotpGenerator.generate(config: stdCfg, unixSeconds: 59))
    #expect(throws: TotpError.invalidSecret) {
        _ = try TotpGenerator.generate(config: TotpConfig(secret: "ßßßßßßßß"), unixSeconds: 59)
    }
    #expect(throws: TotpError.invalidSecret) {
        _ = try TotpGenerator.generate(config: TotpConfig(secret: "ſbswy3dpehpk3pxp"), unixSeconds: 59)
    }
    let maxRes = try TotpGenerator.generate(config: TotpConfig(secret: "JBSWY3DPEHPK3PXP", period: 1), unixSeconds: UInt64.max)
    #expect(maxRes.code == maxRes.nextCode) // saturating_add(1) matches Rust, never wraps to counter 0

    let parsedUri = try TotpGenerator.parseOtpauthUri("otpauth://totp/My%20Bank:nick%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=My+Bank&algorithm=SHA-256&digits=8&period=60")
    #expect(parsedUri.issuer == "My Bank")
    #expect(parsedUri.account == "nick@example.com")
    #expect(parsedUri.algorithm == .sha256)
    #expect(parsedUri.digits == 8)
    #expect(parsedUri.period == 60)

    // 11a98364: WorkerSyncClient rejects remote plaintext HTTP
    #expect(throws: Error.self) { _ = try WorkerSyncClient(serverUrl: "http://vault.example.com") }
    _ = try WorkerSyncClient(serverUrl: "https://vault.example.com")
    _ = try WorkerSyncClient(serverUrl: "http://localhost:8787")

    // DomainMatcher parity: IPv6 WHATWG serialization, www.com safety, StartsWith origin isolation, ReDoS guard, PSL
    #expect(DomainMatcher.normalizeHost("https://[::ffff:192.168.1.1]:443/") == "[::ffff:c0a8:101]")
    #expect(DomainMatcher.normalizeHost("www.com") == "www.com")
    #expect(DomainMatcher.normalizeHost("www.localhost") == "www.localhost")
    #expect(DomainMatcher.siteGroupKey("https://app.example.co.uk/login") == "example.co.uk")
    #expect(DomainMatcher.siteGroupKey("https://my-worker.nick.workers.dev") == "nick.workers.dev")
    #expect(DomainMatcher.isNeverFillUrl("http://[::1]:8080/a", neverFillDomains: ["[::1]"]) == true)
    #expect(DomainMatcher.isNeverFillUrl("https://github.com", neverFillDomains: ["www.com"]) == false)
    #expect(DomainMatcher.matchUriRule(UriRule(uri: "https://example.com", matchMode: .startsWith), targetUrl: "https://example.com.evil.com/") == 0)
    #expect(DomainMatcher.matchUriRule(UriRule(uri: "(a+)+$", matchMode: .regex), targetUrl: "https://example.com/aaaa") == 0)
}

@Test func swiftRedteamHostileServerAndSecretHygieneInvariants() throws {
    let vaultKey = SymmetricKey(size: .bits256)
    let idA = "11111111-1111-4111-8111-111111111111"
    let idB = "22222222-2222-4222-8222-222222222222"
    let itemA = VaultItem(
        id: idA,
        type: .login,
        title: "Bank",
        domains: ["bank.example.com"],
        appIds: nil,
        username: "alice",
        password: "CANARY_IOS_PW_777",
        totp: TotpConfig(secret: "CANARY_IOS_TOTP_SECRET"),
        passkeys: nil,
        card: CardDetails(cardholderName: "Alice", number: "4111222233334444", brand: "Visa", expMonth: "12", expYear: "2029", code: "999"),
        favorite: false,
        preferredForDomain: false,
        tags: nil,
        agentPolicy: .deny,
        notes: "CANARY_IOS_NOTE_888",
        customFields: nil,
        lastUsedAt: nil,
        createdAt: "2026-11-29T00:00:00Z",
        updatedAt: "2026-11-29T00:00:00Z"
    )

    let encA1 = try VaultCrypto.encryptItem(itemA, revision: 1, vaultKey: vaultKey, envelopeUpdatedAt: "2026-11-29T00:00:00Z")
    let tombA2 = try VaultCrypto.encryptTombstone(itemId: idA, revision: 2, vaultKey: vaultKey, deletedAt: "2026-11-29T00:01:00Z")

    // 1. Ciphertext swap across item IDs fails AAD
    var swapped = encA1
    swapped.id = idB
    #expect(throws: Error.self) {
        _ = try VaultCrypto.decryptEntry(swapped, vaultKey: vaultKey)
    }

    // 2. Intra-batch tombstone resurrection rejected atomically
    var state = LocalVaultState()
    #expect(throws: VaultCryptoError.self) {
        try VaultCrypto.applyPull(SyncPullResponse(latestSyncSeq: 2, items: [tombA2, encA1]), to: &state, vaultKey: vaultKey)
    }
    #expect(state.items.isEmpty)
    #expect(state.lastSyncSeq == 0)

    // 3. Revision 0 rejected
    let encRev0 = try VaultCrypto.encryptItem(itemA, revision: 0, vaultKey: vaultKey, envelopeUpdatedAt: "2026-11-29T00:00:00Z")
    #expect(throws: VaultCryptoError.self) {
        try VaultCrypto.applyPull(SyncPullResponse(latestSyncSeq: 1, items: [encRev0]), to: &state, vaultKey: vaultKey)
    }

    // 4. Cross-pull tombstone resurrection rejected
    try VaultCrypto.applyPull(SyncPullResponse(latestSyncSeq: 2, items: [encA1, tombA2]), to: &state, vaultKey: vaultKey)
    #expect(state.items.isEmpty)
    #expect(throws: VaultCryptoError.self) {
        try VaultCrypto.applyPull(SyncPullResponse(latestSyncSeq: 3, items: [encA1]), to: &state, vaultKey: vaultKey)
    }

    // 5. Attachment cross-item swap rejected
    let attId = "33333333-3333-4333-8333-333333333333"
    let (attNonce, attCt) = try VaultCrypto.encryptAttachment(
        attId: attId,
        itemId: idA,
        plaintext: Data("secret-attachment".utf8),
        vaultKey: vaultKey
    )
    let decAtt = try VaultCrypto.decryptAttachment(attId: attId, itemId: idA, nonceB64: attNonce, ciphertextB64: attCt, vaultKey: vaultKey)
    #expect(decAtt == Data("secret-attachment".utf8))
    #expect(throws: Error.self) {
        _ = try VaultCrypto.decryptAttachment(attId: attId, itemId: idB, nonceB64: attNonce, ciphertextB64: attCt, vaultKey: vaultKey)
    }

    // 6. KDF policy floor & downgrade rejection
    let saltB64 = Data(repeating: 0x42, count: 32).base64EncodedString()
    let pinned = KdfParams(algorithm: "argon2id", memoryKib: 131_072, iterations: 4, parallelism: 1, saltB64: saltB64)
    try pinned.validate()
    let weakMem = KdfParams(algorithm: "argon2id", memoryKib: 65_535, iterations: 3, parallelism: 1, saltB64: saltB64)
    let weakIter = KdfParams(algorithm: "argon2id", memoryKib: 65_536, iterations: 2, parallelism: 1, saltB64: saltB64)
    let downgraded = KdfParams(algorithm: "argon2id", memoryKib: 65_536, iterations: 3, parallelism: 1, saltB64: saltB64)
    #expect(throws: VaultCryptoError.self) { try weakMem.validate() }
    #expect(throws: VaultCryptoError.self) { try weakIter.validate() }
    #expect(throws: VaultCryptoError.self) { try KdfParams.assertNoDowngrade(pinned: pinned, incoming: downgraded) }

    // 7. Debug description redacts all plaintext secrets
    let dbg = String(reflecting: itemA)
    #expect(!dbg.contains("CANARY_IOS_PW_777"))
    #expect(!dbg.contains("CANARY_IOS_TOTP_SECRET"))
    #expect(!dbg.contains("CANARY_IOS_NOTE_888"))
    #expect(!dbg.contains("4111222233334444"))
}
