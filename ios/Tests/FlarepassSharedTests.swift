import Foundation
import Testing
@testable import FlarepassShared

// The Swift package links flarepass-core through UniFFI. Behaviour is pinned by the Rust tests
// and the 3-way differential oracle; these tests prove the Swift wiring.

private let repo = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()

/// Raw bridge call with a JSON object built from Foundation values.
private func raw(_ request: [String: Any]) throws -> [String: Any] {
    let json = String(decoding: try JSONSerialization.data(withJSONObject: request), as: UTF8.self)
    let out = try JSONSerialization.jsonObject(with: Data(Core.callJSON(json).utf8)) as! [String: Any]
    guard out["ok"] as? Bool == true else { throw CoreError(description: out["error"] as? String ?? "?") }
    return out["result"] as? [String: Any] ?? [:]
}

private func item(_ id: String, title: String, domain: String, password: String) -> [String: Any] {
    ["id": id, "type": "login", "title": title, "domains": [domain], "username": "alice", "password": password,
     "created_at": "2026-11-29T00:00:00Z", "updated_at": "2026-11-29T00:00:00Z"]
}

private func envelope(_ result: [String: Any]) throws -> EncryptedItem {
    try Core.decoder.decode(EncryptedItem.self, from: JSONSerialization.data(withJSONObject: result["encrypted"]!))
}

@Test func swiftTotpMatchesRFC6238Vector() throws {
    let cfg = try Core.parseOtpauthUri("otpauth://totp/GitHub:nick?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30")
    #expect(try Core.totpNow(cfg, rolloverSeconds: 0, at: 59).code == "94287082")
    #expect(try Core.totpNow(cfg, rolloverSeconds: 5, at: 59).effectiveCode == Core.totpNow(cfg, rolloverSeconds: 0, at: 60).code)
    #expect(throws: CoreError.self) { _ = try Core.totpNow(TotpConfig(secret: "ßßßßßßßß"), at: 59) }
    let parsed = try Core.parseOtpauthUri("otpauth://totp/My%20Bank:nick%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=My+Bank&algorithm=SHA-256&digits=8&period=60")
    #expect(parsed.issuer == "My Bank" && parsed.account == "nick@example.com")
    #expect(parsed.algorithm == .sha256 && parsed.digits == 8 && parsed.period == 60)
}

@Test func swiftDecryptsSharedGoldenVector() throws {
    let g = try JSONSerialization.jsonObject(with: Data(contentsOf: repo.appendingPathComponent("test-vectors/vw-v1-golden.json"))) as! [String: Any]
    let keys = try raw(["op": "unlock_from_master", "master_key_b64": g["master_key_b64"]!, "wrapped": g["wrapped_vault_key"]!])
    #expect(keys["auth_key_b64"] as? String == g["expected_auth_key_b64"] as? String)
    let vault = try UnlockedVault(
        vaultKey: Data(base64Encoded: keys["vault_key_b64"] as! String)!,
        cached: [Core.decoder.decode(EncryptedItem.self, from: JSONSerialization.data(withJSONObject: g["encrypted_item"]!))]
    )
    let only = try #require(vault.items.values.first)
    #expect(only.title == g["expected_title"] as? String)
    #expect(only.password == g["expected_password"] as? String)
}

@Test func swiftDomainsAndServerAddressesComeFromCore() throws {
    #expect(Core.normalizeHost("https://[::ffff:192.168.1.1]:443/") == "[::ffff:c0a8:101]")
    #expect(Core.normalizeHost("www.com") == "www.com")
    #expect(Core.normalizeHost("androidapp://com.foo") == nil)
    #expect(Core.siteGroupKey("https://app.example.co.uk/login") == "example.co.uk")
    #expect(Core.siteGroupKey("https://my-worker.nick.workers.dev") == "nick.workers.dev")
    // The current Public Suffix List (the old Swift copy grouped these under api.br).
    #expect(Core.siteGroupKey("https://a.b.api.br") == "b.api.br")
    #expect(Core.normalizeHostWithPort("http://192.168.1.50:8096/web") == "192.168.1.50:8096")
    #expect(throws: WorkerSyncError.self) { _ = try WorkerSyncClient(serverUrl: "http://vault.example.com") }
    #expect(try WorkerSyncClient(serverUrl: "vault.example.com/x").baseURL.absoluteString == "https://vault.example.com")
    #expect(try WorkerSyncClient(serverUrl: "localhost:8787").baseURL.absoluteString == "http://localhost:8787")
}

@Test func swiftHostileServerPullsAreRejectedAtomically() throws {
    let key = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
    let k = key.base64EncodedString()
    let idA = "11111111-1111-4111-8111-111111111111"
    let encA1 = try envelope(raw(["op": "encrypt_item", "vault_key_b64": k, "item": item(idA, title: "Bank", domain: "bank.example.com", password: "CANARY"), "revision": 1, "updated_at": "2026-11-29T00:00:00Z"]))
    let tombA2 = try envelope(raw(["op": "encrypt_tombstone", "vault_key_b64": k, "item_id": idA, "revision": 2, "deleted_at": "2026-11-29T00:01:00Z"]))
    let vault = try UnlockedVault(vaultKey: key, cached: [])

    #expect(throws: CoreError.self) { try vault.applyPull(SyncPullResponse(latestSyncSeq: 2, items: [tombA2, encA1])) }
    #expect(vault.items.isEmpty)
    var swapped = encA1
    swapped.id = "22222222-2222-4222-8222-222222222222"
    #expect(throws: CoreError.self) { try vault.applyPull(SyncPullResponse(latestSyncSeq: 1, items: [swapped])) }

    try vault.applyPull(SyncPullResponse(latestSyncSeq: 1, items: [encA1]))
    #expect(try vault.logins(for: "https://bank.example.com/login").map(\.id) == [idA])
    #expect(try vault.logins(for: "https://bank.example.com.evil.net/login").isEmpty)
    #expect(try vault.logins(for: "http://bank.example.com/login").isEmpty) // no https → http downgrade
    #expect(try vault.search("bank").map(\.id) == [idA])

    try vault.applyPull(SyncPullResponse(latestSyncSeq: 2, items: [tombA2]))
    #expect(vault.items.isEmpty)
    #expect(throws: CoreError.self) { try vault.applyPull(SyncPullResponse(latestSyncSeq: 3, items: [encA1])) }
    #expect(throws: CoreError.self) { try vault.applyPull(SyncPullResponse(latestSyncSeq: 1, items: [])) } // cursor rollback
}

/// Phase 2: iOS AutoFill fills only what flarepass-core's matcher offers.
@Test func swiftAutoFillChoosesOnlyThroughTheCoreMatcher() throws {
    let key = Data(repeating: 3, count: 32)
    let k = key.base64EncodedString()
    let victim = "33333333-3333-4333-8333-333333333333"
    let enc = try envelope(raw(["op": "encrypt_item", "vault_key_b64": k, "item": item(victim, title: "Acme", domain: "acme-bank.com", password: "pw"), "revision": 1, "updated_at": "t"]))
    let vault = try UnlockedVault(vaultKey: key, cached: [enc])

    #expect(vault.autofillLogin(serviceIdentifiers: [("acme-bank.com", false)])?.id == victim)
    #expect(vault.autofillLogin(serviceIdentifiers: [("https://login.acme-bank.com/x", true)])?.id == victim)
    for attacker in [
        ("acme-bank.com.evil-login.net", false), ("acrne-bank.com", false), ("xn--cme-bank-6ve.com", false),
        ("аcme-bank.com", false), ("http://acme-bank.com/login", true), ("https://acme-bank.com@evil-login.net/", true),
        ("javascript:alert(1)", true), ("", false),
    ] {
        #expect(vault.autofillLogin(serviceIdentifiers: [attacker]) == nil, "offered on \(attacker.0)")
    }

    // The AutoFill extension itself chooses only through autofillLogin: no host or domain logic of its own.
    let source = try String(contentsOf: repo.appendingPathComponent("ios/AutoFillExtension/CredentialProviderViewController.swift"), encoding: .utf8)
    #expect(source.contains(".autofillLogin(") && source.components(separatedBy: "completeRequest(withSelectedCredential").count == 2)
    for forbidden in [".domains", "hasSuffix", "host", "logins(for", ".items"] {
        #expect(!source.contains(forbidden), "AutoFill extension has its own matching: \(forbidden)")
    }
}

/// A use recorded on this device (iOS never writes to the server) ranks that login first.
@Test func swiftUsesOnThisDeviceRankTheLoginFirst() throws {
    let key = Data(repeating: 5, count: 32)
    let k = key.base64EncodedString()
    let a = "44444444-4444-4444-8444-444444444444", b = "55555555-5555-4555-8555-555555555555"
    let encA = try envelope(raw(["op": "encrypt_item", "vault_key_b64": k, "item": item(a, title: "Alpha", domain: "shop.example", password: "pa"), "revision": 1, "updated_at": "t"]))
    let encB = try envelope(raw(["op": "encrypt_item", "vault_key_b64": k, "item": item(b, title: "Beta", domain: "shop.example", password: "pb"), "revision": 1, "updated_at": "t"]))
    let vault = try UnlockedVault(vaultKey: key, cached: [encA, encB])
    #expect(vault.autofillLogin(serviceIdentifiers: [("shop.example", false)])?.id == a)
    vault.noteUses([b: "2026-12-02T10:00:00.000Z", "66666666-6666-4666-8666-666666666666": "2026-12-02T10:00:00.000Z"])
    #expect(vault.autofillLogin(serviceIdentifiers: [("shop.example", false)])?.id == b)
    #expect(try vault.search("").map(\.id) == [b, a])
    #expect(vault.items[b]?.lastUsedAt == nil) // ranking only, never part of the item
}
