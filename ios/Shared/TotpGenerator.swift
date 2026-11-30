import CryptoKit
import Foundation

public struct TotpCode: Equatable, Sendable {
    public let code: String
    /// Next time-step code (Ente Auth-style rollover preview & smart copy).
    public let nextCode: String
    public let remainingSeconds: UInt64
    public let period: UInt64

    public func effectiveCode(rolloverThreshold: UInt64 = 5) -> (code: String, rolledOver: Bool) {
        if rolloverThreshold > 0 && remainingSeconds <= rolloverThreshold {
            return (nextCode, true)
        }
        return (code, false)
    }
}

public enum TotpError: Error, Equatable {
    case invalidSecret
    case invalidParameters
}

/// Pure CryptoKit RFC 6238 TOTP generator (SHA1 / SHA256 / SHA512) with lenient base32 decoding.
public enum TotpGenerator {
    private static let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".utf8)

    public static func decodeBase32Lenient(_ raw: String) throws -> Data {
        var cleaned: [UInt8] = []
        cleaned.reserveCapacity(raw.utf8.count)
        for scalar in raw.unicodeScalars {
            if scalar.properties.isWhitespace || scalar == "-" || scalar == "=" {
                continue
            }
            guard scalar.isASCII else {
                throw TotpError.invalidSecret
            }
            var byte = UInt8(scalar.value)
            if byte >= UInt8(ascii: "a") && byte <= UInt8(ascii: "z") {
                byte -= 32
            }
            cleaned.append(byte)
        }
        guard !cleaned.isEmpty else { throw TotpError.invalidSecret }

        var bits = 0
        var value: UInt32 = 0
        var out = Data()
        for b in cleaned {
            guard let idx = alphabet.firstIndex(of: b) else {
                throw TotpError.invalidSecret
            }
            value = (value << 5) | UInt32(idx)
            bits += 5
            if bits >= 8 {
                out.append(UInt8((value >> (bits - 8)) & 0xff))
                bits -= 8
            }
        }
        guard !out.isEmpty else { throw TotpError.invalidSecret }
        return out
    }

    private static func computeCode(key: SymmetricKey, config: TotpConfig, counter: UInt64) -> String {
        var counterBE = counter.bigEndian
        let counterData = withUnsafeBytes(of: &counterBE) { Data($0) }

        let digest: [UInt8]
        switch config.algorithm {
        case .sha1:
            digest = Array(HMAC<Insecure.SHA1>.authenticationCode(for: counterData, using: key))
        case .sha256:
            digest = Array(HMAC<SHA256>.authenticationCode(for: counterData, using: key))
        case .sha512:
            digest = Array(HMAC<SHA512>.authenticationCode(for: counterData, using: key))
        }

        let offset = Int(digest[digest.count - 1] & 0x0f)
        let binary =
            ((UInt32(digest[offset]) & 0x7f) << 24) |
            (UInt32(digest[offset + 1]) << 16) |
            (UInt32(digest[offset + 2]) << 8) |
            UInt32(digest[offset + 3])

        let mod = UInt32(pow(10.0, Double(config.digits)))
        return String(format: "%0\(config.digits)u", binary % mod)
    }

    public static func generate(config: TotpConfig, unixSeconds: UInt64 = UInt64(max(0, Date().timeIntervalSince1970))) throws -> TotpCode {
        guard config.period > 0, (6...8).contains(config.digits) else {
            throw TotpError.invalidParameters
        }
        let keyData = try decodeBase32Lenient(config.secret)
        let key = SymmetricKey(data: keyData)
        let counter = unixSeconds / config.period
        let nextCounter = counter == UInt64.max ? UInt64.max : counter + 1
        let code = computeCode(key: key, config: config, counter: counter)
        let nextCode = computeCode(key: key, config: config, counter: nextCounter)
        return TotpCode(
            code: code,
            nextCode: nextCode,
            remainingSeconds: config.period - (unixSeconds % config.period),
            period: config.period
        )
    }

    /// Parses an `otpauth://totp/...` URI into a `TotpConfig`.
    public static func parseOtpauthUri(_ uri: String) throws -> TotpConfig {
        let trimmed = uri.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let comps = URLComponents(string: trimmed),
              comps.scheme?.lowercased() == "otpauth",
              comps.host?.lowercased() == "totp" else {
            throw TotpError.invalidParameters
        }

        let rawPath = comps.percentEncodedPath.drop(while: { $0 == "/" })
        let decodedLabel = percentDecodeLenient(String(rawPath))
        let labelIssuer: String?
        let labelAccount: String?
        if let colon = decodedLabel.firstIndex(of: ":") {
            let iss = decodedLabel[..<colon].trimmingCharacters(in: .whitespacesAndNewlines)
            let acc = decodedLabel[decodedLabel.index(after: colon)...].trimmingCharacters(in: .whitespacesAndNewlines)
            labelIssuer = iss.isEmpty ? nil : iss
            labelAccount = acc.isEmpty ? nil : acc
        } else {
            let acc = decodedLabel.trimmingCharacters(in: .whitespacesAndNewlines)
            labelIssuer = nil
            labelAccount = acc.isEmpty ? nil : acc
        }

        var secret: String?
        var queryIssuer: String?
        var digits = 6
        var period: UInt64 = 30
        var algorithm: TotpAlgorithm = .sha1

        for pair in parseFormQuery(comps.percentEncodedQuery ?? "") {
            let val = pair.value
            switch pair.name {
            case "secret":
                _ = try decodeBase32Lenient(val)
                secret = normalizeBase32Secret(val)
            case "issuer":
                let t = val.trimmingCharacters(in: .whitespacesAndNewlines)
                if !t.isEmpty { queryIssuer = t }
            case "digits":
                guard let d = Int(val) else { throw TotpError.invalidParameters }
                digits = d
            case "period":
                guard let p = UInt64(val) else { throw TotpError.invalidParameters }
                period = p
            case "algorithm":
                let norm = asciiUpper(val).replacingOccurrences(of: "-", with: "")
                switch norm {
                case "SHA1": algorithm = .sha1
                case "SHA256": algorithm = .sha256
                case "SHA512": algorithm = .sha512
                default: throw TotpError.invalidParameters
                }
            default:
                break
            }
        }

        guard let finalSecret = secret, (6...8).contains(digits), period > 0 else {
            throw TotpError.invalidParameters
        }
        return TotpConfig(
            secret: finalSecret,
            issuer: queryIssuer ?? labelIssuer,
            account: labelAccount,
            digits: digits,
            period: period,
            algorithm: algorithm
        )
    }

    private static func asciiUpper(_ raw: String) -> String {
        var out = String()
        for scalar in raw.unicodeScalars {
            if scalar.value >= UInt32(UInt8(ascii: "a")) && scalar.value <= UInt32(UInt8(ascii: "z")) {
                out.unicodeScalars.append(UnicodeScalar(scalar.value - 32)!)
            } else {
                out.unicodeScalars.append(scalar)
            }
        }
        return out
    }

    private static func parseFormQuery(_ encodedQuery: String) -> [(name: String, value: String)] {
        guard !encodedQuery.isEmpty else { return [] }
        return encodedQuery.split(separator: "&", omittingEmptySubsequences: false).map { part in
            let s = String(part)
            if let eq = s.firstIndex(of: "=") {
                let rawKey = String(s[..<eq]).replacingOccurrences(of: "+", with: " ")
                let rawVal = String(s[s.index(after: eq)...]).replacingOccurrences(of: "+", with: " ")
                return (percentDecodeLenient(rawKey), percentDecodeLenient(rawVal))
            } else {
                return (percentDecodeLenient(s.replacingOccurrences(of: "+", with: " ")), "")
            }
        }
    }

    private static func normalizeBase32Secret(_ raw: String) -> String {
        var out = String()
        for scalar in raw.unicodeScalars {
            if scalar.properties.isWhitespace || scalar == "-" || scalar == "=" {
                continue
            }
            if scalar.value >= UInt32(UInt8(ascii: "a")) && scalar.value <= UInt32(UInt8(ascii: "z")) {
                out.unicodeScalars.append(UnicodeScalar(scalar.value - 32)!)
            } else {
                out.unicodeScalars.append(scalar)
            }
        }
        return out
    }

    private static func percentDecodeLenient(_ input: String) -> String {
        let bytes = Array(input.utf8)
        var out: [UInt8] = []
        out.reserveCapacity(bytes.count)
        var i = 0
        while i < bytes.count {
            if bytes[i] == UInt8(ascii: "%"), i + 2 < bytes.count,
               let hi = hexVal(bytes[i + 1]), let lo = hexVal(bytes[i + 2]) {
                out.append((hi << 4) | lo)
                i += 3
                continue
            }
            out.append(bytes[i])
            i += 1
        }
        return String(decoding: out, as: UTF8.self)
    }

    private static func hexVal(_ b: UInt8) -> UInt8? {
        if b >= UInt8(ascii: "0") && b <= UInt8(ascii: "9") { return b - UInt8(ascii: "0") }
        if b >= UInt8(ascii: "a") && b <= UInt8(ascii: "f") { return b - UInt8(ascii: "a") + 10 }
        if b >= UInt8(ascii: "A") && b <= UInt8(ascii: "F") { return b - UInt8(ascii: "A") + 10 }
        return nil
    }
}
