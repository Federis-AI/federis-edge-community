import Foundation
import Security
import CryptoKit

/// Separate P-256 Secure Enclave signing enrollment. No software fallback and no implicit key creation on signing.
/// Physical iOS availability, entitlements and key custody must be verified by the host.
public actor AppleAuditSigningKeys {
    private let tag: Data
    public init(applicationNamespace: String, namespace: String) throws {
        guard edgeID(applicationNamespace), edgeID(namespace) else { throw EdgeError.configInvalid }
        tag = Data("com.federis.edge.audit.\(applicationNamespace.utf8.count).\(applicationNamespace).\(namespace)".utf8)
    }
    private func existing() throws -> SecKey? {
        let query: [String: Any] = [kSecClass as String: kSecClassKey, kSecAttrApplicationTag as String: tag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecReturnRef as String: true, kSecMatchLimit as String: kSecMatchLimitAll]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let values = result as? [AnyObject], values.count == 1,
              CFGetTypeID(values[0]) == SecKeyGetTypeID() else { throw EdgeError.auditUnavailable }
        let key = values[0] as! SecKey
        let attributes = SecKeyCopyAttributes(key) as? [String: Any]
        guard attributes?[kSecAttrTokenID as String] as? String == kSecAttrTokenIDSecureEnclave as String else { throw EdgeError.auditUnavailable }
        return key
    }
    private func publicDER(_ key: SecKey) throws -> Data {
        var error: Unmanaged<CFError>?
        guard let publicKey = SecKeyCopyPublicKey(key), let encoded = SecKeyCopyExternalRepresentation(publicKey, &error) as Data? else {
            if let error { _ = error.takeRetainedValue() }; throw EdgeError.auditUnavailable
        }
        do { return try P256.Signing.PublicKey(x963Representation: encoded).derRepresentation }
        catch { throw EdgeError.auditUnavailable }
    }
    /// Explicit enrollment only. Refuses ambiguous matching keys and never replaces an existing key.
    public func provision() throws -> Data {
        if let key = try existing() { return try publicDER(key) }
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, [.privateKeyUsage], &error) else {
            if let error { _ = error.takeRetainedValue() }; throw EdgeError.auditUnavailable
        }
        let attributes: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256, kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [kSecAttrIsPermanent as String: true, kSecAttrApplicationTag as String: tag,
                kSecAttrAccessControl as String: access]]
        guard let created = SecKeyCreateRandomKey(attributes as CFDictionary, &error), let persisted = try existing(),
              try publicDER(created) == publicDER(persisted) else {
            if let error { _ = error.takeRetainedValue() }; throw EdgeError.auditUnavailable
        }
        return try publicDER(persisted)
    }
    /// Signing path loads an existing matching enrolled key; deletion or replacement fails closed.
    public func sign(_ payload: Data, enrolledPublicKey: Data) throws -> Data {
        guard (1...SwiftAuditSnapshot.maxPayloadBytes).contains(payload.count), let key = try existing(),
              try publicDER(key) == enrolledPublicKey, SecKeyIsAlgorithmSupported(key, .sign, .ecdsaSignatureMessageX962SHA256) else { throw EdgeError.auditUnavailable }
        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256, payload as CFData, &error) as Data? else {
            if let error { _ = error.takeRetainedValue() }; throw EdgeError.auditUnavailable
        }
        return signature
    }
}
