import Foundation
import Security

/// Atomic insert-if-absent vault contract. The host must isolate namespaces to one app/security domain.
public protocol SecureStoreKeyVault: Sendable {
    func existingKey(namespace: String) async throws -> Data?
    func insertKey(namespace: String, key: Data) async throws -> Bool
}

/// Apple Keychain adapter: non-synchronizing, device-only generic password; never performs implicit replacement.
public actor AppleKeychainVault: SecureStoreKeyVault {
    private let service: String
    public init(applicationNamespace: String) throws {
        guard edgeID(applicationNamespace) else { throw EdgeError.configInvalid }
        service = "com.federis.edge.\(applicationNamespace)"
    }
    private func query(_ namespace: String) throws -> [String: Any] {
        guard edgeID(namespace), namespace.count <= 40 else { throw EdgeError.configInvalid }
        return [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
            kSecAttrAccount as String: namespace, kSecAttrSynchronizable as String: false]
    }
    public func existingKey(namespace: String) throws -> Data? {
        var q = try query(namespace); q[kSecMatchLimit as String] = kSecMatchLimitOne; q[kSecReturnData as String] = true
        var value: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &value)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = value as? Data, data.count == 64 else { throw EdgeError.auditUnavailable }
        return data
    }
    public func insertKey(namespace: String, key: Data) throws -> Bool {
        guard key.count == 64 else { throw EdgeError.configInvalid }
        var q = try query(namespace); q[kSecValueData as String] = key
        q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let status = SecItemAdd(q as CFDictionary, nil)
        if status == errSecDuplicateItem { return false }
        guard status == errSecSuccess else { throw EdgeError.auditUnavailable }
        return true
    }
}

/// Two independent AES-256 keys per namespace. Enrollment is explicit; normal open never creates or replaces keys.
public struct PlatformSecureStores: Sendable {
    public let policy: EncryptedPolicyWatermarkStore, audit: EncryptedLocalAuditStore
    private init(directory: URL, namespace: String, key: Data) throws {
        guard key.count == 64 else { throw EdgeError.auditUnavailable }
        policy = try EncryptedPolicyWatermarkStore(directory: directory, namespace: namespace, encryptionKey: Data(key.prefix(32)))
        audit = try EncryptedLocalAuditStore(directory: directory, namespace: namespace, encryptionKey: Data(key.suffix(32)))
    }

    /// On iOS choose an app-private Application Support directory; protect and exclude it from backups.
    private static func prepare(_ directory: URL, _ namespace: String) throws {
        guard directory.isFileURL, edgeID(namespace), namespace.count <= 40 else { throw EdgeError.configInvalid }
        try requireAppPrivateFileURL(directory)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try requireAppPrivateFileURL(directory)
        #if os(iOS)
        try FileManager.default.setAttributes([.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication], ofItemAtPath: directory.path)
        var url = directory, values = URLResourceValues(); values.isExcludedFromBackup = true; try url.setResourceValues(values)
        #endif
    }
    public static func open(directory: URL, namespace: String, vault: any SecureStoreKeyVault) async throws -> PlatformSecureStores {
        try prepare(directory, namespace)
        guard let key = try await vault.existingKey(namespace: namespace), key.count == 64 else { throw EdgeError.auditUnavailable }
        return try PlatformSecureStores(directory: directory, namespace: namespace, key: key)
    }
    public static func enroll(directory: URL, namespace: String, vault: any SecureStoreKeyVault) async throws -> PlatformSecureStores {
        try prepare(directory, namespace)
        if let key = try await vault.existingKey(namespace: namespace) { return try PlatformSecureStores(directory: directory, namespace: namespace, key: key) }
        // Never recreate a missing key over surviving ciphertext.
        let names = ["policy-\(namespace)", "audit-\(namespace)"]
        guard names.allSatisfy({ !FileManager.default.fileExists(atPath: directory.appendingPathComponent($0).path) }) else { throw EdgeError.auditUnavailable }
        var key = Data(count: 64)
        let status = key.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 64, $0.baseAddress!) }
        guard status == errSecSuccess else { throw EdgeError.auditUnavailable }
        _ = try await vault.insertKey(namespace: namespace, key: key)
        // Read back the atomically enrolled item, including a concurrent first enrollment.
        return try await open(directory: directory, namespace: namespace, vault: vault)
    }
}
