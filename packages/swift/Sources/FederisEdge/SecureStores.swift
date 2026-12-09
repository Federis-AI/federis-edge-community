import Foundation
import CryptoKit
import Darwin

internal func edgeID(_ value: String) -> Bool {
    value.utf8.count <= 64 && value.range(of: "^[A-Za-z][A-Za-z0-9_.-]{0,63}$", options: .regularExpression) == value.startIndex..<value.endIndex
}

/// Required-reason file metadata access is restricted to the iOS app's own container.
/// Host applications import externally selected models into their private container first.
/// This is a policy boundary for cooperative hosts, not protection against hostile in-process code.
internal func requireAppPrivateFileURL(_ url: URL) throws {
    guard url.isFileURL else { throw EdgeError.configInvalid }
    #if os(iOS)
    let home = URL(fileURLWithPath: NSHomeDirectory(), isDirectory: true).standardizedFileURL
    let root = home.resolvingSymlinksInPath().path
    func inside(_ path: String, _ base: String) -> Bool { path == base || path.hasPrefix(base + "/") }
    let lexical = url.standardizedFileURL.path
    guard inside(lexical, home.path) || inside(lexical, root) else { throw EdgeError.configInvalid }
    // Check each prefix, including existing symlink parents of a not-yet-created path.
    let base = inside(lexical, root) ? root : home.path
    var prefix = URL(fileURLWithPath: base, isDirectory: true)
    for part in lexical.dropFirst(base.count).split(separator: "/") {
        prefix.appendPathComponent(String(part))
        // A dangling link may not be resolved by Foundation. Reject links even if their target is absent.
        guard (try? FileManager.default.destinationOfSymbolicLink(atPath: prefix.path)) == nil else { throw EdgeError.configInvalid }
        guard inside(prefix.resolvingSymlinksInPath().path, root) else { throw EdgeError.configInvalid }
    }
    #endif
}

internal func requireAppPrivateDescriptor(_ fd: Int32) throws {
    #if os(iOS)
    var path = [CChar](repeating: 0, count: Int(MAXPATHLEN))
    guard fcntl(fd, F_GETPATH, &path) == 0 else { throw EdgeError.configInvalid }
    try requireAppPrivateFileURL(URL(fileURLWithPath: String(decoding: path.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)))
    #endif
}

/// App-private encrypted state with a cross-process lock and atomic, acknowledged replacement.
/// Directory and independent 256-bit encryption key must be supplied/secured by the host.
struct EncryptedAtomicFile: Sendable {
    let directory: URL, name: String, key: SymmetricKey, maxBytes: Int
    private var target: URL { directory.appendingPathComponent(name) }

    init(directory: URL, name: String, key: Data, maxBytes: Int) throws {
        guard directory.isFileURL, edgeID(name), key.count == 32, maxBytes > 0, maxBytes <= 2_097_000 else { throw EdgeError.configInvalid }
        try requireAppPrivateFileURL(directory)
        self.directory = directory; self.name = name; self.key = SymmetricKey(data: key); self.maxBytes = maxBytes
    }

    func transaction<T>(_ operation: (Data?) throws -> (Data?, T)) throws -> T {
        try requireAppPrivateFileURL(directory)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try requireAppPrivateFileURL(directory)
        let lock = open(directory.appendingPathComponent("\(name).lock").path, O_CREAT | O_RDWR | O_NOFOLLOW, 0o600)
        guard lock >= 0 else { throw EdgeError.auditUnavailable }; defer { close(lock) }
        while flock(lock, LOCK_EX) != 0 { guard errno == EINTR else { throw EdgeError.auditUnavailable } }
        defer { flock(lock, LOCK_UN) }
        let aad = Data("FederisEdge-Swift-v1:\(name)".utf8)
        let before = try read()?.letDecrypt(key: key, aad: aad)
        let (after, result) = try operation(before)
        if let after, after != before {
            guard after.count <= maxBytes, let sealed = try AES.GCM.seal(after, using: key, authenticating: aad).combined else { throw EdgeError.auditUnavailable }
            try replace(sealed)
        }
        return result
    }

    private func read() throws -> Data? {
        let fd = open(target.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)
        if fd < 0 { if errno == ENOENT { return nil }; throw EdgeError.auditUnavailable }
        defer { close(fd) }
        try requireAppPrivateDescriptor(fd)
        var info = stat()
        guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG,
              info.st_size >= 28, info.st_size <= maxBytes + 28 else { throw EdgeError.auditUnavailable }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: false)
        let data = try handle.read(upToCount: maxBytes + 29) ?? Data()
        guard data.count == Int(info.st_size), data.count <= maxBytes + 28 else { throw EdgeError.auditUnavailable }
        return data
    }

    private func replace(_ ciphertext: Data) throws {
        let temporary = directory.appendingPathComponent("\(name)-\(UUID().uuidString).tmp")
        let fd = open(temporary.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { throw EdgeError.auditUnavailable }
        defer { close(fd); try? FileManager.default.removeItem(at: temporary) }
        #if os(iOS)
        try FileManager.default.setAttributes([.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication], ofItemAtPath: temporary.path)
        #endif
        try ciphertext.withUnsafeBytes { bytes in
            guard let start = bytes.baseAddress else { throw EdgeError.auditUnavailable }
            var written = 0
            while written < bytes.count {
                let n = Darwin.write(fd, start.advanced(by: written), bytes.count - written)
                if n < 0 && errno == EINTR { continue }
                guard n > 0 else { throw EdgeError.auditUnavailable }; written += n
            }
        }
        guard fsync(fd) == 0, rename(temporary.path, target.path) == 0 else { throw EdgeError.auditUnavailable }
        let dir = open(directory.path, O_RDONLY | O_DIRECTORY)
        guard dir >= 0 else { throw EdgeError.auditUnavailable }; defer { close(dir) }
        guard fsync(dir) == 0, try read() == ciphertext else { throw EdgeError.auditUnavailable }
    }
}

private extension Data {
    func letDecrypt(key: SymmetricKey, aad: Data) throws -> Data {
        try AES.GCM.open(AES.GCM.SealedBox(combined: self), using: key, authenticating: aad)
    }
}

/// One atomic compare/advance transaction. A missing or corrupt activated state denies requests.
public protocol PolicyWatermarkStore: Sendable {
    func check(revision: Int64, digest: Data, wallMillis: Int64, activate: Bool) async throws
}

public actor EncryptedPolicyWatermarkStore: PolicyWatermarkStore {
    private let file: EncryptedAtomicFile
    private struct Mark: Codable { let revision: Int64, digest: Data, wallMillis: Int64 }
    public init(directory: URL, namespace: String, encryptionKey: Data) throws {
        guard edgeID(namespace), namespace.count <= 40 else { throw EdgeError.configInvalid }
        file = try EncryptedAtomicFile(directory: directory, name: "policy-\(namespace)", key: encryptionKey, maxBytes: 1024)
    }
    public func check(revision: Int64, digest: Data, wallMillis: Int64, activate: Bool) throws {
        guard revision > 0, digest.count == 32, wallMillis >= 0 else { throw EdgeError.policyInvalid }
        do {
            try file.transaction { raw in
                if let raw {
                    let old = try JSONDecoder().decode(Mark.self, from: raw)
                    guard old.revision > 0, old.digest.count == 32, old.wallMillis >= 0, wallMillis >= old.wallMillis else { throw EdgeError.policyInvalid }
                    if revision < old.revision || (revision == old.revision && digest != old.digest) || (!activate && revision != old.revision) { throw EdgeError.policyRollback }
                } else if !activate { throw EdgeError.policyInvalid }
                return (try JSONEncoder().encode(Mark(revision: revision, digest: digest, wallMillis: wallMillis)), ())
            }
        } catch let e as EdgeError where e == .policyRollback || e == .policyInvalid { throw e }
        catch { throw EdgeError.policyInvalid }
    }
}

public actor EncryptedLocalAuditStore: ExportableAuditStore {
    private let file: EncryptedAtomicFile, maxEvents: Int, maxBytes: Int
    public init(directory: URL, namespace: String, encryptionKey: Data, maxEvents: Int = 1024, maxBytes: Int = 1_048_576) throws {
        guard edgeID(namespace), namespace.count <= 40, (1...10_000).contains(maxEvents), (1024...2_097_000).contains(maxBytes) else { throw EdgeError.configInvalid }
        file = try EncryptedAtomicFile(directory: directory, name: "audit-\(namespace)", key: encryptionKey, maxBytes: maxBytes)
        self.maxEvents = maxEvents; self.maxBytes = maxBytes
    }
    private func validate(_ event: AuditEvent) throws {
        let validDecision = (["preflight", "terminal"].contains(event.stage) && (event.reason == "allowed" || EdgeError(rawValue: event.reason) != nil)) ||
            (event.stage == "tool-preflight" && event.reason == "AUTHORIZED") || (event.stage == "tool-terminal" && ["COMPLETED", "CANCELLED", "FAILED"].contains(event.reason))
        guard event.policyVersion > 0, edgeID(event.provider), edgeID(event.model),
              validDecision,
              event.elapsedMilliseconds >= 0, event.timestampMillis >= 0 else { throw EdgeError.auditUnavailable }
    }
    private func decode(_ bytes: Data?) throws -> [AuditEvent] {
        guard let bytes else { return [] }
        let events = try JSONDecoder().decode([AuditEvent].self, from: bytes)
        guard events.count <= maxEvents else { throw EdgeError.auditUnavailable }
        for event in events { try validate(event) }; return events
    }
    public func append(_ event: AuditEvent) throws {
        do {
            try validate(event)
            try file.transaction { raw in
                var events = try decode(raw); guard events.count < maxEvents else { throw EdgeError.auditUnavailable }
                events.append(event); let encoded = try JSONEncoder().encode(events)
                guard encoded.count <= maxBytes else { throw EdgeError.auditUnavailable }
                return (encoded, ())
            }
        } catch { throw EdgeError.auditUnavailable }
    }
    public func export(consent: Bool) throws -> [AuditEvent] {
        guard consent else { throw EdgeError.policyDenied }
        do { return try file.transaction { raw in (raw, try decode(raw)) } }
        catch { throw EdgeError.auditUnavailable }
    }
}
