import Foundation
import CryptoKit
import Darwin

public enum ScopedModelFormat: String, Sendable { case gguf, runtimeSpecific }
public struct ScopedModelArtifact: Sendable, Equatable {
    public let repository: String, revision: String, filename: String, sha256: String, license: String
    public let byteCount: Int64, format: ScopedModelFormat
    public init(repository: String, revision: String, filename: String, sha256: String, license: String, byteCount: Int64, format: ScopedModelFormat) throws {
        let parts = repository.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2, parts.allSatisfy({ edgeID(String($0)) }), revision.range(of: "^[0-9a-f]{40}$", options: .regularExpression) == revision.startIndex..<revision.endIndex,
              filename.utf8.count <= 240, filename.range(of: "^[A-Za-z0-9][A-Za-z0-9_.-]+$", options: .regularExpression) == filename.startIndex..<filename.endIndex,
              sha256.range(of: "^[0-9a-f]{64}$", options: .regularExpression) == sha256.startIndex..<sha256.endIndex,
              !license.isEmpty, license.utf8.count <= 128, license.utf8.allSatisfy({ (32...126).contains($0) }), (24...64_000_000_000).contains(byteCount),
              format != .gguf || filename.lowercased().hasSuffix(".gguf") else { throw EdgeError.configInvalid }
        self.repository = repository; self.revision = revision; self.filename = filename; self.sha256 = sha256; self.license = license; self.byteCount = byteCount; self.format = format
    }
    /// Model identifier used by the signed route for this exact artifact.
    public var identity: String {
        let digest = SHA256.hash(data: Data("\(repository)@\(revision)/\(filename)#\(sha256)".utf8))
        return "hf." + Data(digest).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
    /// Immutable publisher-revision path, never a floating branch or runtime download instruction.
    public var huggingFaceURL: URL { URL(string: "https://huggingface.co/\(repository)/resolve/\(revision)/\(filename)")! }
}
public struct ScopedModelReview: Sendable {
    public let artifact: ScopedModelArtifact, licenseReviewed: Bool, localRuntimeReviewed: Bool
    public init(artifact: ScopedModelArtifact, licenseReviewed: Bool, localRuntimeReviewed: Bool) { self.artifact = artifact; self.licenseReviewed = licenseReviewed; self.localRuntimeReviewed = localRuntimeReviewed }
}
public struct ScopedGGUFHeader: Sendable, Equatable { public let version: UInt32, tensors: UInt64, metadata: UInt64 }
public struct ScopedVerifiedModel: Sendable { public let artifact: ScopedModelArtifact, gguf: ScopedGGUFHeader? }

public protocol ScopedModelDownloadTransport: Sendable {
    /// Must stream only the approved artifact, enforce maximumBytes and cooperate with cancellation.
    func transfer(url: URL, to output: FileHandle, maximumBytes: Int64) async throws
}
private final class ModelRedirectPolicy: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    let hosts: Set<String>
    init(hosts: Set<String>) { self.hosts = hosts }
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        guard let url = request.url, url.scheme == "https", let host = url.host?.lowercased(), hosts.contains(host), url.user == nil, url.password == nil, url.port == nil || url.port == 443,
              request.httpMethod == "GET" else { completionHandler(nil); return }
        completionHandler(request)
    }
}
/// Explicit public-artifact downloader with host-approved exact HTTPS redirect hosts. No credentials or background work.
public struct URLSessionModelDownload: ScopedModelDownloadTransport {
    private let redirectHosts: Set<String>
    public init(approvedRedirectHosts: Set<String> = []) throws {
        guard approvedRedirectHosts.count <= 16, approvedRedirectHosts.allSatisfy({ $0.range(of: "^[a-z0-9][a-z0-9.-]{0,252}$", options: .regularExpression) == $0.startIndex..<$0.endIndex }) else { throw EdgeError.configInvalid }
        redirectHosts = approvedRedirectHosts.union(["huggingface.co"])
    }
    public func transfer(url: URL, to output: FileHandle, maximumBytes: Int64) async throws {
        guard validBrokerEndpoint(url.absoluteString) != nil, url.host == "huggingface.co", (24...64_000_000_000).contains(maximumBytes) else { throw EdgeError.configInvalid }
        let cfg = URLSessionConfiguration.ephemeral; cfg.urlCache = nil; cfg.httpCookieStorage = nil; cfg.urlCredentialStorage = nil; cfg.httpShouldSetCookies = false
        cfg.timeoutIntervalForRequest = 60; cfg.timeoutIntervalForResource = 3600
        let session = URLSession(configuration: cfg, delegate: ModelRedirectPolicy(hosts: redirectHosts), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        let (bytes, response) = try await session.bytes(from: url)
        guard let http = response as? HTTPURLResponse, http.statusCode == 200, http.url?.scheme == "https", let host = http.url?.host?.lowercased(), redirectHosts.contains(host),
              http.expectedContentLength < 0 || http.expectedContentLength == maximumBytes else { throw EdgeError.providerUnavailable }
        var count: Int64 = 0, chunk = Data(); chunk.reserveCapacity(65_536)
        for try await byte in bytes {
            try Task.checkCancellation(); guard count < maximumBytes else { throw EdgeError.resourceLimit }; chunk.append(byte); count += 1
            if chunk.count == 65_536 { try output.write(contentsOf: chunk); chunk.removeAll(keepingCapacity: true) }
        }
        guard count == maximumBytes else { throw EdgeError.providerUnavailable }
        if !chunk.isEmpty { try output.write(contentsOf: chunk) }
    }
}

/// Local, explicit artifact intake; no implicit network calls, vendor runtime, or bundled weights.
public enum ScopedModelIntake {
    public static func downloadURL(for artifact: ScopedModelArtifact, review: ScopedModelReview, consent: Bool) throws -> URL {
        guard consent, review.artifact == artifact, review.licenseReviewed else { throw EdgeError.policyDenied }
        return artifact.huggingFaceURL
    }
    /// Download into a unique temporary file, verify exact bytes before atomic non-overwriting promotion.
    public static func provision(artifact: ScopedModelArtifact, review: ScopedModelReview, consent: Bool, directory: URL, transport: any ScopedModelDownloadTransport) async throws -> URL {
        let url = try downloadURL(for: artifact, review: review, consent: consent)
        guard review.localRuntimeReviewed, directory.isFileURL else { throw EdgeError.policyDenied }
        try requireAppPrivateFileURL(directory)
        do {
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            try requireAppPrivateFileURL(directory)
            let temporary = directory.appendingPathComponent("incoming-\(UUID().uuidString)"), target = directory.appendingPathComponent(artifact.filename)
            guard !FileManager.default.fileExists(atPath: target.path) else { throw EdgeError.resourceLimit }
            let fd = open(temporary.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
            guard fd >= 0 else { throw EdgeError.providerUnavailable }
            let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
            defer { try? handle.close(); try? FileManager.default.removeItem(at: temporary) }
            #if os(iOS)
            try FileManager.default.setAttributes([.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication], ofItemAtPath: temporary.path)
            var privateDirectory = directory, values = URLResourceValues(); values.isExcludedFromBackup = true; try privateDirectory.setResourceValues(values)
            #endif
            try await transport.transfer(url: url, to: handle, maximumBytes: artifact.byteCount)
            try Task.checkCancellation(); guard fsync(fd) == 0 else { throw EdgeError.providerUnavailable }
            try withVerifiedFile(artifact: artifact, review: review, consent: true, file: temporary) { _,_ in () }
            try Task.checkCancellation(); guard link(temporary.path, target.path) == 0 else { throw EdgeError.providerUnavailable }
            return target
        } catch let error as EdgeError { throw error } catch is CancellationError { throw EdgeError.cancelled } catch { throw EdgeError.providerUnavailable }
    }
    /// Host loader receives the verified, rewound read-only file descriptor rather than reopening a path.
    /// The host must keep provisioned files immutable and app-private; this is not protection from a hostile host.
    public static func withVerifiedFile<T>(artifact: ScopedModelArtifact, review: ScopedModelReview, consent: Bool, file: URL,
                                            load: (ScopedVerifiedModel, FileHandle) throws -> T) throws -> T {
        guard consent, review.artifact == artifact, review.licenseReviewed, review.localRuntimeReviewed else { throw EdgeError.policyDenied }
        guard file.isFileURL else { throw EdgeError.configInvalid }
        try requireAppPrivateFileURL(file)
        let fd = open(file.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)
        guard fd >= 0 else { throw EdgeError.providerUnavailable }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true); defer { try? handle.close() }
        try requireAppPrivateDescriptor(fd)
        var info = stat(); guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG, info.st_size == artifact.byteCount else { throw EdgeError.providerUnavailable }
        var hasher = SHA256(), size: Int64 = 0, header = Data()
        while let chunk = try handle.read(upToCount: 1_048_576), !chunk.isEmpty {
            try Task.checkCancellation(); size += Int64(chunk.count); guard size <= artifact.byteCount else { throw EdgeError.resourceLimit }
            if header.count < 24 { header.append(chunk.prefix(24 - header.count)) }; hasher.update(data: chunk)
        }
        let digest = hasher.finalize().map { String(format: "%02x", $0) }.joined()
        guard size == artifact.byteCount, digest == artifact.sha256 else { throw EdgeError.providerUnavailable }
        let gguf: ScopedGGUFHeader?
        if artifact.format == .gguf {
            guard header.count == 24, header.prefix(4) == Data("GGUF".utf8) else { throw EdgeError.providerUnavailable }
            func little(_ offset: Int, _ count: Int) -> UInt64 { header[offset..<(offset + count)].enumerated().reduce(0) { $0 | (UInt64($1.element) << ($1.offset * 8)) } }
            let version = UInt32(little(4, 4)), tensors = little(8, 8), metadata = little(16, 8)
            guard [2,3].contains(version), (1...1_000_000).contains(tensors), metadata <= 1_000_000 else { throw EdgeError.providerUnavailable }
            gguf = ScopedGGUFHeader(version: version, tensors: tensors, metadata: metadata)
        } else { gguf = nil }
        try handle.seek(toOffset: 0); try Task.checkCancellation()
        return try load(ScopedVerifiedModel(artifact: artifact, gguf: gguf), handle)
    }
}
