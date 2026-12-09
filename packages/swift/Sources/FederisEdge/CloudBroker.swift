import Foundation

public struct ScopedCloudRequest: Sendable {
    public let route: String, provider: String, model: String, endpoint: String, purpose: String, classification: String
}
public struct ScopedBrokerCredential: Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public let provider: String, expiresAtMillis: Int64
    fileprivate let token: String
    public init(provider: String, expiresAtMillis: Int64, token: String) { self.provider = provider; self.expiresAtMillis = expiresAtMillis; self.token = token }
    public var description: String { "ScopedBrokerCredential(redacted)" }
    public var debugDescription: String { description }
}
public protocol ScopedBrokerTransport: Sendable {
    func post(endpoint: URL, body: Data, bearerToken: String, timeoutMilliseconds: Int, maxResponseBytes: Int) async throws -> Data
}
func validBrokerEndpoint(_ text: String) -> URL? {
    guard (1...2048).contains(text.utf8.count), text.utf8.allSatisfy({ (33...126).contains($0) }),
          let parts = URLComponents(string: text), parts.scheme == "https", let host = parts.host, !host.isEmpty,
          parts.user == nil, parts.password == nil, parts.query == nil, parts.fragment == nil,
          parts.port.map({ (1...65535).contains($0) }) ?? true, let url = parts.url, url.absoluteString == text else { return nil }
    return url
}
private final class RejectBrokerRedirect: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) { completionHandler(nil) }
}
/// Default TLS trust, exact HTTPS URL, no redirection, no shared cache/cookies, bounded response.
public struct URLSessionBrokerTransport: ScopedBrokerTransport {
    public init() {}
    public func post(endpoint: URL, body: Data, bearerToken: String, timeoutMilliseconds: Int, maxResponseBytes: Int) async throws -> Data {
        guard validBrokerEndpoint(endpoint.absoluteString) != nil, body.count <= 1_050_000,
              (1...300_000).contains(timeoutMilliseconds), (1...1_050_000).contains(maxResponseBytes) else { throw EdgeError.configInvalid }
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil; config.httpCookieStorage = nil; config.httpShouldSetCookies = false
        config.urlCredentialStorage = nil; config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.timeoutIntervalForRequest = Double(timeoutMilliseconds) / 1000
        config.timeoutIntervalForResource = Double(timeoutMilliseconds) / 1000
        let session = URLSession(configuration: config, delegate: RejectBrokerRedirect(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        var request = URLRequest(url: endpoint); request.httpMethod = "POST"; request.httpBody = body
        let media = "application/vnd.federis.edge-broker-v1"
        request.setValue(media, forHTTPHeaderField: "Content-Type"); request.setValue(media, forHTTPHeaderField: "Accept")
        request.setValue("Bearer \(bearerToken)", forHTTPHeaderField: "Authorization")
        do {
            let (bytes, response) = try await session.bytes(for: request)
            guard let http = response as? HTTPURLResponse, http.statusCode == 200, http.url == endpoint,
                  http.value(forHTTPHeaderField: "Content-Type")?.split(separator: ";").first == Substring(media) else { throw EdgeError.providerUnavailable }
            guard http.expectedContentLength <= Int64(maxResponseBytes) else { throw EdgeError.resourceLimit }
            var data = Data(); data.reserveCapacity(min(maxResponseBytes, 4096))
            for try await byte in bytes {
                try Task.checkCancellation(); guard data.count < maxResponseBytes else { throw EdgeError.resourceLimit }; data.append(byte)
            }
            return data
        } catch let error as EdgeError { throw error }
        catch is CancellationError { throw EdgeError.cancelled }
        catch let error as URLError where error.code == .timedOut { throw EdgeError.deadlineExceeded }
        catch { throw EdgeError.providerUnavailable }
    }
}
/// Explicit network route adapter; direct local-style generation is always denied.
public struct ScopedBrokerCloudProvider: ScopedLocalProvider {
    public let id: String, model: String, endpoint: String
    private let credentials: @Sendable (String) async throws -> ScopedBrokerCredential
    private let transport: any ScopedBrokerTransport
    public init(id: String, model: String, endpoint: String, transport: any ScopedBrokerTransport = URLSessionBrokerTransport(), credentials: @escaping @Sendable (String) async throws -> ScopedBrokerCredential) throws {
        guard edgeID(id), edgeID(model), validBrokerEndpoint(endpoint) != nil else { throw EdgeError.configInvalid }
        self.id = id; self.model = model; self.endpoint = endpoint; self.credentials = credentials; self.transport = transport
    }
    public func generate(_ input: String, limits: ScopedLimits) async throws -> ScopedResponse { throw EdgeError.policyDenied }
    func execute(_ input: String, requestID: UUID, limits: ScopedLimits) async throws -> ScopedResponse {
        guard let url = validBrokerEndpoint(endpoint) else { throw EdgeError.configInvalid }
        let prompt = Data(input.utf8); guard prompt.count <= limits.inputBytes else { throw EdgeError.resourceLimit }
        let credential: ScopedBrokerCredential
        do { credential = try await credentials(id) } catch { throw EdgeError.providerUnavailable }
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        guard credential.provider == id, credential.expiresAtMillis > now, credential.expiresAtMillis - now <= 300_000,
              (1...4096).contains(credential.token.utf8.count), credential.token.utf8.allSatisfy({ (33...126).contains($0) }) else { throw EdgeError.policyDenied }
        try Task.checkCancellation()
        var body = Data(); body.brokerInt(0x46454231); body.brokerID(requestID.uuidString.lowercased()); body.brokerID(model)
        body.brokerInt(limits.outputTokens); body.brokerInt(limits.outputBytes); body.brokerInt(prompt.count); body.append(prompt)
        let maximum = limits.outputBytes + 256
        let response = try await transport.post(endpoint: url, body: body, bearerToken: credential.token, timeoutMilliseconds: limits.timeoutMilliseconds, maxResponseBytes: maximum)
        guard response.count <= maximum else { throw EdgeError.resourceLimit }
        do {
            var r = Reader(bytes: response); guard try r.int() == 0x46454231 else { throw EdgeError.providerUnavailable }
            let provider = try r.ascii(), model = try r.ascii(), tokens = try r.int(), size = try r.int()
            guard (0...limits.outputBytes).contains(size), (0...limits.outputTokens).contains(tokens), let text = String(data: try r.take(size), encoding: .utf8) else { throw EdgeError.resourceLimit }
            try r.end(); guard provider == id, model == self.model else { throw EdgeError.providerUnavailable }
            return ScopedResponse(text: text, outputTokens: tokens, provider: provider, model: model)
        } catch let e as EdgeError where e == .resourceLimit { throw e } catch { throw EdgeError.providerUnavailable }
    }
}
private extension Data {
    mutating func brokerInt(_ n: Int) { var value = UInt32(n).bigEndian; Swift.withUnsafeBytes(of: &value) { append(contentsOf: $0) } }
    mutating func brokerID(_ text: String) { var n = UInt16(text.utf8.count).bigEndian; Swift.withUnsafeBytes(of: &n) { append(contentsOf: $0) }; append(contentsOf: text.utf8) }
}
