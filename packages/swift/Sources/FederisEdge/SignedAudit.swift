import Foundation
import CryptoKit

public struct SwiftVerifiedAuditSnapshot: Sendable {
    public let scope: String, exportedAtMillis: Int64, events: [AuditEvent]
}

/// Canonical Android-compatible FEAE/FEAS v1 snapshots; metadata only, not attestation or complete history.
public enum SwiftAuditSnapshot {
    public static let maxPayloadBytes = 2_097_000, maxEvents = 10_000
    private static let reasons = ["configInvalid":"CONFIG_INVALID", "policyInvalid":"POLICY_INVALID", "policyExpired":"POLICY_EXPIRED", "policyRollback":"POLICY_ROLLBACK", "policyDenied":"POLICY_DENIED", "identityUntrusted":"IDENTITY_UNTRUSTED", "guardBlocked":"GUARD_BLOCKED", "guardUnavailable":"GUARD_UNAVAILABLE", "networkForbidden":"NETWORK_FORBIDDEN", "providerUnavailable":"PROVIDER_UNAVAILABLE", "resourceLimit":"RESOURCE_LIMIT", "cancelled":"CANCELLED", "deadlineExceeded":"DEADLINE_EXCEEDED", "auditUnavailable":"AUDIT_UNAVAILABLE", "closed":"CLOSED", "allowed":"ALLOWED"]

    public static func sign(events: [AuditEvent], scope: String, challenge: Data, time: Int64, pinnedPublicKey: Data,
                            signer: @Sendable (Data) async throws -> Data) async throws -> Data {
        do {
            _ = try key(pinnedPublicKey); let payload = try encode(events, scope, challenge, time)
            guard !Task.isCancelled else { throw EdgeError.cancelled }
            let signature = try await signer(payload)
            guard !Task.isCancelled else { throw EdgeError.cancelled }
            guard (8...80).contains(signature.count) else { throw EdgeError.auditUnavailable }
            var bytes = Data(); bytes.u32(0x46454145); bytes.u32(UInt32(payload.count)); bytes.append(payload)
            bytes.u32(UInt32(signature.count)); bytes.append(signature)
            _ = try verify(bytes, expectedScope: scope, expectedChallenge: challenge, pinnedPublicKey: pinnedPublicKey)
            return bytes
        } catch is CancellationError { throw EdgeError.cancelled }
        catch let error as EdgeError where error == .cancelled { throw error }
        catch { throw EdgeError.auditUnavailable }
    }

    public static func verify(_ encoded: Data, expectedScope: String, expectedChallenge: Data, pinnedPublicKey: Data) throws -> SwiftVerifiedAuditSnapshot {
        do {
            guard edgeID(expectedScope), expectedChallenge.count == 32, (1...(maxPayloadBytes + 92)).contains(encoded.count) else { throw EdgeError.auditUnavailable }
            let publicKey = try key(pinnedPublicKey)
            var r = Reader(bytes: encoded); guard try r.int() == 0x46454145 else { throw EdgeError.auditUnavailable }
            let size = try r.int(); guard (1...maxPayloadBytes).contains(size) else { throw EdgeError.auditUnavailable }
            let payload = try r.take(size), count = try r.int(); guard (8...80).contains(count) else { throw EdgeError.auditUnavailable }
            let signature = try P256.Signing.ECDSASignature(derRepresentation: r.take(count)); try r.end()
            guard publicKey.isValidSignature(signature, for: payload) else { throw EdgeError.auditUnavailable }
            var p = Reader(bytes: payload); guard try p.int() == 0x46454153, try p.int() == 1 else { throw EdgeError.auditUnavailable }
            let scope = try p.ascii(), challenge = try p.take(32), time = try p.long(), n = try p.int()
            guard scope == expectedScope, challenge == expectedChallenge, time >= 0, (0...maxEvents).contains(n) else { throw EdgeError.auditUnavailable }
            var events: [AuditEvent] = []; events.reserveCapacity(n)
            for _ in 0..<n {
                let b = [UInt8](try p.take(16))
                let uuid = UUID(uuid: (b[0],b[1],b[2],b[3],b[4],b[5],b[6],b[7],b[8],b[9],b[10],b[11],b[12],b[13],b[14],b[15]))
                let revision = try p.long(), provider = try p.ascii(), model = try p.ascii(), stage = try p.ascii(), reason = try p.ascii()
                let timestamp = try p.long(), elapsed = try p.long()
                guard revision > 0, timestamp >= 0, elapsed >= 0 else { throw EdgeError.auditUnavailable }
                events.append(AuditEvent(requestID: uuid, policyVersion: Int(revision), provider: provider, model: model,
                    stage: stage, reason: reason, elapsedMilliseconds: Int(elapsed), timestampMillis: timestamp))
            }
            try p.end(); guard try encode(events, scope, challenge, time) == payload else { throw EdgeError.auditUnavailable }
            return SwiftVerifiedAuditSnapshot(scope: scope, exportedAtMillis: time, events: events)
        } catch { throw EdgeError.auditUnavailable }
    }

    private static func key(_ data: Data) throws -> P256.Signing.PublicKey {
        guard data.count <= 256 else { throw EdgeError.auditUnavailable }
        return try P256.Signing.PublicKey(derRepresentation: data)
    }
    private static func encode(_ events: [AuditEvent], _ scope: String, _ challenge: Data, _ time: Int64) throws -> Data {
        guard edgeID(scope), challenge.count == 32, time >= 0, events.count <= maxEvents else { throw EdgeError.auditUnavailable }
        var bytes = Data(); bytes.u32(0x46454153); bytes.u32(1); bytes.ascii(scope); bytes.append(challenge)
        bytes.i64(time); bytes.u32(UInt32(events.count))
        for event in events {
            let reason = reasons[event.reason] ?? event.reason
            let valid: Bool
            switch event.stage {
            case "preflight", "terminal": valid = reasons.values.contains(reason)
            case "tool-preflight": valid = reason == "AUTHORIZED"
            case "tool-terminal": valid = ["COMPLETED", "FAILED", "CANCELLED"].contains(reason)
            default: valid = false
            }
            guard valid, edgeID(event.provider), edgeID(event.model), event.policyVersion > 0, event.timestampMillis >= 0, event.elapsedMilliseconds >= 0 else { throw EdgeError.auditUnavailable }
            var uuid = event.requestID.uuid; Swift.withUnsafeBytes(of: &uuid) { bytes.append(contentsOf: $0) }
            bytes.i64(Int64(event.policyVersion)); bytes.ascii(event.provider); bytes.ascii(event.model); bytes.ascii(event.stage); bytes.ascii(reason)
            bytes.i64(event.timestampMillis); bytes.i64(Int64(event.elapsedMilliseconds))
            guard bytes.count <= maxPayloadBytes else { throw EdgeError.auditUnavailable }
        }
        return bytes
    }
}

private extension Data {
    mutating func u32(_ value: UInt32) { var x = value.bigEndian; Swift.withUnsafeBytes(of: &x) { append(contentsOf: $0) } }
    mutating func i64(_ value: Int64) { var x = value.bigEndian; Swift.withUnsafeBytes(of: &x) { append(contentsOf: $0) } }
    mutating func ascii(_ value: String) { var n = UInt16(value.utf8.count).bigEndian; Swift.withUnsafeBytes(of: &n) { append(contentsOf: $0) }; append(contentsOf: value.utf8) }
}
