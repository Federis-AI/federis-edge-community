import Foundation

public enum ScopedMicrophonePermission: String, Sendable, Codable {
    case granted
    case denied
    case undetermined
    case restricted
}

public struct ScopedMultilingualSpeechCase: Sendable {
    public let id: String
    public let locale: String
    public let prompt: String
    public let expectedTranscript: String
    public let syntheticPCM: ScopedPCM16Audio

    public init(id: String, locale: String, prompt: String, expectedTranscript: String, syntheticPCM: ScopedPCM16Audio) throws {
        guard edgeID(id), !locale.isEmpty, locale.count <= 16, !prompt.isEmpty, !expectedTranscript.isEmpty else {
            throw EdgeError.configInvalid
        }
        self.id = id
        self.locale = locale
        self.prompt = prompt
        self.expectedTranscript = expectedTranscript
        self.syntheticPCM = syntheticPCM
    }
}

public enum ScopedSpeechQualityMetrics {
    public static func wordErrorRate(reference: String, hypothesis: String) -> Double {
        let refWords = normalize(reference).split(separator: " ").map(String.init)
        let hypWords = normalize(hypothesis).split(separator: " ").map(String.init)
        guard !refWords.isEmpty else { return hypWords.isEmpty ? 0.0 : 1.0 }
        return Double(editDistance(refWords, hypWords)) / Double(refWords.count)
    }

    public static func characterErrorRate(reference: String, hypothesis: String) -> Double {
        let refChars = Array(normalize(reference))
        let hypChars = Array(normalize(hypothesis))
        guard !refChars.isEmpty else { return hypChars.isEmpty ? 0.0 : 1.0 }
        return Double(editDistance(refChars, hypChars)) / Double(refChars.count)
    }

    private static func normalize(_ text: String) -> String {
        text.lowercased()
            .components(separatedBy: CharacterSet.alphanumerics.inverted)
            .filter { !$0.isEmpty }
            .joined(separator: " ")
    }

    private static func editDistance<T: Equatable>(_ a: [T], _ b: [T]) -> Int {
        if a.isEmpty { return b.count }
        if b.isEmpty { return a.count }
        var dp = Array(0...b.count)
        for i in 1...a.count {
            var prev = dp[0]
            dp[0] = i
            for j in 1...b.count {
                let temp = dp[j]
                if a[i - 1] == b[j - 1] {
                    dp[j] = prev
                } else {
                    dp[j] = min(prev, dp[j], dp[j - 1]) + 1
                }
                prev = temp
            }
        }
        return dp[b.count]
    }
}

/// Bounded offline audio capture/playback lifecycle guard for permission, consent, interruption, and cleanup.
public actor ScopedSpeechSessionController {
    private var captureBuffer: Data?
    private(set) public var interrupted = false
    private(set) public var cancelled = false
    private(set) public var cleanedUp = false

    public init() {}

    public func captureBounded(
        pcmBytes: Data,
        permission: ScopedMicrophonePermission,
        consent: Bool,
        maxBytes: Int = 480_000
    ) throws -> ScopedPCM16Audio {
        guard permission == .granted, consent else { throw EdgeError.policyDenied }
        guard !interrupted else { throw EdgeError.cancelled }
        try Task.checkCancellation()
        guard (2...min(480_000, maxBytes)).contains(pcmBytes.count), pcmBytes.count.isMultiple(of: 2) else {
            throw EdgeError.resourceLimit
        }
        cleanedUp = false
        captureBuffer = pcmBytes
        return try ScopedPCM16Audio(pcmBytes)
    }

    public func simulateInterruption() {
        interrupted = true
        captureBuffer = nil
    }

    public func simulateCancellation() {
        cancelled = true
        captureBuffer = nil
    }

    public func cleanup() {
        captureBuffer = nil
        interrupted = false
        cancelled = false
        cleanedUp = true
    }

    public var hasBufferedAudio: Bool { captureBuffer != nil }
}

public struct ScopedSpeechBenchmarkSample: Sendable, Codable, Equatable {
    public let caseID: String
    public let locale: String
    public let asrLatencyMs: Double
    public let ttsLatencyMs: Double
    public let wer: Double
    public let cer: Double
    public let ttsAudioBytes: Int
    public let offlineVerified: Bool

    public init(
        caseID: String,
        locale: String,
        asrLatencyMs: Double,
        ttsLatencyMs: Double,
        wer: Double,
        cer: Double,
        ttsAudioBytes: Int,
        offlineVerified: Bool
    ) {
        self.caseID = caseID
        self.locale = locale
        self.asrLatencyMs = asrLatencyMs
        self.ttsLatencyMs = ttsLatencyMs
        self.wer = wer
        self.cer = cer
        self.ttsAudioBytes = ttsAudioBytes
        self.offlineVerified = offlineVerified
    }
}

public struct ScopedSpeechVerificationReport: Sendable, Codable, Equatable {
    public let runID: UUID
    public let deviceModel: String
    public let osVersion: String
    public let permissionDeniedRejected: Bool
    public let consentDeniedRejected: Bool
    public let interruptionHandled: Bool
    public let cancellationHandled: Bool
    public let boundedCaptureEnforced: Bool
    public let lifecycleCleanedUp: Bool
    public let samples: [ScopedSpeechBenchmarkSample]

    public init(
        runID: UUID,
        deviceModel: String,
        osVersion: String,
        permissionDeniedRejected: Bool,
        consentDeniedRejected: Bool,
        interruptionHandled: Bool,
        cancellationHandled: Bool,
        boundedCaptureEnforced: Bool,
        lifecycleCleanedUp: Bool,
        samples: [ScopedSpeechBenchmarkSample]
    ) {
        self.runID = runID
        self.deviceModel = deviceModel
        self.osVersion = osVersion
        self.permissionDeniedRejected = permissionDeniedRejected
        self.consentDeniedRejected = consentDeniedRejected
        self.interruptionHandled = interruptionHandled
        self.cancellationHandled = cancellationHandled
        self.boundedCaptureEnforced = boundedCaptureEnforced
        self.lifecycleCleanedUp = lifecycleCleanedUp
        self.samples = samples
    }
}
