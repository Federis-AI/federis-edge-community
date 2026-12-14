import Foundation

public enum ScopedLibraryMediaKind: String, Sendable, Codable {
    case image
    case videoFrame
    case scannedPDF
}

public struct ScopedMixedMediaBatchPolicy: Sendable, Equatable {
    public let maxItems: Int
    public let maxVideoFramesPerClip: Int

    public init(maxItems: Int = 32, maxVideoFramesPerClip: Int = 16) throws {
        guard (1...256).contains(maxItems), (1...64).contains(maxVideoFramesPerClip) else {
            throw EdgeError.configInvalid
        }
        self.maxItems = maxItems
        self.maxVideoFramesPerClip = maxVideoFramesPerClip
    }

    public func validate(totalItems: Int, videoFrameCount: Int) throws {
        guard (1...maxItems).contains(totalItems), (0...maxVideoFramesPerClip).contains(videoFrameCount) else {
            throw EdgeError.resourceLimit
        }
    }
}

public enum ScopedMediaSearchMetrics {
    public static func recallAtK(expectedIDs: Set<String>, retrievedIDs: [String], k: Int) -> Double {
        guard !expectedIDs.isEmpty, k > 0 else { return 0.0 }
        let topK = Set(retrievedIDs.prefix(k))
        let hits = expectedIDs.intersection(topK).count
        return Double(hits) / Double(expectedIDs.count)
    }

    public static func ocrWordAccuracy(reference: String, hypothesis: String) -> Double {
        let refWords = normalize(reference)
        let hypWords = normalize(hypothesis)
        guard !refWords.isEmpty else { return hypWords.isEmpty ? 1.0 : 0.0 }
        var dp = Array(0...hypWords.count)
        for i in 1...refWords.count {
            var prev = dp[0]
            dp[0] = i
            for j in 1...hypWords.count {
                let temp = dp[j]
                if refWords[i - 1] == hypWords[j - 1] {
                    dp[j] = prev
                } else {
                    dp[j] = min(prev, dp[j], dp[j - 1]) + 1
                }
                prev = temp
            }
        }
        return max(0.0, 1.0 - Double(dp[hypWords.count]) / Double(refWords.count))
    }

    private static func normalize(_ text: String) -> [String] {
        text.lowercased()
            .components(separatedBy: CharacterSet.alphanumerics.inverted)
            .filter { !$0.isEmpty }
    }
}

public struct ScopedMediaLibraryEvalReport: Sendable, Codable, Equatable {
    public let runID: UUID
    public let deviceModel: String
    public let osVersion: String
    public let indexedItems: Int
    public let indexingLatencyMs: Double
    public let reopenLatencyMs: Double
    public let topKRecall: Double
    public let ocrWordAccuracy: Double
    public let revokedAccessDenied: Bool
    public let deletionVerified: Bool
    public let batchLimitEnforced: Bool

    public init(
        runID: UUID,
        deviceModel: String,
        osVersion: String,
        indexedItems: Int,
        indexingLatencyMs: Double,
        reopenLatencyMs: Double,
        topKRecall: Double,
        ocrWordAccuracy: Double,
        revokedAccessDenied: Bool,
        deletionVerified: Bool,
        batchLimitEnforced: Bool
    ) {
        self.runID = runID
        self.deviceModel = deviceModel
        self.osVersion = osVersion
        self.indexedItems = indexedItems
        self.indexingLatencyMs = indexingLatencyMs
        self.reopenLatencyMs = reopenLatencyMs
        self.topKRecall = topKRecall
        self.ocrWordAccuracy = ocrWordAccuracy
        self.revokedAccessDenied = revokedAccessDenied
        self.deletionVerified = deletionVerified
        self.batchLimitEnforced = batchLimitEnforced
    }
}
