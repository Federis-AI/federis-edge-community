import Foundation
import FederisEdge

struct ScopedMixedMediaBatchPolicy: Sendable, Equatable {
    let maxItems: Int
    let maxVideoFramesPerClip: Int

    init(maxItems: Int = 32, maxVideoFramesPerClip: Int = 16) throws {
        guard (1...256).contains(maxItems), (1...64).contains(maxVideoFramesPerClip) else {
            throw EdgeError.configInvalid
        }
        self.maxItems = maxItems
        self.maxVideoFramesPerClip = maxVideoFramesPerClip
    }

    func validate(totalItems: Int, videoFrameCount: Int) throws {
        guard (1...maxItems).contains(totalItems), (0...maxVideoFramesPerClip).contains(videoFrameCount),
              videoFrameCount <= totalItems else {
            throw EdgeError.resourceLimit
        }
    }
}

enum ScopedMediaSearchMetrics {
    static func recallAtK(expectedIDs: Set<String>, retrievedIDs: [String], k: Int) -> Double {
        guard !expectedIDs.isEmpty, k > 0 else { return 0.0 }
        let topK = Set(retrievedIDs.prefix(k))
        let hits = expectedIDs.intersection(topK).count
        return Double(hits) / Double(expectedIDs.count)
    }

    static func ocrWordAccuracy(reference: String, hypothesis: String) -> Double {
        let refWords = normalize(reference)
        let hypWords = normalize(hypothesis)
        guard !refWords.isEmpty else { return hypWords.isEmpty ? 1.0 : 0.0 }
        guard !hypWords.isEmpty else { return 0.0 }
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
