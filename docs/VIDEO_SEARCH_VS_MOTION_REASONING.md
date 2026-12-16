# Sampled Video Search vs. Motion Reasoning

Federis Edge separates **sampled video search** from **motion reasoning** so host apps and reviewers know what each pipeline guarantees and where its limits are.

## Sampled Video Search
- **How it works:** The host extracts discrete keyframe or periodic `RGB24` image frames at explicit millisecond offsets (`offsetMilliseconds`) and indexes each frame independently as a visual embedding (`ScopedDirectVisualIndex` on Swift, `DirectMediaSearch` / `VisualEmbeddingFeature` on Android).
- **What it answers:** *"Which clip and timestamp visually resembles this query?"* — e.g., locating a scene, object, slide, or whiteboard frame by cosine similarity (`top-k` retrieval).
- **Bounds & privacy:** No raw video file or pixel buffer is retained in the encrypted index; only bounded, normalized embedding vectors, document IDs, and millisecond offsets are persisted, subject to `ScopedDocumentAccess` / `DocumentAccess` ACLs.
- **Limitations:** Each frame is embedded in isolation. Sampled video search cannot distinguish directionality (opening vs. closing a door), temporal order, or velocity/trajectory across frames.

## Motion Reasoning
- **How it works:** Swift's `ScopedContinuousVideoAnalyzer` loads an ordered list of host-supplied frame offsets and runs each frame through the signed image route. It returns timestamped `ScopedVideoObservation` values that the host can compare to reason about changes.
- **What it answers:** *"What happened across these consecutive frames?"* — e.g., whether an object moved, a gesture occurred, or a state changed between `t0` and `t1`.
- **Bounds & privacy:** The analyzer bounds frame count and offsets and enforces a cooperative deadline. The image route bounds frame size, and the analyzer rechecks consent, access, and policy revision during the operation.
- **When to use which:** Use **sampled video search** for fast, persistent, index-backed retrieval across larger local libraries; use **motion reasoning** only for bounded, short-window temporal analysis on already-selected clips.
