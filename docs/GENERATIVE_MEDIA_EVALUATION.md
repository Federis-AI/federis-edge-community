# Generative media host adapter: feasibility study

Status: **draft for maintainer review** · Tracks [#12](https://github.com/Federis-AI/federis-edge-community/issues/12) · Android/JVM prototype only · No device results yet

This study looks at one narrow workload, on-device **image upscaling** (super-resolution), before any wider generative-media work. Upscaling has a fixed input and output shape, an exact output size, no text prompt and a bounded runtime. That makes it the smallest image-out workload that still exercises the parts the SDK lacks today: governing a **non-text output** and the large memory and accelerator footprint of image models. Text-to-image is assessed only as a later step.

## 1. Runtime and model candidates

Terms below were read from each project's own licence file, model card or documentation on 2026-12-14. Anything not confirmed from a primary source is marked **unverified**. This is an engineering survey, not legal advice. As [DEPENDENCY_INTEGRATION.md](DEPENDENCY_INTEGRATION.md) requires, the host must review the exact runtime and model terms before distributing them.

### Runtimes (no weights included)

| Runtime | Licence | Notes | Source |
| --- | --- | --- | --- |
| LiteRT | Apache-2.0 | Keep its NOTICE; already the SDK's optional reference runtime path | [LICENSE](https://github.com/google-ai-edge/LiteRT/blob/main/LICENSE) |
| ONNX Runtime (Mobile) | MIT | Android and iOS packages | [LICENSE](https://github.com/microsoft/onnxruntime/blob/main/LICENSE) |
| ncnn | BSD-3-Clause | Bundles some zlib and BSD-2-Clause files with their own notices | [LICENSE.txt](https://github.com/Tencent/ncnn/blob/master/LICENSE.txt) |
| Core ML | Apple system framework (iOS 11+) | Nothing to redistribute; converted models keep the source weights' terms | [Apple docs](https://developer.apple.com/documentation/coreml) |
| stable-diffusion.cpp | MIT | Text-to-image only; you bring your own checkpoint | [LICENSE](https://github.com/leejet/stable-diffusion.cpp/blob/master/LICENSE) |
| MediaPipe Image Generator | Apache-2.0 code | Shipped no weights and expected SD 1.5-format checkpoints; its page now redirects away, so **treat it as deprecated** | [archived docs](https://web.archive.org/web/2025/https://ai.google.dev/edge/mediapipe/solutions/vision/image_generator) |

### Upscaling models

| Model | Code / weights terms | Training data | Source |
| --- | --- | --- | --- |
| FSRCNN (OpenCV `dnn_superres`, ~40 KB) | Apache-2.0 repo with the weights committed in it; no separate weights licence | T91, then General100: terms **unverified** | [Saafke/FSRCNN_Tensorflow](https://github.com/Saafke/FSRCNN_Tensorflow), [OpenCV README](https://github.com/opencv/opencv_contrib/blob/4.x/modules/dnn_superres/README.md) |
| ESPCN, EDSR, LapSRN (OpenCV `dnn_superres`) | Apache-2.0 repos with the weights committed in them | DIV2K: "academic research purpose only" | [fannymonori/TF-ESPCN](https://github.com/fannymonori/TF-ESPCN), [Saafke/EDSR_Tensorflow](https://github.com/Saafke/EDSR_Tensorflow), [fannymonori/TF-LapSRN](https://github.com/fannymonori/TF-LapSRN), [DIV2K](https://data.vision.ee.ethz.ch/cvl/DIV2K/) |
| esrgan-tf2 (Kaggle Models) | MIT, as listed on Kaggle | Bicubically downsampled DIV2K (research-only) | [Kaggle](https://www.kaggle.com/models/kaggle/esrgan-tf2), [captain-pool/GSOC](https://github.com/captain-pool/GSOC) |
| Real-ESRGAN | BSD-3-Clause code; no weights-specific terms (coverage by the repo licence is an inference) | DF2K (DIV2K + Flickr2K) + OST; Flickr2K/OST terms **unverified**; `realesr-general-x4v3` data undocumented | [LICENSE](https://github.com/xinntao/Real-ESRGAN/blob/master/LICENSE), [Training.md](https://github.com/xinntao/Real-ESRGAN/blob/master/docs/Training.md) |
| SwinIR | Apache-2.0 code (also asks you to follow the Swin Transformer and KAIR licences); no weights-specific terms | DIV2K, Flickr2K; large models add FFHQ and Manga109 (terms **unverified** here) | [SwinIR](https://github.com/JingyunLiang/SwinIR) |

### Text-to-image (for later)

Stable Diffusion v1.5 is `creativeml-openrail-m`. Its paragraphs 4–5 require the Attachment A use restrictions to be included "as an enforceable provision" in any agreement governing use or distribution, and passed on to every downstream user ([licence](https://github.com/CompVis/stable-diffusion/blob/main/LICENSE), [model card](https://huggingface.co/stable-diffusion-v1-5/stable-diffusion-v1-5)). A governance SDK cannot satisfy that on the app's behalf, which is one reason text-to-image is deferred.

### Finding

**No small upscaling model was found whose code, weights *and* training data are all verifiably clear for commercial redistribution.** Every permissively licensed checkpoint checked was trained on DIV2K, which is research-only. Whether that restriction carries over to the weights is a legal question for the maintainers' counsel, not something this study can settle. FSRCNN is the least encumbered candidate if T91/General100 terms check out. Otherwise the realistic route is a host-trained model on owned or licensed data, run on LiteRT, ONNX Runtime, ncnn or Core ML.

**Proposed pair for the first device run:** LiteRT (Android) and Core ML (iOS) with an FSRCNN ×2 checkpoint, for **internal benchmarking only**, until its dataset terms are confirmed.

## 2. Governed contract

The prototype is [`docs/examples/media-api/LocalImageUpscale.kt`](examples/media-api/LocalImageUpscale.kt). It is built only on the existing public API (`LocalFeature`, `ModelProvider`, `Rgb24Image`, `ImageContentGuard`), so it needs no change to `core` or the public API baseline. If maintainers want it promoted, the same shape can move next to `LocalImageFeature` and get a Swift twin in `LocalMedia.swift`.

### Input

| Rule | Enforced where |
| --- | --- |
| Host-decoded packed RGB8 only; no encoded image parsing in the SDK | `Rgb24Image` constructor |
| Input ≤ 1024×1024 and ≤ 262,144 pixels, and the **output** after scaling must also fit those bounds (2× ⇒ ≤ 65,536 input pixels) | `Rgb24Image`, then `GovernedImageUpscale.upscale` before staging |
| Explicit per-call consent; nothing is staged without it | `upscale(…, consent)` |
| One active request per feature | one-use ticket (`RESOURCE_LIMIT` otherwise) |
| Mandatory host `ImageContentGuard` on the source pixels, run inside the signed invocation | provider adapter |
| Text guards see only an opaque `image-in-<uuid>` ticket, never pixels | same pattern as `LocalImageFeature` |

### Output

| Rule | Enforced where |
| --- | --- |
| Output must be exactly `factor ×` the input in both dimensions (`factor` fixed at 2–4 at construction) | provider adapter → `RESOURCE_LIMIT` |
| Mandatory host `ImageOutputGuard(source, output)` on generated pixels; a failure maps to `GUARD_UNAVAILABLE`, a refusal to `GUARD_BLOCKED` | provider adapter, before the receipt |
| The provider's only text is an opaque `image-out-<uuid>` ticket, which still passes the policy's text output guards | coordinator |
| Pixels are released only for `Completion.Approved` whose text is that ticket and whose provider and model match the route; otherwise `POLICY_DENIED` | `GovernedImageUpscale.upscale` |
| Pixels held by the feature are cleared on every exit path | `finally` |

Because the image guards and dimension check run **inside** `ModelProvider.execute`, every denial goes through the coordinator's normal path: a sanitized `Reason` and a `terminal` audit event with the policy revision, provider and model. Runtime exceptions are reported as `PROVIDER_UNAVAILABLE` with no runtime text.

### Resources

- The signed `Limits.timeoutMs` deadline bounds the runtime. A runtime that ignores cancellation is still abandoned and nothing is released (`DEADLINE_EXCEEDED`).
- The policy's `minAvailableMemoryBytes`, `minBatteryPercent` and the host's `RuntimeResourceProbe` (including `AcceleratorResourceGuard` GPU/NPU budgets) apply unchanged, before and during inference.
- `maxOutputTokens`/`maxOutputBytes` bound only the ticket text. Pixel output is bounded by the dimension rules above (≤ 786,432 bytes).
- No download, no network and no cloud fallback: the route must be `LOCAL` with no endpoint (`LocalFeature` enforces this).

### Checks added

`packages/android/checks/…/Checks.kt` has two new checks (214 in total, all passing):

1. **Approved path:** consent and size refusals run nothing and write no audit. A 1×1 → 2×2 image passes both image guards once. Text guards see only `image-in-`/`image-out-` tickets. The audit is exactly `preflight ALLOWED` → `terminal ALLOWED`. A forged ticket and an SDK without this adapter are both denied.
2. **Fail-closed denials:** each denial is audited with its reason and returns no pixels: input guard refusal (runtime not called), input guard failure, output guard refusal, output guard failure, wrong output dimensions, runtime exception, text-output guard block, and deadline expiry.

I also checked that the tests have teeth: with the output-guard call bypassed, the suite fails.

## 3. Threat notes

- **Prompt-free does not mean content-free.** An upscaler can sharpen content an input guard allowed at low resolution, such as text in a photo, so the output guard gets both images.
- **Decoding stays with the host.** Encoded formats such as JPEG, PNG and HEIC are a parser attack surface, and the SDK contract stays raw-pixel only.
- **Model honesty is not assumed.** Exact-size checking and the output guard are the only things trusted about the runtime's result.
- **Text-to-image adds a prompt channel.** Prompts would go through the normal text input guards, but output guarding needs a real image classifier from the host. The SDK should not imply it supplies one.

## 4. Feasibility

| Question | Finding |
| --- | --- |
| Can image output be governed without a core API change? | **Yes** for a one-shot image-to-image adapter: see the prototype and checks. |
| Is a core change still worth it? | Probably later: a first-class `Completion` variant for binary output would remove the ticket indirection and make Swift parity simpler. Not needed for the evaluation. |
| Is upscaling viable within current `Rgb24Image` bounds? | Yes for 2× up to 256×256 and 4× up to 128×128 inputs. Larger tiles need either a raised bound or host-side tiling, which is a policy decision for maintainers. |
| Is text-to-image viable now? | Not as a first step: model terms carry use restrictions (see §1), memory needs are multi-GB, and output guarding requires a host image classifier. |
| Swift / iOS | Not prototyped; this environment has no Swift toolchain. The same ticket design ports onto `LocalMedia.swift`. |

## 5. Device benchmark protocol (results pending)

**No device measurements have been made for this study.** The protocol below is what a contributor with hardware should run. Record "not run" rather than estimate.

- **Workload:** synthetic only (generated gradients, checkerboards and rendered text on flat colour), 128×128 → 256×256 at 2×, 20 warm-up runs then 100 measured runs.
- **Baseline:** `NearestNeighbourUpscaleRuntime` (model-free CPU) through the same governed path, to isolate SDK overhead from model cost.
- **Per run:** end-to-end `upscale` latency, runtime-only latency, peak resident memory, battery/thermal state before and after, the backend actually used (corroborated with platform telemetry, as in #5), and the outcome reason.
- **Identity:** device model, OS build, SDK commit, runtime name and version, model file SHA-256 and licence, and policy revision.
- **Negative cases on device:** deadline under thermal throttling, memory floor denial, output-guard denial, and cancellation mid-inference with no pixels released.

| Device | OS | Runtime / backend | Model (SHA-256) | p50 / p95 latency | Peak RSS | Outcome |
| --- | --- | --- | --- | --- | --- | --- |
| *not run* | | | | | | |

## 6. Recommendation

1. Accept the contract in §2 as the bounded generative-media shape and keep it in `docs/examples` until device evidence exists.
2. Pick one runtime/model pair from §1 whose code, weights **and training data** terms allow redistribution, then run §5 on at least one Android and one iOS device.
3. Defer text-to-image until a host-supplied image classifier guard and a terms review of a specific checkpoint exist.
