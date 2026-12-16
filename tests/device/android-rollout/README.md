# Android physical-device rollout review (issue #10)

Runs the SDK's deployment review end to end on a real Android phone: signed policies, input and output guards, encrypted audit, real memory and battery readings, `LocalModelEvaluation`, `LocalDeploymentReview`, `LocalDeploymentRegression`, and the consented handoff example. Prompts are synthetic. Results are described in [`docs/DEPLOYMENT_REVIEW.md`](../../../docs/DEPLOYMENT_REVIEW.md) §6.

This is a **command-line test harness** run under Android's own runtime (`app_process`). It is not a packaged app, and its evidence is host-reported, not device attestation.

## What it uses (nothing is committed here)

| Part | Pinned identity | Licence |
| --- | --- | --- |
| Runtime | llama.cpp `v1.1.1` (`1579b02545274244eb159d204218d8dfab37baf0`), built with the NDK for `arm64-v8a`, `GGML_CPU_ARM_ARCH=armv8.2-a+dotprod+i8mm`, KleidiAI off | MIT |
| Model A | `HuggingFaceTB/SmolLM2-1.7B-Instruct-GGUF` @ `2d4a76a30b4af41ecd395c35725ac11688d4cfe4`, `smollm2-1.7b-instruct-q4_k_m.gguf`, SHA-256 `decd2598…4f33` | Apache-2.0 |
| Model B | `HuggingFaceTB/SmolLM2-360M-Instruct-GGUF` @ `593b5a2e04c8f3e4ee880263f93e0bd2901ad47f`, `smollm2-360m-instruct-q8_0.gguf`, SHA-256 `48ab3034…0201` | Apache-2.0 |

The runtime adapter starts one `llama-completion` process per request (greedy, seed 1, 8 tokens, 512 context), so each latency includes process start and model load. It normalises the answer to its first word in lower case before the SDK's exact-text check.

## Reproduce

```sh
# 1. Build llama.cpp v1.1.1 for Android (from a llama.cpp checkout at that tag)
cmake -S . -B build-android -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_TOOLCHAIN_FILE="$ANDROID_NDK/build/cmake/android.toolchain.cmake" -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-28 \
  -DGGML_CPU_KLEIDIAI=OFF -DGGML_NATIVE=OFF -DGGML_CPU_ARM_ARCH=armv8.2-a+dotprod+i8mm -DGGML_OPENMP=OFF -DGGML_LLAMAFILE=OFF \
  -DLLAMA_OPENSSL=OFF -DBUILD_SHARED_LIBS=OFF -DLLAMA_BUILD_TESTS=OFF -DLLAMA_BUILD_SERVER=OFF
cmake --build build-android --target llama-completion
llvm-strip -o llama-completion build-android/bin/llama-completion

# 2. Download both GGUF files at the pinned revisions and check their SHA-256, then copy everything to the phone
adb shell mkdir -p /data/local/tmp/federis-rollout
adb push llama-completion /data/local/tmp/federis-rollout/
./push_chunked.sh smollm2-1.7b-instruct-q4_k_m.gguf decd2598bc2c8ed08c19adc3c8fdd461ee19ed5708679d1c54ef54a5a30d4f33
./push_chunked.sh smollm2-360m-instruct-q8_0.gguf 48ab3034d0dd401fbc721eb1df3217902fee7dab9078992d66431f09b7750201

# 3. Build the SDK jars and this harness, convert to DEX and run it on the phone
(cd ../../../packages/android && ./gradlew -PfederisDeveloperPreview=true :core:jar :catalog:jar)
../../../packages/android/gradlew -p . jar runtimeJars
d8 --release --min-api 28 --output runner.jar build/libs/federis-device-rollout.jar build/runtime-jars/*.jar
adb push runner.jar /data/local/tmp/federis-rollout/
adb shell 'CLASSPATH=/data/local/tmp/federis-rollout/runner.jar app_process /system/bin federis.rollout.MainKt \
  --device-profile <non-personal label> --runtime-label llama-cpp-v1.1.1.cpu-armv82-dotprod-i8mm --consent-export yes'
```

`push_chunked.sh` copies a large file in 32 MB pieces with retries and verifies the SHA-256 on the phone. It was needed because the test phone's USB link dropped during long transfers; the run itself used wireless debugging. Use a non-personal device label (model, Android version, build), never a serial number.

## Scenario

| Step | Policy revision | Setup |
| --- | --- | --- |
| Baseline | 1 | 1.7B, 4 threads |
| Candidate A: model downgrade | 2 | 360M, 4 threads |
| Candidate B: runtime change | 3 | 1.7B, 2 threads |
| Stale: policy update during runs | 4 → 5 | 1.7B, 2 threads |
| Stale: candidate policy expires (75 s) | 6 | 1.7B, 2 threads |
| Recovery: baseline re-issued with fresh runs | 7 | 1.7B, 4 threads |
| Consented handoff | — | baseline vs candidate B, zero latency tolerance |

Each step runs the 4-case suite 3 times (2 + 1 for the policy-update step). The results of the run recorded in `results/` are in the deployment review guide.
