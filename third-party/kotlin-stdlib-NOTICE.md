# Kotlin standard library 2.4.0 — component attribution and review

Maven declares Apache-2.0; upstream also identifies third-party portions. The pinned JVM JAR SHA-256 is `ccb14ff83fabcb11458b798dbc9824748ccdffeec79c9aba789e6ed1cda86b1c`. No Kotlin dependency JAR is vendored in the Federis distribution; resolution is through Maven metadata. The source inventory identifies the following JVM/common portions (retain applicable notices for redistributed/inlined code):

- Kotlin: JetBrains s.r.o. and Kotlin Programming Language contributors, Apache-2.0. [Exact license](https://github.com/JetBrains/kotlin/blob/v2.4.0/license/LICENSE.txt).
- Collections: derived from GWT, Copyright 2007–08 Google Inc., Apache-2.0. [Retained license](kotlin-gwt-LICENSE.txt); [upstream](https://github.com/JetBrains/kotlin/blob/v2.4.0/license/third_party/gwt_license.txt).
- Unsigned JVM functions: derived from Guava, Copyright 2011 The Guava Authors, Apache-2.0. [Retained license](kotlin-guava-LICENSE.txt); [upstream](https://github.com/JetBrains/kotlin/blob/v2.4.0/license/third_party/guava_license.txt).
- Time code: Copyright 2007-present Stephen Colebourne & Michael Nascimento Santos, BSD-3-Clause; [license text](BSD-3-Clause-ThreeTenBP.txt).
- JVM inverse hyperbolic functions: derived from Boost special math functions, Copyright Eric Ford & Hubert Holin 2001, BSL-1.0; [license text](BSL-1.0.txt). Exact JVM bytecode contains the three functions in `kotlin.math.MathKt__MathJVMKt`. Owner approved 3 December 2026 solely for this exact pinned JVM JAR and reviewed Boost-derived functions. This does not approve other BSL components/versions, change third-party obligations or authorize publication.

Source: [versioned Kotlin inventory](https://github.com/JetBrains/kotlin/blob/v2.4.0/license/README.md) and [MathJVM.kt](https://github.com/JetBrains/kotlin/blob/v2.4.0/libraries/stdlib/jvm/src/kotlin/util/MathJVM.kt). The upstream inventory also covers other platforms, compiler and tests; they are not all part of this JVM runtime artifact. Do not infer a full component license conclusion from the Maven declaration alone.
