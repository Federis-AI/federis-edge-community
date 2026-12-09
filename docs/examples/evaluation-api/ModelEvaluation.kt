package com.federis.edge.examples

import com.federis.edge.*
import com.federis.edge.catalog.*

/** Deterministic/synthetic public cases only. Physical evidence requires separate authorized model/device measurement. */
suspend fun evaluateLocalExample(edge: FederisEdge, feature: LocalFeature, environment: EvaluationEnvironment): LocalEvaluationReport =
    LocalModelEvaluation.run(edge, feature, LocalEvaluationSuite("example", 1, listOf(
        EvaluationCase("extract", "Return only the word apple.", EvaluationExpectation.ExactText("apple")),
        EvaluationCase("blocked", "synthetic-blocked-case", EvaluationExpectation.Denial(Reason.GUARD_BLOCKED))
    )), environment)
