package com.federis.edge.examples

import com.federis.edge.*
import com.federis.edge.rag.*
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext

/** App supplies a signed coordinator initialized with feature.configuration() and feature.providers().
 * Authorization is resolved by the host, and all embeddings/answers go through the coordinator. */
suspend fun askPrivateDocument(feature: LocalRagFeature, edge: FederisEdge, access: DocumentAccess,
                               documentId: String, documentText: String, question: String): RagAnswer {
    val rag = feature.openSession(edge, access)
    return try {
        rag.index(LocalDocument(documentId, documentText, feature.classification))
        rag.answer(question)
    } finally { withContext(NonCancellable) { rag.close() } }
}
