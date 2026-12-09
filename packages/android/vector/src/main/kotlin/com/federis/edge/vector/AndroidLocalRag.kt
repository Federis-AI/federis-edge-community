package com.federis.edge.vector

import android.content.Context
import com.federis.edge.FederisEdge
import com.federis.edge.ModelProvider
import com.federis.edge.ProviderKind
import com.federis.edge.rag.*
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext

/** IDs identify one app-owned user/security domain; they are not authentication claims. */
data class AndroidRagConfig(
    val databaseId: String,
    val collectionId: String = "documents",
    val embeddingRoute: String = "local-embedding",
    val answerRoute: String = "local-slm",
    val purpose: String = "local-document-qa",
    val classification: String = "private",
    val ragLimits: RagLimits = RagLimits(maxIndexBytes = 1_048_576),
    val storageLimits: RagStorageLimits = RagStorageLimits(),
    val databaseLimits: VectorDatabaseLimits = VectorDatabaseLimits()
) {
    init {
        require(databaseId.matches(Regex("[A-Za-z0-9_-]{1,32}")) && collectionId.matches(Regex("[A-Za-z0-9_-]{1,32}")))
        require(embeddingRoute.isNotBlank() && answerRoute.isNotBlank() && purpose.isNotBlank() && classification.isNotBlank())
    }
}

/**
 * Lifecycle owner for persistent local document QA. Owns only its collection/database, not the
 * shared governance coordinator or model runtimes. Closing retains encrypted data; clear deletes
 * authorized documents. Use AndroidVectorDatabase.uninstall for explicit database/key removal.
 */
class AndroidLocalRag private constructor(private val rag: LocalRag, private val database: AndroidVectorDatabase) {
    suspend fun index(document: LocalDocument): RagIndexStats = rag.index(document)
    suspend fun answer(question: String): RagAnswer = rag.answer(question)
    suspend fun search(question: String): List<RagSource> = rag.search(question)
    suspend fun remove(documentId: String): RagIndexStats = rag.remove(documentId)
    suspend fun clear() = rag.clear()
    suspend fun indexStats(): RagIndexStats = rag.indexStats()
    suspend fun close() = withContext(NonCancellable) {
        try { rag.close() } finally { database.close() }
    }

    companion object {
        /** Providers must already be registered behind exact signed LOCAL routes in edge. */
        suspend fun open(
            context: Context,
            edge: FederisEdge,
            embedding: LocalEmbeddingProvider,
            answerProvider: ModelProvider,
            config: AndroidRagConfig,
            databaseAccess: VectorDatabaseAccess,
            documentAccess: DocumentAccess
        ): AndroidLocalRag {
            require(answerProvider.descriptor.kind == ProviderKind.LOCAL)
            val identity = RagIndexIdentity(embedding.descriptor.id, embedding.descriptor.modelId, embedding.dimensions,
                config.purpose, config.classification, config.ragLimits.chunkCodePoints, config.ragLimits.overlapCodePoints)
            val database = AndroidVectorDatabase.install(context.applicationContext, config.databaseId, databaseAccess, config.databaseLimits)
            var collection: LocalVectorCollection? = null
            var owner: LocalRag? = null
            try {
                collection = if (config.collectionId in database.listCollections()) database.openCollection(config.collectionId, identity)
                    else database.createCollection(config.collectionId, identity, config.storageLimits)
                owner = LocalRag(edge, config.embeddingRoute, embedding.descriptor, embedding.dimensions,
                    config.answerRoute, answerProvider.descriptor, config.purpose, config.classification,
                    documentAccess, config.ragLimits, collection)
                currentCoroutineContext().ensureActive()
                return AndroidLocalRag(owner, database)
            } catch (failure: Throwable) {
                withContext(NonCancellable) {
                    try { if (owner != null) owner.close() else collection?.close() } finally { database.close() }
                }
                throw failure
            }
        }
    }
}
