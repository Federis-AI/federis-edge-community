package com.federis.edge.android

import android.os.Build
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext

/** Result of [AndroidPerformanceCalibrator.measure]; convert to a catalog DevicePerformanceProfile in the host. */
data class AndroidPerformanceCalibration(val deviceFingerprint: String, val memoryBandwidthBytesPerSecond: Long, val measuredAtMillis: Long, val workers: Int)

/**
 * Explicit, bounded, offline memory-bandwidth measurement. Copies heap buffers on parallel workers
 * for about [durationMillis] and reports bytes read plus written per second. It allocates at most
 * 1/8 of the app heap, is cancellable, and stores nothing; the host decides when to run and cache it.
 */
object AndroidPerformanceCalibrator {
    suspend fun measure(durationMillis: Long = 1_500, maxWorkers: Int = 4, clockMillis: () -> Long = System::currentTimeMillis): AndroidPerformanceCalibration {
        require(durationMillis in 200..5_000 && maxWorkers in 1..8)
        val workers = minOf(maxWorkers, Runtime.getRuntime().availableProcessors()).coerceAtLeast(1)
        // Two buffers per worker, bounded by an eighth of the heap and 16 MiB each.
        val bufferBytes = minOf(16L shl 20, Runtime.getRuntime().maxMemory() / 8 / (2L * workers)).toInt().coerceAtLeast(1 shl 20)
        val bytes = withContext(Dispatchers.Default) { coroutineScope {
            val started = System.nanoTime(); val budget = durationMillis * 1_000_000
            (0 until workers).map { async {
                val source = ByteArray(bufferBytes) { it.toByte() }; val target = ByteArray(bufferBytes); var copied = 0L
                while (System.nanoTime() - started < budget) { ensureActive(); System.arraycopy(source, 0, target, 0, bufferBytes); copied += 2L * bufferBytes }
                copied
            } }.awaitAll().sum() to (System.nanoTime() - started)
        } }
        val perSecond = (bytes.first.toDouble() * 1_000_000_000 / bytes.second.coerceAtLeast(1)).toLong()
        check(perSecond > 0) { "Calibration produced no measurement" }
        return AndroidPerformanceCalibration(Build.FINGERPRINT.orEmpty().ifBlank { "unknown" }, perSecond, clockMillis(), workers)
    }
}
