package com.federis.edge.android

import android.content.Context
import android.os.Build
import android.os.SystemClock
import android.os.health.SystemHealthManager
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

enum class GpuHeadroomAvailability { AVAILABLE, TEMPORARILY_UNAVAILABLE, UNSUPPORTED, API_UNAVAILABLE, FAILED }

/** Platform capacity estimate, not GPU utilization or an inference admission credential.
 * The API can return cached readings; observedAt is caller observation time, not a sample timestamp. */
data class GpuHeadroomObservation(val availability: GpuHeadroomAvailability, val headroomPercent: Double?,
                                  val minimumPollingIntervalMillis: Long?, val minimumWindowMillis: Int?,
                                  val maximumWindowMillis: Int?, val observedAtElapsedMillis: Long)

object AndroidGpuHeadroom {
    /** Public Android API 36+; no permissions, sysfs reads, hidden API or persistent polling. */
    suspend fun observe(context: Context): GpuHeadroomObservation = withContext(Dispatchers.IO) {
        fun unavailable(status: GpuHeadroomAvailability) = GpuHeadroomObservation(status,null,null,null,null,SystemClock.elapsedRealtime())
        if (Build.VERSION.SDK_INT < 36) return@withContext unavailable(GpuHeadroomAvailability.API_UNAVAILABLE)
        try {
            val manager = context.applicationContext.getSystemService(SystemHealthManager::class.java)
                ?: return@withContext unavailable(GpuHeadroomAvailability.FAILED)
            val interval = manager.getGpuHeadroomMinIntervalMillis()
            val range = manager.getGpuHeadroomCalculationWindowRange()
            if (interval <= 0 || range.first <= 0 || range.second < range.first) return@withContext unavailable(GpuHeadroomAvailability.FAILED)
            val value = manager.getGpuHeadroom(null).toDouble()
            val status = when { value.isNaN() -> GpuHeadroomAvailability.TEMPORARILY_UNAVAILABLE; value.isFinite() && value in 0.0..100.0 -> GpuHeadroomAvailability.AVAILABLE; else -> GpuHeadroomAvailability.FAILED }
            GpuHeadroomObservation(status,value.takeIf { status==GpuHeadroomAvailability.AVAILABLE },interval,range.first,range.second,SystemClock.elapsedRealtime())
        } catch (e: CancellationException) { throw e }
        catch (_: UnsupportedOperationException) { unavailable(GpuHeadroomAvailability.UNSUPPORTED) }
        catch (_: Exception) { unavailable(GpuHeadroomAvailability.FAILED) }
    }
}
