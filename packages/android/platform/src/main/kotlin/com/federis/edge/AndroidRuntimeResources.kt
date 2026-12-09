package com.federis.edge.android

import android.app.ActivityManager
import android.content.Context
import android.os.BatteryManager
import android.os.Build
import android.os.PowerManager
import android.os.Process
import android.os.SystemClock
import com.federis.edge.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/** CPU percentages are normalized across available logical cores, including the entire host process. */
data class AndroidResourceBudget(
    val minHeapHeadroomBytes: Long = 64L * 1024 * 1024,
    val minSystemAvailableBytes: Long = 512L * 1024 * 1024,
    val maxHeapUsedPercent: Double = 80.0,
    val maxProcessCpuPercent: Double = 75.0,
    val maxThermalStatus: Int = 2,
    val minBatteryPercent: Int = 10,
    val maxGpuPercent: Double? = null,
    val maxNpuPercent: Double? = null,
    val samplingIntervalMs: Long = 500,
    val maxAcceleratorSampleAgeMs: Long = 1000
) {
    init {
        require(minHeapHeadroomBytes >= 0 && minSystemAvailableBytes >= 0)
        require(maxHeapUsedPercent.isFinite() && maxHeapUsedPercent in 1.0..100.0)
        require(maxProcessCpuPercent.isFinite() && maxProcessCpuPercent in 1.0..100.0)
        require(maxThermalStatus in 0..6 && minBatteryPercent in 0..100 && samplingIntervalMs in 100..5000)
        require(listOfNotNull(maxGpuPercent, maxNpuPercent).all { it.isFinite() && it in 0.0..100.0 })
        require(maxAcceleratorSampleAgeMs in 100..5000)
    }
}
/** Host runtime/device telemetry, not inferred from model labels or unavailable vendor counters. */
data class AcceleratorUsage(val gpuPercent: Double?, val npuPercent: Double?, val sampledAtElapsedMillis: Long)
fun interface AcceleratorTelemetry { suspend fun sample(route: Route): AcceleratorUsage }
data class AndroidRuntimePressure(
    val heapHeadroomBytes: Long, val heapUsedPercent: Double,
    val systemAvailableBytes: Long, val systemLowMemory: Boolean,
    val processCpuPercent: Double, val batteryPercent: Int, val thermalStatus: Int?
)

/** Main-safe read-only observations; no hidden worker, permissions, uploads or shared GPU context. */
class AndroidRuntimeResourceProbe(
    context: Context,
    private val budget: AndroidResourceBudget = AndroidResourceBudget(),
    private val accelerators: AcceleratorTelemetry? = null
) : RuntimeResourceProbe {
    private val app = context.applicationContext
    private val manager = app.getSystemService(ActivityManager::class.java)
    private val battery = app.getSystemService(BatteryManager::class.java)
    private val power = app.getSystemService(PowerManager::class.java)
    private val cpuLock = Mutex()
    private var lastCpuMs = -1L
    private var lastWallMs = -1L
    private var cpuPercent = 0.0
    override val samplingIntervalMs: Long get() = budget.samplingIntervalMs
    val monitorsGpuUsage: Boolean get() = budget.maxGpuPercent != null && accelerators != null
    val monitorsNpuUsage: Boolean get() = budget.maxNpuPercent != null && accelerators != null

    override suspend fun current(): ResourceState = withContext(Dispatchers.IO) {
        val runtime = Runtime.getRuntime()
        ResourceState(runtime.maxMemory() - (runtime.totalMemory() - runtime.freeMemory()), batteryPercent())
    }
    suspend fun pressure(): AndroidRuntimePressure = withContext(Dispatchers.IO) {
        val cpu = cpuLock.withLock {
            if (lastCpuMs < 0) { lastCpuMs = Process.getElapsedCpuTime(); lastWallMs = SystemClock.elapsedRealtime(); delay(100) }
            val now = SystemClock.elapsedRealtime()
            if (now - lastWallMs >= 100) {
                val current = Process.getElapsedCpuTime()
                if (current < lastCpuMs) throw EdgeException(Reason.RESOURCE_LIMIT)
                cpuPercent = ((current - lastCpuMs).toDouble() / (now - lastWallMs) / Runtime.getRuntime().availableProcessors().coerceAtLeast(1) * 100).coerceIn(0.0, 100.0)
                lastCpuMs = current; lastWallMs = now
            }
            cpuPercent
        }
        val memory = ActivityManager.MemoryInfo().also { manager.getMemoryInfo(it) }
        val runtime = Runtime.getRuntime()
        val used = runtime.totalMemory() - runtime.freeMemory()
        val thermal = if (Build.VERSION.SDK_INT >= 29) power.currentThermalStatus else null
        AndroidRuntimePressure(runtime.maxMemory() - used, used.toDouble() / runtime.maxMemory() * 100,
            memory.availMem, memory.lowMemory, cpu, batteryPercent(), thermal)
    }
    override suspend fun checkRuntimeResources(route: Route, limits: Limits) {
        val state = pressure()
        if (state.heapHeadroomBytes < maxOf(budget.minHeapHeadroomBytes, limits.minAvailableMemoryBytes) ||
            state.heapUsedPercent > budget.maxHeapUsedPercent || state.systemLowMemory ||
            state.systemAvailableBytes < budget.minSystemAvailableBytes || state.processCpuPercent > budget.maxProcessCpuPercent ||
            state.batteryPercent < maxOf(budget.minBatteryPercent, limits.minBatteryPercent) ||
            state.thermalStatus?.let { it !in 0..6 || it > budget.maxThermalStatus } == true) throw EdgeException(Reason.RESOURCE_LIMIT)
        if (budget.maxGpuPercent != null || budget.maxNpuPercent != null) {
            val sample = accelerators?.sample(route) ?: throw EdgeException(Reason.RESOURCE_LIMIT)
            AcceleratorResourceGuard.checkSample(sample.gpuPercent, sample.npuPercent, sample.sampledAtElapsedMillis,
                SystemClock.elapsedRealtime(), budget.maxGpuPercent, budget.maxNpuPercent, budget.maxAcceleratorSampleAgeMs)
        }
    }
    /** Estimate must include native working buffers, not just the model file. This is not an OS reservation. */
    suspend fun checkModelLoad(estimatedPeakWorkingSetBytes: Long) {
        require(estimatedPeakWorkingSetBytes > 0)
        val state = pressure()
        if (state.systemLowMemory || state.heapHeadroomBytes < budget.minHeapHeadroomBytes ||
            state.heapUsedPercent > budget.maxHeapUsedPercent || state.processCpuPercent > budget.maxProcessCpuPercent ||
            state.batteryPercent < budget.minBatteryPercent || state.thermalStatus?.let { it > budget.maxThermalStatus } == true ||
            state.systemAvailableBytes < budget.minSystemAvailableBytes ||
            estimatedPeakWorkingSetBytes > state.systemAvailableBytes - budget.minSystemAvailableBytes) throw EdgeException(Reason.RESOURCE_LIMIT)
    }
    private fun batteryPercent(): Int {
        val value = battery.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY)
        if (value !in 0..100) throw EdgeException(Reason.RESOURCE_LIMIT)
        return value
    }
}
