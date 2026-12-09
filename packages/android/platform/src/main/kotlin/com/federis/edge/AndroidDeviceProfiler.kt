package com.federis.edge.android

import android.app.ActivityManager
import android.content.Context
import android.os.Build
import com.federis.edge.DeviceHardware
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File

/** Read-only observations; never initializes/terminates a shared GPU context or guesses NPU access. */
object AndroidDeviceProfiler {
    suspend fun inspect(context: Context): DeviceHardware = withContext(Dispatchers.IO) {
        val manager = context.applicationContext.getSystemService(ActivityManager::class.java)
        val memory = ActivityManager.MemoryInfo().also(manager::getMemoryInfo)
        val processAbis = if (android.os.Process.is64Bit()) Build.SUPPORTED_64_BIT_ABIS else Build.SUPPORTED_32_BIT_ABIS
        DeviceHardware(Runtime.getRuntime().availableProcessors(), processAbis.toList(),
            memory.totalMem, memory.availMem, manager.deviceConfigurationInfo.reqGlEsVersion,
            publicGpuName(), if (Build.VERSION.SDK_INT >= 31) "${Build.SOC_MANUFACTURER} ${Build.SOC_MODEL}" else Build.HARDWARE,
            cpuFeatures = cpuFeatures())
    }
    private fun publicGpuName(): String? = try {
        // Optional vendor sysfs observation. Access varies; absence is explicitly unknown.
        File("/sys/class/kgsl/kgsl-3d0/gpu_model").inputStream().use {
            val buffer = ByteArray(160); val count = it.read(buffer)
            if (count > 0) String(buffer, 0, count, Charsets.UTF_8).trim().takeIf(String::isNotBlank) else null
        }
    } catch (_: Exception) { null }
    private fun cpuFeatures(): Set<String> = try {
        File("/proc/cpuinfo").inputStream().use {
            val buffer = ByteArray(32_768); val count = it.read(buffer)
            if (count < 0 || count == buffer.size) emptySet() else String(buffer, 0, count, Charsets.UTF_8).lineSequence()
                .filter { line -> line.startsWith("Features") || line.startsWith("flags") }
                .map { line -> line.substringAfter(':').trim().split(Regex("\\s+")).filter(String::isNotBlank).toSet() }
                .toList().reduceOrNull { common, features -> common.intersect(features) }.orEmpty()
        }
    } catch (_: Exception) { emptySet() }
}
