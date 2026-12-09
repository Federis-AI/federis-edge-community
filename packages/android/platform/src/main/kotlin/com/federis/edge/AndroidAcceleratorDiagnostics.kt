package com.federis.edge.android

import android.content.Context
import android.content.pm.PackageManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import com.federis.edge.*

/** Advertised device capabilities only, not proof of an inference driver, model or utilization. */
data class AndroidAcceleratorProfile(val soc: String?, val gpuRenderer: String?, val glesVersion: Int,
                                     val vulkanVersion: Int?, val vulkanLevel: Int?, val vulkanComputeAdvertised: Boolean,
                                     val cpuFeatures: Set<String>) {
    val glesComputeAdvertised: Boolean get() = glesVersion >= 0x00030001
}

object AndroidAcceleratorDiagnostics {
    suspend fun inspect(context: Context): AndroidAcceleratorProfile = withContext(Dispatchers.IO) {
        val hardware = AndroidDeviceProfiler.inspect(context)
        val pm = context.applicationContext.packageManager
        fun version(name: String) = pm.systemAvailableFeatures.firstOrNull { it.name == name }?.version
        AndroidAcceleratorProfile(hardware.soc,hardware.gpuRenderer,hardware.glesVersion,
            version(PackageManager.FEATURE_VULKAN_HARDWARE_VERSION),version(PackageManager.FEATURE_VULKAN_HARDWARE_LEVEL),
            pm.hasSystemFeature(PackageManager.FEATURE_VULKAN_HARDWARE_COMPUTE),hardware.cpuFeatures)
    }
    /** Explicit accelerator admission for independently reviewed host runtimes. Never equate advertised hardware with fresh telemetry. */
    suspend fun requireGpuAdmission(resources: AndroidRuntimeResourceProbe, route: Route, limits: Limits) {
        if(route.kind != ProviderKind.LOCAL || !resources.monitorsGpuUsage) throw EdgeException(Reason.RESOURCE_LIMIT)
        resources.checkRuntimeResources(route,limits)
    }
    suspend fun requireNpuAdmission(resources: AndroidRuntimeResourceProbe, route: Route, limits: Limits) {
        if(route.kind != ProviderKind.LOCAL || !resources.monitorsNpuUsage) throw EdgeException(Reason.RESOURCE_LIMIT)
        resources.checkRuntimeResources(route,limits)
    }
}
