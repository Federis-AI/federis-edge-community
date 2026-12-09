package com.federis.edge

/** Host-observed hardware, not proof that a particular inference backend works. */
data class DeviceHardware(
    val cpuCores: Int, val abis: List<String>, val totalRamBytes: Long, val availableRamBytes: Long,
    val glesVersion: Int, val gpuRenderer: String?, val soc: String?,
    val npuVerified: Boolean = false, val verifiedNpuBackends: Set<String> = emptySet(), val cpuFeatures: Set<String> = emptySet()
)
