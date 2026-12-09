package com.federis.edge.android

import android.opengl.EGL14
import android.opengl.EGLConfig
import android.opengl.GLES31
import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Runs only in the dedicated instrumentation process. Not an inference runtime or utilization probe. */
internal object GpuComputeFixture {
    fun execute(): String {
        val display = EGL14.eglGetDisplay(EGL14.EGL_DEFAULT_DISPLAY)
        check(display != EGL14.EGL_NO_DISPLAY && EGL14.eglInitialize(display,IntArray(1),0,IntArray(1),0))
        var surface = EGL14.EGL_NO_SURFACE; var context = EGL14.EGL_NO_CONTEXT
        var shader = 0; var program = 0; val buffer = IntArray(1)
        try {
            check(EGL14.eglBindAPI(EGL14.EGL_OPENGL_ES_API))
            val configs = arrayOfNulls<EGLConfig>(1); val count = IntArray(1)
            val attrs = intArrayOf(EGL14.EGL_SURFACE_TYPE,EGL14.EGL_PBUFFER_BIT,EGL14.EGL_RENDERABLE_TYPE,0x40,EGL14.EGL_NONE)
            check(EGL14.eglChooseConfig(display,attrs,0,configs,0,1,count,0) && count[0]>0)
            val config=checkNotNull(configs[0])
            surface=EGL14.eglCreatePbufferSurface(display,config,intArrayOf(EGL14.EGL_WIDTH,1,EGL14.EGL_HEIGHT,1,EGL14.EGL_NONE),0)
            context=EGL14.eglCreateContext(display,config,EGL14.EGL_NO_CONTEXT,intArrayOf(EGL14.EGL_CONTEXT_CLIENT_VERSION,3,EGL14.EGL_NONE),0)
            check(surface!=EGL14.EGL_NO_SURFACE && context!=EGL14.EGL_NO_CONTEXT && EGL14.eglMakeCurrent(display,surface,surface,context))
            val renderer=checkNotNull(GLES31.glGetString(GLES31.GL_RENDERER)); check(renderer.isNotBlank())
            shader=GLES31.glCreateShader(GLES31.GL_COMPUTE_SHADER); check(shader!=0)
            GLES31.glShaderSource(shader,"#version 310 es\nlayout(local_size_x=4) in; layout(std430,binding=0) buffer Data { uint v[]; }; void main(){ uint i=gl_GlobalInvocationID.x; v[i]=v[i]*2u+1u; }")
            GLES31.glCompileShader(shader); val ok=IntArray(1); GLES31.glGetShaderiv(shader,GLES31.GL_COMPILE_STATUS,ok,0); check(ok[0]==1)
            program=GLES31.glCreateProgram(); GLES31.glAttachShader(program,shader); GLES31.glLinkProgram(program); GLES31.glGetProgramiv(program,GLES31.GL_LINK_STATUS,ok,0); check(ok[0]==1)
            val data=ByteBuffer.allocateDirect(16).order(ByteOrder.nativeOrder()).apply { asIntBuffer().put(intArrayOf(1,2,3,4)) }
            GLES31.glGenBuffers(1,buffer,0); GLES31.glBindBuffer(GLES31.GL_SHADER_STORAGE_BUFFER,buffer[0]); GLES31.glBufferData(GLES31.GL_SHADER_STORAGE_BUFFER,16,data,GLES31.GL_DYNAMIC_COPY)
            GLES31.glBindBufferBase(GLES31.GL_SHADER_STORAGE_BUFFER,0,buffer[0]); GLES31.glUseProgram(program); GLES31.glDispatchCompute(1,1,1)
            GLES31.glMemoryBarrier(GLES31.GL_SHADER_STORAGE_BARRIER_BIT or GLES31.GL_BUFFER_UPDATE_BARRIER_BIT); GLES31.glFinish()
            val mapped=GLES31.glMapBufferRange(GLES31.GL_SHADER_STORAGE_BUFFER,0,16,GLES31.GL_MAP_READ_BIT) as? ByteBuffer ?: error("GPU result mapping failed")
            val result=IntArray(4); mapped.order(ByteOrder.nativeOrder()).asIntBuffer().get(result); check(GLES31.glUnmapBuffer(GLES31.GL_SHADER_STORAGE_BUFFER))
            check(result.contentEquals(intArrayOf(3,5,7,9)) && GLES31.glGetError()==GLES31.GL_NO_ERROR)
            return renderer
        } finally {
            if(context!=EGL14.EGL_NO_CONTEXT) { if(buffer[0]!=0) GLES31.glDeleteBuffers(1,buffer,0); if(program!=0) GLES31.glDeleteProgram(program); if(shader!=0) GLES31.glDeleteShader(shader) }
            EGL14.eglMakeCurrent(display,EGL14.EGL_NO_SURFACE,EGL14.EGL_NO_SURFACE,EGL14.EGL_NO_CONTEXT)
            if(context!=EGL14.EGL_NO_CONTEXT) EGL14.eglDestroyContext(display,context)
            if(surface!=EGL14.EGL_NO_SURFACE) EGL14.eglDestroySurface(display,surface)
            EGL14.eglTerminate(display)
        }
    }
}
