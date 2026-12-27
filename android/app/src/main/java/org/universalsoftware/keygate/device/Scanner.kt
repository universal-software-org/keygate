package org.universalsoftware.keygate.device

import android.annotation.SuppressLint
import android.content.Context
import android.graphics.ImageFormat
import android.hardware.camera2.CameraAccessException
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CaptureRequest
import android.hardware.camera2.params.OutputConfiguration
import android.hardware.camera2.params.SessionConfiguration
import android.media.Image
import android.media.ImageReader
import android.os.Handler
import android.os.HandlerThread
import android.util.Size
import android.view.Surface
import android.view.SurfaceHolder
import android.view.SurfaceView

/**
 * The back camera shown in `preview`, each frame looked at for a QR code. Camera2 directly, so that the scan needs no
 * further library. `start` and `stop` on the main thread; `found` is called on it.
 */
class Scanner(private val context: Context, private val found: (String) -> Unit, private val failed: () -> Unit) {
    private var thread: HandlerThread? = null
    private var camera: CameraDevice? = null
    private var reader: ImageReader? = null
    private var stopped = false

    fun preview(): SurfaceView {
        val view = SurfaceView(context)
        view.holder.setFixedSize(SIZE.width, SIZE.height)
        view.holder.addCallback(object : SurfaceHolder.Callback {
            override fun surfaceCreated(holder: SurfaceHolder) = start(holder.surface)
            override fun surfaceChanged(holder: SurfaceHolder, format: Int, width: Int, height: Int) {}
            override fun surfaceDestroyed(holder: SurfaceHolder) = stop()
        })
        return view
    }

    // The caller asked for the permission before it made the preview.
    @SuppressLint("MissingPermission")
    private fun start(surface: Surface) {
        stopped = false
        val manager = context.getSystemService(CameraManager::class.java)
        val worker = HandlerThread("camera").apply { start() }
        thread = worker
        val handler = Handler(worker.looper)
        val frames = ImageReader.newInstance(SIZE.width, SIZE.height, ImageFormat.YUV_420_888, 2)
        reader = frames
        frames.setOnImageAvailableListener({ it.acquireLatestImage()?.use(::look) }, handler)
        try {
            val id = manager.cameraIdList.firstOrNull {
                manager.getCameraCharacteristics(it)[CameraCharacteristics.LENS_FACING] ==
                    CameraCharacteristics.LENS_FACING_BACK
            } ?: manager.cameraIdList.firstOrNull() ?: return failed()
            manager.openCamera(id, context.mainExecutor, opened(surface, frames.surface, handler))
        } catch (e: CameraAccessException) {
            failed()
        }
    }

    private fun opened(shown: Surface, looked: Surface, handler: Handler) = object : CameraDevice.StateCallback() {
        override fun onOpened(device: CameraDevice) {
            if (stopped) return device.close()
            camera = device
            val outputs = listOf(OutputConfiguration(shown), OutputConfiguration(looked))
            val callback = object : CameraCaptureSession.StateCallback() {
                override fun onConfigured(session: CameraCaptureSession) {
                    if (stopped) return
                    val request = device.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW).apply {
                        addTarget(shown)
                        addTarget(looked)
                        set(CaptureRequest.CONTROL_AF_MODE, CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE)
                    }
                    try {
                        session.setRepeatingRequest(request.build(), null, handler)
                    } catch (e: CameraAccessException) {
                        failed()
                    }
                }

                override fun onConfigureFailed(session: CameraCaptureSession) = failed()
            }
            try {
                val config = SessionConfiguration(SessionConfiguration.SESSION_REGULAR, outputs, context.mainExecutor, callback)
                device.createCaptureSession(config)
            } catch (e: CameraAccessException) {
                failed()
            }
        }

        override fun onDisconnected(device: CameraDevice) = device.close()

        override fun onError(device: CameraDevice, error: Int) {
            device.close()
            failed()
        }
    }

    private fun look(image: Image) {
        val plane = image.planes[0]
        val buffer = plane.buffer
        val luma = ByteArray(buffer.remaining()).also { buffer.get(it) }
        val text = QrDecode.decode(luma, plane.rowStride, image.width, image.height) ?: return
        context.mainExecutor.execute { if (!stopped) found(text) }
    }

    fun stop() {
        stopped = true
        camera?.close()
        camera = null
        // The reader is closed on the thread that reads it, after the frame in hand.
        val frames = reader
        reader = null
        thread?.let { worker ->
            Handler(worker.looper).post { frames?.close() }
            worker.quitSafely()
        }
        thread = null
    }

    private companion object {
        /** Every camera of a phone offers it, and it is enough for a code that fills part of the frame. */
        val SIZE = Size(1280, 720)
    }
}
