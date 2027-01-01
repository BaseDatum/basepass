// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

package com.basedatum.arxiph.scan

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import android.util.Size
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.camera.core.Camera
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.core.resolutionselector.ResolutionSelector
import androidx.camera.core.resolutionselector.ResolutionStrategy
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import com.basedatum.arxiph.ffi.FfiInviteScanner
import com.basedatum.arxiph.ffi.FfiScanLink
import com.basedatum.arxiph.ffi.FfiScanPhase
import com.basedatum.arxiph.ffi.FfiScanStatus
import com.basedatum.arxiph.ffi.resolveClientConfig
import com.google.mlkit.vision.barcode.BarcodeScannerOptions
import com.google.mlkit.vision.barcode.BarcodeScanning
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.common.InputImage
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/**
 * Process-wide holder for the active camera invite scan, so the decrypted invite never travels
 * through an `Intent` (Binder transactions can be logged); `MainActivity` takes it on RESULT_OK.
 */
object InviteScanSessionHolder {
    @Volatile
    var scanner: FfiInviteScanner? = null

    /** One-line reason the last scan ended without an invite (e.g. a Wi-Fi pairing code). */
    @Volatile
    var lastFailure: String? = null

    fun start(): FfiInviteScanner {
        scanner?.cancel()
        lastFailure = null
        return FfiInviteScanner(resolveClientConfig().relayEndpoint).also { scanner = it }
    }

    /** Take the decrypted invite (once) and drop the session. */
    fun takeInvite(): String? {
        val active = scanner ?: return null
        scanner = null
        return active.takeInvite()
    }

    fun cancel() {
        scanner?.cancel()
        scanner = null
    }
}

/**
 * Full-screen CameraX + ML Kit scanner for the desktop's animated device-invite QR.
 *
 * Every decoded symbol goes to Rust (`FfiInviteScanner.submitCamera`) as `Barcode.rawBytes`
 * (decoded payload or raw codewords; Rust handles both) plus `rawValue`. The overlay shows
 * received/total frames; once verified it shows the four SAS words and waits for the owner to
 * confirm on the other device, then finishes with RESULT_OK.
 */
class InviteScannerActivity : AppCompatActivity() {
    private lateinit var previewView: PreviewView
    private lateinit var title: TextView
    private lateinit var count: TextView
    private lateinit var progress: ProgressBar
    private lateinit var linkText: TextView
    private lateinit var sasText: TextView
    private lateinit var torchButton: Button
    private lateinit var deniedPanel: LinearLayout
    private var camera: Camera? = null
    private var analysisExecutor: ExecutorService? = null
    private var lastPayload: ByteArray? = null
    private var finished = false
    private val scanner: FfiInviteScanner by lazy { InviteScanSessionHolder.start() }

    private val faience = Color.rgb(0x44, 0xC4, 0xC0)
    private val bone = Color.rgb(0xE8, 0xDC, 0xC8)

    private val permissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            if (granted) startCamera() else showPermissionDenied()
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(buildLayout())
        render(scanner.status())
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) ==
            PackageManager.PERMISSION_GRANTED
        ) {
            startCamera()
        } else {
            permissionLauncher.launch(Manifest.permission.CAMERA)
        }
        pollStatus()
    }

    override fun onDestroy() {
        analysisExecutor?.shutdown()
        if (!finished) {
            InviteScanSessionHolder.cancel()
        }
        super.onDestroy()
    }

    private fun startCamera() {
        deniedPanel.visibility = View.GONE
        val executor = Executors.newSingleThreadExecutor().also { analysisExecutor = it }
        val barcodeScanner = BarcodeScanning.getClient(
            BarcodeScannerOptions.Builder().setBarcodeFormats(Barcode.FORMAT_QR_CODE).build(),
        )
        val providerFuture = ProcessCameraProvider.getInstance(this)
        providerFuture.addListener({
            val provider = providerFuture.get()
            val preview = Preview.Builder().build().also { it.surfaceProvider = previewView.surfaceProvider }
            // Dense Version-20 frames need >= 2 px per module: ask for 1080p analysis frames.
            val analysis = ImageAnalysis.Builder()
                .setResolutionSelector(
                    ResolutionSelector.Builder().setResolutionStrategy(
                        ResolutionStrategy(Size(1920, 1080), ResolutionStrategy.FALLBACK_RULE_CLOSEST_HIGHER_THEN_LOWER),
                    ).build(),
                )
                .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                .build()
            analysis.setAnalyzer(executor) { proxy ->
                val media = proxy.image
                if (media == null) {
                    proxy.close()
                    return@setAnalyzer
                }
                val input = InputImage.fromMediaImage(media, proxy.imageInfo.rotationDegrees)
                barcodeScanner.process(input)
                    .addOnSuccessListener(executor) { barcodes -> barcodes.forEach(::submit) }
                    .addOnCompleteListener { proxy.close() }
            }
            provider.unbindAll()
            camera = provider.bindToLifecycle(this, CameraSelector.DEFAULT_BACK_CAMERA, preview, analysis)
            torchButton.visibility = if (camera?.cameraInfo?.hasFlashUnit() == true) View.VISIBLE else View.GONE
        }, ContextCompat.getMainExecutor(this))
    }

    private fun submit(barcode: Barcode) {
        val raw = barcode.rawBytes
        val key = raw ?: barcode.rawValue?.toByteArray() ?: return
        if (key.contentEquals(lastPayload)) return
        lastPayload = key
        val status = runCatching { scanner.submitCamera(raw, barcode.rawValue) }.getOrNull() ?: return
        runOnUiThread { render(status) }
    }

    /** Back-channel events (desktop key release / rejection) arrive asynchronously. */
    private fun pollStatus() {
        previewView.postDelayed({
            if (finished || isDestroyed) return@postDelayed
            runCatching { scanner.status() }.getOrNull()?.let(::render)
            pollStatus()
        }, 250)
    }

    private fun render(status: FfiScanStatus) {
        val total = status.total.toInt()
        val recovered = status.recovered.toInt()
        progress.max = total.coerceAtLeast(1)
        progress.progress = recovered
        count.text = if (total == 0) "Looking for the invite code…" else "$recovered of $total frames"
        progress.contentDescription = "Invite frames received: ${count.text}"
        linkText.text = when (status.link) {
            FfiScanLink.CONNECTED -> "Connected — your other device shows the same progress"
            FfiScanLink.UNAVAILABLE -> status.message ?: "Can't reach your other device"
            FfiScanLink.CONNECTING -> if (total == 0) "Point the camera at the moving QR code" else "Connecting to your other device…"
        }
        when (status.phase) {
            FfiScanPhase.SCANNING -> {
                title.text = "Scan invite"
                sasText.visibility = View.GONE
            }
            FfiScanPhase.AWAITING_CONFIRMATION -> {
                title.text = "Invite verified"
                sasText.visibility = View.VISIBLE
                sasText.text = status.sasWords.joinToString("   ")
                linkText.text = "If your other device shows these exact words, press Words Match there."
                camera?.cameraControl?.enableTorch(false)
            }
            FfiScanPhase.READY -> finishWith(RESULT_OK)
            FfiScanPhase.FAILED -> {
                title.text = "Scan failed"
                linkText.text = status.message ?: "Try again"
                InviteScanSessionHolder.lastFailure = status.message
                previewView.postDelayed({ finishWith(RESULT_CANCELED) }, 1500)
            }
        }
    }

    private fun finishWith(result: Int) {
        if (finished) return
        finished = true
        if (result != RESULT_OK) InviteScanSessionHolder.cancel()
        setResult(result)
        finish()
    }

    private fun showPermissionDenied() {
        deniedPanel.visibility = View.VISIBLE
        torchButton.visibility = View.GONE
    }

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()

    private fun buildLayout(): View {
        val root = FrameLayout(this).apply { setBackgroundColor(Color.BLACK) }
        previewView = PreviewView(this)
        root.addView(previewView, FrameLayout.LayoutParams(-1, -1))

        val frame = View(this).apply {
            background = android.graphics.drawable.GradientDrawable().apply {
                setStroke(dp(3), faience)
                cornerRadius = dp(22).toFloat()
            }
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        }
        val side = (resources.displayMetrics.widthPixels * 0.78).toInt()
        root.addView(frame, FrameLayout.LayoutParams(side, side, Gravity.CENTER))

        val cancel = Button(this).apply {
            text = "Cancel"
            isAllCaps = false
            minHeight = dp(48)
            setOnClickListener { finishWith(RESULT_CANCELED) }
        }
        root.addView(cancel, FrameLayout.LayoutParams(-2, -2, Gravity.TOP or Gravity.START).apply {
            setMargins(dp(16), dp(40), 0, 0)
        })
        torchButton = Button(this).apply {
            text = "Flashlight"
            isAllCaps = false
            minHeight = dp(48)
            visibility = View.GONE
            setOnClickListener {
                val on = camera?.cameraInfo?.torchState?.value != 1
                camera?.cameraControl?.enableTorch(on)
                contentDescription = if (on) "Flashlight on" else "Flashlight off"
            }
        }
        root.addView(torchButton, FrameLayout.LayoutParams(-2, -2, Gravity.TOP or Gravity.END).apply {
            setMargins(0, dp(40), dp(16), 0)
        })

        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(18), dp(18), dp(18))
            background = android.graphics.drawable.GradientDrawable().apply {
                setColor(Color.argb(0xD9, 0x12, 0x10, 0x0E))
                cornerRadius = dp(20).toFloat()
            }
        }
        title = TextView(this).apply {
            setTextColor(bone)
            textSize = 20f
            typeface = Typeface.DEFAULT_BOLD
            ViewCompat.setAccessibilityHeading(this, true)
        }
        count = TextView(this).apply {
            setTextColor(faience)
            textSize = 17f
            typeface = Typeface.MONOSPACE
        }
        progress = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
            progressTintList = android.content.res.ColorStateList.valueOf(faience)
        }
        linkText = TextView(this).apply {
            setTextColor(bone)
            textSize = 14f
        }
        sasText = TextView(this).apply {
            setTextColor(faience)
            textSize = 22f
            typeface = Typeface.MONOSPACE
            gravity = Gravity.CENTER
            visibility = View.GONE
        }
        listOf(title, count, progress, sasText, linkText).forEach { card.addView(it) }
        root.addView(card, FrameLayout.LayoutParams(-1, -2, Gravity.BOTTOM).apply {
            setMargins(dp(16), 0, dp(16), dp(24))
        })

        deniedPanel = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setBackgroundColor(Color.BLACK)
            setPadding(dp(32), dp(32), dp(32), dp(32))
            visibility = View.GONE
            addView(TextView(context).apply {
                text = "Camera access is off"
                setTextColor(Color.WHITE)
                textSize = 22f
                gravity = Gravity.CENTER
            })
            addView(TextView(context).apply {
                text = "Allow Arxiph to use the camera in Settings to scan the invite, or go back and paste the invite code instead."
                setTextColor(Color.WHITE)
                textSize = 15f
                gravity = Gravity.CENTER
                setPadding(0, dp(12), 0, dp(12))
            })
            addView(Button(context).apply {
                text = "Open Settings"
                isAllCaps = false
                minHeight = dp(48)
                setOnClickListener {
                    startActivity(
                        Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", packageName, null)),
                    )
                }
            })
            // The panel covers the top-corner Cancel button: keep a way back on it.
            addView(Button(context).apply {
                text = "Go Back"
                isAllCaps = false
                minHeight = dp(48)
                setOnClickListener { finishWith(RESULT_CANCELED) }
            })
        }
        root.addView(deniedPanel, FrameLayout.LayoutParams(-1, -1))
        return root
    }
}
