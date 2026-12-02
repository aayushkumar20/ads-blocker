package com.adblocker.app

import android.animation.ObjectAnimator
import android.animation.PropertyValuesHolder
import android.app.Activity
import android.content.Intent
import android.content.res.ColorStateList
import android.net.VpnService
import android.os.Bundle
import android.view.View
import android.view.animation.OvershootInterpolator
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.adblocker.app.databinding.ActivityMainBinding
import com.adblocker.app.model.VpnState
import com.adblocker.app.service.AdBlockerVpnService
import kotlinx.coroutines.launch

class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private var glowPulseAnimator: ObjectAnimator? = null

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            startAdBlockerService()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        setupListeners()
        observeState()
    }

    private fun setupListeners() {
        binding.btnPowerToggle.setOnClickListener {
            val isActive = VpnState.isActive.value
            if (isActive) {
                stopAdBlockerService()
            } else {
                prepareAndStartVpn()
            }
        }
    }

    private fun prepareAndStartVpn() {
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            vpnPermissionLauncher.launch(prepareIntent)
        } else {
            startAdBlockerService()
        }
    }

    private fun startAdBlockerService() {
        val serviceIntent = Intent(this, AdBlockerVpnService::class.java)
        ContextCompat.startForegroundService(this, serviceIntent)
    }

    private fun stopAdBlockerService() {
        val serviceIntent = Intent(this, AdBlockerVpnService::class.java).apply {
            action = AdBlockerVpnService.ACTION_STOP
        }
        startService(serviceIntent)
    }

    private fun observeState() {
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch {
                    VpnState.isActive.collect { isActive ->
                        updateUiState(isActive)
                    }
                }
                launch {
                    VpnState.blockedCount.collect { count ->
                        binding.tvBlockedCounter.text = count.toString()
                    }
                }
            }
        }
    }

    private fun updateUiState(isActive: Boolean) {
        val activeColor = ContextCompat.getColor(this, R.color.accent_active)
        val inactiveColor = ContextCompat.getColor(this, R.color.accent_inactive)

        if (isActive) {
            binding.tvStatusTitle.text = getString(R.string.status_protected)
            binding.tvStatusTitle.setTextColor(activeColor)
            binding.tvStatusHint.text = getString(R.string.tap_to_deactivate)

            binding.btnPowerToggle.strokeColor = ColorStateList.valueOf(activeColor)
            binding.btnPowerToggle.iconTint = ColorStateList.valueOf(activeColor)

            startGlowPulseAnimation()
        } else {
            binding.tvStatusTitle.text = getString(R.string.status_unprotected)
            binding.tvStatusTitle.setTextColor(inactiveColor)
            binding.tvStatusHint.text = getString(R.string.tap_to_activate)

            binding.btnPowerToggle.strokeColor = ColorStateList.valueOf(inactiveColor)
            binding.btnPowerToggle.iconTint = ColorStateList.valueOf(inactiveColor)

            stopGlowPulseAnimation()
        }
    }

    private fun startGlowPulseAnimation() {
        glowPulseAnimator?.cancel()
        binding.viewGlowRing.visibility = View.VISIBLE
        binding.viewGlowRing.setLayerType(View.LAYER_TYPE_HARDWARE, null)
        binding.viewGlowRing.backgroundTintList = ColorStateList.valueOf(
            ContextCompat.getColor(this, R.color.accent_active_glow)
        )

        val scaleX = PropertyValuesHolder.ofFloat(View.SCALE_X, 1.0f, 1.25f, 1.0f)
        val scaleY = PropertyValuesHolder.ofFloat(View.SCALE_Y, 1.0f, 1.25f, 1.0f)
        val alpha = PropertyValuesHolder.ofFloat(View.ALPHA, 0.4f, 0.9f, 0.4f)

        glowPulseAnimator = ObjectAnimator.ofPropertyValuesHolder(
            binding.viewGlowRing, scaleX, scaleY, alpha
        ).apply {
            duration = 2400
            repeatCount = ObjectAnimator.INFINITE
            interpolator = OvershootInterpolator(0.8f)
            start()
        }
    }

    private fun stopGlowPulseAnimation() {
        glowPulseAnimator?.cancel()
        glowPulseAnimator = null
        binding.viewGlowRing.setLayerType(View.LAYER_TYPE_NONE, null)
        binding.viewGlowRing.animate()
            .scaleX(1.0f)
            .scaleY(1.0f)
            .alpha(0.2f)
            .setDuration(300)
            .start()
        binding.viewGlowRing.backgroundTintList = ColorStateList.valueOf(
            ContextCompat.getColor(this, R.color.accent_inactive_glow)
        )
    }

    override fun onStop() {
        glowPulseAnimator?.cancel()
        glowPulseAnimator = null
        binding.viewGlowRing.setLayerType(View.LAYER_TYPE_NONE, null)
        super.onStop()
    }

    override fun onDestroy() {
        glowPulseAnimator?.cancel()
        super.onDestroy()
    }
}
