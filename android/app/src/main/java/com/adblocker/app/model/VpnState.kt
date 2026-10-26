package com.adblocker.app.model

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.concurrent.atomic.AtomicLong

object VpnState {
    private val _isActive = MutableStateFlow(false)
    val isActive: StateFlow<Boolean> = _isActive.asStateFlow()

    private val _blockedCount = MutableStateFlow(0L)
    val blockedCount: StateFlow<Long> = _blockedCount.asStateFlow()

    private val _lastBlockedDomain = MutableStateFlow("")
    val lastBlockedDomain: StateFlow<String> = _lastBlockedDomain.asStateFlow()

    private val counter = AtomicLong(0L)

    fun setActive(active: Boolean) {
        _isActive.value = active
    }

    fun incrementBlocked(domain: String) {
        val count = counter.incrementAndGet()
        _blockedCount.value = count
        _lastBlockedDomain.value = domain
    }

    fun resetStats() {
        counter.set(0)
        _blockedCount.value = 0
        _lastBlockedDomain.value = ""
    }
}
