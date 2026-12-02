package com.adblocker.app.engine

/**
 * Thread-safe, TTL-aware in-memory LRU cache for upstream DNS responses.
 * Eliminates redundant UDP socket allocations, binder protect() calls, and radio wakeups.
 */
class DnsCache(
    private val maxEntries: Int = 1024,
    private val clockMs: () -> Long = { System.nanoTime() / 1_000_000L }
) {
    private class CacheEntry(
        val payload: ByteArray,
        val expiresAtMs: Long
    )

    private val lock = Any()
    private val entries = object : LinkedHashMap<String, CacheEntry>(128, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, CacheEntry>?): Boolean {
            return size > maxEntries
        }
    }

    /**
     * Returns a copy of the cached DNS response with the caller's 2-byte Transaction ID patched in,
     * or null on cache miss / expiration.
     */
    fun getWithTransactionId(key: String, txIdHigh: Byte, txIdLow: Byte): ByteArray? {
        val now = clockMs()
        val payload = synchronized(lock) {
            val entry = entries[key] ?: return null
            if (now >= entry.expiresAtMs) {
                entries.remove(key)
                return null
            }
            entry.payload
        }
        if (payload.size < 2) return null
        val copy = payload.copyOf()
        copy[0] = txIdHigh
        copy[1] = txIdLow
        return copy
    }

    fun put(key: String, responsePayload: ByteArray, ttlSeconds: Int) {
        if (ttlSeconds <= 0 || responsePayload.size < 12) return
        val expiresAt = clockMs() + ttlSeconds * 1000L
        val storedCopy = responsePayload.copyOf()
        synchronized(lock) {
            entries[key] = CacheEntry(storedCopy, expiresAt)
        }
    }

    fun clear() {
        synchronized(lock) {
            entries.clear()
        }
    }

    fun size(): Int = synchronized(lock) { entries.size }
}
