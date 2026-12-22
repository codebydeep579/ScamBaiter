package com.phishguard

import java.security.MessageDigest
import java.util.UUID

/**
 * The only identifier that ever leaves the device: `sha256(random UUID generated at install)`.
 *
 * Not the ANDROID_ID, not the advertising ID, not the IMEI, not anything the OS assigns. It is a
 * random value this app invents, hashed, and the user can throw it away from Settings at any time
 * — after which reports from this install are unlinkable to reports before it.
 */
object InstallId {

    fun generate(): String = sha256(UUID.randomUUID().toString())

    fun sha256(input: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val bytes = digest.digest(input.toByteArray(Charsets.UTF_8))
        val sb = StringBuilder(bytes.size * 2)
        for (b in bytes) sb.append("%02x".format(b))
        return sb.toString()
    }

    /** `url_sha256` for the report body — the full URL is hashed, never sent verbatim. */
    fun hashUrl(url: String): String = sha256(url.trim())
}
