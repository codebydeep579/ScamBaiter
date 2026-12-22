package com.phishguard

import java.net.HttpURLConnection
import java.net.URI

/**
 * Follows a shortened link to its real destination so the engine can score what the user will
 * actually land on rather than the shortener's own domain.
 *
 * Deliberately narrow:
 *  - only runs for links already flagged [PhishingEngine.R_SHORTENED];
 *  - HEAD requests, never GET, so nothing on the far side renders or executes;
 *  - at most [MAX_REDIRECTS] hops, 3-second connect and read timeouts;
 *  - refuses to follow anything that is not http/https, which is what stops a shortener from
 *    bouncing us into `intent://`, `market://` or a file scheme;
 *  - never follows redirects automatically — each hop is inspected first.
 *
 * **Blocking.** Call from a background dispatcher; [LinkGateway] does this off the hot path while
 * showing a "resolving…" state. No Android imports, so this is unit-testable.
 */
object LinkResolver {

    const val MAX_REDIRECTS = 5
    const val TIMEOUT_MS = 3000

    data class Resolution(
        val originalUrl: String,
        val finalUrl: String,
        val hops: List<String>,
        val redirectCount: Int,
        val succeeded: Boolean,
        val failureReason: String? = null
    ) {
        val changed: Boolean get() = succeeded && finalUrl != originalUrl
    }

    fun resolveBlocking(url: String): Resolution {
        val start = UrlNormalizer.normalize(url)
        if (!UrlNormalizer.isWebScheme(start)) {
            return Resolution(url, url, listOf(url), 0, false, "not an http(s) URL")
        }

        val hops = ArrayList<String>(MAX_REDIRECTS + 1)
        hops += start
        var current = start
        var redirects = 0

        while (redirects < MAX_REDIRECTS) {
            val connection = try {
                (URI(current).toURL().openConnection() as HttpURLConnection).apply {
                    requestMethod = "HEAD"
                    instanceFollowRedirects = false
                    connectTimeout = TIMEOUT_MS
                    readTimeout = TIMEOUT_MS
                    setRequestProperty("Accept", "*/*")
                    // No cookies, no referrer, no identifying UA beyond the product name.
                    setRequestProperty("User-Agent", "ScamBaiter-LinkCheck/1.1")
                }
            } catch (e: Exception) {
                return Resolution(start, current, hops, redirects, false, e.message ?: "connect failed")
            }

            val code = try {
                connection.responseCode
            } catch (e: Exception) {
                connection.disconnect()
                return Resolution(start, current, hops, redirects, false, e.message ?: "no response")
            }

            if (code !in 300..399) {
                connection.disconnect()
                return Resolution(start, current, hops, redirects, true)
            }

            val location = connection.getHeaderField("Location")
            connection.disconnect()
            if (location.isNullOrBlank()) {
                return Resolution(start, current, hops, redirects, true)
            }

            val next = try {
                URI(current).resolve(location).toString()
            } catch (_: Exception) {
                location
            }

            if (!UrlNormalizer.isWebScheme(next)) {
                // A redirect out of the web is itself the finding — stop and report the hop.
                hops += next
                return Resolution(
                    start, current, hops, redirects, false,
                    "redirect to non-web scheme: ${next.substringBefore(':')}"
                )
            }

            if (hops.contains(next)) {
                return Resolution(start, current, hops, redirects, true, "redirect loop")
            }

            hops += next
            current = next
            redirects++
        }

        return Resolution(start, current, hops, redirects, true, "redirect limit reached")
    }

    /**
     * Resolve then re-score. Returns the original result unchanged when resolution fails or the
     * destination is the same, so a dead network degrades to on-device-only scoring.
     */
    fun resolveAndRescoreBlocking(
        original: PhishingEngine.Result
    ): Pair<PhishingEngine.Result, Resolution> {
        val resolution = resolveBlocking(original.url)
        if (!resolution.succeeded || !resolution.changed) return original to resolution
        val rescored = PhishingEngine.verifyUrl(resolution.finalUrl)
        val merged = rescored.copy(
            warnings = listOf(
                "• Shortened link resolved to ${rescored.domain} after " +
                    "${resolution.redirectCount} redirect${if (resolution.redirectCount == 1) "" else "s"}."
            ) + rescored.warnings,
            reasons = (listOf(PhishingEngine.R_SHORTENED) + rescored.reasons).distinct()
        )
        return merged to resolution
    }
}
