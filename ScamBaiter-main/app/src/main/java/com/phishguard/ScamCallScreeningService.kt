package com.phishguard

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.role.RoleManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.telecom.Call
import android.telecom.CallScreeningService
import android.util.Log
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Screens incoming calls against the same community blocklist that already backs links and UPI IDs.
 *
 * ### Why this reuses the link pipeline wholesale
 * A scam call and a scam link are the same event shape: a verdict against an indicator that someone
 * else already reported. So a phone number is just a third `type` in the existing `blocklist` table
 * ([BlocklistEntity.TYPE_PHONE]), synced by the existing [BlocklistSyncWorker], and a screened call
 * is logged as an ordinary [HistoryEntity] row. Nothing here is a parallel system.
 *
 * ### The time budget
 * Telecom gives [onScreenCall] a short window and rings the call anyway if the service has not
 * replied — a slow answer here is indistinguishable from no answer. So the matching path touches
 * memory only: [BlocklistStore] keeps the list in a hash map, and the lookup is O(1). There is no
 * network call and no database query on this path, by design.
 *
 * The one exception is a cold start where Telecom launched this process *for* the call and the
 * in-memory index has not finished warming. Rather than let the very first call of the day sail
 * through unchecked, that case waits a bounded [WARM_TIMEOUT_MS] and then gives up and lets the
 * call ring. Bounded, never indefinite.
 *
 * ### What it does on a match
 * Deliberately not hardcoded. It reads [Prefs.autoBlockScamCalls], which ships **false**: a match
 * warns and logs but still lets the phone ring. Rejecting a real call is a worse failure than
 * showing a warning about a fake one, and unlike a link warning there is no second chance to
 * explain yourself to someone who missed a call from their bank.
 */
class ScamCallScreeningService : CallScreeningService() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onScreenCall(callDetails: Call.Details) {
        trace { "onScreenCall invoked" }
        // schemeSpecificPart, NOT toString(): the latter returns the percent-encoded URI, where a
        // leading "+" arrives as "%2B" and normalises to a value that matches nothing at all.
        val handle = callDetails.handle
        val raw = runCatching { handle?.schemeSpecificPart }.getOrNull()
            ?: runCatching { handle?.toString() }.getOrNull()

        val number = runCatching { PhoneNormalizer.fromTelUri(raw) }.getOrDefault("")
        trace { "incoming raw=$raw normalised=$number" }

        // Withheld or unparseable caller ID: nothing to match on, so never interfere.
        if (number.isEmpty()) {
            trace { "no usable caller id -> allow" }
            allow(callDetails)
            return
        }

        val hit = runCatching { lookup(number) }.getOrNull()
        if (hit == null) {
            trace {
                val store = BlocklistStore.get(applicationContext)
                "no match for $number (loaded=${store.loaded} phoneEntries=${store.phoneCount}) -> allow"
            }
            allow(callDetails)
            return
        }
        trace { "MATCH $number reportCount=${hit.reportCount}" }

        val autoBlock = runCatching {
            Prefs.get(applicationContext).require().autoBlockScamCalls
        }.getOrDefault(false)

        // Respond first, then do the slow work. Logging and notifying must never sit between
        // Telecom asking and this service answering.
        if (autoBlock) {
            reject(callDetails)
        } else {
            allow(callDetails)
        }

        recordAndNotify(number, hit, blocked = autoBlock)
    }

    // ------------------------------------------------------------------
    // Responses
    // ------------------------------------------------------------------

    /** No flags set: the call rings exactly as it would if this service did not exist. */
    private fun allow(details: Call.Details) {
        runCatching { respondToCall(details, CallResponse.Builder().build()) }
            .onFailure { Log.w(TAG, "respondToCall(allow) failed", it) }
    }

    private fun reject(details: Call.Details) {
        val response = CallResponse.Builder()
            .setDisallowCall(true)
            .setRejectCall(true)
            // The user still gets a record of what was blocked — in the app's own History, and in
            // the system call log, so a false positive is recoverable rather than invisible.
            .setSkipCallLog(false)
            .setSkipNotification(false)
            .build()
        runCatching { respondToCall(details, response) }
            .onFailure { Log.w(TAG, "respondToCall(reject) failed", it) }
    }

    // ------------------------------------------------------------------
    // Lookup
    // ------------------------------------------------------------------

    private fun lookup(number: String): PhishingEngine.BlocklistHit? {
        val store = BlocklistStore.get(applicationContext)
        if (!store.loaded) {
            // Cold start: bounded wait, then give up rather than hold the call.
            runBlocking {
                withTimeoutOrNull(WARM_TIMEOUT_MS) { store.warm() }
            }
        }
        return store.lookupPhone(number)
    }

    // ------------------------------------------------------------------
    // After the response
    // ------------------------------------------------------------------

    private fun recordAndNotify(
        number: String,
        hit: PhishingEngine.BlocklistHit,
        blocked: Boolean
    ) {
        scope.launch {
            runCatching {
                HistoryRepository.get(applicationContext).record(
                    url = number,
                    domain = number,
                    level = RiskLevel.DANGEROUS,
                    safetyScore = 0,
                    warnings = listOf(
                        applicationContext.getString(
                            R.string.call_reported_by,
                            hit.reportCount
                        )
                    ),
                    channel = LinkGateway.Channel.CALL_SCREEN,
                    action = if (blocked) ACTION_BLOCKED else ACTION_WARNED,
                    indicatorType = HistoryEntity.INDICATOR_CALL
                )
            }.onFailure { Log.w(TAG, "history write failed", it) }

            runCatching { notify(number, hit, blocked) }
                .onFailure { Log.w(TAG, "notification failed", it) }
        }
    }

    /**
     * In warn mode this notification is the *entire* user-visible output — without it a match is
     * silent and the default setting would be indistinguishable from the feature being off.
     */
    private fun notify(number: String, hit: PhishingEngine.BlocklistHit, blocked: Boolean) {
        if (!notificationsAllowed()) return

        val manager = applicationContext
            .getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                applicationContext.getString(R.string.call_channel_name),
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = applicationContext.getString(R.string.call_channel_description)
            }
            manager.createNotificationChannel(channel)
        }

        val openHistory = PendingIntent.getActivity(
            applicationContext,
            0,
            Intent(applicationContext, HistoryActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val title = applicationContext.getString(
            if (blocked) R.string.call_blocked_title else R.string.call_warned_title
        )
        val body = applicationContext.getString(
            if (blocked) R.string.call_blocked_body else R.string.call_warned_body,
            number,
            hit.reportCount
        )

        val notification = androidx.core.app.NotificationCompat.Builder(
            applicationContext,
            CHANNEL_ID
        )
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(androidx.core.app.NotificationCompat.BigTextStyle().bigText(body))
            .setPriority(Notification.PRIORITY_HIGH)
            .setCategory(Notification.CATEGORY_CALL)
            .setAutoCancel(true)
            .setContentIntent(openHistory)
            .build()

        runCatching {
            NotificationManagerCompat.from(applicationContext)
                .notify(number.hashCode(), notification)
        }
    }

    /** API 33 made notifications a runtime permission; below that they are always allowed. */
    private fun notificationsAllowed(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return true
        return ContextCompat.checkSelfPermission(
            applicationContext,
            android.Manifest.permission.POST_NOTIFICATIONS
        ) == PackageManager.PERMISSION_GRANTED
    }

    /**
     * Debug-only tracing. Phone numbers are personal data, so this never runs in a release build —
     * but during a demo rehearsal, knowing exactly which of the four decision points a call stopped
     * at is the difference between a two-minute fix and an evening of guessing.
     */
    private inline fun trace(message: () -> String) {
        if (BuildConfig.DEBUG) Log.d(TAG, message())
    }

    companion object {
        private const val TAG = "CallScreening"
        private const val CHANNEL_ID = "scam_calls"

        /** Bounded cold-start wait. Long enough to matter, short enough not to hold the ring. */
        private const val WARM_TIMEOUT_MS = 700L

        const val ACTION_BLOCKED = "CALL_BLOCKED"
        const val ACTION_WARNED = "CALL_WARNED"
    }
}

/**
 * Call-screening role handling, deliberately shaped like [BrowserRole] rather than as a new pattern.
 *
 * The difference from the browser role is that there is no pre-API-29 fallback worth offering:
 * [RoleManager.ROLE_CALL_SCREENING] does not exist before Android 10, and before it the only way to
 * screen calls was to be the default dialer, which this app is not and should not become. So on
 * older devices [isSupported] is false and every entry point for the feature is hidden rather than
 * shown-and-broken.
 *
 * ### One holder at a time
 * Android grants this role to exactly one app. If the device already has Truecaller, an OEM dialer
 * with spam protection, or any other screening app holding it, requesting it here prompts the user
 * to take it away from that app — and some heavily customised OEM builds do not hand it over
 * cleanly at all. [isHeld] is therefore the only trustworthy signal that screening is actually
 * live, which is why Settings shows it as a status row rather than assuming success after a request.
 */
object CallScreeningRole {

    /** False below API 29, where the role does not exist. Every caller hides the feature on false. */
    fun isSupported(context: Context): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return false
        val roleManager = context.getSystemService(Context.ROLE_SERVICE) as? RoleManager
            ?: return false
        return runCatching {
            roleManager.isRoleAvailable(RoleManager.ROLE_CALL_SCREENING)
        }.getOrDefault(false)
    }

    fun isHeld(context: Context): Boolean {
        if (!isSupported(context)) return false
        val roleManager = context.getSystemService(Context.ROLE_SERVICE) as? RoleManager
            ?: return false
        return runCatching {
            roleManager.isRoleHeld(RoleManager.ROLE_CALL_SCREENING)
        }.getOrDefault(false)
    }

    /**
     * Same `startActivityForResult` role-request flow as the browser role. Returns false when the
     * request could not even be offered, so the caller can say so instead of appearing to do
     * nothing.
     */
    fun request(activity: AppCompatActivity): Boolean {
        if (!isSupported(activity)) return false
        val roleManager = activity.getSystemService(Context.ROLE_SERVICE) as? RoleManager
            ?: return false
        return runCatching {
            activity.startActivityForResult(
                roleManager.createRequestRoleIntent(RoleManager.ROLE_CALL_SCREENING),
                REQUEST_CODE
            )
            true
        }.getOrDefault(false)
    }

    const val REQUEST_CODE = 4712 // BrowserRole uses 4711
}
