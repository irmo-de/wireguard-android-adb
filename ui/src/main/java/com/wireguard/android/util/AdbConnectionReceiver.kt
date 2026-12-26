/*
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.util

import android.Manifest
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationChannelCompat
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import com.wireguard.android.R
import com.wireguard.android.activity.MainActivity

/**
 * Shows a notification with the IP addresses of the computers that are connected through [AdbListener].
 * Called by the wg-adb-listener daemon, which runs as shell, whenever that set changes.
 */
class AdbConnectionReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val clients = intent.getStringExtra("clients") ?: return
        showClients(context, clients.split(',').filter { it.isNotEmpty() && it != "none" })
    }

    companion object {
        private const val CHANNEL = "adb"
        private const val NOTIFICATION_ID = 5555

        /** The last report, if this process has seen one. */
        private var lastClients: List<String>? = null

        fun mayNotify(context: Context) = Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
                ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED

        /** Shows a notification that was not possible before the permission has been granted. */
        fun refresh(context: Context) {
            lastClients?.let { showClients(context, it) }
        }

        fun showClients(context: Context, clients: List<String>) {
            lastClients = clients
            val manager = NotificationManagerCompat.from(context)
            if (clients.isEmpty()) {
                manager.cancel(NOTIFICATION_ID)
                return
            }
            if (!mayNotify(context)) return
            manager.createNotificationChannel(
                NotificationChannelCompat.Builder(CHANNEL, NotificationManagerCompat.IMPORTANCE_LOW)
                    .setName(context.getString(R.string.adb_listener_title))
                    .build()
            )
            val text = context.getString(R.string.adb_notification_text, clients.joinToString())
            val notification = NotificationCompat.Builder(context, CHANNEL)
                .setSmallIcon(R.drawable.ic_tile)
                .setContentTitle(context.getString(R.string.adb_notification_title))
                .setContentText(text)
                .setStyle(NotificationCompat.BigTextStyle().bigText(text))
                .setOngoing(true)
                .setShowWhen(true)
                .setContentIntent(
                    PendingIntent.getActivity(context, 0, Intent(context, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
                )
                .build()
            try {
                manager.notify(NOTIFICATION_ID, notification)
            } catch (_: SecurityException) {
                // The permission has just been revoked.
            }
        }
    }
}
