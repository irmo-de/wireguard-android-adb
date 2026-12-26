/*
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.util

import android.util.Log
import android.widget.Toast
import com.wireguard.android.Application
import com.wireguard.android.BuildConfig
import com.wireguard.android.R
import com.wireguard.android.backend.Tunnel
import com.wireguard.android.model.ObservableTunnel
import java.io.File
import java.io.IOException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.launchIn
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Makes adb reachable on port [PORT] of the addresses of all running tunnels, and on no other address.
 *
 * adbd can listen on all interfaces or on loopback only. So its TCP listener is moved to loopback, and
 * the native wg-adb-listener daemon relays the tunnel addresses to it. That daemon does not depend on
 * this process, which Android may kill at any time when the kernel backend is used. Needs root.
 */
object AdbListener {
    const val PORT = 5555
    private const val ADBD_PORT = 15555
    private const val ADBD_ADDRESS = "tcp:localhost:$ADBD_PORT"
    private const val DAEMON = "wg-adb-listener"
    private const val TAG = "WireGuard/AdbListener"

    /** The last column of ss: 10.0.0.1:1234, [fd00::1]:1234 or [::ffff:10.0.0.1]:1234 */
    private val PEER = Regex("""\s\[?(?:::ffff:)?([0-9a-fA-F.:]+)(?:%\w+)?]?:\d+$""")

    private val requests = Channel<Unit>(Channel.CONFLATED)

    /** What the daemon was last asked to listen on, or null if this process has not started it. */
    private var active: List<String>? = null

    fun start() {
        applicationScope.launch {
            for (request in requests) {
                // One change of a tunnel comes as several calls, and an edited tunnel goes down and up again.
                delay(300)
                requests.tryReceive()
                try {
                    sync()
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Throwable) {
                    Log.e(TAG, "Unable to update the adb listener", e)
                    val context = Application.get()
                    Toast.makeText(context, context.getString(R.string.adb_listener_error, ErrorMessages[e]), Toast.LENGTH_LONG).show()
                }
            }
        }
        UserKnobs.adbListener.distinctUntilChanged().onEach { refresh() }.launchIn(applicationScope)
    }

    /**
     * Call after anything that may have changed the set of running tunnels or their addresses, or to try
     * again after a failure, for example because root has been granted since. Does nothing if all is well.
     */
    fun refresh() {
        requests.trySend(Unit)
    }

    /** What to pass to "adb connect" in order to use [tunnel], or nothing if the listener is not running. */
    suspend fun addressesOf(tunnel: ObservableTunnel): List<String> {
        val active = active ?: return emptyList()
        return tunnel.getConfigAsync().`interface`.addresses.mapNotNull { it.address.hostAddress }
            .filter { it in active }
            .map { if (':' in it) "[$it]:$PORT" else "$it:$PORT" }
    }

    /** The IP addresses of the computers that are connected at the moment. */
    suspend fun clients(): List<String> = withContext(Dispatchers.IO) {
        val output = ArrayList<String>()
        try {
            Application.getRootShell().run(output, "ss -tn state established 'sport = :$PORT'")
        } catch (e: Exception) {
            Log.w(TAG, "Unable to list the connections", e)
        }
        output.mapNotNull { PEER.find(it.trim())?.groupValues?.get(1) }.distinct()
    }

    private suspend fun sync() {
        val enabled = UserKnobs.adbListener.first()
        val addresses = Application.getTunnelManager().getTunnels()
            .filter { it.state == Tunnel.State.UP }
            .flatMap { tunnel -> tunnel.getConfigAsync().`interface`.addresses.mapNotNull { it.address.hostAddress } }
            .distinct()
            .sorted()
        if (enabled && addresses.isNotEmpty()) {
            if (addresses == active) return
            withContext(Dispatchers.IO) {
                Application.getToolsInstaller().ensureToolsAvailable()
                run(startScript(addresses))
            }
            active = addresses
            Log.i(TAG, "adb is available on port $PORT of ${addresses.joinToString()}")
        } else if (active != null) {
            withContext(Dispatchers.IO) { run(if (enabled) STOP_DAEMON else "$STOP_DAEMON; $RESTORE_ADBD") }
            active = null
            AdbConnectionReceiver.showClients(Application.get(), emptyList())
            Log.i(TAG, "adb listener stopped")
        }
    }

    private fun run(script: String) {
        val ret = Application.getRootShell().run(null, script)
        if (ret != 0) throw IOException("Script failed with exit code $ret")
    }

    /**
     * Moves adbd to loopback, which has to restart it once per boot, and starts the daemon. A daemon that
     * already does what is wanted is left alone, in order not to interrupt its connections.
     */
    private fun startScript(addresses: List<String>): String {
        val binary = File(Application.get().codeCacheDir, "bin/$DAEMON").absolutePath
        val receiver = "${BuildConfig.APPLICATION_ID}/${AdbConnectionReceiver::class.java.name}"
        val command = "$binary $PORT $ADBD_PORT $receiver ${addresses.joinToString(" ")}"
        return "if [ \"$(getprop service.adb.listen_addrs)\" != '$ADBD_ADDRESS' ]; then " +
                "setprop service.adb.listen_addrs '$ADBD_ADDRESS' || exit 1; $RESTART_ADBD; fi; " +
                "for pid in $(pidof $DAEMON); do " +
                "case \"$(readlink /proc/\$pid/exe)\" in *deleted*) continue;; esac; " +
                "[ \"$(tr '\\0' ' ' < /proc/\$pid/cmdline)\" = '$command ' ] && exit 0; done; " +
                "$STOP_DAEMON; $command"
    }

    private const val RESTART_ADBD = "if [ \"$(getprop init.svc.adbd)\" = running ]; then setprop ctl.restart adbd; fi"
    private const val RESTORE_ADBD = "setprop service.adb.listen_addrs ''; $RESTART_ADBD"
    private const val STOP_DAEMON = "pids=$(pidof $DAEMON) && kill \$pids; true"
}
