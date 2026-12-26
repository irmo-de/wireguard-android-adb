# WireGuard ADB

An unofficial fork of the [WireGuard Android app](https://git.zx2c4.com/wireguard-android) for **rooted** devices. While a tunnel is up, `adb` is reachable on **port 5555 of the tunnel's IP address**, over Wi-Fi as well as mobile data. It does not listen on any other address.

**[Download the latest APK](../../releases/latest)**

This project is not affiliated with or endorsed by the WireGuard project. "WireGuard" is a registered trademark of Jason A. Donenfeld.

## Setup

1. Install the APK. It has its own application ID (`com.wireguard.android.adb`), so it can be installed next to the official app.
2. Enable **USB debugging** in Android's developer options.
3. Grant the app root. In KernelSU, enable *WireGuard ADB* under *Superuser*; Magisk asks by itself.
4. Import your tunnel and turn it on. Only one app can hold the VPN, so this turns off a tunnel in the official app.
5. From a machine that can reach the phone through the tunnel:

   ```
   adb connect <tunnel IP of the phone>:5555
   ```

   An unknown computer has to be confirmed on the phone, as with USB.

To reach the phone at any time, set `PersistentKeepalive = 25` for the peer in the phone's config. Otherwise NAT, especially in mobile networks, drops the mapping while the tunnel is idle. The other side needs the phone's tunnel IP in its `AllowedIPs`.

While a computer is connected, a notification shows its IP address. The detail screen of a running tunnel shows the address to connect to and the connected computers.

The feature is on by default. To turn it off, use *Settings → ADB over WireGuard*.

## How it works

`adbd` can listen on all interfaces or on loopback, but not on one specific address. Android's own wireless debugging needs Wi-Fi. So the app does this instead:

1. When a tunnel comes up, it sets `service.adb.listen_addrs=tcp:localhost:15555` and restarts `adbd`. This is needed once per boot. `adbd` then accepts TCP on loopback only.
2. It starts a small native daemon, `wg-adb-listener`, which relays `<tunnel IP>:5555` to `127.0.0.1:15555`. Each listener is bound to the tunnel's address *and* its interface, so packets for that address arriving over Wi-Fi or mobile data are not accepted.
3. When the tunnel goes down, the listener closes and its connections end.

The daemon gives up root after its start and runs as `shell` with only `CAP_NET_RAW`. It works with the userspace and the kernel backend, with IPv4 and IPv6. It does not touch authentication: `adbd` still checks the adb key of each client.

### Good to know

- The first tunnel start after a boot restarts `adbd`, which ends existing adb sessions once.
- Until the next reboot, or until the feature is turned off in the settings, `adb tcpip` has no effect.
- *Wireless debugging* is a separate Android feature with its own port on all interfaces. Turn it off if adb should be reachable through the tunnel only.
- Everyone who can reach the phone through the tunnel can reach the port. Only confirm computers you trust.
- Logs: `adb logcat -s WireGuard/AdbListener`

## Differences from upstream

- ADB over WireGuard, as described above: [`adb-listener.c`](tunnel/tools/adb-listener/adb-listener.c) and [`AdbListener.kt`](ui/src/main/java/com/wireguard/android/util/AdbListener.kt)
- Own application ID and name
- The self-updater is removed, because it only serves official builds

## Building

```
git clone --recurse-submodules <this repository>
./gradlew :ui:assembleRelease
```

This needs JDK 17 or later, and the Android SDK with NDK 28.2.13676358 and CMake 3.22.1. The APK is signed if `keystore/keystore.properties` exists, with `storeFile` (relative to the project), `storePassword`, `keyAlias` and `keyPassword`.

### Releases

Every push to `master` that changes more than documentation is built by [GitHub Actions](.github/workflows/release.yml) and published as a release. The workflow needs the secrets `KEYSTORE_BASE64` and `KEYSTORE_PROPERTIES`.

## License

Apache 2.0, like the original. See [COPYING](COPYING).
