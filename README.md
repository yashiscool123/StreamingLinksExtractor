# Streaming Link Extractor (SLE)

One app for **Android phone, Android TV and Windows** that captures the streaming URLs other
applications request on the device, records which app asked for them, and writes them to a
timestamped CSV in the folder you choose.

```
Start  →  play something in another app  →  Stop
```

## What it captures

| Traffic | Recorded |
|---|---|
| Plain HTTP | the full URL of **every** request: scheme, host, non-default port, path and the exact query string — including each request on a reused keep-alive connection |
| HTTPS (TLS) | the contacted host from the TLS ClientHello (SNI), e.g. `https://cdn.example.com/`; TLS hides the request headers, so those columns stay empty |
| Request headers (plain HTTP) | user agent, referer, accept, content type and range in their own columns, plus the complete header list in `headers` |
| Credentials (opt-in) | authorization, cookies, URL user info and credential-named query parameters in `credentials`; without the toggle those header values read `<redacted>` |
| DNS (Android) | relayed so normal browsing keeps working; not listed as a capture |

The **application name** is recorded with every row: the Android package label from the socket's
owning uid, or the Windows process name from the TCP owner table.

## CSV output

Files are named `SLE_yyyyMMdd_HHmmss.csv` (start time) in the selected folder — by default
`/storage/emulated/0/Download` on Android and `%USERPROFILE%\Downloads` on Windows.

```csv
timestamp_utc,application,package_or_process,url,host,scheme,method,hits,engine,user_agent,referer,accept,content_type,range,headers,credentials
2026-11-29T18:22:33.041+00:00,Netflix,com.netflix.mediaclient,https://ipv4-c001.example.net/,ipv4-c001.example.net,https,GET,1,android-vpn,,,,,,,
2026-11-29T18:22:35.512+00:00,VLC,com.videolan.vlc,http://cdn.example.org/hls/master.m3u8?token=abc,cdn.example.org,http,GET,3,android-vpn,ExoPlayerLib/1.4.1,,*/*,,,Host: cdn.example.org | User-Agent: ExoPlayerLib/1.4.1 | Accept: */*,query token=abc
```

Rows are written as they arrive, so a task that is killed still leaves a usable file. Identical
(app, URL) pairs are merged and counted in the `hits` column.

## Behaviour

- **Start** begins capture and keeps running in the background until **Stop** is pressed.
  - Android: a foreground VPN service with a notification whose Stop action works from anywhere.
    Survives the app being swiped away; restarts itself if the process is killed.
  - Windows: a loopback proxy registered as your per-user system proxy. Closing the window while
    capturing is refused until you press Stop.
- **Choose folder** picks the destination. On Android 11+ this needs "all files access"; the app
  explains and links to the screen.
- **Capture credentials** is off by default. Ticked before Start, it writes authorization headers,
  cookies, URL user info and credential-named query parameters to `credentials`; otherwise those
  header values are masked as `<redacted>` and the column stays empty.
- On Stop the CSV is finalised, its path is shown, and the Windows proxy settings are restored.

## How it works

- **Android**: `VpnService` gives the app a TUN device. A small user-space IPv4/TCP/UDP stack
  terminates each flow locally, opens a protected socket to the real destination, forwards the
  payload both ways, and reads the cleartext prefix of the connection (HTTP request line, TLS
  ClientHello) to identify the URL. Flow ownership comes from
  `ConnectivityManager.getConnectionOwnerUid`.
- **Windows**: an HTTP/HTTPS proxy on `127.0.0.1`. It handles `CONNECT` tunnels and plain requests,
  peeks at the TLS ClientHello for SNI, and maps each connection's local port to a PID with
  `GetExtendedTcpTable`.

## Build

Requirements: .NET SDK 11 with the `android` and `maui-windows` workloads, Android SDK
build-tools/platforms, and **JDK 21** (`Directory.Build.props` points at
`C:\Program Files\Android\openjdk\jdk-21.0.8`; JDK 26 is rejected by the Android toolchain).

```bash
# Universal release: one APK with every ABI + one Windows package for x64 and ARM64
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build-release.ps1 -Version 1.0.0

# day-to-day builds
dotnet build src/Sle.App/Sle.App.csproj -f net11.0-android
dotnet build src/Sle.App/Sle.App.csproj -f net11.0-windows10.0.19041.0
```

### Release artifacts (always universal)

| Artifact | Covers |
|---|---|
| `dist/SLE-<v>-android-universal.apk` | `armeabi-v7a`, `arm64-v8a`, `x86_64` in one APK |
| `dist/SLE-<v>-windows-universal.zip` | `windows-x64` + `windows-arm64`, self-contained (no .NET install), Windows 10 1809 / 11 |
| `dist/RELEASE-<v>.txt` | versions, ABIs, sizes, SHA-256 |

Run the release from `Start SLE.cmd` inside the zip; it picks the native ARM64 build when present
and falls back to x64. The build script verifies the APK's ABIs and both Windows publishes, and
aborts the release when either is not universal.

Android TV: the app declares the leanback launcher category, needs no touchscreen, and every
control is D-pad focusable.

## Honest limits

- **HTTPS paths cannot be captured** by any app without root or a trusted MITM certificate. SLE
  records the host, which is what identifies a stream's CDN. Plain HTTP is captured in full.
- **QUIC/HTTP3** (UDP 443) is not captured on either platform.
- Windows apps that ignore the system proxy (some games, custom network stacks) are not captured.
- Android versions below 10 (API 29) cannot attribute traffic to an app; rows say `Unknown app`.
- If SLE is force-killed while capturing on Windows, the system proxy may stay pointed at the
  (now closed) local port; press Stop on the next run or clear it in Windows settings.

See `AGENTS.md` for the engineering contract, verification steps and the full list of platform
truths.
