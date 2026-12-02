# Streaming Link Extractor (SLE)

One app for **Android phone, Android TV and Windows** that captures the streaming URLs other
applications request on the device, records which app asked for them, and writes them to a
timestamped CSV in the folder you choose.

```
Start  →  play something in another app  →  Stop
```

Current release: **[v1.0.8](https://github.com/yashiscool123/StreamingLinksExtractor/releases/tag/v1.0.8)**
· Planned work: [`ToDos.md`](ToDos.md) · Known issues: [`KnownIssues.md`](KnownIssues.md)

## Install

Every release is universal — one Android APK for armv7/arm64/x64 and one Windows package for
x64 + ARM64.

**Android (phone or TV)** — sideload `SLE-1.0.8-android-universal.apk`:

```bash
adb install -r SLE-1.0.8-android-universal.apk
```

Or copy the APK to the device and open it (allow "install unknown apps" for the file manager).
Android 7.0 (API 24) or newer. The APK is currently signed with the Android debug key, so a future
keystore-signed build needs an uninstall first.

**Windows 10 1809 / 11** — unzip `SLE-1.0.8-windows-universal.zip` and run `Start SLE.cmd`. The
launcher picks the native ARM64 build when present and falls back to x64. Both builds are
self-contained; no .NET or Windows App SDK install is required.

## What it captures

| Traffic | Recorded |
|---|---|
| Plain HTTP | the full URL of **every** request: scheme, host, non-default port, path and the exact query string — including each request on a reused keep-alive connection |
| HTTPS (TLS) | the contacted host from the TLS ClientHello (SNI), e.g. `https://cdn.example.com/`; TLS hides the request headers, so those columns stay empty |
| Request headers (plain HTTP) | user agent, referer, accept, content type and range in their own columns, plus the complete header list in `headers` |
| Credentials (opt-in) | authorization, cookies, URL user info and credential-named query parameters in `credentials`; without the toggle those header values read `<redacted>` |
| DNS (Android) | relayed so normal browsing keeps working; not listed as a capture |

The **application name** is recorded with every row: the Android package label from the socket's
owning uid, or the Windows process name from the TCP owner table. When attribution is impossible the
row says `Unknown app` rather than inventing a name.

## CSV output

Files are named `SLE_yyyyMMdd_HHmmss.csv` (local start time) in the selected folder — by default
`/storage/emulated/0/Download` on Android and `%USERPROFILE%\Downloads` on Windows.

```csv
timestamp_utc,application,package_or_process,url,host,scheme,method,hits,engine,user_agent,referer,accept,content_type,range,headers,credentials
2026-11-30T04:45:02.114Z,Netflix,com.netflix.mediaclient,https://ipv4-c001.example.net/,ipv4-c001.example.net,https,GET,1,android-vpn,,,,,,,
2026-11-30T04:45:04.512Z,VLC,org.videolan.vlc,http://cdn.example.org/hls/master.m3u8?token=abc&sig=9f2,cdn.example.org,http,GET,1,android-vpn,ExoPlayerLib/1.4.1,https://example.org/,*/*,,bytes=0-,Host: cdn.example.org | User-Agent: ExoPlayerLib/1.4.1 | Accept: */*,query token=abc | query sig=9f2
```

- The first nine columns (`timestamp_utc` … `engine`) are the original contract and never move.
  Request-detail columns are appended to the right.
- `timestamp_utc` is the UTC instant in ISO 8601 with a `Z` suffix (`2026-12-02T09:18:28.498Z`); the
  live list shows local time, the file never does.
- Rows are written as they arrive, so a task that is killed still leaves a usable file.
- **Every captured request gets its own row.** The CSV is not deduplicated: a segment requested 200
  times produces 200 rows, each with its own timestamp and its own request headers. The in-memory
  list in the app still collapses repeats per `(application, URL)` and counts them, and the `hits`
  column stays where it always was (a row written by the CSV writer carries `1`).
- Credentials are only written when **Capture credentials** is on (default off, persisted in
  `sle.settings.json`). With it off, sensitive header values are masked as `<redacted>` and the
  `credentials` column stays empty.

## Behaviour

- **Start** begins capture and keeps running in the background until **Stop** is pressed.
  - **Android**: a foreground `VpnService` with a notification whose Stop action works from
    anywhere. Capture survives the app being swiped away and restarts itself if the process is
    killed; the VPN permission prompt appears the first time, and Start also asks for notification
    permission on Android 13+ so that notification and its Stop action are visible. Declining it
    still captures, it just hides the notification.
  - **Windows**: a loopback proxy registered as your per-user WinINET proxy. Closing the window
    while capturing is refused until you press Stop. If a run is killed from outside instead, the
    next launch puts the proxy back the way you had it and says so in the status line. HTTPS is
    recorded as host and port unless **Decrypt HTTPS for full paths** is switched on.
- **Choose folder** picks the destination and persists it. On Android 11+ writing there needs
  "all files access"; the app explains that and links to the system screen.
- **Capture credentials** is off by default and can only be changed while capture is stopped, so a
  run's privacy setting is never ambiguous.
- **Force TCP for decrypted apps** (Android, off by default) drops QUIC (UDP 443) for the apps you
  chose to decrypt, so their browsers fall back to TLS over TCP and their HTTPS path and query can be
  recorded. Browsers otherwise send pages over QUIC, which the app cannot read. Some apps slow down
  or stop working while this is on, so leave it off unless you need a browser's URLs.
- **Diagnostic log** is off by default. When switched on, every request head the engine reads —
  including one the sniffer cannot parse — is written verbatim to
  `SLE_yyyyMMdd_HHmmss.requests.log` beside the CSV, which is the only way to see exactly what
  reached the proxy or the tunnel. It can contain authorization headers and tokens, so leave it off
  unless you are diagnosing a capture.
- **Stop** finalises the CSV, shows its path, and restores the previous Windows proxy settings.
- Capture never takes the device offline: on Android the tunnel relays TCP and UDP (DNS, QUIC, calls)
  through protected sockets, and on Windows only the WinINET proxy setting changes.
- Android TV: the app declares the leanback launcher category, needs no touchscreen, and every
  control is D-pad focusable.

## How it works

**Android** — `VpnService` provides a TUN device. A small user-space IPv4/TCP/UDP stack terminates
each flow locally, opens a `Protect()`ed socket to the real destination, forwards payload both ways,
and reads the cleartext prefix of the connection (HTTP request line and headers, TLS ClientHello) to
identify the URL. Every request head in a keep-alive stream is reported. UDP is relayed through one
protected socket per endpoint, so DNS, QUIC and voice traffic keeps flowing even though it is not
parsed. Flow ownership comes from `ConnectivityManager.getConnectionOwnerUid` on API 29+.

**Windows** — an HTTP/HTTPS proxy bound to `127.0.0.1`. It handles `CONNECT` tunnels and plain
requests, reads every request head on a reused connection (forwarding each request body so the next
head starts at the right byte), peeks at the TLS ClientHello for SNI, and maps each accepted
connection's local port to a PID with `GetExtendedTcpTable`.

Neither engine requires root or administrator, and neither decrypts TLS unless the opt-in is switched
on.

## Repository layout

```
src/Sle.Core/     parsing, header/credential extraction, CSV writer, store, settings (net11.0)
src/Sle.App/      .NET MAUI 11 UI plus the two platform capture engines
  Platforms/Android/Capture/   VpnService, TUN relay, packet builder, app resolver
  Platforms/Windows/Capture/   loopback proxy, TCP owner lookup, proxy registry switch
scripts/          build-release.ps1 — universal APK + Windows package, ABI/arch verification
AGENTS.md         engineering contract, platform truths, verification discipline
ToDos.md          roadmap and proposed enhancements
KnownIssues.md    known limits, failure modes and unverified paths, with status
LICENSE           MIT license
```

## Build

Requirements: .NET SDK 11 with the `android` and `maui-windows` workloads, Android SDK
build-tools/platforms, and **JDK 21** (`Directory.Build.props` points at
`C:\Program Files\Android\openjdk\jdk-21.0.8`; JDK 26 is rejected by the Android toolchain).

```bash
# universal release: one APK with every supported ABI + one Windows package for x64 and ARM64
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build-release.ps1 -Version 1.0.8 -VersionCode 9

# day-to-day builds
dotnet build src/Sle.App/Sle.App.csproj -f net11.0-android
dotnet build src/Sle.App/Sle.App.csproj -f net11.0-windows10.0.19041.0
```

Release output (`dist/`, git-ignored):

| Artifact | Covers |
|---|---|
| `SLE-<v>-android-universal.apk` | `armeabi-v7a`, `arm64-v8a`, `x86_64` in one APK (`.sha256` beside it) |
| `SLE-<v>-windows-universal.zip` | `windows-x64` + `windows-arm64`, self-contained (`.sha256` beside it) |
| `RELEASE-<v>.txt` | versions, ABIs, sizes, SHA-256 |

The release script opens the APK and compares its `lib/<abi>/` folders against the required list,
publishes both Windows architectures, and aborts the release when either is not universal. 32-bit
x86 Android cannot be built on .NET 11: the Android SDK rejects the Mono runtime and ships no
`android-x86` CoreCLR pack.

### Releases from a tag

Pushing a `v*` tag runs `.github/workflows/release.yml` on `windows-latest`: it checks the tag
against `ApplicationDisplayVersion` in `src/Sle.App/Sle.App.csproj`, runs the same
`scripts/build-release.ps1` with that version and the csproj's `versionCode`, keeps the artifacts on
the run, and attaches the APK and the Windows zip to the release for that tag (creating the release
with notes generated from the commits if it does not exist yet). A tag whose version does not match
the csproj fails the run rather than publishing mislabelled binaries — bump the csproj and
`versionCode` first, as `AGENTS.md` §16 requires. Running the workflow by hand builds the artifacts
for a given tag and leaves them on the run without touching any published release.

## Honest limits

- **HTTPS paths need the opt-in decryption.** By default an HTTPS row carries the host and port,
  which is what identifies a stream's CDN. Plain HTTP is captured in full either way: path, query
  string, port and percent-encoding byte for byte.
- **Decrypt HTTPS for full paths** (off by default) generates a local certificate authority and then
  records the full path, query string and headers of HTTPS requests. On Windows it asks you to trust
  the CA for your own account and removes that trust when you switch the option off. On Android it
  saves `SLE-ca.pem` to Download and opens the system screen that installs it, because Android 11+
  blocks an app from starting that install; only the apps you tick in **Choose apps** are decrypted,
  since an app that rejects user-added certificates would otherwise lose its streams. Both HTTP/2 and
  HTTP/1.1 are read: a browser that negotiates h2 still yields its full path, query and headers, and a
  server without h2 leaves the connection on HTTP/1.1. A client that speaks only HTTP/1.1 is served by
  re-opening the connection to that server as HTTP/1.1, and a server that insists on h2 closes the
  connection after recording the server name, instead of being fed bytes neither side can read.
  Applications that pin their certificates still fail while it is on.
- **QUIC/HTTP3** (UDP 443) is not captured on either platform.
- Windows apps that ignore the system proxy (some games, custom network stacks) are not captured.
- Android versions below 10 (API 29) cannot attribute traffic to an app; rows say `Unknown app`.
- If SLE is force-killed while capturing on Windows, the system proxy stays pointed at the (now
  closed) local port until the app is opened again; the next launch restores your previous proxy
  settings itself and says so in the status line.
- The Android capture path has been exercised on hardware manually and on an API 34 emulator; the
  Windows ARM64 build is packaged but untested on an ARM64 machine.

Each of these, plus the open defects and unverified paths, is tracked with its status in
[`KnownIssues.md`](KnownIssues.md).

See `AGENTS.md` for the full engineering contract, platform truths and verification steps, and
`ToDos.md` for the planned work.

## License

Released under the [MIT License](LICENSE) © 2026 yashiscool123.
