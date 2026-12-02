# AGENTS.md — StreamingLinksExtractor (SLE)

Personalised agent contract for this repository. It follows the section structure of
`F:\New OpenCode Project\DeBloatTV\AGENTS.md`, rewritten around what SLE actually is: one .NET MAUI
application that captures streaming URLs from other apps on the device, on Android (phone and TV)
and on Windows, and writes them to a timestamped CSV.

One repo, one solution, one UI — two native capture engines:

| Half | Path | Stack |
|---|---|---|
| UI + lifecycle | `src/Sle.App/` | .NET MAUI 11 (XAML, C#), targets `net11.0-android` and `net11.0-windows10.0.19041.0` |
| Shared logic | `src/Sle.Core/` | plain `net11.0` class library: parsing, CSV, store, settings. No platform references |
| Android engine | `src/Sle.App/Platforms/Android/Capture/` | `VpnService` + a user-space IPv4/TCP/UDP stack over the TUN device |
| Windows engine | `src/Sle.App/Platforms/Windows/Capture/` | loopback HTTP/HTTPS proxy + WinINET proxy switch + TCP owner table for app attribution |

---

## 1. Core Responsibilities

- Capture real URLs that other applications actually request. Never a mock list, never a dry run,
  never a "demo mode" that pretends to have captured something.
- Capture links in full whenever the bytes are readable: scheme, host, non-default port, path and
  the exact query string, byte for byte. Every request in a flow counts — a keep-alive connection
  that streams a manifest and then its segments must yield each of those URLs, not just the first.
- Record a link a server hands the application when the application never asks for it: the target of
  a redirect `Location` that leaves the origin, and a channel URL inside a small JSON reply (a
  Stalker portal's `create_link`). Such a row has no request headers, because no request was made.
- Record the request headers the application actually sent: user agent, referer, accept, content
  type and range in their own columns, and the whole header list in `headers`. Credentials are
  opt-in; only write them when the user enabled credential capture.
- Record the application each URL came from: Android package label, Windows process name.
- Write a CSV named `SLE_yyyyMMdd_HHmmss.csv` into the folder the user selected, with rows flushed
  as they arrive so a killed task still leaves a usable file.
- Keep running in the background after Start until Stop is pressed, the VPN is revoked, or the task
  is killed from outside. Never self-terminate on a timer, a screen change or a window close.
- Stay honest about what TLS hides. Report the host that was contacted instead of implying the full
  HTTPS path was seen.

## 2. Non-Negotiable Product Contract

- **Start** → capture begins and the UI reports the engine and the destination file.
- **Stop** → capture ends, the CSV is finalised and its path is shown; on Windows the previous
  system proxy settings are restored.
- **CSV name** → `SLE_` + local start time `yyyyMMdd_HHmmss` + `.csv`. Changing this prefix or format
  breaks the owner's downstream tooling; do not "improve" it.
- **Default folder** → Android `/storage/emulated/0/Download`, Windows `%USERPROFILE%\Downloads`.
  A folder the user picks replaces it and is persisted in `sle.settings.json`.
- **Columns** (order fixed, see `CsvLogWriter.Header`):
  `timestamp_utc, application, package_or_process, url, host, scheme, method, hits, engine`, then the
  request-detail columns `user_agent, referer, accept, content_type, range, headers, credentials`.
  The original nine never move; new detail columns are appended to the right. `timestamp_utc` is the
  UTC instant in ISO 8601 with a `Z` suffix (`2026-12-02T09:18:28.498Z`), never local time.
- `headers` holds every request header as `Name: value | Name: value`. Credential-bearing values are
  written as `<redacted>` unless the user enabled **Capture credentials** (default off, persisted in
  `sle.settings.json`), which also fills `credentials` with authorization, cookie, URL user info and
  credential-named query parameters.
- The CSV writer does **not** deduplicate: every captured request is appended as its own row, so a
  stream that requests the same segment 200 times writes 200 rows, each with its own timestamp and
  headers. The in-memory list (`CaptureStore`) still collapses repeats per (application, URL) and
  counts them; the `hits` column stays in place and a row written by the CSV writer carries `1`.
- **Diagnostic log** (opt-in, default off) writes every request head an engine read — including a
  head the sniffer discards as unparsable — verbatim to `SLE_yyyyMMdd_HHmmss.requests.log` beside the
  CSV. It is a second file, it starts and stops with the capture that owns it, and it is never on
  unless the user switched it on.
- **Force TCP for decrypted apps** (opt-in, default off, Android) drops UDP 443 for the applications
  selected for decryption, so a browser's QUIC connections fall back to TLS over TCP where the
  interceptor can read the path. It acts only while decryption is armed and at least one application
  is selected; when decryption is off the switch does nothing. It can slow an app down or stop one
  that will only speak QUIC, which both the UI text and the README say.
- **Decrypt HTTPS for full paths** (opt-in, default off, Windows and Android) is the only way an
  HTTPS row can carry a path. Both platforms issue leaves from the same locally generated CA
  (`Sle.Core/Tls/CertificateIssuer.cs`); Windows trusts it in the current user's root store after its
  own prompt, while Android cannot: the user installs the exported PEM by hand and then picks the
  applications to decrypt. Off means the row is the host and port, which stays the default.

## 3. Platform Truths (verified; do not re-litigate)

### Android

- Attribution uses `ConnectivityManager.getConnectionOwnerUid(6, local, remote)` on API 29+
  (`AndroidAppResolver`). The binding takes the **raw protocol number** (`Android.Net.ProtocolType`
  does not exist in this ref pack). Below API 29 the row says `Unknown app`; there is no substitute
  API for VPN traffic.
- Package visibility is part of that attribution: with `targetSdk` 30+ `getPackagesForUid` returns an
  empty list unless the manifest declares `<queries>` or `QUERY_ALL_PACKAGES`. The manifest declares
  the `MAIN`/`LAUNCHER` and `MAIN`/`LEANBACK_LAUNCHER` intents, which covers every app that can be
  started on a phone or a TV; `QUERY_ALL_PACKAGES` is deliberately not used. An app with no launcher
  activity still resolves to `uid <n>`.
- `POST_NOTIFICATIONS` is requested at Start on API 33+ (`AndroidVpnEngine`, answered in
  `MainActivity`), because Android 13+ otherwise suppresses the ongoing notification and with it the
  only Stop action outside the app window. A refusal must still start capture; it only leaves the
  notification hidden.
- The VPN must be a **foreground service** with `foregroundServiceType="specialUse"` on API 34+,
  otherwise `StartForeground` throws `MissingForegroundServiceTypeException`. The service attribute
  sets it; the merged manifest shows `foregroundServiceType=0x40000000`.
- `StartForeground` is called **before** `establish()`. A service started with
  `StartForegroundService` that fails to post its notification within the timeout is killed by the
  system — a failed `establish()` must not skip the notification.
- The tunnel is a full `0.0.0.0/0` route, so DNS must be handled: the builder advertises
  `10.8.0.2` and `VpnTunnel` relays those UDP queries to the physical resolvers read from the
  active network **before** the tunnel comes up. Reading them afterwards returns the VPN itself.
- All sockets opened on behalf of intercepted flows must be `Protect()`ed; the fd comes from
  `Socket.Handle`, and `Protect(int)` is the binding that exists.
- `establish()` can return null (another VPN holds the slot, or consent was revoked). That path
  posts the notification, stops the foreground state, logs the reason and stops itself — it never
  claims capture started.
- `START_STICKY` restarts the service with a null intent; the output folder is re-read from
  `SharedPreferences` (`sle.capture/folder`) for exactly that case.
- `MANAGE_EXTERNAL_STORAGE` is required to write into a user-picked folder. The UI asks for it before
  opening the SAF picker and explains why. A refused grant is reported, never silently ignored.
- The SAF tree URI is converted to a real path by parsing the `tree/primary:Download/Sub` document
  id; `primary` maps to `Environment.ExternalStorageDirectory`, other volumes to `/storage/<id>`.

### Windows

- Capture is a loopback proxy registered as the **per-user WinINET proxy**
  (`HKCU\...\Internet Settings`). No driver, no admin, no WFP callout.
- The previous `ProxyEnable` / `ProxyServer` / `ProxyOverride` values are stored in
  `sle.settings.json` **before** the switch and restored on Stop. If the app is killed while
  capturing, the proxy stays pointed at a dead port until Stop is pressed on a fresh run or the user
  clears it in Windows settings. Say so; never claim automatic recovery.
- Attribution reads `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)` and matches the accepted
  loopback connection's **local port** to the owning PID (MIB row offsets: local port at 8,
  remote port at 16, PID at 20; row size 24). Listening rows (remote port 0) are skipped.
- Only apps that honour the WinINET proxy are captured. Chromium/Electron, WinINET, .NET `HttpClient`
  with system proxy and most media frameworks are; some games and apps with their own stack are not.
- The proxy port starts at 8899 and walks forward until a bind succeeds; never hard-code a port the
  user cannot see.

## 4. The Honest Compatibility Statement

The product bullet is "100 % compatibility with Android Mobile, Android TV and Windows". What the
code delivers and what nobody can deliver must stay separated in every answer:

- Delivered: one installable app for Android phone, Android TV (leanback launcher category, D-pad
  focusable UI, no touchscreen required) and Windows; the same CSV contract and the same Start/Stop
  behaviour on all three.
- Delivered by default: for plain HTTP every request's complete URL with its exact query string;
  for HTTPS the SNI host and port (`https://host/`, `https://host:8443/`).
- Opt-in, off by default: the **full path and query of an HTTPS request**, through TLS interception
  with a locally generated CA. Windows: the CA goes into `CurrentUser\Root` after the Windows prompt.
  Android: the user installs the exported PEM by hand, which Android 11+ requires, and selects the
  applications to decrypt, because API 24+ apps ignore user-added CAs unless they opt in. Breaking a
  pinned application is the cost and is never silent (`KnownIssues.md` KI-01, KI-14).
- Still out of reach without root or a device owner: the full path of an HTTPS request from an
  application the user did not select, or from one that pins its certificates.
- QUIC/HTTP3 traffic (UDP 443) is not captured on either platform. Android relays UDP only for DNS.
- Apps that ignore the Windows system proxy, or Android apps excluded from the VPN by the user, are
  invisible to SLE.

## 5. Architecture & Code Map

```
src/Sle.Core/
  Models/CaptureRecord.cs        one captured URL + app + counters + LocalTime for the UI
  Inspectors/PayloadInspector.cs HTTP request line/Host, raw absolute target, full URL building,
                                TLS ClientHello SNI, authority parsing
  Inspectors/HttpRequestScanner.cs stream reassembly: every request head in a keep-alive flow,
                                body skipping, TLS / cleartext HTTP/2 detection
  Inspectors/Http2RequestScanner.cs HTTP/2 frames of a decrypted connection: each stream's HEADERS
                                block, HPACK decode, one URL + header list per request
  Inspectors/Hpack.cs            HPACK decoder and the RFC 7541 Huffman table, with a dynamic table
                                per connection direction; malformed input returns null, never throws
  Inspectors/RequestHeaders.cs   ordered request headers, case-insensitive lookup, redaction
  Inspectors/CredentialDetails.cs sensitive header/query detection, credentials column content
  Inspectors/RequestDetails.cs   header -> record column mapping (user agent, referer, credentials)
  Storage/CsvLogWriter.cs        SLE_*.csv creation, escaping, flush-per-row, fixed header;
                                one row per captured request (no dedupe)
  Storage/CaptureStore.cs        process-wide dedupe list + Recorded/Cleared events
  Configuration/AppSettings.cs   persisted settings + previous Windows proxy values + the endpoint
                                SLE wrote, which is how a killed run is recognised at launch

src/Sle.App/
  App.xaml.cs                    settings init; Windows window close guard while capturing
  MainPage.xaml(.cs)             Start/Stop, folder picker, live list, status line
  Services/CaptureHub.cs         Start/Stop facade; owns the CSV writer on Windows
  Services/PlatformEngine.cs     picks the engine + default folder per platform
  Services/ICaptureEngine.cs     engine contract: Name, IsRunning, Start(sink), Stop
  Services/FolderPickerService.cs (Android SAF + path resolution, Windows FolderPicker)
  Platforms/Android/
    MainActivity.cs              leanback launcher category, VPN consent + folder results
    Capture/SleVpnService.cs     foreground VPN service, notification with Stop action, wake lock
    Capture/VpnTunnel.cs         userspace IPv4/TCP/UDP relay (UDP kept as a live endpoint relay so
                                 QUIC/calls/DNS keep working) + payload sniffing + flow table
    Capture/PacketUtil.cs        IPv4/TCP/UDP build with proper checksums
    Capture/AndroidAppResolver.cs uid -> package label cache
    Capture/AndroidFolderPicker.cs all-files access check, tree URI -> path
    Capture/JavaStreams.cs       Java IO stream -> System.IO.Stream adapters
  Platforms/Windows/
    Capture/WindowsProxyEngine.cs  proxy accept loop, CONNECT tunnel, every plain-HTTP request head on
                                  a keep-alive connection, request-body framing, upstream relay
    Capture/TcpOwnerLookup.cs      loopback port -> PID -> process name
    Capture/SystemProxyConfig.cs   switch/restore/recover decisions over an injectable store
    Capture/RegistryProxyStore.cs  the real store: HKCU proxy values + InternetSetOption refresh
    Capture/CertificateAuthority.cs opt-in local CA: PFX in the profile, per-host leaf certificates,
                                   trust check/install/remove in the current user's root store
    Capture/TlsInterceptor.cs      terminates TLS for one CONNECT tunnel (destination authenticated
                                   first, h2 or HTTP/1.1 by ALPN) and records every decrypted request
  src/Sle.Core/Tls/CertificateIssuer.cs  the CA both platforms issue from: root PFX, PEM, leaves
  Platforms/Android/Capture/AndroidCertificateAuthority.cs  trust check, PEM export, install screen
  Platforms/Android/Capture/VpnTunnel.cs (TcpFlow)  opt-in TLS termination for a selected app's flow
```

## 6. Build & Run

Toolchain on this machine (verified):

- .NET SDK 11.0.100 with `android` and `maui-windows` workloads, Android SDK build-tools `36.0.0`,
  platforms `android-34/35/36`.
- **JDK 21 at `C:\Program Files\Android\openjdk\jdk-21.0.8`.** JDK 26 is on `PATH` and the Android
  toolchain rejects it; `Directory.Build.props` pins `JavaSdkDirectory` — do not remove that.

```
# Android APK (debug, signed with the debug key)
dotnet build src/Sle.App/Sle.App.csproj -f net11.0-android
#   -> src/Sle.App/bin/Debug/net11.0-android/com.sle.streaminglinks-Signed.apk

# Windows app (unpackaged, self-contained Windows App SDK)
dotnet build src/Sle.App/Sle.App.csproj -f net11.0-windows10.0.19041.0
#   -> src/Sle.App/bin/Debug/net11.0-windows10.0.19041.0/win-x64/Sle.App.exe
```

- `minSdk 24`, `targetSdk 37` (whatever the workload defaults to), universal APK (~22 MB, debug).
- A build that only compiled is not proof of behaviour — see section 7.

## 7. Verification Discipline

A change counts as done when the affected check was actually run and its output read.

- Build check: the two `dotnet build` commands above exit 0.
- Manifest check (Android): `aapt2 dump xmltree --file AndroidManifest.xml <apk>` must show
  `foregroundServiceType=0x40000000`, `android.intent.category.LEANBACK_LAUNCHER` and the
  `SleVpnService` entry with `android.net.VpnService` binding.
- Core check (no device needed): a throwaway console project in `%TEMP%` referencing `Sle.Core` and
  asserting: filename regex, CSV header, CSV quoting of commas/quotes, absolute-form and origin-form
  HTTP parsing, malformed input returning false instead of throwing, TLS ClientHello SNI, authority
  splitting (`host:port`, default port, `[::1]:9000`), store dedupe/hits, and that two appends of the
  same record leave two CSV rows.
- Windows engine check: a throwaway harness in `%TEMP%` that compiles
  `WindowsProxyEngine.cs`/`TcpOwnerLookup.cs` with the registry calls stripped, starts the engine,
  and drives it over one raw client socket against two local keep-alive origins. It asserts that
  every request head on that socket becomes its own row (a repeated URL included, since the writer
  does not dedupe), that a request for a second origin is captured and reaches that origin, that a
  `Content-Length` body and a chunked body arrive intact with the stream still in sync afterwards,
  plus the captured absolute URL with query, the host column and a non-`Unknown app` attribution.
  It also drives an IPTV channel click: the `create_link` URL with its `cmd` kept byte for byte, the
  stream row it resolves to with its `Range`, and the redirect target that the player never asks for.
  The registry switch is excluded from the harness on purpose: a test must not leave the machine's
  proxy pointed at a dead port.
- Windows proxy-recovery check: a throwaway harness in `%TEMP%` that compiles `SystemProxyConfig.cs`
  with the registry behind a fake `IProxySettingsStore`, so the real proxy is never touched. It
  asserts the kill/relaunch sequence: Enable saves the pre-capture values, a relaunch after a kill
  restores them and reports it, a corporate proxy round-trips exactly, a proxy the user changed by
  hand since is not overwritten, a second Stop changes nothing, and an unreadable store throws
  nothing.
- Android tunnel check: a throwaway harness in `%TEMP%` that compiles `VpnTunnel.cs`/`PacketUtil.cs`
  with a stub app resolver and an in-memory TUN pair. It asserts that a datagram reaches a local UDP
  origin and that every reply comes back into the tunnel (not just the first), that a query sent to
  the fake resolver address reaches the configured resolver, and that a cleartext request is recorded
  while the origin's close reaches the client as a FIN.
- Android URL-fidelity check: a throwaway harness in `%TEMP%` that drives `VpnTunnel` over an
  in-memory TUN with the stub resolver and asserts the exact URL for a head delivered in one
  segment, in 7-byte segments and one byte per segment, plus a non-default port, an absolute-form
  target, pipelined requests, a 3 KB signed query, preserved percent-encoding, a chunked body
  followed by another request, and the host-only TLS row.
- Windows HTTPS HTTP/2 check: a throwaway harness in `%TEMP%` runs two real TLS origins (Kestrel on
  loopback, one h2-only and one HTTP/1.1-only) and drives them through a real `CONNECT` tunnel with a
  real `SocketsHttpHandler` client. It asserts the client really negotiated h2, that two requests on
  one h2 connection each become a row with the exact path and query, that User-Agent, Referer and
  Accept survive HPACK including Huffman-coded values, and that the HTTP/1.1-only origin leaves the
  client on HTTP/1.1 while still yielding its full URL. A client that offers only HTTP/1.1 is covered
  too: against an origin that accepts both, the destination is re-opened as HTTP/1.1 and the exact
  path and User-Agent are still recorded; against an h2-only origin, the origin never receives the
  request, the tunnel records the host row alone, and the client is closed with no reply.
- Windows HTTPS-interception check: a throwaway harness in `%TEMP%` that compiles
  `CertificateAuthority.cs`/`TlsInterceptor.cs` and drives a real TLS client through a real TLS origin
  on loopback. It asserts the CA is created once and reused, two keep-alive requests over one decrypted
  connection become two rows with their full paths, queries and headers, an origin whose certificate
  does not validate falls back to the byte tunnel without consuming client bytes, and a client that
  rejects the CA still yields its host-and-port row. It never installs a certificate: the test client
  trusts the CA explicitly.
- Android HTTPS-interception check: the same `%TEMP%` tunnel harness drives a real TLS client and a
  real TLS origin through `VpnTunnel` and asserts a selected app's full-path row, that an unselected
  app is relayed untouched, that a destination failing validation falls back to the byte relay with
  its host row intact, and that the plain destination socket is closed the moment decryption commits —
  an origin that idle-times that unused connection out (a paused player) must not take the decrypted
  stream down with a forwarded FIN. The released socket's read loop exits immediately and any byte
  still in flight on it is dropped, never buffered or forwarded into the stream the app is reading.
  It also runs that path against a real Kestrel origin that offers h2 only: the tunnel offers ALPN on
  both legs, an HPACK-encoded request becomes a row with its exact path, query, user agent and host
  attributed to the selected package, and the origin's reply comes back through the decrypted tunnel
  — the Android h2 wiring, which no device test can reach here. A client that offers only HTTP/1.1
  to that same h2-only origin is covered as the mirror of the Windows check: the origin never
  receives its request, the only row is the host row with no invented path, and the tunnel closes
  the client instead of handing it a reply it cannot parse.
-   Android QUIC-fallback check: the same `%TEMP%` tunnel harness arms decryption for one package with
  the switch on and asserts that a UDP 443 datagram from that package is dropped (nothing relayed, a
  status line naming the package) while the same datagram from an unselected package, a datagram on
  another port, and every datagram with the switch off are still relayed; then a TCP SYN from the
  selected package still gets its SYN-ACK, which is the fallback path the drop exists to cause. It
  also checks the relay's own destination: a datagram that is not DNS reaches the address and port
  it named even when that address is not the resolver, while a DNS query aimed at a private address
  is still carried to the physical resolver. Every packet it builds carries real octets in network
  order (`BinaryPrimitives.ReadUInt32BigEndian` over the parsed address), which is what a device's
  header holds, so a conversion that reversed an address can no longer cancel itself out between the
  write and the read; a TCP SYN is also asserted to reach attribution as the client and destination
  the header named.
- Android IPTV click-path check: the same `%TEMP%` tunnel harness plays an SFVIPPlayer-style Stalker
  client against a local portal and asserts that every URL on the click path becomes its own row —
  the portal handshake, profile, genre and channel-list calls, the `create_link` that carries the
  channel in `cmd`, and the channel's own stream request with its `Range` — byte for byte, with the
  playlist's `:80` kept in the URL column. It also asserts that a redirect target on another origin
  and a `create_link` JSON reply are recorded when the player never asks for them, and that a
  same-origin redirect adds no duplicate row.
- Diagnostic-log check: the `%TEMP%` harnesses enable the log, drive one parsable request and one
  head the sniffer rejects, and assert both appear verbatim in `SLE_*.requests.log` beside the CSV
  while only the parsable one becomes a row, that no file is written while the option is off, and
  that stopping the capture closes it.
- Windows app check: launch `Sle.App.exe`, confirm the process stays alive with window title
  `Streaming Link Extractor`, then close it.
- Android emulator check: boot a headless AVD (`system-images;android-34;default;x86_64`, WHPX),
  install the APK, accept the VPN prompt, press Start, and drive a request into the tunnel from a
  second app that logs its own result. Assert the CSV rows for a non-palindromic destination, that
  the client received bytes only that destination could have sent (a unique body from a host server
  the test controls, reached as `10.0.2.2`), and that `package_or_process` holds the requesting app's
  own uid — that uid only resolves if `getConnectionOwnerUid` was queried with the addresses the
  packet actually named. Also assert that the same row carries the app's **package** in
  `package_or_process` and its **label** in `application`: package visibility is declared with
  `<queries>` launcher intents, and without it `getPackagesForUid` returns an empty list. The
  fallback needs an app `<queries>` cannot see: build the probe a second time without a launcher
  filter (`MainLauncher = false`, `Exported = true`, its own `ApplicationId`), start it with
  `am start -n <pkg>/<activity>`, and assert the row falls back to `uid <n>` / `uid:<n>` while its
  requests still succeed. `adb shell` is not a fallback case — it resolves to `Shell` / `com.android.shell`. Also assert that
  `timestamp_utc` ends in `Z` and matches UTC, that refusing the notification permission still starts
  capture, and that with it granted the notification's **STOP** action stops the service; pick a
  folder through SAF and assert the CSV lands there.
- Android hardware check: run the capture pass over `adb` on a real phone — wireless debugging
  (`adb pair`, then `adb connect`), install the signed APK, and drive Start/Stop from a tap harness
  (`adb shell input tap`). HyperOS needs *USB debugging (Security settings)* enabled first, otherwise
  input injection fails with `SecurityException: INJECT_EVENTS`, and new packages need *Install via
  USB* or `adb install` returns `INSTALL_FAILED_USER_RESTRICTED`. A Xiaomi 2412DPC0AI (Android 16,
  SDK 36, arm64-v8a) has been that pass: the exact query including `%2B`, three keep-alive requests
  plus POST framing, the cross-origin redirect target and the `create_link` channel URL as
  header-less rows, the host-only HTTPS row, package+label attribution for real apps, `uid <n>` /
  `uid:<n>` for an app `<queries>` cannot see, `Z` timestamps, capture across a 30 s screen timeout
  with the keyguard up, `<redacted>` credentials with the option off, no `SLE_*.requests.log` while
  the log option is off, and a refused `POST_NOTIFICATIONS` still capturing with the notification
  suppressed. The SAF folder choice was exercised on that phone too: `Documents/SLETest` picked in
  DocumentsUI (`Show roots` → internal storage → folder → `USE THIS FOLDER` → `ALLOW`), the CSV and
  its live rows written there (`SLE_20261202_163743.csv`, a Chrome row plus other apps'), the choice
  surviving a force-stop and relaunch, and no row appended after Stop. Note that a picker cannot
  return the `Download` root itself — Android answers "Can't use this folder" — so the only way back
  to the default folder is clearing the app's settings. The notification's **STOP** cannot be reached
  by adb here (the shade exposes no tappable action node while the action is present in `dumpsys
  notification`), so it is confirmed by a hand tap: service record, `tun0` and the notification all
  disappear and the CSV is finalised. Still unsettled: TLS decryption for a selected app (needs the
  PEM installed by hand), the VPN-revoke path, and Android TV hardware. Say exactly that.
- Never report "works" for something only compiled.

Shell mechanics on this machine: Git Bash; Android SDK at `%LOCALAPPDATA%\Android\Sdk`; prefix paths
that start with `/` with `MSYS2_ARG_CONV_EXCL='*'` so MSYS does not rewrite them.

## 8. Lifecycle Rules

- Android: the VPN service is the owner of capture. The activity only starts/stops it. Killing the
  activity must not stop capture; swiping the app away must not stop it either (foreground service +
  sticky restart).
- The notification carries a **Stop** action (`PendingIntent` to `ACTION_STOP`); it is a real stop,
  not a hint.
- A partial wake lock is held while capturing so the relay is not frozen on a sleeping TV.
- Windows: closing the window while capture is running is cancelled (`AppWindow.Closing`) and
  explained; the task keeps running until Stop is pressed.
- Both engines must restore a clean state on Stop: write buffers flushed, sockets closed, foreground
  state removed, Windows proxy restored.
- Windows: a killed process cannot restore anything, so the next launch repairs the proxy itself
  (`SystemProxyConfig.TryRecover`) and says so in the status line. Never widen that repair to a proxy
  value SLE did not write.

## 9. Storage & Permissions

- Settings live in `FileSystem.AppDataDirectory/sle.settings.json` (folder, last CSV, Windows proxy
  backup). Corrupt settings must never stop the app from opening.
- Android permissions declared: `INTERNET`, `ACCESS_NETWORK_STATE`, `FOREGROUND_SERVICE`,
  `FOREGROUND_SERVICE_SPECIAL_USE`, `POST_NOTIFICATIONS`, `WAKE_LOCK`, `MANAGE_EXTERNAL_STORAGE`,
  legacy `READ/WRITE_EXTERNAL_STORAGE` (`maxSdkVersion` capped). Do not add permissions that no code
  path uses.
- `MANAGE_EXTERNAL_STORAGE` is a Play-policy-sensitive permission. This build is a sideloaded
  utility; if it ever ships to a store, replace the storage path with SAF `DocumentFile` writes
  instead of deleting the permission and leaving writes broken.

## 10. Performance & Resource Rules

- Android TV boxes have ~1-2 GB RAM. Buffers are 64 KB (tunnel) and 16 KB (relay); no per-packet
  allocations beyond packet construction; the flow table is capped at `VpnTunnel.MaxFlows` (4096) and
  entries are removed on FIN/RST.
- The UI list is capped at 1000 rows and only receives newly seen URLs; repeat hits update counters
  without re-rendering.
- Nothing polls on a timer. Each relayed UDP endpoint reads its replies continuously and is closed
  after 60 s of inactivity (`VpnTunnel.UdpIdleTimeout`); at the cap (`MaxUdpFlows` = 512) idle relays
  are evicted first, so DNS, QUIC and calls keep working without unbounded sockets.
- Windows relay uses 16 KB buffers and closes both sides when either ends.

## 11. Security & Privacy

- The Windows proxy binds `127.0.0.1` only. Never expose it on `0.0.0.0` or a LAN interface.
- No telemetry, no analytics, no cloud calls. The app talks to the captured destinations and to the
  device's own DNS resolvers, nothing else.
- Captured URLs can contain tokens and session ids. Do not log them to logcat beyond the flow that
  produced them, do not commit `SLE_*.csv` (already ignored), and do not paste them into chat.
- Credentials are opt-in (`Capture credentials`, default off). Without it the `credentials` column is
  empty and authorization/cookie header values are recorded as `<redacted>`; never make that default
  on, and never lower the redaction to "help" a capture.
- The diagnostic log is raw by design: it holds authorization headers, cookies and tokens even when
  **Capture credentials** is off. Keep it opt-in, never enable or ship it enabled, never upload it,
  and never paste its contents into chat or a release note.
- TLS interception is opt-in, default off, and gated the same way on both platforms. When it is on:
  the CA is generated locally; Windows trusts it only in `CurrentUser\Root` after its prompt and
  removes it when the option is switched off, and Android never installs anything itself — the user
  installs the exported PEM and picks the applications, which is the only way a non-rooted device can
  be made to trust it. The destination is authenticated against the platform's normal trust rules
  *before* the client is answered, and a destination that fails validation is relayed untouched.
  Android also requires the CA to be present in the user store before the tunnel is armed. ALPN is
  offered as h2 with http/1.1 behind it, so the interceptor reads both: the destination's choice is
  the only one passed to the client, because mixing an h2 origin with an HTTP/1.1 client would relay
  bytes the far side cannot parse, and an origin that does not offer h2 leaves the connection on
  HTTP/1.1. A client that offers only HTTP/1.1 re-opens the destination as HTTP/1.1 before a byte is
  sent; when the destination insists on h2, the host is recorded and the connection closed rather
  than relay a request neither side can parse. Never
  enable it by default, never decrypt an app the user did not select, never weaken upstream validation
  to make interception succeed, and never log or export the CA private key.

## 12. Known Limits & Failure Modes

- HTTPS without decryption: host/SNI and port only, never the path, and no request headers exist for
  such a row — `headers`, `user_agent` and `credentials` stay empty. The window shows a hint whenever
  one is captured; do not quietly imply more.
- HTTPS with decryption on: paths are recorded, but a pinned application rejects the local CA and its
  stream fails until the option is switched off (Windows) or that app is unticked (Android, KI-14).
  Both HTTP/2 and HTTP/1.1 are read: an h2 origin yields its paths and headers through HPACK, and an
  origin without h2 leaves the client on HTTP/1.1, read exactly as before.
- QUIC/HTTP3 (UDP 443) is not captured. With **Force TCP for decrypted apps** on, QUIC is dropped
  for the selected apps so they fall back to TLS over TCP and their paths are recorded; apps that
  will not fall back lose their connection, and this is why the switch is off by default.
- A link the server hands over (a cross-origin redirect target, or a portal's `create_link` reply) is a
  row with no request headers: the application may never have used it, and if it did, the request it
  made is a second row of its own. Same-origin redirects are left to that request row. This reads
  cleartext replies only; a decrypted HTTPS reply is not scanned for handed-over links.
- Android below API 10 cannot attribute flows to apps (`Unknown app`).
- Android: a second VPN (or the OS) can take the tunnel; capture stops with the system's revoke
  callback and says so. It does not retry in a loop.
- Windows: apps with their own network stack bypass the proxy. A killed SLE while capturing leaves
  the system proxy pointing at a dead port until Stop/cleanup.
- TCP relay assumes in-order delivery per flow; out-of-order segments are re-acknowledged rather than
  reassembled. Loopback/Wi-Fi traffic in practice arrives in order.

## 13. Bad Decisions to Avoid

- Claiming a full HTTPS URL without interception, or switching interception on by default / without
  a trusted local CA and an authenticated destination.
- Listening on `0.0.0.0`, or leaving the Windows proxy enabled after Stop.
- Calling `StartForeground` after `establish()`, or omitting `foregroundServiceType` on API 34+.
- Capturing in the Activity instead of the service (dies with the screen).
- Writing the CSV only on Stop (a killed task loses everything).
- Renaming the CSV or reordering its columns.
- Inventing an app name when uid/PID lookup fails — write `Unknown app` and move on.
- Adding a `System.Net.Sockets` socket without `Protect()` on Android: it loops back into the tunnel.

## 14. Universal Packaging Contract (non-negotiable)

Every build and every release must be universal. A single-ABI APK or a release that only covers one
Windows architecture is a defect, not a smaller download.

**Android — one APK, every ABI the toolchain supports.**

- The project declares `RuntimeIdentifiers=android-arm;android-arm64;android-x64` (inside a
  `GetTargetPlatformIdentifier == 'android'` condition) and `AndroidPackageFormats=apk`.
- `AndroidCreatePackagePerAbi` must stay `false`. Do not add `-p:AndroidKeyStore`-style split
  builds, do not publish `--arch`-specific APKs, and do not switch to per-device bundles.
- The APK must contain `lib/armeabi-v7a`, `lib/arm64-v8a` and `lib/x86_64`. `scripts/build-release.ps1`
  opens the APK, compares its `lib/<abi>/` folders against that list and **fails the release** when
  one is missing. Verified: `.NET 11` release APK = 36.4 MB, all three ABIs present.
- 32-bit `x86` cannot be produced on .NET 11: the Android SDK rejects the Mono runtime
  (`NETSDK1242: Building Android projects with the Mono runtime is not supported in .NET 11.0`) and
  ships no `Microsoft.Android.Runtime.CoreCLR.*.android-x86` pack. `AndroidSupportedAbis` is
  deprecated (`XA0036`) — use `RuntimeIdentifiers`. If x86 must return, the target has to move to
  `net10.0-android` with the Mono runtime; say that instead of silently shipping 3 ABIs as "all".

**Windows — one package, both architectures.**

- `scripts/build-release.ps1` publishes `win-x64` **and** `win-arm64`, self-contained, with
  `WindowsAppSDKSelfContained=true`, then zips both side by side with a `Start SLE.cmd` launcher that
  picks ARM64 natively and x64 otherwise (x64 also runs on ARM64 under emulation).
- A publish that produces no `Sle.App.exe` aborts the release.
- The project itself stays RID-neutral so a plain `dotnet build` still works; never set a single
  `<RuntimeIdentifier>` in the csproj.
- Minimum OS: Windows 10 1809 (`10.0.17763`) and Windows 11. Verified: both publishes succeed and
  the packaged x64 build launches with the window title `Streaming Link Extractor`.

**Release output contract.**

```
dist/SLE-<version>-android-universal.apk        (+ .sha256)
dist/SLE-<version>-windows-universal.zip        (+ .sha256)
dist/RELEASE-<version>.txt
```

- The zip is written through `ZipArchive` with entry names built from forward slashes. Both
  `Compress-Archive` and `tar.exe -a` store Windows backslashes, which yields an archive other
  tools call invalid; that regression was caught and fixed, do not reintroduce it.
- Release APKs are signed with the Android debug key until a release keystore is configured. The
  release note states that; a future keystore-signed build needs an uninstall/reinstall of the
  debug-signed one.
- `dist/` is git-ignored. Never commit APKs, zips or hashes.

**How to check universality by hand** (the script does this automatically):

```
unzip -l dist/SLE-<v>-android-universal.apk | grep " lib/" | awk -F'lib/' '{print $2}' | cut -d/ -f1 | sort -u
unzip -l dist/SLE-<v>-windows-universal.zip | grep -E "windows-(x64|arm64)/Sle.App.exe"
```

## 15. Not Planned

- Installing a CA from the app on Android (Android 11+ refuses it) or decrypting an application that
  rejects user-added certificates; those rows stay host-only (`KnownIssues.md` KI-01, KI-14).
- Root-only packet capture, or bundling tcpdump/libpcap.
- Cloud upload, accounts, sync, or any server component.
- iOS, macOS or Linux targets (the capture engines do not exist there in this design).

## 16. Versioning Rules
- Routine Updates / Features / Bug Fixes:
     Increment patch version: 0.0.1
     Example: 6.1.1 → 6.1.2 → 6.1.3
  Major Version Updates:
     Increment minor version: 0.x.0
     Example: 6.1.0 → 6.2.0
  Super Major Version Updates:
     Increment major version: x.0.0
     Example: 6.0.0 → 7.0.0
- Always increment versionCode by +1 at every release check‑in.

## 17 Release Management
- Create Release Notes upon every code / app release in GitHub repositories.

## 18 Hallucination Control
   Grounding & Verification
      Require syntax validation before presenting code.
      Run generated code in sandbox to catch runtime errors.
      Enforce static analysis tools (Detekt, Lint, SonarQube).
      Never suggest code without verifying it compiles.

   Transparency
      Explicitly state uncertainty when URL / metadata cannot be verified.

   Boundaries
      Never fabricate any data.
      Never invent citations or references.
      Never assume user intent — clarify ambiguous queries before answering.

   Response Discipline
      Stick to user and application query scope.
      Avoid speculative predictions unless explicitly requested.

   Error Handling
      Continuous Monitoring
      Log errors in KnownIssues.md.
      Add corrective measures to ToDos.md.
      Update ReadMe.md with anti‑hallucination strategies.

   Failure Recovery
      Add forced stop and start of the service / daemon if required.
      Ensure resumed tasks are idempotent.

   Testing & Validation
      Require unit tests and integration tests before merging.
      Minimum unit test coverage: 80% across application modules.
      Integration test coverage: 70% minimum.
      Tests must run in CI/CD pipelines before merging.
      Automatically add static analysis and vulnerability scans.
      
## 19 Build Automation
   Every commit triggers a CI pipeline:
      Run unit tests (≥80% coverage).
      Run integration tests (≥70% coverage).
      Run static analysis (Detekt, Lint, SonarQube).
      Build application.
      Artifacts are stored in GitHub Actions or your CI/CD artifact repository.
   Always create a Universal Release build with Minimum Target API level 22 .

## 20 Release Automation
   After successful build:
      Auto‑increment versionCode and semantic version (x.y.z).
      Generate Release Notes from commit messages.
   Push a GitHub Release with:
      Updated ReadMe.md, ToDos.md, KnownIssues.md
      Release Notes (features, fixes, IPTV engine improvements)
      Do not upload binaries unless specified by the application author.

## 21 Engineering Guidelines
   System Architecture: Scalable.
   File Structure: Clean separation of modules.
   Database Schema: Normalize tables, index for fast queries.
   API Endpoints: Secure with authentication.
   UI Architecture: Minimal, Highly Responsive, Memory Optimized, Assessibility Compatibility, All tasks will have progress bars, Strictly follow UI / UX Design Principals.
   Production Code: No dummy streams; all features & functionalities must work.
   Bad Decisions to Avoid:
      Duplicate logic
      Tight coupling between front end, logic and backend
      Ignoring scalability risks
      Poor maintainability

## 22 License
   The project is released under the MIT License (`LICENSE` at the repository root,
   `Copyright (c) 2026 yashiscool123`). `README.md` carries the matching short License section.
   Keep all three in agreement: a change of terms means editing `LICENSE` and the README section in
   the same commit. Third-party code or assets must not be added under terms that conflict with MIT,
   and every release artifact (APK, Windows zip, release notes) ships under the same licence.