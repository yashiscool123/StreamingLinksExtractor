# Known issues — Streaming Link Extractor

`AGENTS.md` §18 asks for errors to be logged here and §20 keeps this file in the release set. It
holds what is **known to be broken, unproven, or deliberately not delivered**, seeded from the
limits already stated in `AGENTS.md` (§3 platform truths, §4 compatibility, §12 known limits),
`README.md` and the capture gaps recorded in `ToDos.md`.

Rules for this file:

- One entry per issue with a stable `KI-nn` id. A new symptom gets a new id; never renumber.
- Every entry says the status, who is affected, and what the user can do about it today.
- Product boundaries that cannot change without root, a device certificate or administrator rights
  are marked **By design** and stay out of the fix backlog.
- When something is fixed, it moves to [Resolved](#resolved) with the version — or the commit, while
  unreleased — that shipped the fix, and the matching `ToDos.md` entry is updated in the same commit.
- Never record a captured URL, token or credential value here.

**Status legend** — **Open**: a defect with a known fix path · **By design**: a product or platform
boundary · **Unverified**: implemented and compiled, but never exercised on that target.

---

## Capture coverage

### KI-01 — HTTPS request paths need the opt-in decryption
**Status:** Opt-in on both platforms · **Area:** both engines

Without decryption an HTTPS row carries the contacted host and port only (`https://host/`, or
`https://host:8443/` when the connection does not use 443); `headers`, `user_agent`, `referer`,
`accept`, `content_type`, `range` and `credentials` stay empty for it. The path, segment name and
query string of an HTTPS request are invisible.

**Decrypt HTTPS for full paths** closes that gap on both platforms, and it is off by default. On
Windows the proxy terminates TLS with a CA the user trusted for their own account, then records the
path, the exact query string and the headers exactly as it does for plain HTTP. On Android the same
switch works differently by necessity: the user installs the exported `SLE-ca.pem` in *Settings →
Security → Encryption & credentials → Install a certificate → CA certificate*, and only the
applications they tick are decrypted. Everything else keeps its streams, because transparently
intercepting an app that pins certificates turns working playback into a certificate error.

A transparent MITM needs a trusted CA on the device and breaks every app that pins certificates, so it
is off unless the user asks for it (`AGENTS.md` §4, §11, §15).

**Why the app cannot install the CA itself** (checked against the platform docs, 2026-12):

- Since Android 11 an app cannot even ask: `KeyChain.createInstallIntent()` refuses CA certificates
  ("CA certificates can put your privacy at risk and must be installed in Settings"), so the user has
  to install it by hand.
- Installing one silently is reserved for a device or profile owner through
  `DevicePolicyManager.installCaCert`; a normal app cannot do it, and registering as a device admin
  is not enough.
- Since Android 7 (API 24) apps do not trust user-added CAs unless they opt in with a
  `networkSecurityConfig`; a CA trusted system-wide needs root.

So the manual install is the only path, and applications that ignore user-added CAs keep their
host-and-port rows: capture records less for them, never a broken stream.

### KI-14 — HTTPS decryption breaks apps that pin certificates
**Status:** By design (the cost of the opt-in) · **Area:** both engines

While **Decrypt HTTPS for full paths** is on, an application that pins its TLS certificate — many
streaming players and banking apps — rejects the locally signed one. That connection then fails with a
certificate error and the row falls back to host and port; the app keeps working again as soon as it
is no longer decrypted. Servers that only speak HTTP/2 are not readable either, because the
interceptor offers HTTP/1.1 only.

**Workaround:** on Windows switch the option off; on Android leave that app unticked in **Choose
apps**, which is the reason that list exists.

### KI-02 — QUIC/HTTP3 traffic is not captured
**Status:** By design · **Area:** both engines

UDP is relayed but never parsed, so a player that negotiates HTTP/3 for a stream produces fewer rows
than the same stream over plain or TLS-over-TCP HTTP: an HTTP/3-only request yields no row at all,
not even a host. Closing that gap would mean implementing QUIC and HPACK (`ToDos.md` research spikes).

**Workaround:** none in-app. Some players can be forced back to TCP in their own settings.

### KI-03 — Windows apps that ignore the system proxy are invisible
**Status:** By design · **Area:** Windows

Capture happens at the per-user WinINET proxy, so an application with its own network stack — some
games, some launchers, apps that dial sockets directly — produces no row at all and no error. There
is no way to widen this without a driver or administrator rights.

### KI-04 — Windows service traffic (WinHTTP/HTTP.sys) is not captured
**Status:** By design · **Area:** Windows

Background services, installers and update agents that use WinHTTP/HTTP.sys instead of the per-user
WinINET proxy never reach the capture port. Reaching them would need administrator rights and a
WFP/ETW design, which conflicts with the "no driver, no admin" promise.

### KI-05 — Android below 10 cannot attribute a row to an app
**Status:** By design · **Area:** Android

`ConnectivityManager.getConnectionOwnerUid` exists from API 29 only, and there is no substitute for
VPN traffic. On Android 9 and older every row reads `Unknown app` rather than an invented name.

---

## Android

### KI-06 — A second VPN ends capture without retrying
**Status:** By design · **Area:** Android

If another VPN app (or the OS) takes the tunnel slot, `VpnService` is revoked, capture stops with the
system callback and the app says so. It does not retry in a loop; press Start again once the other
VPN is gone.

### KI-07 — Out-of-order TCP segments are re-acknowledged, not reassembled
**Status:** By design · **Area:** Android

The user-space stack assumes in-order delivery per flow. Loopback and Wi-Fi traffic arrives in order
in practice, but a flow that genuinely reorders can have its request head split across segments and
missed, so that one URL does not appear.

### KI-08 — A chunked upload can hide the next request on Android
**Status:** Open · **Area:** Android · tracked as `ToDos.md` item 15

`HttpRequestScanner` skips request bodies by `Content-Length` only. A `Transfer-Encoding: chunked`
request body is treated as stream content, which can desynchronise the scanner and hide the next
request head on that connection. The Windows proxy engine already frames both, so this is an
Android-only gap.

**Workaround:** none. Capture on Android is unaffected for GET-only streaming traffic, which is the
normal case.

### KI-09 — Flows that never send FIN/RST keep their flow-table entry
**Status:** Open · **Area:** Android · tracked as `ToDos.md` item 15

`VpnTunnel` removes an entry on FIN/RST only; a connection that disappears without closing (radio
loss, app killed, flow timing out silently) keeps its slot for the rest of the run. When the table
is full (`MaxFlows` = 4096) a new `SYN` is not tracked at all and goes unanswered, so the new
connection stalls instead of being captured. Memory stays bounded, but the stale entries come out of
the capture budget on a long run.

## Windows

### KI-11 — Windows ARM64 build is packaged but never executed
**Status:** Unverified · **Area:** Windows packaging

`SLE-<v>-windows-universal.zip` contains both `windows-x64` and `windows-arm64`, and the release
script proves both publish. Only the x64 build has been launched here (window title
`Streaming Link Extractor`); ARM64 has been compiled, never run on ARM64 hardware.

---

## Packaging and distribution

### KI-12 — Release APKs are signed with the Android debug key
**Status:** By design (until a keystore is configured) · **Area:** distribution

The universal APK installs fine, but a future keystore-signed release cannot upgrade it in place: it
needs an uninstall/reinstall, which discards app settings. Stated in every release note.

### KI-13 — 32-bit x86 Android cannot be built on .NET 11
**Status:** By design · **Area:** packaging

`NETSDK1242` rejects the Mono runtime on .NET 11 and no `Microsoft.Android.Runtime.CoreCLR.*.android-x86`
pack exists, so the universal APK ships `armeabi-v7a`, `arm64-v8a` and `x86_64` only. Supporting x86
again means moving the target to `net10.0-android` with Mono; the APK is not "every ABI" without it.

---

## Verification status

These are not defects, but they are the parts of the product nobody has proven here. Do not read a
green build as proof of behaviour (`AGENTS.md` §7).

- **Android runtime is verified on an emulator and on one phone, not on TV hardware.** An API 34
  x86_64 AVD ran the v1.0.7 build end to end: Start and VPN consent, HTTP and HTTPS rows, keep-alive
  reuse, POST framing, cross-origin redirect and `create_link` hand-overs, label attribution plus the
  uid fallback, the diagnostic log, credential opt-in, both Stop paths, the notification prompt, a SAF
  folder choice, and capture with the screen off. The capture side was then repeated on hardware — a
  Xiaomi 2412DPC0AI (Android 16, SDK 36, arm64-v8a, HyperOS) reached over wireless debugging: the
  exact query including `%2B`, keep-alive and POST framing, both hand-over rows, the host-only HTTPS
  row, real-app label attribution and the uid fallback, `Z` timestamps matching UTC, `<redacted>`
  credentials with the option off, no `.requests.log` with the log off, capture surviving a 30 s
  screen timeout with the keyguard up, and a refused `POST_NOTIFICATIONS` still capturing with the
  notification suppressed. The SAF picker was exercised there as well — `Documents/SLETest` chosen in
  DocumentsUI, the CSV and its live rows written into it, the choice surviving a force-stop and
  relaunch, and nothing appended after Stop — and the notification's **STOP** was confirmed by a hand
  tap (adb cannot reach it: HyperOS's shade exposes no tappable action node), leaving no service
  record, no `tun0` and no notification. Still unverified on hardware: TLS decryption (needs the PEM
  installed by hand), the VPN-revoke path, and every Android TV device.
- **Windows capture is verified by harness, not by a real player.** The engine is driven over a raw
  loopback socket against local origins; no third-party streaming app has been captured on this
  machine through the proxy.
- **Windows ARM64:** see KI-11.
- **The Android tunnel is verified off-device and on the emulator.** `VpnTunnel` is driven through a
  `%TEMP%` harness against local UDP and TCP origins (relayed datagrams and their replies, resolver
  forwarding, a recorded cleartext request, the origin's close arriving as a FIN), and the emulator
  pass above exercised the `VpnService` wrapper, uid attribution and the on-device CSV write path.

---

## Resolved

- **KI-17 — Android 13+ hid the capture notification and its Stop action** — fixed for v1.0.7
  (unreleased): `POST_NOTIFICATIONS` was declared but never requested, so a fresh install left the
  channel at `importance=NONE` and the only Stop outside the app window was unreachable.
  `AndroidVpnEngine.StartAsync` now asks for the permission on API 33+ and `MainActivity` resolves the
  answer; a refusal still starts capture, it only leaves the notification hidden. Proven on the
  API 34 x86_64 emulator with a clean install: before the fix `dumpsys notification` listed no record
  for the package while its service was foreground; after it the prompt appears on Start, an allowed
  result records `importance=2`, and tapping **STOP** in the shade ended the service (`SleVpnService`
  gone, `tun0` gone). Declining the prompt left capture running with no notification, and the app's
  Stop button still closed it.
- **KI-18 — `timestamp_utc` carried local time** — fixed for v1.0.7 (unreleased): `CsvLogWriter`
  formatted `TimestampUtc.ToLocalTime()`, so a device set to `Asia/Calcutta` wrote
  `2026-12-02T14:36:43.244+05:30` under a column named `timestamp_utc`. It now writes the UTC instant
  with a `Z` suffix (`2026-12-02T09:18:28.498Z`). Proven on the API 34 emulator: every row of the
  v1.0.7 capture ends in `Z`, and the first row's instant was 17 s behind the host clock's UTC when
  the file was read.

- **Android rows named a uid instead of the application** (former KI-16, `ToDos.md` item 19) — fixed
  for v1.0.6 (unreleased): `AndroidManifest.xml` now declares `<queries>` intents for
  `MAIN`/`LAUNCHER` and `MAIN`/`LEANBACK_LAUNCHER`, so `PackageManager.getPackagesForUid` returns the
  owning package for a `targetSdk` 37 caller instead of an empty list, and
  `AndroidAppResolver.LookupPackage` fills `application` with the app label and `package_or_process`
  with its package. Proven on an API 34 x86_64 emulator (`SLE_20261202_135629.csv`): the probe app
  installed with its launcher activity is recorded as `SleProbe` / `com.companyname.SleProbe`, and
  `adb shell` traffic as `Shell` / `com.android.shell`. A second build of the same probe with no
  launcher filter — invisible to `<queries>` — still relaid its requests (`HTTP 200`, 9-byte body)
  and fell back to `uid 10142` / `uid:10142`, so the fallback is exercised, not assumed.
  `QUERY_ALL_PACKAGES` is deliberately not used, which is why an app with no launcher activity keeps
  the uid fallback.
- **Android read IPv4 addresses in the wrong byte order** (former KI-15, `ToDos.md` item 18) — fixed
  for v1.0.5 (unreleased): `PacketUtil.ToAddress` is now the only conversion from a header's
  network-order value to an `IPAddress`, and the relay target, the QUIC decision, app attribution and
  both destination connects (the plain relay and the decrypted origin) go through it. A packet naming
  `10.8.0.2` is relayed and dialled as `10.8.0.2`, not `2.0.8.10`, and the attribution tuple carries
  the addresses the header named. Proven with the `%TEMP%` tunnel harness, which now builds its
  packets from real octets in network order: with the old conversion restored the relay, decrypted
  origin and attribution checks fail, and with the fix all 21 pass. Confirmed on an API 34 x86_64
  emulator for v1.0.5: requests to `10.0.2.2:8099` and `104.20.23.154` were relayed to those exact
  addresses (the client received a 9-byte body only the first of them serves), and
  `getConnectionOwnerUid` returned the requesting app's own uid for both flows. Physical hardware —
  a phone or a TV box — has still not run it.
- **A force-killed capture left the system proxy pointed at a dead port** (former `ToDos.md` item 2) —
  fixed in commit `f55ac3b`: the next launch calls `SystemProxyConfig.TryRecover`,
  which puts `ProxyEnable`/`ProxyServer`/`ProxyOverride` back whenever the registry still holds the
  endpoint SLE wrote, and says so in the status line. A proxy changed by hand since is left alone.
  Unreleased at the time of writing.
- **Windows captured only the first request per proxy connection** (former `ToDos.md` item 1) —
  fixed in commit `b55993d`: every request head on a keep-alive client connection is parsed and
  emitted, request bodies are forwarded by `Content-Length`/chunked framing, and an upstream
  connection is reopened when a request targets another origin. Unreleased at the time of writing.

---

## Reporting a new issue

Add an entry above with the next free `KI-nn`, then keep the rest of the documentation honest:
`ToDos.md` gets the fix if one is planned, and `README.md` gets the user-facing consequence if the
limit changes. Include the app version, the engine (`windows-proxy` or `android-vpn`), the OS build,
and what you did — never a captured URL, token or credential value.
