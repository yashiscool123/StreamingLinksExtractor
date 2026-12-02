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

### KI-15 — IPv4 addresses are converted with the wrong byte order
**Status:** Open · **Area:** Android · tracked as `ToDos.md` item 18 · visible effect needs one device run

`VpnTunnel` reads a packet's addresses with `PacketUtil.ReadU32`, which is big-endian (network
order), and then builds the dialled address with `new IPAddress(BitConverter.GetBytes(value))` +
the `IPAddress(byte[])` constructor, which expects network order and therefore gets the bytes
reversed: a real header naming `10.8.0.2` yields `2.0.8.10`. The same conversion feeds
`AndroidAppResolver` and the TLS origin connect. DNS still resolves because a query to a private
resolver is re-targeted to a resolver `IPAddress` built from real bytes, and palindromic addresses
(`8.8.8.8`, `127.0.0.1`, `1.1.1.1`) survive by accident, which is why it has not shown up as a total
failure.

The `%TEMP%` tunnel harness cannot see it: it builds packets with `PacketUtil.BuildUdp/BuildTcp` from
the same little-endian value the tunnel expects back, so the write and the read cancel out and both
sides of the test agree.

---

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

- **Android runtime is unverified in this workspace.** No device or emulator is attached: the VPN
  relay, uid attribution and CSV write path have been compiled and reviewed, never exercised here.
- **Windows capture is verified by harness, not by a real player.** The engine is driven over a raw
  loopback socket against local origins; no third-party streaming app has been captured on this
  machine through the proxy.
- **Windows ARM64:** see KI-11.
- **The Android tunnel is verified off-device.** `VpnTunnel` is driven through a `%TEMP%` harness
  against local UDP and TCP origins (relayed datagrams and their replies, resolver forwarding, a
  recorded cleartext request, the origin's close arriving as a FIN). The `VpnService` wrapper, uid
  attribution and the on-device CSV write path are still unexercised.

---

## Resolved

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
