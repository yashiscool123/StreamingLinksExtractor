# ToDos — SLE roadmap

Proposed work for Streaming Link Extractor, ordered by value per unit of risk. Each item names the
code it touches and how to prove it is done. Nothing here widens what the product promises: TLS
paths stay encrypted, and the items under [Not planned](#not-planned) stay out.

Legend: `P0` breaks or wastes a capture · `P1` makes the app usable at scale · `P2` distribution and
diagnostics. Shipped work moves to the bottom of this file.

---

## v1.1 — Trustworthy capture (P0)

### 3. Android: IPv6 coverage, or an explicit warning
The tunnel advertises only `0.0.0.0/0` and relays IPv4; on IPv6-only or IPv6-preferred carrier
networks part of the traffic leaves unobserved while the UI implies full capture.

- Either add an IPv6 route + relay path (larger: packet builder, flow keys, DNS), or detect
  IPv6-only connectivity and show a persistent warning in the status line.
- Done when: a dual-stack device capturing an AAAA-only host either records the row or shows the
  warning — never silently nothing.

### 4. Move the throwaway harnesses into a real test project
The core checks live in `%TEMP%` and are deleted after each run; nothing guards the parser,
redaction or CSV path between sessions.

- Add `tests/Sle.Core.Tests` (xUnit) covering URL building, header parsing/redaction, credential
  extraction, CSV header/quoting, one row per appended record, store hit counting.
- Add a Windows-only proxy test that points `HttpClientHandler.Proxy` at the engine and asserts the
  relayed URL, headers and attribution, with the registry switch excluded.
- Done when: `dotnet test` runs both on a clean machine.

### 5. CI that enforces universality
`scripts/build-release.ps1` checks the APK ABIs and both Windows publishes, but only when a human
runs it.

- GitHub Actions: build both TFMs on push to `main`, run the tests, run the release script on tags,
  and attach its output to the release.
-   Done when: a tag build fails for a single-ABI APK or a missing Windows architecture.

## v1.2 — Usable at scale (P1)

### 6. Filter and copy in the live list
The list is capped at 1000 newest rows and has no search. A real capture run is unreadable without
one.

- Search box over URL/host/app, an app filter chip row, and copy-URL / copy-row actions.
- Filtering must not add rows back into the store or the CSV; it is a view concern only.

### 7. Pause and resume without ending the CSV
Stop closes the writer and starts a new timestamped file. Sometimes the useful action is "stop
recording for a minute".

- Pause halts writes and the engine's sink while keeping the tunnel/proxy and the same CSV open.
- Done when: pause → traffic → resume → the paused URLs are absent and later ones land in the same
  file with correct `hits`.

### 8. Export beyond CSV
- **JSONL** export (one object per record, same fields) for scripted analysis.
- Optional CSV rotation by size or age, with the suffix kept compatible with `SLE_` tooling.
- The CSV contract in `AGENTS.md` §2 stays the default and must not change.

### 9. Per-application capture rules
- Android: an exclusion list wired to `VpnService.Builder.AddDisallowedApplication`, so a banking
  app or a second VPN can be skipped without turning capture off.
- Windows: proxy bypass entries that extend `<local>` instead of replacing it, restored on Stop.
- Persist the list in `sle.settings.json`; default is capture everything.

### 10. Android notification shows progress
- Unique URL count and elapsed time in the ongoing notification, updated at most once a second.
- Stop action unchanged.

### 11. Settings screen
- Output folder, credential capture, per-app rules, retention/rotation, engine diagnostics and the
  current proxy port, instead of only the three controls on the main page.

### 12. Windows tray presence
- Optional minimise-to-tray while capturing, with Stop in the tray menu, so the window is not the
  only way to end a run.

---

## v2.0 — Distribution and diagnostics (P2)

### 13. Real release signing
- Configure a keystore, sign the universal APK in release builds, document the uninstall/reinstall
  step for existing debug-signed installs, and stop calling it a debug build.

### 14. Diagnostics screen
- Engine state, flow count, DNS resolver in use, proxy port, last N engine messages (currently
  logcat-only on Android) and the selected output folder's free space.
- A "copy diagnostics" button; never include captured URLs or credential values.

### 15. Parser and flow-table hardening
- Trailing-window SNI reassembly for ClientHellos split across segments.
- Chunked request-body skipping in `HttpRequestScanner` (currently only `Content-Length`), so a
  chunked upload does not desynchronise the Android scanner. The Windows proxy engine already
  frames both.
- Bounded, time-based eviction for flows that never send FIN/RST.

### 16. Capture schema versioning
- An append-only `schema_version` column at the far right, plus a short migration note, so downstream
  readers can detect future column additions without guessing.

### 17. Android TV and accessibility polish
- Deterministic D-pad order across the button row and list, scalable fonts, focus outlines that
  survive the dark theme, and a high-contrast pass.

---

## Research spikes (need a product decision first)

| Spike | Why it is not scheduled |
|---|---|
| Windows WinHTTP/HTTP.sys capture | Would reach service traffic the WinINET proxy misses, but needs administrator rights and a WFP/ETW design; conflicts with the "no driver, no admin" promise |
| Cleartext HTTP/2 (h2c) parsing | HPACK decoding is significant work for traffic that is rare in streaming apps |
| Response metadata (status, content type) | Requires buffering server→client heads per flow; only meaningful for plain HTTP |

---

## Not planned

These are deliberate product boundaries, restated from `AGENTS.md` §15 — do not pick them up as
"enhancements":

- TLS interception, certificate installation, or claiming full HTTPS paths.
- Root-only capture, bundled tcpdump/libpcap, or a kernel module.
- Cloud upload, accounts, sync, telemetry, or any server component.
- iOS, macOS or Linux targets.
- Reordering the CSV columns or renaming the `SLE_` file prefix.

---

## Shipped

- [x] Android 13+ notification permission (KI-17, v1.0.7 unreleased) — Start requests
      `POST_NOTIFICATIONS` on API 33+ and `MainActivity` resolves the answer, so the ongoing
      notification and its Stop action appear; a refusal still starts capture. Proven on the API 34
      x86_64 emulator with a clean install: the prompt appears, allowing it records the notification
      at `importance=2`, and **STOP** in the shade ends the service; denying it leaves capture
      running and the app's Stop button still works.
- [x] CSV `timestamp_utc` in real UTC (KI-18, v1.0.7 unreleased) — `CsvLogWriter` no longer converts
      the captured instant to local time, so the column holds ISO 8601 UTC with a `Z` suffix instead
      of an offset such as `+05:30`. Proven on the API 34 emulator: every row ends in `Z` and the
      first instant matched real UTC within seconds.

- [x] Android application attribution (former roadmap item 19) — `AndroidManifest.xml` declares
      `<queries>` intents for `MAIN`/`LAUNCHER` and `MAIN`/`LEANBACK_LAUNCHER`, so
      `PackageManager.getPackagesForUid` is no longer filtered for this `targetSdk` and
      `AndroidAppResolver` writes the app label into `application` and its package into
      `package_or_process`; the uid cache and its fallback are unchanged. Proven on the API 34 x86_64
      emulator: the launcher probe is recorded as `SleProbe` / `com.companyname.SleProbe` and shell
      traffic as `Shell` / `com.android.shell`, while a launcher-less build of the probe — invisible
      to `<queries>` — still recorded `uid 10142` / `uid:10142` with its requests relayed. An app with
      no launcher activity keeps that fallback, which is the cost of not requesting
      `QUERY_ALL_PACKAGES`.
- [x] Android IPv4 byte order (former roadmap item 18, unreleased) — `PacketUtil.ToAddress` is the one
      conversion from a packet's network-order address to an `IPAddress`, used by `RelayTarget`, the
      QUIC decision, `AndroidAppResolver` attribution and both destination connects, so a header
      naming `10.8.0.2` is relayed and dialled as `10.8.0.2`. The `%TEMP%` tunnel harness now spells
      its addresses as real octets in network order (21 checks, A21 asserting the attribution
      tuple), so the write and the read no longer cancel out, and the old conversion makes several
      checks fail. On-hardware confirmation — a row from a non-palindromic host — is still the one
      check this workspace cannot make.
- [x] Android opt-in HTTPS decryption for selected apps (unreleased) — the same local CA issues the
      leaves; `SLE-ca.pem` is exported for the manual install Android 11+ requires, and TLS is
      terminated only for the applications ticked in **Choose apps**, each through a loopback bridge so
      TLS sees an ordinary stream. Every other app is relayed untouched, and a destination that fails
      validation falls back to the plain relay with its host row intact. Proven with the `%TEMP%`
      tunnel harness: 31 checks, including a selected app's full-path row, an unselected app left
      alone, and the fallback path.
- [x] Windows opt-in HTTPS decryption (unreleased) — **Decrypt HTTPS for full paths** generates a local
      CA, trusts it only in `CurrentUser\Root` after the Windows prompt, authenticates the destination
      before answering the client, and then records the full path, query string and headers of every
      decrypted request; turning it off removes the trust entry. Proven with the `%TEMP%` harness from
      `AGENTS.md` §7: 17 checks, including two keep-alive requests over one decrypted connection, an
      unauthenticated origin falling back to the byte tunnel, and a pinned client still yielding its
      host-and-port row.
- [x] Windows stale-proxy recovery (former roadmap item 2, unreleased) — `SystemProxyConfig` records
      the endpoint it writes, and on launch `TryRecover` puts `ProxyEnable`/`ProxyServer`/
      `ProxyOverride` back to the saved values, but only while the registry still holds exactly that
      endpoint; the status line reports the repair. A proxy the user changed by hand in the meantime
      is never overwritten, and a missing snapshot makes the launch a no-op. Proven with the `%TEMP%`
      harness from `AGENTS.md` §7: 38 checks over the kill/relaunch sequence, including a corporate
      proxy round trip and a second Stop.
- [x] Windows keep-alive capture (former roadmap item 1, unreleased) — `WindowsProxyEngine` parses and
      records every request head on a client connection, forwards each request body (`Content-Length`
      or chunked) so the next head starts at the right byte, and reopens the upstream connection when
      a request targets another origin. The `CONNECT` tunnel is unchanged. Proven with the `%TEMP%`
      harness from `AGENTS.md` §7: seven requests on one client socket produced seven rows, including
      a repeated URL and a switch to a second origin.
- [x] v1.0.1 — one CSV row per captured request (CSV dedupe removed), new app icon and splash mark
      (link-and-play glyph on a teal/navy tile), `versionCode` 2.
- [x] v1.0.0 — universal Android APK (`armeabi-v7a`, `arm64-v8a`, `x86_64`) and one Windows package
      (`win-x64` + `win-arm64`), captured full plain-HTTP URLs with headers/user agents, opt-in
      credential column, one CSV row per captured request.

## Working agreement

- One item per commit; keep the build green on both TFMs.
- Every change states what was verified and what was only compiled (`AGENTS.md` §7).
- If an item cannot keep the honest limits in `AGENTS.md` §4, it does not ship.
