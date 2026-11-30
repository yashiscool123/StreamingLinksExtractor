# ToDos — SLE roadmap

Proposed work for Streaming Link Extractor, ordered by value per unit of risk. Each item names the
code it touches and how to prove it is done. Nothing here widens what the product promises: TLS
paths stay encrypted, and the items under [Not planned](#not-planned) stay out.

Legend: `P0` breaks or wastes a capture · `P1` makes the app usable at scale · `P2` distribution and
diagnostics. Shipped work moves to the bottom of this file.

---

## v1.1 — Trustworthy capture (P0)

### 1. Windows: parse every request on a keep-alive proxy connection
`WindowsProxyEngine.HandleClientAsync` reads one request head, rewrites it and then relays the
socket blindly. A second plain-HTTP request on the same client connection — the normal case for
players that reuse connections — is forwarded but **not captured**.

- Parse and rewrite each subsequent request head in the client→server relay loop, resuming in the
  same way after body bytes.
- Keep the `CONNECT` path unchanged (it is a byte tunnel by design).
- Done when: one client socket issuing `GET /a.m3u8` then `GET /seg1.ts` produces two distinct rows,
  and a repeated URL produces a further row of its own (the CSV writer does not dedupe).

### 2. Windows: recover a stale proxy after an abnormal exit
If SLE is killed while capturing, `ProxyEnable`/`ProxyServer` stay pointed at a dead port until the
next Stop. `AppSettings.PreviousProxy*` already persists enough to fix this.

- On launch, if the saved values exist and `ProxyServer` still matches the SLE endpoint, restore the
  previous settings and tell the user what happened.
- Keep the current Stop-time restore as the normal path.
- Done when: kill the process mid-capture, relaunch, and the registry values are back to their
  pre-capture state without pressing Stop.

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
- Done when: a tag build fails for a single-ABI APK or a missing Windows architecture.

---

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
- Chunked request-body skipping (currently only `Content-Length`), so a chunked upload does not
  desynchronise the scanner.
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

- [x] v1.0.1 — one CSV row per captured request (CSV dedupe removed), new app icon and splash mark
      (link-and-play glyph on a teal/navy tile), `versionCode` 2.
- [x] v1.0.0 — universal Android APK (`armeabi-v7a`, `arm64-v8a`, `x86_64`) and one Windows package
      (`win-x64` + `win-arm64`), captured full plain-HTTP URLs with headers/user agents, opt-in
      credential column, one CSV row per captured request.

## Working agreement

- One item per commit; keep the build green on both TFMs.
- Every change states what was verified and what was only compiled (`AGENTS.md` §7).
- If an item cannot keep the honest limits in `AGENTS.md` §4, it does not ship.
