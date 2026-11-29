# Full-frame cursor animations

Mousecape stores up to 512 animation frames. Imports above that limit are still
uniformly sampled, with the interval adjusted to preserve the loop duration.
Existing themes already reduced to 24 frames must be imported again from the
original ANI/CUR files; discarded frames cannot be recovered from the cape.

## Registration and compatibility

Animations with at most 24 frames retain the existing registration path. The app
runs the capability test once in the background at launch; the Helper prewarms it
at launch when the saved cape contains more than 24 frames, and prepares it in the
background before menu-bar or appearance-driven applies. The settings page and
long-animation applies reuse the cached per-process result, so the live probe is
kept off the main thread. The test probes the system interface with 24, 25 and 206
frames. It reads the probe cursors back and compares frame count, interval,
geometry and pixels at two resolutions. The probe reuses one non-global,
never-activated cursor name per frame count (`org.mousecape.verify.24`,
`org.mousecape.verify.25`, `org.mousecape.verify.206`), so repeated capability
checks overwrite the same registration instead of accumulating new temporary
cursors. Those probe cursors stay in the WindowServer registry for the login
session: there is no per-name unregister API, and clearing all registered cursors
would also remove the cursors the app has applied.

If the system interface does not pass, the arm64 bridge tries reviewed SkyLight
implementations. It requires either exact function fingerprints or relocation-
normalized fingerprints with matching symbols, function extents and call sites,
followed by the same live registration/readback test. It calls the existing IPC
routine without patching executable memory or system files. A successful probe
is cached only for the current process.

The legacy Images family used by macOS 15 follows the same implementation-based
selection as Images2 on macOS 26/27. The running OS version, build number and UUID
are not whitelists. Reference build names identify captured fixtures only.
Address relocations can differ while the normalized function structures match;
all three functions and their named call targets must match before the live test.
Individual function extents come from Mach-O `LC_FUNCTION_STARTS` when available,
with unwind metadata used only when the starts table is unavailable. This handles
macOS 15's compact-unwind ranges covering adjacent functions. Compatible 15.x
builds can therefore use the legacy family without adding each build number.
An implementation with a different instruction structure still needs another
reviewed layout, and otherwise uses the 24-frame fallback.

If neither interface passes, applying the theme creates a temporary 24-frame
copy and adjusts its interval. The stored theme retains all its frames. The same
24-frame compatibility copy is retried when a long-animation registration fails
after the probe passed, instead of dropping that cursor. Settings > Advanced shows
"IPC Registration Status" with the verified registration path or the reason for
24-frame compatibility mode, and provides recheck and recheck-and-reapply actions.
"Collect IPC Diagnostics…" captures a report independently of capability detection
and reports success or the capture error before offering log export. Capturing a
report does not override the real registration status. Reports can anchor SkyLight
through either the legacy Images entry or Images2, so absence of Images2 does not
prevent collection on macOS 15.
WindowServer plays successfully registered animations; the Helper monitors
session, display and wake events to reapply the saved theme. When a recoverable
probe failure (`connection-unavailable` or `readback-failed`) is cached, the
Helper retries it on startup, after a wake/display event, or before a new
long-animation apply, and reapplies the saved theme when the retry succeeds.

## Validation scope and remaining work

- macOS 15's legacy Images family uses `24H241` as a reference capture
  (804-byte entry, 264-byte connection routine, 696-byte IPC routine), with calls
  at entry offsets `0x2c8` and `0x304`. Target logs from 2026-11-29 confirm native
  24/25/206-frame probes including both resolution sheets; the app and Helper
  both reached `verified-native`. A real theme applied 44 items with zero
  failures and zero compatibility fallbacks. Arrow readback preserved 206
  frames and IBeam preserved 140 frames at approximately 30 fps. This confirms
  the reference machine, not every 15.x build, 512-frame playback or wake recovery.

- On 2026-11-28, arm64 macOS 27.3 build 26C5047e (Xcode 27.2) passed
  Debug and Release builds of the paired implementation. A separate Release
  build of upstream feature c8ccbac with only the standalone Core timing/save
  fixes also passed.
- On that machine, the native bridge registered and read back 1, 24, 25, 206 and
  512 frames at approximately 30 fps. Geometry and both resolution sheets matched
  in each case. The standard interface accepted 24 frames and rejected 25/206
  with CGError 1000. This used non-global temporary cursors without changing the
  selected theme; it is not a full real-theme end-to-end test.
- Historical registration/readback records cover build 26C5035r, and target
  device records report success on 25G241. Build 26B131 has captured-code checks;
  registration/readback on that target still needs confirmation.
- The storage limit is 512, while the automatic live probe currently tests up
  to 206 frames. The limit does not establish validation of every possible
  theme or system build.
- The native bridge is arm64-only. Other architectures can use a verified
  system interface or the existing 24-frame compatibility path.
- A real cursor registration can still fail after the capability probe passes;
  failed registrations are logged and the remaining cursor types are attempted.
- ANI variable-rate entries still use the parser's existing average interval.
- Current-session import/save/reopen/apply, over-limit imports, wake/display
  recovery and additional machines should be exercised before release.
- Probe registrations are reused per frame count but are not unregistered; they
  live until the WindowServer connection or login session ends.

## Reproducible diagnostics

Run the self-contained tests from the repository root:

```sh
sh tools/cursor-interface/run-offline-tests.sh
```

These use synthetic instructions and do not require captured OS binaries,
WindowServer or cursor registration. They check address normalization and reject
changed opcodes, internal branches, guards, truncated and oversized input. Input
tests also reject non-finite geometry, invalid timing, frame counts and hotspots
before resolving a private interface.

An optional fixture directory containing locally captured
`BUILD-{entry,port,ipc}.bin` files for the four reference builds can be passed as
the first argument to also run `profile-tests.m`. Captured OS code is not bundled.

For live registration/readback, run
`zsh tools/cursor-interface/检查光标接口.command` in a logged-in desktop session.
The Debug Mode setting also collects local registration logs and an IPC survey
(`report.json` and `disassembly.txt`). The survey is static diagnostic evidence;
its candidate addresses do not independently establish a safe ABI or successful
server registration. Review exported diagnostics before sharing them.

### Standalone symbol collection on macOS 15

Run `zsh tools/cursor-interface/抓取macOS15系统符号.command` on the target Mac.
The packaged version includes a universal `cursor-symbols` executable and runs
without developer tools. A source checkout builds the collector with Command
Line Tools when the executable is absent. Keep the script and executable together.
Use `--output NEW_DIRECTORY` to choose a destination, or `--probe SYMBOL` to add
an exact `dlsym` lookup. Collection creates a report directory and a neighboring ZIP.

The collector locates loaded SkyLight, CoreGraphics, HIServices and HIToolbox
images through dyld, independently of `SLSRegisterCursorWithImages2`. It records
related export-trie/symbol-table names, named lookup successes and failures,
image UUIDs and offsets, and bounded instruction windows with arm64 direct
branch targets. No private cursor function is invoked. It reads only images in
its own process and does not need a WindowServer connection, root or SIP changes.

The report contains `summary.txt`, `report.json`, `symbols.tsv`,
`instructions.txt`, and raw instruction windows in `code/`. Stripped or absent
shared-cache local symbol tables can leave names unavailable. A missing lookup
does not end collection or prove that an implementation is absent. Addresses
and branch hints need manual review before implementing any new registration
path. Run `cursor-symbols --self-test` to check the bounded parser and branch
decoder without surveying system images.

### Experimental arm64 macOS 15 registration validation

`zsh tools/cursor-interface/验证macOS15完整帧IPC.command` runs a standalone
registration/readback probe for the captured macOS 15.8.3 build `24H241` only.
It requires the recorded SkyLight UUID, exact SHA-256 fingerprints, image offsets,
named function boundaries and call sites for `SLSRegisterCursorWithImages`,
`CGSGetConnectionPortById` and `_CGSRegisterCursorImages`. A mismatch refuses the
test. This historical v1 probe can refuse the reference entry because its unwind
range covers two functions. The application uses the shared family recognition
described above; this older utility is not the app's compatibility policy.

After a successful system-interface 24-frame control, the probe checks the
system 25-frame boundary and then the candidate native path at 1, 24, 25, 206 and
512 frames, stopping at the first native failure. Fixed, never-activated,
non-global test cursor names are reused. Every run uses a new pixel challenge,
and each case checks frame count, interval, size, hotspot and every pixel at two
resolutions. This tests the target's own IPC marshalling routine rather than
constructing messages with IDs from another OS. A 45-second deadline preserves
console evidence if a call stalls.

Send the generated `Mousecape-IPC-15-*.zip` for review before integrating a new
application profile. Successful readback still needs real-theme playback and
wake/display recovery testing. Source builds need Command Line Tools; the
packaged arm64 executable does not. `macos15-ipc-probe --self-test` checks mock
registration/readback, pixel packing, truncation, stale results and rejection of
global activation. An optional fixture directory containing this survey's
`000.bin`, `013.bin` and `003.bin` additionally verifies the captured fingerprints
and rejection of modified or truncated functions; captured OS code is not
distributed in the repository.

## Coordinated Core dependency

The companion Core changes provide shared-limit validation, preview timing,
atomic saves, application-result handling and diagnostics UI. Both repositories
must be built together. This fork points to `CX330-YCH/Mousecape-Core` and pins
the companion IPC UI restoration commit. Before contributing upstream, restore
the upstream Core URL and ensure the corresponding Core commit is available
there. Fork PR CI may require maintainer coordination because the existing
workflow checks out the private Core using a repository secret.
