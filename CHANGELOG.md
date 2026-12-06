# Changelog

All notable changes to pwnsh are documented in this file.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
versioning: [SemVer](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.8.1] - 2026-12-07

A review pass over transfers, the fingerprint path, and resource bounds.

### Fixed
- **File transfer survives a PTY-upgraded shell.** `/get` and `/put` wrapped
  their sentinels so the markers are contiguous only in the target's *output*,
  never in a command line a PTY echoes back. Before this, over a shell that
  echoes input (anything after `/pty` or `Ctrl+U`), `/get` locked onto the
  echoed command and wrote a corrupt file, and `/put` silently skipped its
  sha256 verification. Same split-marker trick the remote path completer already
  used.
- **`/get` now verifies the download.** The target hashes the file and pwnsh
  re-hashes what it decoded; a mismatch fails the transfer and saves nothing,
  instead of landing corrupt bytes in loot. (`/put` already verified.)
- **`/get <path>/..` no longer reports a false success.** A remote path whose
  basename is `.` / `..` / empty now falls back to a generated loot name rather
  than resolving to the loot directory itself (where the link silently failed
  but success was still reported).

### Security / hardening
- **Fingerprint no longer freezes the TUI on a hostile target.** The connect-time
  probe parser capped its buffer, stopped re-decoding the whole thing on every
  chunk, and stopped rewriting `meta.json` per chunk — a honeypot streaming
  output without a `uid=`/uname line used to drive quadratic CPU on the event
  loop and unbounded memory.
- **`/get` buffer is bounded** (`MAX_COLLECT_BYTES`, 128 MiB) so a target that
  streams forever without an end marker aborts instead of exhausting memory.
- **Target-supplied fingerprint fields are stripped of control bytes** before
  they reach the single-line status chrome (the raw pane still shows everything).
- The rendered output pane is capped at 10k lines so a noisy shell can't grow
  the widget without bound (searchable history still lives in the session
  scrollback deque).
- `SECURITY.md` documents the remaining by-design resource limits (on-disk log
  growth, connection floods, spoofable UDP sources).

## [0.8.0] - 2026-11-08

### Added
- **Full-terminal mode** (`F3`, or `/full` / `/zoom`) hides both side panels so
  the shell pane fills the width; `F3` again restores them.
- **Persistent ACTIONS menu** - a framed right-hand panel listing every action
  with its key, grouped by Session / Shell / Files / View / More.
- Command aliases `/upload` (= `/put`) and `/download` (= `/get`), with the same
  path completion.

### Packaging
- **GitHub Actions CI** - `ruff` + `pytest` on Python 3.11/3.12/3.13 across
  Linux and macOS, on every push and PR.
- **PyPI release workflow** via Trusted Publishing (OIDC, no stored token) -
  publishes sdist + wheel when a GitHub Release is published. `pipx install
  pwnsh` once released.
- `py.typed` marker so downstreams pick up pwnsh's type hints.
- `SECURITY.md` (private disclosure + authorized-use scope) and
  `CONTRIBUTING.md`; README gains CI/PyPI/license badges, an authorized-use
  banner, and a `pipx` install path.

### Changed
- **Dashboard reworked to a symmetric three-column layout**: a centered `pwnsh`
  title bar on top and the `TARGET` / `LISTENER` status panel below frame the
  body; inside, the terminal sits between the `SESSIONS` sidebar and the
  `ACTIONS` menu. The old top-left wordmark band and single key bar are gone
  (the wordmark now heads the waiting screen). The `ACTIONS` panel auto-hides
  below ~100 columns so the terminal keeps a usable width.

### Fixed
- Package version corrected to `0.7.0` (`pyproject.toml` still read `0.4.0`).
- `Session.send` no longer races to create two send locks under concurrent
  callers; the lock is created once when the session's log opens.
- `load_history` now isolates observer-callback failures like `add()` does, so a
  broken TUI or plugin callback can't abort startup.
- Output pane no longer draws a dark scrollbar strip over its right edge.
- **`/pty --reconnect` no longer hard-codes `/bin/bash`.** The callback payload
  now resolves an existing shell on the target (`$SHELL` → `bash` → `sh`), so
  the reconnect lands a PTY on bash-less hosts (Alpine, busybox) instead of
  failing. Matches the in-place upgrade's behavior.
- **`--udp` now gets the same friendly bind pre-flight as TCP.** A UDP-only
  port clash previously slipped past the TCP-only check and crashed the
  listener; it now fails with a clean message.
- **Cross-session search no longer re-decodes every scrollback on each
  keystroke.** The search modal decodes all sessions once into a line index
  when it opens, then filters that snapshot - no more lag with large buffers.
- **Plugins no longer see restored archived sessions as new connects.**
  `on_connect` fires only for genuinely live sessions; `load_history` still
  shows archived rows in the sidebar but doesn't trip plugin hooks at startup.
- **The status line now reflects severity.** `error` / `warning` notifications
  render in red / amber with a `!` tag, so a failure no longer looks identical
  to routine status.
- **UDP source map no longer grows without bound.** `_by_addr` entries are
  evicted when a session is removed, instead of lingering for the process
  lifetime as sessions are killed/pruned.

## [0.7.0] - 2026-09-13

### Added
- **Loot vault** - `/get` now stores files in a content-addressed vault
  (`~/.pwnsh/vault/`), sha256-deduped across hosts and sessions; per-session
  loot dirs become hardlinks into it. `/loot` shows objects, references, and
  bytes saved by dedup.
- **UDP pseudo-sessions** - `--udp` demuxes one UDP socket into virtual sessions
  keyed by `(src_ip, src_port)`, alongside the TCP listener.
- **Plugin API** - hot-reloadable Python plugins under `~/.pwnsh/plugins/`
  (a `Plugin` base with `on_connect` / `on_data` / `commands` hooks); `/reload`
  and `/plugins` at runtime.
- Clipboard copy that works with or without OSC 52
  (pbcopy/xclip/xsel/wl-copy): `Ctrl+Y`, `/copy`, and auto-copied `/payload`.

### Changed
- **UI reworked to a plain-ASCII graphite console**: cool cyan chrome, status
  hues reserved for meaning, ASCII borders, `>` prompt, a top-left PWNSH
  wordmark, mouse disabled (the terminal keeps native selection/copy), and
  pop-up toasts removed in favour of the status line.
- Connect probe trimmed to `id; uname -a` (no sentinels); user / OS / hostname
  parsed from the reply.
- Removed Syndis references; author email and project URLs point at
  `unbreached/pwnsh`.

### Notes
- v3 roadmap: the three self-contained items (loot vault, UDP demux, plugin API)
  shipped here. Multi-operator daemon attach and pivot / SOCKS5 remain.

## [0.4.0] — 2026-06-07

### Changed
- **Renamed the project `multishell` → `pwnsh`.** Package, console command,
  data dir (`~/.multishell/` → `~/.pwnsh/`), classes, banner, and docs all
  move. Existing `~/.multishell/` data is not migrated automatically — copy it
  to `~/.pwnsh/` if you want past sessions to load.
- **Reworked the UI into a framed terminal-style dashboard.** Left pane is a
  framed `SESSIONS` list; the right pane is a single clickable terminal (click
  anywhere in the output and start typing — the prompt is focused by default and
  a click brings focus back to it) whose frame title tracks the live session
  (`#id · label · status`). Below it a framed `TARGET` / `LISTENER` panel carries
  the fingerprint, byte counters, and the listener/debug line, with the most
  recent toast mirrored there so a faded notification is still recoverable. The
  top title bar and the stacked session-header / fingerprint panels are gone, and
  Textual's `Footer` (which surfaced the focused input's own edit keys) is
  replaced by a curated key bar.
- **`Esc` no longer quits the app.** It was far too easy to hit by reflex and
  silently drop every live session. `Esc` now only dismisses modals; quit is
  `Ctrl+Q`.
- **Destructive actions confirm first.** Quitting with live sessions, killing a
  session (`Ctrl+X` / `/kill`), and `/prune` now pop a confirmation that spells
  out that the recorded `.cast` / `.log` evidence will be deleted.

### Fixed
- **Operator hotkeys were shadowed by the focused prompt.** With the command
  input focused by default, Textual's `Input` swallowed `Ctrl+U` (delete-to-
  start) and `Ctrl+K` (delete-to-end) before the app saw them, so the PTY-upgrade
  and command-palette keys silently did nothing while typing. The operator
  bindings are now `priority` so they always fire.
- **Quadratic file-transfer scanning.** The `/get` (and fingerprint / PTY)
  collectors decoded the *entire* growing buffer to a string on every 4 KB read
  — O(n²) over a transfer. New `pwnsh._scan.StreamScanner` searches the raw
  bytes incrementally and decodes only the wanted slice once, so a multi-megabyte
  download is back to milliseconds. Marker detection is also no longer perturbed
  by a multibyte UTF-8 character landing on a chunk boundary.
- **IPv6 / hostname bind pre-check.** The friendly port-in-use check hard-coded
  `AF_INET`, so `-b ::1` / `-b ::` failed. It now resolves the address family
  via `getaddrinfo` and reports unresolvable bind addresses cleanly.
- **Stale `Ctrl+]` references.** Raw-interact's exit key is `Ctrl+G`; the module
  docstring, the in-app help, the operator banner tip, and the README all said
  `Ctrl+]` in places. Corrected throughout.

### Security
- **Reconnect target validation.** `/pty --reconnect host:port` interpolates the
  host into shell + python one-liners. Hosts are now restricted to the character
  set of IP literals / DNS names (`validate_target`), and `callback_pty_payload`
  refuses to build a payload from anything else — no stray quote or shell
  metacharacter can break out of, or be injected into, the payload.
- **`/get` write safety.** A degenerate remote path (`/`, `..`) used to yield an
  empty loot filename and crash the download worker; it now falls back to
  `download-NNNN.bin`. The per-session loot dir is `chmod 700` and each pulled
  file `chmod 600`, matching the session-log policy (loot can contain creds).

### Internal
- Cleaned all `ruff` findings (unused imports, dead locals, import order,
  modern typing) and added tests for the scanner, target validation, the bind
  pre-check, `/get` path safety, and a headless Textual smoke test for the
  mount path and the new quit/confirm behavior. 73 tests, green.

## [0.3.0] — 2026-05-07

### Added
- **`/payload <kind>`** — prints a reverse-shell one-liner pre-stamped with
  the listener's `host:port` directly into the scrollback. Supported kinds:
  `bash`, `sh`, `python`, `nc`, `perl`, `ruby`, `powershell`. Eliminates
  the "wait, what's the bash one again?" moment. New module:
  `src/pwnsh/payloads.py`.
- **Operator banner** in the scrollback when no session is selected:
  ASCII header, listener address, data dir, live/archived counts, key +
  slash cheatsheet. Re-renders whenever the last session is killed.
- **`Esc`** as an alias for quit (alongside `Ctrl+Q`). Modal screens
  continue to use `Esc` for dismiss/cancel.
- **TERM / `NO_COLOR` fallback** — custom theme registration is skipped
  when running on a dumb terminal so a stripped-down SSH session still
  launches cleanly.
- **tmux / screen detection** — when running inside a multiplexer, the
  banner surfaces a tip noting that the pwnsh keys don't collide
  with the mux prefix and that raw-interact (`Ctrl+G`) needs a real tty.
- **Self-bootstrapping `run.sh`** — on a fresh checkout, `./run.sh`
  creates `.venv/`, installs in editable mode, and launches. Designed
  for the "SSH to a fresh box, clone, run inside tmux" flow.
- **Friendly port-in-use error** — pre-flight bind check in
  `__main__.py`. Conflicts now print a one-line hint instead of a
  Textual traceback.

### Fixed
- **Removed sessions resurrected on next startup** — `SessionRegistry.remove()`
  used to drop sessions from memory while leaving `.log`, `.cast`, and
  `.meta.json` files behind, so `load_history()` reloaded them on every
  launch. New `Session.delete_archive()` now unlinks the on-disk artifacts;
  `/kill` and `/prune` actually delete. Regression test added.

### Changed
- README: new "Clone and run" + "Running over SSH / inside tmux or screen"
  sections; clone path updated.
- `pyproject.toml`: author email + project URLs updated.

## [0.2.0] — 2026-04-25

### Added
- **Raw-interact mode** (`Ctrl+G` or `/raw`) — suspends Textual, drops the
  local tty into `cfmakeraw`, and runs a stdin↔socket bridge so `vim`,
  `htop`, tab completion, shell history, and `Ctrl+C` all work normally
  inside the remote session. Press `Ctrl+G` again to return to the TUI.
  New module: `src/pwnsh/raw_interact.py`.
- **Callback-PTY reconnect** (`/pty --reconnect [host:port]`) — instead
  of wrapping the existing dumb shell in-place, fires a fire-and-forget
  payload (`socat tcp:H:P exec:/bin/bash,pty,stderr,setsid,sigint,sane`,
  with python3/python fallbacks, all detached via `(... &)`) that lands
  as a brand-new session with a clean PTY. New helper:
  `pwnsh.fingerprint.callback_pty_payload()`.
- Two new palette entries: "Reconnect with fresh PTY", "Raw interact (Ctrl+G)".

### Changed
- `pty_upgrade_payload()` is now the *in-place* strategy explicitly;
  `callback_pty_payload()` is the fresh-socket alternative.

## [0.1.0] — 2026-04-24

Initial release.

### Core
- Multi-TCP listener (`asyncio.start_server`) with DoS guard (`MAX_CONCURRENT_SESSIONS`)
- `SessionRegistry` with `on_add` / `on_data` / `on_close` / `on_remove` callbacks
- Per-session scrollback ring buffer (10,000 chunks) preserved across session switches
- Per-session `asyncio.Lock` on `send()` — serialized writes prevent byte-level interleaving

### Textual TUI
- Custom "hacker" theme (registered via `textual.theme.Theme` — cyan/phosphor/amber/hot-pink)
- Sidebar DataTable with session ID / host / OS / status / uptime
- Structured fingerprint info panel (USER / OS / SHELL / CWD / note)
- Integrated prompt row — borderless Input with session-aware prefix (`tag ❯`)
- Command palette (`Ctrl+K`) with 10 static actions + dynamic session switches
- Global regex scrollback search (`Ctrl+F`)
- Rename / tag (`F2` / `Ctrl+T`) and sticky notes (`Ctrl+O`) — both persisted to disk
- Kill session (`Ctrl+X`) + `/prune` for bulk cleanup

### Target interaction
- Auto-fingerprint on connect (OS / user / hostname / shell / cwd, sentinel-delimited probe)
- Bulletproof PTY upgrade: `python3` → `python` → `script` with OS-branched syntax
  (BSD/Darwin vs Linux `script(1)` differ) and post-upgrade sentinel verification
- `/pty [shell]` lets you pick the shell explicitly
- `/put <local> [remote]` — base64 heredoc upload with `sha256` verify, sentinel framing
- `/get <remote>` — base64 stdout download, stored in `~/.pwnsh/loot/session-NNNN/`

### Persistence & evidence
- asciinema v2 `.cast` recording per session (replay with `asciinema play`)
- Raw byte log per session
- Metadata sidecar (`.meta.json`) — tag, note, fingerprint; edits persist across restarts
- `SessionRegistry.load_history()` loads up to 50 most-recent archived sessions on startup
- Archive load capped at 10 MB per log file (prevents OOM on previous big exfils)
- Data directory permissions tightened to `chmod 700`; per-file logs `chmod 600`

### CLI
- `-p / --port`, `-b / --bind`, `--no-history`, `-V / --version`

### Documentation
- `docs/REVERSE_SHELLS.md` — 15-section cheat sheet (bash, nc, python, PHP, Go, PowerShell,
  Flask SSTI, LOLBins, msfvenom, encoding tricks, session stabilization, blue-team signals)
