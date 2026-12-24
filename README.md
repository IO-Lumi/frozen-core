# Frozen-Core

Frozen-Core is a Rust proxy engine with the FROZ terminal frontend integrated
into the same workspace.

- `frozen-proxy` (repository root) is the networking library: protocols,
  transports, TCP/UDP forwarding, TUN integration, routing, connection
  tracking, and the local control server.
- `frozen-core` (`crates/frozen-core`) owns process-level integration: the
  `frozen-core` engine daemon and installer, the `froz` terminal UI, the
  separate-terminal launcher, and shared version metadata.

The engine and FROZ are separate binaries. FROZ never embeds or reimplements
proxy networking; it talks to a running engine over a local Unix-domain control
socket. Normal engine builds and runs never launch the TUI.

## Requirements

- Linux (the launcher, installer, and control socket use Unix APIs)
- Rust 1.88 or newer

## Workspace layout

```
Cargo.toml                    workspace root + frozen-proxy package
.cargo/config.toml            `cargo tui` development alias
crates/frozen-core/
  src/bin/frozen-core/        engine daemon + installer CLI
  src/bin/froz/               FROZ terminal frontend CLI
  src/tui/                    ratatui UI, state, rendering, terminal restore
  src/launcher.rs             safe terminal-emulator detection and spawning
  src/install.rs              atomic two-binary install + PATH setup
src/                        frozen-proxy networking library
  control.rs                  newline-delimited JSON Unix control socket
```

## Build targets

The engine, FROZ, and the full installation bundle can be built independently.
Release builds use Cargo's optimized release profile.

Engine only:

```sh
cargo build --release -p frozen-core --bin frozen-core
```

FROZ only:

```sh
cargo build --release -p frozen-core --bin froz
```

Full installation bundle (both binaries in `target/release/`):

```sh
cargo build --release --workspace --bins
```

The engine and FROZ share the workspace package version, so their reported
versions stay synchronized.

## Development

Open FROZ in a new terminal window while keeping the Cargo terminal available:

```sh
cargo tui
# equivalent to:
cargo run -p frozen-core --bin froz -- --tui
```

Cargo finishes compiling before the launcher starts the terminal. The launcher
selects the terminal emulator in this order:

1. `FROZ_TERMINAL` if set (invalid values are reported as an error)
2. `TERMINAL` if set (falls back to auto-detection when not found)
3. Auto-detection when a graphical display is present:
   `xdg-terminal-exec`, `kitty`, `foot`, `alacritty`, `wezterm`, `ghostty`,
   `gnome-terminal`, `konsole`, `xfce4-terminal`, `xterm`, `urxvt`, `st`

`FROZ_TERMINAL` and `TERMINAL` accept a command with arguments (quotes and
backslash escapes are supported). The executable and its arguments are passed
directly as an argv vector; no shell is invoked. Supported terminal names get
their native window/title/execute flags; other configured executables use
`-e`.

If a new terminal cannot be opened, FROZ prints the reason, falls back to the
current terminal when stdin/stdout are interactive TTYs, and exits with a clear
error when no fallback is possible.

Run in the current terminal without any terminal detection or spawning:

```sh
cargo tui --foreground
cargo run -p frozen-core --bin froz -- --tui --foreground
cargo run -p frozen-core --bin froz
```

`froz --tui --foreground` and `froz --foreground --tui` are equivalent. Plain
`froz` runs in the foreground.

Development commands never install files and never modify `PATH` or shell
profiles.

### Running the engine

```sh
cargo run -p frozen-core --bin frozen-core -- --listen 127.0.0.1:1080
```

`cargo run -p frozen-core` also runs the engine because `default-run` is set to
`frozen-core`. The engine starts a mixed inbound on `127.0.0.1:1080` and a
direct outbound, and binds a local control socket by default at:

- `$XDG_RUNTIME_DIR/frozen-core/control.sock` when `XDG_RUNTIME_DIR` is set
- otherwise `$HOME/.cache/frozen-core/control.sock`

Use `--control <PATH>` or `FROZEN_CORE_CONTROL` to override it, `--no-control`
to disable it, or `--no-inbound` to run without the proxy listener. The socket
is created with owner-only permissions (`0600`).

Start the engine in one terminal and FROZ in another, or let FROZ start first:
it shows a disconnected/retrying state and reconnects automatically once the
engine is available.

## FROZ keys

- `Tab` / `Right`, `Shift+Tab` / `Left`: next/previous view
- `1`..`5`: Dashboard, Outbounds, Inbounds, Connections, Help
- `Up`/`Down` or `k`/`j`, `PageUp`/`PageDown`: move selection
- `Home`/`End` or `g`/`G`: first/last item
- `r`: refresh snapshot
- `?`: toggle help; `Esc` leaves help
- `q` or `Ctrl+C`: quit
- Outbounds: `Enter` switches the active outbound
- Connections: `x` or `Delete` closes the selected connection

Control requests are performed asynchronously by a bounded worker queue, so
the UI stays responsive and periodic refreshes cannot pile up. Terminal state
is restored through an RAII guard on normal exit, signals, and unwinding.

## Installation

Build the release bundle first, then install both binaries together:

```sh
cargo build --release --workspace --bins
./target/release/frozen-core install
```

`frozen-core install` installs `frozen-core` and `froz` automatically into
`~/.local/bin` by default (using atomic file replacement and mode `0755`), and
adds that directory to `PATH` through the appropriate shell profile block:

- bash: `~/.bashrc`
- zsh: `${ZDOTDIR:-$HOME}/.zshrc`
- fish: `${XDG_CONFIG_HOME:-$HOME/.config}/fish/config.fish`
- other shells: `~/.profile`

The profile block is idempotent and is only written when the destination is
not already on `PATH`. System directories such as `/usr/...` are never added to
user shell profiles. To skip profile changes, pass `--no-modify-path`.

Install options:

- `--bin-dir <DIR>` install to this directory (highest priority)
- `--prefix <DIR>` install to `<DIR>/bin` (also honors `FROZEN_CORE_PREFIX` or
  `PREFIX`)
- `--source-dir <DIR>` directory containing the built `frozen-core` and `froz`
- `--no-modify-path` do not edit shell profiles

Both binaries must be present in the source directory (`target/release` by
default when running `target/release/frozen-core install`). Installer errors
name the missing artifact and the build command to run.

## Control protocol

The control socket uses bounded, newline-delimited JSON messages over a Unix
stream socket with strict request/response size limits and timeouts. Supported
operations:

- `snapshot`: engine version/pid, active outbound, inbounds, outbounds,
  aggregate traffic/connection counters, and active connection list
- `set_outbound`: switch the active outbound by tag
- `close_connection`: close a connection by id

The socket has owner-only permissions and a bounded number of concurrent
clients.

## Current limitations

- The engine daemon currently exposes one mixed inbound and the built-in
  `direct` outbound. The repository had no subscription manager, node manager,
  configuration file loader, GUI, or external installer to integrate, so FROZ
  lists and controls the runtime state that the engine actually exposes.
- Inbounds are read-only in FROZ; adding/removing inbounds requires engine
  configuration support that does not exist yet.
- Outbound switching and connection closing are the only runtime mutations
  available through the control protocol.
- TUN support exists in `frozen-proxy` and is covered by mock packet-I/O tests;
  it is not exposed by the `frozen-core` daemon CLI and requires host TUN
  privileges for real-device use.
- Terminal-launch tests use scripted fake terminal executables and pty smoke
  tests; they do not open real desktop windows in automated tests.

## Verification

```sh
cargo check --workspace --all-targets
cargo test --workspace
cargo build --release --workspace --bins
cargo bench --bench proxy --no-run
```
# frozen-core
