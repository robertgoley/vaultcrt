# Third-Party Notices

This project incorporates and adapts MIT-licensed and MIT/Apache-2.0-licensed code from the following open-source repositories.

---

## 1. TernaryShell (commit `ca1c818`)
- Repository: https://github.com/ilhamnadhif/ternaryshell
- License: MIT
- Adapted modules:
  - `crates/core/src/crypto.rs` (from `src/crypto.rs` — Argon2id + XChaCha20-Poly1305 encryption)
  - `crates/core/src/secrets.rs` (from `src/secrets.rs` — OS keychain credential storage)
  - `crates/term/src/core.rs`, `input.rs`, `scheme.rs` (from `src/term/*` — `alacritty_terminal` wrapper, xterm key encoding, color schemes)
  - `crates/net/src/ssh/*` (from `src/ssh/*` — `russh` session management, known_hosts, key loading, RSA signing, port forwarding, upgraded to `russh` 0.66)
  - `crates/net/src/ssh_config.rs` (from `src/bookmarks/ssh_config.rs` — OpenSSH `~/.ssh/config` parser)
  - `crates/net/src/sftp/*` (from `src/sftp/*` — SFTP file operations and transfers, upgraded to `russh-sftp` 4.0)
  - `crates/app/src/terminal_widget.rs` (from `src/ui/terminal.rs` — `egui` terminal renderer with cell-run merging, box drawing, selection, IME, upgraded to `egui` 0.38)
  - `crates/app/src/session_manager.rs` (visual sidebar layout reference from `src/ui/sidebar.rs`)

```text
MIT License

Copyright (c) 2026 ilhamnadhif

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

## 2. Cuty-SSH (commit `c554962`)
- Repository: https://github.com/laurentvv/cuty-ssh
- License: MIT
- Adapted modules:
  - `crates/net/src/telnet.rs` (Raw TCP & Telnet transport patterns from `src/protocols/mod.rs`)
  - `crates/net/src/recording.rs` (asciinema v2 recording from `src/terminal/recording.rs`)
  - `crates/app/src/command_window.rs` (broadcast-input pattern)

```text
MIT License

Copyright (c) 2026 Cuty-SSH Contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

## 3. NeoTerm (commit `6aab820`)
- Repository: https://github.com/gylangsatria/neoterm
- License: MIT
- Adapted modules:
  - `crates/term/src/replay.rs` (headless `--replay` terminal engine & grid snapshot assertions from `src/term.rs`)
  - `crates/net/src/telnet.rs` (RFC 854 Telnet IAC decoder & negotiator from `src/telnet.rs`)

```text
MIT License

Copyright (c) 2026 gylangsatria

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

## 4. egui_crates (commit `27719ac`)
- Repository: https://github.com/rerun-io/egui_crates
- License: Dual-licensed under MIT or Apache-2.0
- Referenced / integrated crates:
  - `egui_inspection` 0.38.1 & `egui_inspection_tools` 0.1.0 (AccessKit UI inspection & agent tools in `crates/mcp`)

```text
Copyright (c) 2024 Rerun Technologies AB <opensource@rerun.io>

Permission is hereby granted, free of charge, to any
person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the
Software without restriction, including without
limitation the rights to use, copy, modify, merge,
publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software
is furnished to do so, subject to the following
conditions:

The above copyright notice and this permission notice
shall be included in all copies or substantial portions
of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF
ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED
TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT
SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR
IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
DEALINGS IN THE SOFTWARE.
```
