# Wipely

A deep uninstaller for Windows. Pick a program, let its own uninstaller run, then review every trace it left behind: folders, shortcuts, registry keys, services, scheduled tasks, firewall rules, shell extensions. Nothing is deleted outright; everything goes to a quarantine you can restore from.

**Windows only** (Windows 10 21H2 and 11, x64). Written in Rust with eframe/egui.

The look is the NIMVORO suite base: a graphite ramp in light and dark, IBM Plex Sans and Plex Mono (bundled, SIL Open Font License), hairlines instead of shadows and one green accent.

This is version 0.1.0: the uninstaller part. The junk cleaner and install tracking are planned and are shown as "coming soon" in the window.

## What it does

- **Program list.** Win32 and MSI programs from the three Uninstall keys, plus Microsoft Store (MSIX) apps. Search, sort, filters, program icons, sizes. System components and updates are hidden by default.
- **Uninstall.** Runs the program's own uninstaller (quiet when it supports it) and waits for it, including the processes it starts. Nothing is ever killed. A program whose uninstaller is missing can be removed with a **forced uninstall**.
- **Leftover scan.** Three modes: Safe (only reliable traces), Moderate (default) and Advanced (also shows weak guesses). Every item has a confidence (High, Medium, Low) and a reason. Items shared with another installed program, and your own documents, are shown but never ticked.
- **Quarantine.** Files move to `%ProgramData%\Wipely\Quarantine\<session>`, registry keys and values are exported to `.reg` files with exact types, services and scheduled tasks are saved so they can be recreated. Every file has a SHA-256 in the manifest. **Undo** restores a whole session or single items. Locked files are copied, then scheduled for deletion at the next restart; the app says which program holds them. The quarantine is emptied automatically after 30 days (configurable).
- **Restore point.** Before a removal, a System Restore point is offered (ticked by default, can be unticked per removal). If Windows skips it or System Restore is off, the app says so and asks before it continues.
- **Dry run.** A mode that shows exactly what would be removed and changes nothing.
- **Batch.** Tick several programs and remove them one after another with a single restore point and a single administrator prompt.

## Safety

Wipely prefers leaving a trace over deleting something that is not the program's.

- **Protection list.** Windows folders, drivers, the Microsoft and system registry areas, Windows services, other users' profiles, browser profiles, the user's Documents, Desktop and Pictures, and Wipely's own data cannot be selected. The list works on resolved paths (junctions, short 8.3 names, `\\?\` prefixes, `..` and environment variables are resolved first) and it is checked again in the elevated helper, so a bug in the window cannot delete a protected item.
- **Elevation only when needed.** `Wipely.exe` runs as a normal user. `WipelyHelper.exe` is started on demand with one UAC prompt, talks to the window over a named pipe that only your account can open (a random name and a random token), exits when the window closes or after 10 minutes idle, and has a small typed command set: there is no "run this command" and no "delete this path" without validation. The uninstall command is read from the registry by the helper, never taken from the window. There is no service and no scheduled task.
- **Neighbours.** When a vendor folder holds other installed programs, only the program's own subfolder is removed.
- **Names are matched strictly.** Generic words, versions and short names never match, and nothing is matched on a Microsoft publisher by name alone.
- **Local only.** No network access except the optional update check.

## Run

```bash
cargo build --release
```

The release has two executables, `Wipely.exe` and `WipelyHelper.exe`, which must stay in the same folder.

Command line:

| Flag | Meaning |
|---|---|
| `--dry-run` | Start with dry-run mode on |
| `--demo` | Fake programs and a fake quarantine; nothing real is read or shown |
| `--theme dark\|light\|system`, `--lang en\|ru\|uk` | Override the settings for this run |
| `--shot <dir> --prefix <p>` | With `--demo`: save screenshots of the main screens and exit |
| `--dry-run-report <file> [--program <name>] [--limit <n>]` | Read-only scan of installed programs; writes a text report with user paths anonymised |
| `--scenario <name> --report <file>` | A test scenario (real removals); **refuses to run outside Windows Sandbox** |

`WIPELY_DATA_DIR` and `WIPELY_CONFIG_DIR` move the data and the settings (used by tests).

## Languages and theme

English (default), Russian and Ukrainian. The starting language is taken from the app config, then from the `.nimvoro.json` marker next to the exe (written by the NIMVORO launcher), then English. Theme: System (default), Light or Dark.

## Tests

```bash
cargo test
```

The unit tests only touch temporary folders. The real removals are tested inside Windows Sandbox with test installers built from source (MSI by WiX v4, Inno Setup and NSIS, a service, a task, a firewall rule, a broken install, a neighbour app of the same vendor):

```powershell
.\testbed\run-sandbox.ps1
```

This builds the test installers on first use (`testbed\build-testbed.ps1`, tools pinned and hash-checked), starts Windows Sandbox with networking off, runs all scenarios there, prints a summary and closes the Sandbox. Reports are written to `testbed\results`. It needs the optional Windows feature "Windows Sandbox".

## Support

If you find this app useful, you can support its development: <https://donatello.to/MicsGame>
