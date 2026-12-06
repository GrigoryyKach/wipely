# Wipely

A deep uninstaller and junk cleaner for Windows. Pick a program, let its own uninstaller run, then review every trace it left behind: folders, shortcuts, registry keys, services, scheduled tasks, firewall rules, shell extensions. Uninstall leftovers never go straight to deletion; they go to a quarantine you can restore from. The junk cleaner deletes caches and temporary files directly and says so before it starts.

**Windows only** (Windows 10 21H2 and 11, x64). Written in Rust with eframe/egui.

The look is the NIMVORO suite base: a graphite ramp in light and dark, IBM Plex Sans and Plex Mono (bundled, SIL Open Font License), hairlines instead of shadows and one green accent.

This is version 0.2.1: the uninstaller and the junk cleaner. Install tracking is planned and is shown as "coming soon" in the window.

## What it does

- **Program list.** Win32 and MSI programs from the three Uninstall keys, plus Microsoft Store (MSIX) apps. Search, sort, filters, program icons, sizes. System components and updates are hidden by default.
- **Uninstall.** Runs the program's own uninstaller (quiet when it supports it) and waits for it, including the processes it starts. Nothing is ever killed. A program whose uninstaller is missing can be removed with a **forced uninstall**.
- **Leftover scan.** Three modes: Safe (only reliable traces), Moderate (default) and Advanced (also shows weak guesses). Every item has a confidence (High, Medium, Low) and a reason. Items shared with another installed program, and your own documents, are shown but never ticked.
- **Quarantine.** Files move to `%ProgramData%\Wipely\Quarantine\<session>`, registry keys and values are exported to `.reg` files with exact types, services and scheduled tasks are saved so they can be recreated. Every file has a SHA-256 in the manifest. **Undo** restores a whole session or single items. Locked files are copied, then scheduled for deletion at the next restart; the app says which program holds them. The quarantine is emptied automatically after 30 days (configurable).
- **Restore point.** Before a removal, a System Restore point is offered (ticked by default, can be unticked per removal). If Windows skips it or System Restore is off, the app says so and asks before it continues.
- **Dry run.** A mode that shows exactly what would be removed and changes nothing.
- **Batch.** Tick several programs and remove them one after another with a single restore point and a single administrator prompt.

## Junk cleaner

Analyse first, then clean. The analysis only reads. Each category shows its size, file count, a description and a safety level, and expands to the folders and the biggest files in it.

- **Safe (ticked by default):** your temporary files and `Windows\Temp` (files older than 24 hours, files in use skipped), thumbnail and icon cache, Windows Error Reporting reports, crash dumps (`MEMORY.DMP` comes with a size warning), Windows logs older than 30 days (CBS and DISM logs are left alone while Windows is servicing), the Delivery Optimization cache, the Recycle Bin (per drive) and the DirectX shader cache.
- **Moderate (not ticked):** browser caches (Edge, Chrome, Brave, Opera, Vivaldi, Firefox), a small list of app caches (Discord, Teams, Spotify, Slack) and Windows cleanup done by Windows itself through the official Disk Cleanup handlers (Windows Update cleanup, previous installations, temporary setup files, service pack cleanup), each shown with the handler's own description.
- **Advanced (opt-in):** developer caches: npm, pnpm, Yarn, pip, Cargo registry, NuGet, Gradle and Maven. They are downloaded again when a project needs them.
- **Large files** tab: the biggest files and folders of a drive. It is read-only; the only action is "Show in Explorer".

How it stays safe:

- **Cache folders only.** A browser rule can only end in `Cache`, `Code Cache`, `GPUCache`, `ShaderCache`, `GrShaderCache`, `DawnCache` or Firefox `cache2`. Cookies, history, passwords, sessions, local storage and form data are not reachable by any rule, and a test fails if one could be. A browser or app that is running is skipped and the window says so.
- **Rules are data inside the exe** (`rules/cleaner.json`, embedded at build time). Nothing outside the exe can add a rule, and a rule that breaks the safety check is dropped at start.
- **Paths are re-checked right before each deletion.** The root must be an allowed folder (never a drive root, the profile, Documents, Desktop, Downloads, Pictures, Program Files or an unlisted Windows folder), no junction or symlink may lead out of it (links are skipped, never followed), the file must still be a plain file that matches the rule (age, name filter), and it must not be in use. The file is opened once without following links, and the checks and the deletion use that same handle (resolved against the root taken before listing), so a folder swapped for a junction in between cannot redirect the deletion. Age is the newest of the modified and creation times, so freshly unpacked files are never treated as old. Files named like secrets (`.kdbx`, `.pst`, `.pem`, ...) are never taken.
- **The helper never takes a free path.** It accepts a category id and, optionally, one of the folders it derived itself plus relative paths; it validates all of it again.
- **Elevation only for the categories that need it.** Your own temp and app caches are cleaned without a UAC prompt. The Windows folders, system error reports and the Disk Cleanup handlers go through the helper with one prompt.
- **Direct deletion.** The confirmation dialog says that these files are not quarantined and cannot be restored. Every run is logged in `%ProgramData%\Wipely\Logs`.
- Optional notice "Remind me to clean every N weeks" on the Cleaner page (Settings). Nothing runs in the background.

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
| `--cleaner-report <file>` | Read-only analysis of the junk categories (sizes and counts, no paths); the file must be under `%TEMP%`; nothing is cleaned |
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
