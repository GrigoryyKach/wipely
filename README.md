# Wipely

A deep uninstaller and junk cleaner for Windows. Pick a program, let its own uninstaller run, then review every trace it left behind: folders, shortcuts, registry keys, services, scheduled tasks, firewall rules, shell extensions. Uninstall leftovers never go straight to deletion; they go to a quarantine you can restore from. The junk cleaner deletes caches and temporary files directly and says so before it starts.

**Windows only** (Windows 10 21H2 and 11, x64). Written in Rust with eframe/egui.

The look is the NIMVORO suite base: a graphite ramp in light and dark, IBM Plex Sans and Plex Mono (bundled, SIL Open Font License), hairlines instead of shadows and one green accent.

Version 1.0.2: the uninstaller, the junk cleaner, install tracking and a short first-run introduction (three steps, skippable, shown once). It is released through the NIMVORO launcher; the release zip holds `Wipely.exe` and `WipelyHelper.exe`.

![Programs](docs/screenshots/dark-en-list.png)
![Review of the leftovers](docs/screenshots/dark-en-review.png)

## What it does

- **Program list.** Win32 and MSI programs from the three Uninstall keys, plus Microsoft Store (MSIX) apps. Search, sort, filters, program icons, sizes. System components and updates are hidden by default.
- **Uninstall.** Runs the program's own uninstaller (quiet when it supports it) and waits for it, including the processes it starts. Nothing is ever killed. A program whose uninstaller is missing can be removed with a **forced uninstall**.
- **Leftover scan.** Three modes: Safe (only reliable traces), Moderate (default) and Advanced (also shows weak guesses). Every item has a confidence (High, Medium, Low) and a reason. Items shared with another installed program, and your own documents, are shown but never ticked.
- **Quarantine.** Files move to `%ProgramData%\Wipely\Quarantine\<session>`, registry keys and values are exported to `.reg` files with exact types, services and scheduled tasks are saved so they can be recreated. Every file has a SHA-256 in the manifest. **Undo** restores a whole session or single items. Locked files are copied, then scheduled for deletion at the next restart; the app says which program holds them. The quarantine is emptied automatically after 30 days (configurable).
- **The quarantine is protected.** `%ProgramData%\Wipely` and its `Quarantine`, `Logs` and `Tracked` folders are owned by Administrators and can be changed only by administrators and SYSTEM; other users can read them, so the window still lists the quarantine, the history and the tracked records. The helper secures them before it uses them (an existing install from 0.3.x is repaired the first time the helper runs; the moved files keep their own permissions, so an Undo returns them as they were). A link, or a folder it cannot secure, makes it refuse the operation with a clear message and change nothing. A saved session counts only when its folder and `manifest.json` are owned by Administrators or SYSTEM, which the helper made; one that is not is shown as **untrusted** and is neither restored nor deleted. The saved restore-point setting is checked the same way.
- **Restore point.** Before a removal, a System Restore point is offered (ticked by default, can be unticked per removal). If Windows skips it or System Restore is off, the app says so and asks before it continues.
- **Dry run.** A mode that shows exactly what would be removed and changes nothing.
- **Batch.** Tick several programs and remove them one after another with a single restore point and a single administrator prompt.

## Install tracking

Install a program **with tracking** and Wipely records exactly what its installer changed, so that uninstalling later removes exactly that. Open **Tracked installs**, press *Install with tracking*, pick a setup file (or drop it on the page), and the installer starts as if you had double-clicked it (it asks for its own UAC prompt; Wipely never starts it with extra rights). Or press *Track an install I run myself*, run the installer yourself and press Stop. Cancel at any time: it drops the recording and changes nothing on the PC. There is never a background tracker: a session exists only between Start and Stop.

- **What is recorded.** Files and folders from the NTFS change journal (read while the installer runs, so a long install cannot wrap it); if a drive has no journal, a snapshot of the key folders (Program Files, ProgramData, AppData, Start menu, Desktop) is used instead, and the result says so. Registry before/after of `HKLM\SOFTWARE` (with `WOW6432Node` and Classes), `HKCU\Software` and the Services key, compared; services, scheduled tasks and firewall rules from the same comparison; shortcuts from the file changes. Noise is filtered: Defender, Windows Update, search indexer, prefetch, browser caches, Wipely's own folders, the page file, other programs' temp files, and a list of registry subtrees that change on their own.
- **The follow-up of the process tree.** The installer's whole tree is followed, including `msiexec` and the temporary copies that Inno Setup and NSIS start. The session ends a few seconds after the last process has gone, or when you press Stop.
- **Honest attribution.** The journal and the registry do not say which program made a change. A change is **High** only when it is tied to something the installer registered (its uninstall entry, services, Run values, folders named in them); a new folder is **Medium**; anything else is **Low** and is never ticked. After the session you see the whole result and can untick items before saving. Old registry values are kept only for values the installer modified, file contents are never recorded, and logs hold counts, not values.
- **Uninstall from the record.** A tracked program appears in the program list (filter *Tracked*) and on the Tracked installs page. Created files and keys go through the quarantine like every other removal. A modified value is set back to its old value only while it still holds the value the installer wrote; otherwise it is kept and listed as "changed since the install". A created file that changed later, and a folder with newer user files, is not ticked. A folder or key that another installed program also uses is "Shared, kept". A folder or registry key the installer created (a vendor folder, say) is recorded with the names it held when the session ended; if another program has added its own parts there since, only the recorded parts are removed and the folder or key stays, and the result says so. When the record cannot show what a folder or key held (an old or oversized record), it is not ticked. Files that existed before and were changed by the installer are listed, never deleted. The protection list still applies to every recorded item.
- **Records are protected.** `%ProgramData%\Wipely\Tracked` is created by the helper and can be written only by Administrators and SYSTEM (other users can read). The helper refuses a folder or record with another owner, extra write access or a link, and parses records strictly (unknown fields, `..` paths, bad keys or data are refused). The window never sends paths or registry values to the helper: it names a record and item ids.
- **An interrupted session.** If Wipely or the PC closes during a session, the next start offers to finish it (only the file changes can be recovered) or discard it.
- **Settings.** *Track installs started from Wipely* (on by default) and an optional Explorer menu entry *Install with Wipely tracking* for setup files (off by default; it only changes your own user settings, `HKCU`).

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
- **Direct deletion.** The confirmation dialog says that these files are not quarantined and cannot be restored. Every run is logged: the window writes its own lines to `%APPDATA%\Wipely\Logs` and never creates or writes anything under `%ProgramData%\Wipely`; the elevated helper writes its lines to `%ProgramData%\Wipely\Logs`, and only after that folder is secure. The *Quarantine and history* page shows both logs in time order.
- Optional notice "Remind me to clean every N weeks" on the Cleaner page (Settings). Nothing runs in the background.

## Safety

Wipely prefers leaving a trace over deleting something that is not the program's. Four layers stand between a click and a loss when you remove leftovers (the junk cleaner has its own rules, below, and deletes permanently):

1. **Restore point.** Before an uninstall removal Wipely offers a Windows System Restore point (ticked by default). Windows allows one per 24 hours by default; if it skips one, or System Restore is off, Wipely says so and asks before it continues.
2. **Quarantine.** Leftovers that Wipely removes after an uninstall do not go straight to deletion (what the program's own uninstaller removes is outside Wipely's control, and the junk cleaner deletes permanently after a confirmation). Files and folders move to `%ProgramData%\Wipely\Quarantine\<session>`, registry keys and values are exported to `.reg`, services and tasks are saved with their configuration, and every file has a SHA-256 and its security descriptor in the manifest. **Undo** puts a whole session or single items back and verifies each file against its hash. Sessions are removed after 30 days (configurable, or never).
3. **Protection list.** Windows folders, drivers, the Microsoft and system registry areas, Windows services, security software, other users' profiles, browser profiles, the user's Documents, Desktop and Pictures, and Wipely's own data cannot be selected. The list works on resolved paths (junctions, short 8.3 names, `\?\` prefixes, `..` and environment variables are resolved first) and it is checked again in the elevated helper, so a bug in the window cannot delete a protected item.
4. **Dry run.** Runs the whole flow, shows exactly what would be removed and writes a report, but changes nothing and asks for no administrator rights.

### What Wipely never touches

- Windows itself, drivers, Windows services and the Microsoft registry areas.
- Security software (Defender, third-party antivirus and firewalls).
- Your documents, Desktop, Pictures, Downloads and other users' profiles.
- Browser profiles: cookies, history, passwords and sessions are not reachable by any rule of the cleaner.
- Running programs. Wipely never kills a process; a locked file is copied to quarantine and removed at the next restart, and Wipely says which program holds it.
- Anything it cannot resolve to a real location: links (junctions and symlinks) are never followed or removed.
- No shadow copies, no security settings, no startup entries, no scheduled tasks or services of its own.

### Acting on what was checked

The elevated helper never trusts a path after checking it. For the junk cleaner, the quarantine move and the restore alike, the file or folder is opened once without following links, the handle is compared with the location resolved beforehand, and the move, copy, delete or security change then acts on that handle. A restore reaches its destination through an open, verified handle of the parent folder, so a folder swapped for a junction after the check cannot redirect it. A file another program has open without sharing is not moved. The tests swap parents for junctions at the critical moment and check that nothing behind the junction is read, written or deleted.

### Why administrator rights

`Wipely.exe` runs as a normal user and can do everything that belongs to your own account. Services, scheduled tasks, `HKLM` keys, `Program Files`, `ProgramData`, the restore point and the quarantine folder need administrator rights, so Wipely starts `WipelyHelper.exe` on demand with one UAC prompt. You click it; Wipely never elevates itself. The helper talks to the window over a named pipe that only your account can open (a random name and a random token), exits when the window closes or after 10 minutes idle, and has a small typed command set: there is no "run this command" and no "delete this path" without validation. The uninstall command is read from the registry by the helper, never taken from the window. There is no service and no scheduled task, and nothing runs in the background.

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
| `--track <setup file>` | Open Tracked installs and start tracking this installer (the Explorer menu entry uses it) |
| `--scenario <name> --report <file>` | A test scenario (real removals); **refuses to run outside Windows Sandbox** |

`WIPELY_DATA_DIR` and `WIPELY_CONFIG_DIR` move the data and the settings (used by tests).

## Languages and theme

English (default), Russian and Ukrainian. Texts that come from the helper (reasons, notes, refusals) are sent as English templates with their parameters and translated by the window from one table (`src/msg.rs`); a test fails when the code produces a text that is not in the table. The starting language is taken from the app config, then from the `.nimvoro.json` marker next to the exe (written by the NIMVORO launcher), then English. Theme: System (default), Light or Dark.

## Tests

```bash
cargo test
```

The unit tests only touch temporary folders. The real removals are tested inside Windows Sandbox with test installers built from source (MSI by WiX v4, Inno Setup and NSIS, a service, a task, a firewall rule, a broken install, a neighbour app of the same vendor):

```powershell
.\testbed\run-sandbox.ps1
```

This builds the test installers on first use (`testbed\build-testbed.ps1`, tools pinned and hash-checked), starts Windows Sandbox with networking off, runs all scenarios there, prints a summary and closes the Sandbox. Reports are written to `testbed\results`. It needs the optional Windows feature "Windows Sandbox".

## License

MIT, see [LICENSE](LICENSE). The bundled IBM Plex fonts are under the SIL Open Font License. The interface icons are [Lucide](https://lucide.dev) (ISC, `assets/fonts/LICENSE-lucide.txt`).

## Support

If you find this app useful, you can support its development: <https://donatello.to/MicsGame>
