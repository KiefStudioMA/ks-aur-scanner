# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/), and this project adheres to
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `CRYPTO-003` also flags a bare Nano (XNO) address (`nano_...` or the legacy
  `xrb_...` prefix, 65 characters in Nano's base32 alphabet), the same way it
  already flags a bare Monero or `bc1` Bitcoin address. Text about the `nano`
  editor does not match.

## [4.0.0-rc.1] - 2026-11-18

First 4.0.0 release candidate. No new detection codes. It moves timestamps off
`chrono`, which RustSec marked unmaintained, and makes scan output
deterministic. The command line and the PKGBUILD don't change; it is a major
version because the `aur-scanner-core` library changes two public field types.
Install `aur-scanner-rc`.

### Changed

- Timestamps now come from `jiff` instead of `chrono`, which RustSec marked
  unmaintained (RUSTSEC-2026-0543). `jiff` is built with no time zone
  database, since the scanner only records UTC, which drops eleven crates from
  Cargo.lock and adds five. Scan history written by earlier releases still loads.
  Timestamps in JSON output and SBOMs stay RFC 3339 in UTC, but they now
  always end in `Z` and print only the fractional digits they need (SBOMs
  used `+00:00` before).
- The library's `ScanResult::timestamp` and `PackageRecord::scanned_at` are
  now `jiff::Timestamp` instead of `chrono::DateTime<Utc>`.

### Fixed

- The same package now always reports its findings in the same order. Findings
  of equal severity used to come out in whatever order a hash map gave them, so
  two runs could print them differently, which broke diffs and SARIF
  baselines. Findings are now ordered by severity, then rule ID, file, line and
  column. The set of findings is unchanged; only the order is fixed. Library
  callers can use the new `sort_findings` for the same order.

## [3.0.0] - 2026-11-10

3.0.0 closes a set of ways a crafted package could hide code from the scanner
in 2.2.2 and earlier, and changes how the scanner treats anything it cannot
model with certainty: it now reports the uncertainty instead of trusting it.
That makes results different from 2.x on some real packages and changes the
library API, so this is a major release. Upgrade from any 2.x version.

### Upgrading from 2.x

- **Expect new findings.** About 25 codes are new, and printed text can no
  longer hide a High or Critical finding. A `.install` file that prints
  `sudo systemctl enable ...` instructions in a heredoc, or through its own
  `note()` helper, is now reported at the rule's severity. A one-line
  `echo "..."` of a plain literal is reported as the Medium `META-008`
  instead (see below). Packages that commit opaque archives get a Medium
  `SCAN-002`. At the default gate (`AUR_SCAN_SEVERITY=high`), a few
  packages that installed quietly under 2.2.2 now stop at the prompt: review
  the finding and confirm, or build deliberately with `aur-scan install
  --force`. If you enabled the pacman hook, it aborts the transaction on a
  new Critical finding; High findings print a warning.
- **The whole package directory is scanned**, not only the files the
  PKGBUILD names, so a stray file in an AUR repo can produce findings.
- **The example rule no longer loads.** `EXAMPLE-001` moved out of
  `rules.d/` to `/usr/share/aur-scanner/example-rule.toml`; copy it into a
  rules directory if you used it as a template.
- **History records use a new key** (rule, file and a hash of the normalized
  snippet). Records written by 2.x are still read, falling back to rule IDs,
  so the first `diff` after upgrading reports nothing spurious.
- **Library users (`aur-scanner-core`):** `AnalysisContext` and
  `ParsedPkgbuild` have new fields, `informational_lines` is replaced by the
  `Inert` classification, and `pkgfiles::collect` types files differently.
  Code that builds these structs by hand needs updating.

### Security

Each item below is a way a package could get code past 2.2.2. All of them are
fixed in 3.0.0. Advisories with full details will follow.

- **Shell-lexing blind spots.** A fake heredoc opener (`echo "see <<END"`,
  `cat <<END-OF-NOTES`, `"E"OF`, a numeric delimiter, `$(cat <<X ...)` inside
  double quotes) or a comment ending in `\` could hide every following line
  from every analyzer. The heredoc and comment model is now one quote-,
  comment-, `${ }`- and `$( )`-aware lexer, a heredoc whose terminator never
  arrives is not treated as text, and, more importantly, no printed text
  (heredoc body or print line) can hide a High or Critical finding any more,
  so a future desync costs at most a false positive. Pipe-to-shell sinks also
  cover `|&`, a pipe at the end of a line, `. /dev/stdin`, `xargs ... bash -c`,
  `tee >(bash)` and `bash < <(curl ...)`.
- **Obfuscated command names.** Empty insertions (`n$()pm`, `` n``pm ``,
  `n${unset}pm`), `$"..."` quoting, parameter-expansion operators
  (`${v:1:3}`, `${v//x/}`, `${v#p}`, `${v,,}`, `${v:-npm}`, `${a[1]}`),
  `+=`, `printf -v`, `read <<<`, `tr` rot13, brace lists, aliases, helper
  functions called with literal arguments, assignments made in another
  function and variables set in a sourced sidecar are now resolved before the
  rules run. An unresolvable command word next to a fetch-and-run or an
  install verb is reported as `OBF-020`. Install-hook package-manager rules
  (`ATOMIC-002`, `INSTALL-004`) match options before the subcommand
  (`npm -g install`, `npm --prefix /usr install`) and the npm, yarn, pnpm,
  bun, pipx and uv aliases (`npm in`, `bun a`, `uvx`, ...).
- **Scriptlets the scanner did not type as scriptlets.** `install=` inside a
  split package's `package_<name>()` used the first `pkgname`, operators and
  chained variables were not evaluated, and `declare`/`eval`/`&&` forms were
  not seen, so the payload scriptlet was scanned without the install-script
  rules. Scriptlet typing no longer depends on resolving `install=`: every
  file `install=` could name under any package name, every `*.install`, and
  every file that defines `pre_`/`post_` `install`/`upgrade`/`remove` is
  scanned as a scriptlet. A name that cannot be resolved soundly raises
  `META-007` (High).
- **Files the scanner never read.** Committed local archives, NUL-bearing
  files, files whose name or header looked like media or a certificate, and
  files in subdirectories were skipped. Every file in the package tree is now
  read (bounded: depth 8, 4096 files, 20 s; hitting a bound is a Critical
  `SCAN-001`). Plain tar members are scanned in memory; a tar outside a
  strict, well-understood subset raises `SCAN-004` (High), a member path
  that escapes raises `SCAN-003` (High), and an archive the scanner cannot
  open raises `SCAN-002` (Medium, not blocking by default). Arch-specific
  arrays (`source_x86_64`, `sha256sums_aarch64`, `depends_x86_64`, ...) are
  folded in the way makepkg does, so a `SKIP` on an arch-specific download is
  reported, and a checksum array can no longer be silenced by one
  uncountable element or a `"SKIP${unset}"` entry.
- **Change detection.** `aur-scan diff` and the history store keyed findings
  by rule ID only and hashed only `*.install`/`*.hook` files, so a second hit
  of a rule already raised, a scriptlet named through `install=foo.scr`, or a
  changed C2 address went unnoticed. Findings are now keyed by rule, file and
  normalized snippet (only the package's own version-shaped `pkgver` is
  masked), and every file typed as a scriptlet is hashed.
- **Denial of service.** Inputs that made 2.2.2 run for minutes
  (self-referential variables, backtracking globs, very long lines, deep `$(`
  nests, many heredocs or helper functions) are bounded and linear. A panic in
  any stage becomes a Critical `SCAN-001` for that package only, and the
  per-package deadline now fires and exits promptly.

### Added

- Live-path writes outside `$pkgdir`: `PERSIST-007` (`authorized_keys`,
  Critical), `PERSIST-008` (AI coding-assistant config and hook files such as
  `~/.claude/settings.json`, Critical), `PERSIST-009` (pacman hook written
  outside the package, Critical), `PERSIST-010` (udev rule written outside the
  package, High), `TAMPER-018` (`/etc/hosts`, `resolv.conf`, `nsswitch.conf`,
  High), `TAMPER-019`/`TAMPER-020` (git `core.fsmonitor` and `core.hooksPath`,
  High) and `TAMPER-021` (the same system-wide, Critical). Directory
  destinations (`cp authorized_keys /root/.ssh/`, `install -t`) count.
- Shipped hooks and udev rules, recognised by content: `PERSIST-011`
  (pacman hook on every transaction, Medium), `PERSIST-012` (one that fetches,
  runs a shell or uses a temp or home path, High), `PERSIST-013` (udev rule
  that runs a program, Medium), `PERSIST-014` (one that runs a shell, fetches
  or uses a temp or home path, High) and `PERSIST-015` (hook or rule content
  generated at build time, Medium).
- Build-time installs: `ATOMIC-005` (a named npm/pnpm/yarn/bun package or
  `npx -y`/`dlx` fetch in a PKGBUILD function, Medium), `ATOMIC-006` (one
  from a URL or git remote, High) and `ATOMIC-007` (bare `npx`/`bunx`/`exec`,
  Low).
- `EXFIL-010` (Medium): `.onion` hosts and the local Tor SOCKS port.
- `SRC-011` (High): references above the package directory
  (`$startdir/..`, `$srcdir/../..`), which can run files nobody reviewed.
- `CHK-009` (Medium): checksum alignment cannot be determined.
- `META-007` (High), `META-008` (Medium), `OBF-020` (High), `SCAN-002`
  (Medium), `SCAN-003` (High), `SCAN-004` (High), described above.

### Changed

- **`META-008`, install messages.** A one-line `echo`/`printf` (or, in a
  PKGBUILD, `msg`/`msg2`/`plain`/`warning`/`error`) whose only argument is one
  literal quoted string with no `$`, backtick or redirection, with nothing
  before it left open, is reported as the Medium `META-008` naming the rule it
  matched, instead of that rule's High or Critical. The exemption is off for
  the whole package if any printer is defined, aliased or `enable`d, or if
  `eval`, `trap`, `shopt`, `BASH_ALIASES`, `command_not_found_handle`,
  `BASH_ENV` or a command-position `source` appears. Heredocs are never
  exempt.
- `FUNC-001` also covers `pkgver()`, `check()` and executed top-level code,
  and follows helper functions through the whole call chain. `prepare()` is
  not covered, because fetching there is what the Arch packaging guidelines
  ask for.
- Rule and IOC loading warnings are also emitted as `tracing` events
  (target `aur_scanner_core::loud`) for embedders; the stderr line stays.
- Every published crate ships the license text; the CLI and plugin crates no
  longer ship tests that only run inside the repository.
- Dependencies moved to their current major versions: thiserror 2, toml 1.2,
  reqwest 0.13 (still native-tls), colored 3, base64 0.23 and dirs 7. Unused
  dependencies were removed and tokio features trimmed. sha2 stays on 0.10
  because 0.11 needs Rust 1.88, above the 1.85 MSRV. The workspace uses
  resolver 3.

### Fixed

- False positives removed on real packages: `CHK-006` count mismatches from
  unexpanded `{,.sig}`/`{,.asc}` brace lists (1password, cursor-bin,
  openssl-1.1, rustdesk, units and others), `CHK-005` on packages whose
  binaries are pinned in arch-specific arrays (claude-code), `CHK-008` on
  checksums held in variables, and `SRC-005` on packages whose sources are
  only in arch-specific arrays (localsend-bin).
- `aur-scanner-git` builds `main` again: a merge whose tree is identical to a
  release-key-signed PR head's tree is trusted, since that signature covers
  the whole tree. Merges that add an edit or merge an unsigned head are still
  refused.
- `aur-scan scan` on very large or crafted inputs no longer runs for minutes.

### Known limitations

These are tracked for 3.0.1:

- A Makefile recipe added by a patch that builds a command from Make
  variables (`$(F)$(G) url | $(SHELL)`) is not resolved.
- A README that documents `curl ... | sh` in a code block is reported at the
  rule's severity.
- `PERSIST-006` reports systemd drop-ins installed into `$pkgdir`
  (nvidia-580xx-utils).
- Synthetic inputs near the 2 MiB file cap take several seconds.

## [2.2.2] - 2026-11-09

### Security

- **`check` now scans the packages an AUR helper can substitute for a
  dependency.** A dependency was scanned only under its exact name, but helpers
  also offer every AUR package that `provides` that name, and for a dependency
  cycle the substitute is the one that gets built: `xmlada` needs `gprbuild`,
  and `gprbuild-bootstrap` (`provides=gprbuild`) is what fills it. That package
  was never scanned. `check` (and so the shell wrapper and the `aur-scan-wrap`
  gate in front of the helper) now resolves and scans those providers for every
  dependency, and notes which ones were added. `install` builds exact names
  itself and is unchanged. Reported by @kohlrak
  ([GHSA-xp97-gh99-hghq](https://github.com/KiefStudioMA/ks-aur-scanner/security/advisories/GHSA-xp97-gh99-hghq)).

### Fixed

- **PERSIST-002 no longer fires on `REUSE.toml`.** The rule matched the bare
  text `.timer`, so the `"*.timer"` glob in the REUSE licence file from the
  standard Arch packaging template was reported as a Critical systemd timer
  and, with the pacman hook on `AbortOnFail`, blocked the install. A bare
  `*.timer` glob no longer matches on its own; a named timer unit still does,
  as does a timer glob copied or linked into a systemd directory. Thanks to
  @salvoza (#54) and @innateessence (#56) for the reports.

### Added

- PERSIST-002 also catches a timer enabled by linking it into
  `timers.target.wants`, and a transient timer created with
  `systemd-run --on-calendar`/`--on-boot` and the other `--on-*` triggers.

## [2.2.1] - 2026-11-09

### Security

- **Scan history is no longer keyed by what a PKGBUILD says its name is.**
  Change detection stored each package's baseline under the PKGBUILD's raw
  `pkgname` line, which the package author writes and the static parser does
  not expand. Two unrelated packages written as `pkgname="$_pkgname"` shared one
  `$_pkgname.json` and overwrote each other's baseline: a clean package raised a
  false `DIFF-003` after an unrelated scan, and the next scan of it read clean
  again. Worse, any AUR package could declare `pkgname=firefox` and replace the
  real firefox baseline. Because the `DIFF-*` codes are deltas, a replaced
  baseline does not raise an alarm; it silences the next real change, such as a
  hijacked package moving to a new upstream. Records are now keyed by the
  package base the resolver got from the AUR (or the validated `--local` name),
  so `check` and `install` read and write the same record. The store refuses any
  key that is not a legal Arch package name, discards a record that names a
  different package than the one it is filed under, and deletes records left
  under illegal names (such as `$_pkgname.json`) the next time it prunes.
  Expect one silent first scan for packages whose old record was filed under a
  different name. Reported by AD, with a clean reproduction against
  `amitools` and `tradingview`. Thank you.
  ([GHSA-9m24-g9qq-3v4r](https://github.com/KiefStudioMA/ks-aur-scanner/security/advisories/GHSA-9m24-g9qq-3v4r))
- **A decoded line break can no longer hide a payload from variable
  resolution.** The resolver substitutes values into a copy of the PKGBUILD
  that must keep one line per input line, because analyzers match it by line
  number. A `printf` value containing `\n`, used once, added lines and shifted
  everything after it, so `_x=$(printf 'a\nb\nc'); : $_x` above
  `c=curl; $c URL | sh` turned two Critical findings into "No security issues
  found". Line breaks in substituted values are now flattened into command
  separators. New malicious fixture: `newline-shift`.
  ([GHSA-w3p6-4wj2-7q48](https://github.com/KiefStudioMA/ks-aur-scanner/security/advisories/GHSA-w3p6-4wj2-7q48))
- Updated tokio to 1.54.1 (RUSTSEC-2026-0386), and futures to 0.3.34 and hyper
  to 1.12.0, which drops the unmaintained `pin-utils` (RUSTSEC-2026-0441).

## [2.2.0] - 2026-10-02

Stable release of the 2.2.0 line: everything in rc.1 and rc.2 below, plus the
fixes from an internal audit of rc.2 against its own documentation. Every
fail-open path below was reproduced before it was changed and ships with a test
that failed on rc.2. Four new detection codes (142 total): `SCAN-001`,
`TI-UNCHECKED-001`, `OBF-012`, and `PRIV-009`.

### Security

- **A package file the scanner could not read no longer counts as clean.** One
  non-UTF-8 byte, or padding past the 2 MiB cap, made an `.install`, `.hook`,
  or local `source=` script drop out of the scan with only a log line, so a
  `curl | bash` scriptlet reported "No security issues found". Files are now
  decoded lossily and read through a bounded reader; anything oversized,
  unreadable, symlinked, or not a regular file (a FIFO, a link to `/dev/zero`)
  produces the new Critical `SCAN-001`, which every gate treats as unreviewed
  and `install --force` cannot override. Symlinks are never followed, so a
  link can no longer leak another file's contents into a report.
- **A `rules.d` file could silently switch off a built-in detection.** A
  community rule reusing a built-in id replaced it, so a file dropped in
  `~/.config/aur-scanner/rules.d/` by any earlier package's `build()` could turn
  a Critical into nothing. Rules that reuse an existing id are now rejected
  with a warning, and as root only `/usr/share` and `/etc` rule directories are
  read.
- **Dependencies were trusted by default.** Any name the AUR RPC didn't return
  was shown as `[repo] (official, trusted)` without asking pacman, including
  nonexistent names and dependencies only an AUR package `provides`, which the
  helper then built unscanned. Classification now asks pacman; AUR providers
  are found and scanned; anything left is `[UNRESOLVED]` and fails the run. A
  tree cut short by the depth or size cap fails too.
- **`aur-scan-wrap` passed what it couldn't parse straight to the helper.**
  `paru -S aur/pkg` installed unscanned with exit 0. The wrapper now resolves
  `repo/name` operands, blocks anything else it can't validate, and delegates
  to `aur-scan check`, so it scans the full dependency tree and the upgrade set
  (`-Syu`, `-Sua`, bare `paru`/`yay`) instead of named operands only. The
  Nushell integration, which routes through the wrapper, gets the same gate.
- **Install gates that failed open:** a failed `-Quaq` upgrade query, a missing
  `aur-scan`, and local builds (`-B <dir>`, `-Ui`, `-U <dir>`) all ran the helper
  unscanned in bash, zsh, fish, Nushell, and the wrapper. They are now refused
  or scanned from disk; `<helper>-unsafe` remains the deliberate bypass (real
  functions in fish, not abbreviations).
- **`check` let piped input approve findings** and ignored `--fail-on` below
  High in interactive mode. The prompt now appears whenever the gate trips, and
  only a real terminal can answer it.
- **`min_severity` disabled gates.** It filtered findings before every gate, so
  `min_severity = "critical"` in the user config removed High findings from the
  wrapper prompt, `install --gate high`, and JSON. It is now display-only.
- **Split packages:** only the last `install=` was scanned, so a payload in the
  main package's scriptlet went unseen. Every `install=` is now scanned.
- **Detection hardening** for staged and indirect fetch-and-execute forms,
  variable indirection across and within functions, inline encoded payloads
  (bounded decoding), cron persistence, and helper functions that execute
  their arguments (new Critical `OBF-012`).
- **Files the scan never read**: every text file in the package directory is
  now scanned, plus any path the PKGBUILD reaches through `$startdir` or
  `$srcdir`, not just files with a script extension. A declared `install=`
  that is missing or a directory is `SCAN-001`. `$pkgbase` in `install=` now
  expands to the PKGBUILD's own `pkgbase` rather than the first `pkgname`,
  which let a split PKGBUILD show the scanner a benign scriptlet while makepkg
  ran another. Independently reported by
  [@gulamovzavohir02-glitch](https://github.com/gulamovzavohir02-glitch)
  ([GHSA-fhwf-r4qr-cvm5](https://github.com/KiefStudioMA/ks-aur-scanner/security/advisories/GHSA-fhwf-r4qr-cvm5)).
- **Kernel modules loaded from an install scriptlet** were not checked at all.
  Module commands there are now `PRIV-005`, and loading a module the package
  itself ships is the new Critical `PRIV-009`.
- **Report and help flags bypassed the wrapper and shell gates.** `--stats`,
  `--news`, `--order`, `--comments`, `--gendb`, or `--help` anywhere on the
  command line made `paru -S pkg --stats` install unscanned.
- **Search-menu installs are refused by default.** `paru <term>`, `yay <term>`,
  `yay -Y…` (including `-Ys`/`-Yi`, which opened the install menu unscanned),
  and `-S --interactive` pick the package after the scan; name it with
  `-S <name>` or set `AUR_SCAN_ALLOW_MENU=1`.

### Fixed

- **Pacman hook** found nothing in common setups and exited 0: doas, run0,
  pkexec, root shells, home directories outside `/home`, and split packages.
  It now finds the invoking user through sudo, doas, pkexec, or the login uid,
  matches split packages through `.SRCINFO`, reads paru/yay cache settings,
  warns per foreign package it couldn't scan or whose cached version differs,
  and aborts instead in strict mode (`AUR_SCAN_HOOK_STRICT=1` or
  `/etc/aur-scanner/hook-strict`).
- **`install`** printed "All packages built and installed" after silently
  skipping a repo package it was asked for; it now refuses non-AUR roots.
  Declining or a missing terminal exits non-zero, dependencies are installed
  `--asdeps`, and the scanned files are hashed again right before `makepkg`.
  Packages whose sources `makepkg` fetches unpinned after the scan are listed.
- **Change detection never ran for AUR packages in `check`:** the fetched copy
  was deleted before the history comparison read it.
- **`git clone`** now runs with a scrubbed environment, ignores system and
  global git config, verifies objects, and is time-bounded.
- **`timeout_seconds`** was documented but read by nothing. It now bounds the
  AUR RPC, the clone, and each package's fetch and scan; a timeout fails closed.
- **JSON and SARIF on stdout** were corrupted by log lines; logs go to stderr.
  SARIF rules are unique and indexed, findings without a line no longer get a
  made-up `startLine`, and URIs are relative to the scanned root.
- **CycloneDX SBOM**: unique `bom-ref`s, no dangling `dependsOn`, percent-encoded
  purls (epochs), and the real repository name instead of a guessed one.
- **Duplicate findings** when two patterns of one rule matched the same line.
- **Rule loader**: one bad regex no longer disables the whole directory;
  unknown keys and pattern-less rules are rejected; `file_types =
  ["source_file"]` now works.
- **`aur-scan rules`** was a stale hand-written list; it is generated from the
  catalog. `codes` rejects an unknown `--format` or `--category`.
- **`aur-scan system`** always exited 0. It now fails on `--fail-on` (default
  Critical), IOC matches, and packages it could not scan, which it lists.
- **Threat intel**: VirusTotal lookups default to 4 per scan in declared order
  (`vt_max_lookups`), stop after a rate-limit reply, and report what went
  unchecked as `TI-UNCHECKED-001` instead of nothing. Response bodies are
  capped and credentials in URLs are stripped before lookup.
- **A malformed system IOC override** and an explicit `rules_path` that fails to
  load are hard errors, like the config file. An analyzer error fails the scan
  instead of dropping that analyzer's findings.
- **False positives** at High/Critical on ordinary packages: a setuid
  `chrome-sandbox` in Electron `-bin` packages (now Low), `systemctl
  daemon-reload`, shipping a `modprobe.d` file, and reading
  `${XDG_CONFIG_HOME:-~/.config}`.
- **The printed dependency tree** is nested instead of flat.
- **`check --local` in an owned namespace** raised a Critical `SQUAT-004` even
  when the configured maintainer was right. The real AUR maintainer is now
  looked up; a local package with no AUR record is reported at High as
  "publisher cannot be verified" instead of as a confirmed impostor.
- **SBOM `metadata.component`** now describes the install request and depends
  on the requested packages, which are all listed in `components`; a
  single-package SBOM no longer ends up with an empty `components` list.
- **A spawn allowlist test** replaces the string grep that guarded the
  static-only invariant: every subprocess the shipped code can start must be
  on a reviewed list. `ldd` is no longer treated as an inert command, since it
  runs its target through the loader.
- **Upgrade scanning** forwards the helper flags that change the update set
  (`--aururl`, `--config`, `--ignore`, `--root`, …) to `-Quaq`, and with
  `--devel` also scans installed VCS packages. More value-taking options are
  recognized so their values aren't mistaken for packages, and
  `aur-scan-wrap --help` prints usage.
- **The pacman hook's split-package lookup** always consults the `.SRCINFO`
  index, so a stale directory named after the package can't hide the real
  clone; differing candidate versions are scanned and reported.
- **Community rule ids** are trimmed and uppercased before the collision
  check and must match the `ACME-001` shape.
- **Hidden gate findings**: when `--severity` hides a finding that trips
  `--fail-on`, the text output now says so instead of "No security issues
  found", and JSON/SARIF always carry every finding.

### Changed

- Minimum supported Rust is **1.85**, declared in `rust-version` and checked in
  CI; CI builds with `--locked`.
- The root and `-git` PKGBUILDs conflict with `aur-scanner-rc`.
- README and SECURITY.md corrected where they overstated the code: runtime
  dependencies, the pacman hook's role and install path, the `install` TOCTOU
  guarantee, threat-intel egress and cache wording, what the GitHub rulesets
  enforce, and the `-git` package's signature check.

## [2.2.0-rc.2] - 2026-10-01

Second 2.2.0 release candidate. No new detection codes (still 138); this cut
gets testers the fixes made since rc.1, including the `FUNC-001` comment bypass
and the 2.1.1 security fixes merged forward. Install `aur-scanner-rc`.

Fixes from an external review of the release candidate. All eight items were
reproduced against the branch before being changed, and the two regex findings
were settled with fixture tests rather than by reading.

### Security

- **A comment could hide a download from `FUNC-001`.** The check skipped the
  whole function if `# curl` (or `# wget`, `# fetch`) appeared anywhere in it,
  so one comment line silenced a real `curl` on the next. It now works per
  logical line and skips only comment lines. A tab after the command, a quoted
  command name (`"curl" url`), and `${wget}` are matched too.

- **The pacman hook no longer reads a user-writable config as root.** It
  resolves its configuration before it can drop privileges — `/etc` may be
  root-readable only — and it had moved off its hardcoded `/etc` path onto the
  CLI's search order, which puts `$XDG_CONFIG_HOME`/`~/.config` *first*. A root
  process was therefore taking its security configuration from a file any
  unprivileged user can write, about fifteen lines before the drop. The
  cheapest exploit is not escalation but denial of service: because a malformed
  security config is deliberately a hard error, a hostile `build()` could drop
  broken TOML in `~/.config/aur-scanner/` and wedge every subsequent pacman
  transaction — something that previously required write access to `/etc`.
  Config lookups are now privilege-aware (`ScanConfig::resolve_for_privilege`):
  as root, `/etc` and nothing else.

### Fixed

- **`FUNC-001` false positive on build targets** whose name ends in a command
  name: `cmake --build build --target libcurl` reported network access. The
  command now needs a word boundary on the left, so `libcurl`, `prefetch` and
  `my_wget` are left alone while `/usr/bin/curl`, `\curl` and `;curl` still
  fire. Reported with a fix by @gulamovzavohir02-glitch
  ([#35](https://github.com/KiefStudioMA/ks-aur-scanner/pull/35)), reimplemented
  here with the comment fix above.
- **The README detection table was stale** (118 codes against 138 in the
  binary) and its prose gave two other totals. Regenerated, and a test now
  fails if the table and the built-in catalog disagree.

- **`ATOMIC-004` missed the natural form of a sudo shim.** Both patterns
  required either a literal `~`/`/home/<user>` prefix or the token `sudo`
  *before* the destination directory. Real commands put the file name last, so
  `cp payload /usr/local/bin/sudo` and
  `install -Dm755 stealer "$HOME/.local/bin/sudo"` matched neither — on a
  Critical rule the hook fails closed on. The rule now anchors on the PATH
  directory instead of on how the home directory was spelled.
- **`PERSIST-003` was narrowed past its goal.** Suppressing `rm` (issue #21)
  left it matching an enumerated verb list, so `echo '...' | crontab -` — the
  standard non-interactive install — plus `crontab -u root -`, a redirect from
  anything other than `echo`/`printf`/`cat`, `ln -s`, and `sed -i` insertion
  all passed clean. Now matched, with every pattern bounded to a single command
  so cleaning up a stale cron entry still stays silent.
- **A pre-existing `PERSIST-003` false positive**, found while measuring the
  above against 503 live AUR PKGBUILDs: `crontab` followed by `\s+` matched
  across a newline and into prose, firing on `python-python-crontab` twice over
  (`pkgname=...-crontab` plus the next line, and `pkgdesc="Crontab module
  for python"`). Arguments now share a line with their command, and a
  bare-word argument must end it. The rule fires on 1 of 503 — `dcron-git`,
  which does install cron files.
- **An empty `XDG_CONFIG_HOME` no longer disables the user config path.**
  Written as an `else if` against the same `if let`, `XDG_CONFIG_HOME=` counted
  as set and dropped `~/.config` entirely — the issue #25 symptom that search
  order exists to prevent.
- **A malformed config no longer disables the commands that diagnose it.**
  Config resolution had moved ahead of the command match, so a bad file
  hard-failed `explain`, `rules`, `ioc` and `codes` as well. Those read nothing
  but the built-in rule table; they now run first. `codes` reads `rules_path`,
  so it degrades to the built-in list with a warning that says so. Every
  scanning path still hard-fails.
- **`scanned_files` now lists every file that was read** — the `.hook`
  scriptlets, the side scripts pulled in from `source=()`, and the committed
  binaries. A SARIF consumer reads it as the manifest of what was examined, and
  a finding could point at a file the same report said was never scanned.
- **`DeepAnalyzer` findings anchor to the first file, not the last.** The
  anchor was reassigned every loop iteration, so with several scriptlets every
  finding pointed at whichever was discovered last.

### Changed

- `async-trait` 0.1.92, which stops generating the `#[must_use]` that Rust
  1.99's `clippy::double_must_use` rejects.

- The repository accepts **merge commits only**; squash and rebase are
  disabled. Release tags are signed against a PR head, and a squash or rebase
  merge would orphan the tag it was verified from.

## [2.1.1] - 2026-10-01

Security patch for the 2.1 line. Backports two fixes from the 2.2 branch; no
detection, rule, or output changes.

### Security

- **`aur-scan check --no-confirm` exited 0 on a Critical** when no `--fail-on`
  was given. That is how the shell integrations call it when
  `AUR_SCAN_INTERACTIVE=0`, so in that mode a tree full of Criticals handed
  straight off to paru/yay. A non-interactive `check` with no threshold now
  fails closed on Critical (and on any package it could not fetch or scan), and
  the bash, zsh and fish integrations pass `--fail-on "$AUR_SCAN_SEVERITY"` when
  non-interactive. Interactive runs are unchanged: the prompt is still the gate.
  The Nushell integration goes through `aur-scan-wrap`, which was already
  fail-closed without a terminal.
- **The pacman hook read a user-writable config as root.** It resolves its
  configuration before dropping privileges and used the CLI's search order,
  which puts `$XDG_CONFIG_HOME`/`~/.config` first. Because a malformed config is
  deliberately a hard error, a hostile `build()` could drop broken TOML in
  `~/.config/aur-scanner/` and abort every later pacman transaction. As root the
  hook now reads `/etc/aur-scanner/config.toml` and nothing else.

### Fixed

- An empty `XDG_CONFIG_HOME` no longer disables the user config path; it falls
  back to `~/.config` (the issue #25 symptom).

### Changed

- `async-trait` 0.1.92, which stops generating the `#[must_use]` that Rust
  1.99's `clippy::double_must_use` rejects.

## [2.2.0-rc.1] - 2026-09-10

Change detection, name impersonation, ownership signals, and static binary
analysis.

**This is a release candidate, and it is a large one.** The detection surface
grew from 118 codes to 138 and every scanning path was rewired, so it wants soak
time rather than going straight to stable. Install `aur-scanner-rc` to test it.

Every threshold below was set by measuring against the live data -- all 15,436
official package names and all 119,170 AUR packages -- not by intuition. Two
rules were deleted outright once measured, and one was demoted from High to an
informational note.

### Added

- **`aur-scan diff <old> <new>`** — compare two package directories and report
  findings that appeared, findings that were resolved, and structural changes
  (upstream moved, install script added, new functions) that a severity count
  hides. Stateless, so it is safe in CI. `--fail-on` trips only on **newly
  added** findings, so a package with long-standing Mediums can still be
  approved.
- **Automatic change detection** on `check` and `install` (`DIFF-001..004`):
  new findings since the last scan, ownership moved, upstream moved, install
  script added. Silent on a first scan and on a plain version bump. Source URLs
  compare at `host/owner/repo`, so new tags and release tarballs do not read as
  an upstream change.
- **Name impersonation** (`SQUAT-001..004`). Rendering collision — confusable
  glyphs or a separator swap — measured at **zero** false positives across the
  official corpus, reported Critical. One-keystroke substitution restricted to a
  curated high-value list and gated on registry standing. Edit-distance matching
  was implemented, measured at 23,662 false positives for two-character edits and
  2,039 for one-character insert/delete, and **removed** — those kinds are
  absent, not tuned down.
- **`[[owned_namespaces]]`** — declare the package-name prefixes you publish and
  the accounts allowed to publish them. The AUR reserves no variant namespace, so
  owning `foo` does not reserve `foo-bin`. 42.5% of real AUR build variants have
  a different maintainer than their base and are legitimate, so the scanner will
  not accuse anyone on that basis; declaring your own names turns the ambiguous
  case into a Critical with no false positives by construction. Empty by default.
- **Ownership signals** (`OWN-001..004`) — orphaned (11.9% of the AUR, so Low),
  orphaned *and* out-of-date (4.2%, Medium), stale out-of-date flag, and a new
  package with no community validation that runs build or install code. Zero
  votes is 50% of the AUR and is never reported on its own.
- **`aur-scan completions <shell>`** for bash, zsh and fish, installed by the
  packages. Generated from the command tree so they cannot drift. Deliberately
  exempt from config loading: a typo in `config.toml` is a hard error everywhere
  else and must not break a shell setup at package-install time.
- **`PERM-001`/`PERM-002`** world-writable permission rules, shipped as a
  community TOML file so they double as a worked example (issue #8).
- A clean-room VM acceptance suite (`tests/vm-acceptance.sh`) that installs the
  built package and exercises the installed binaries, every documented command,
  and all four shell integrations in their real interpreters.

### Fixed

- **`SHELL-002` false positive** — the netcat rule matched the `nc` at the *end*
  of `MEGAsync`, reporting `git -C MEGAsync -c protocol.file.allow=...` as a
  Critical reverse shell (issue #32). Command-position anchoring via a shared
  `CMD_START`, and the flag search is bounded to the command itself so a benign
  `-c` on a later command in the same line cannot complete the match.
- **`CHK-004`/`CHK-005` named their sources** — a bare count was unactionable;
  the reporter could not tell a detached signature from a tarball (issue #31).
  Now named in the description and exposed as structured metadata with positional
  indices.
- **Registry context reached only `check`.** `install`, the AUR-helper wrapper,
  `system`, and the pacman hook all scanned with a strictly smaller analyzer set,
  so `SQUAT-*`, `OWN-*`, `DIFF-*` and the operator's own `[[owned_namespaces]]`
  were inert on every path that gates an installation. The convenience overload
  that defaulted to no registry has been removed; the choice is now a required
  `Registry` argument.
- **`AUR_SCAN_MODE=install` was the weaker mode** despite being documented as
  stronger: it routed to the one command with no registry context *and* raised
  the blocking threshold from High to Critical. The integrations now pass
  `--gate "$AUR_SCAN_SEVERITY"` so the configured threshold governs both modes.
- **`DIFF-003` fired on adding a patch file.** Local `source=()` entries were
  recorded as upstream origins, so a routine `0001-fix-build.patch` produced
  `now fetches from 0001-fix-build.patch` at High — enough to trip the
  `--fail-on high` the shell integration uses.
- **Scan history could be poisoned.** The record is keyed on the name a PKGBUILD
  declares about itself, so `check --local ./fork` declaring `pkgname=firefox`
  overwrote the real baseline — and because `DIFF-*` are pure deltas, a poisoned
  baseline *silences* the next real change. Shadowing local dirs are no longer
  recorded.
- **Concurrent scans could corrupt a history record.** The temp file used a fixed
  name shared by every writer; a torn write was then swallowed as "no history",
  silently disabling change detection for that package.
- **`SQUAT-001` emitted High from one of its two code paths** while the catalog,
  the README and every `--fail-on critical` gate treated it as Critical.
- **Non-ASCII detection no longer depends on a hand-written table.** AUR names
  are ASCII by policy, so any non-ASCII glyph is anomalous; the confusable table
  now only explains a name rather than deciding about one.
- **Shell integrations wrote their banner to stdout.** These are sourced from a
  shell rc, so that breaks `scp`, `rsync`, and `ssh host cmd`, all of which read
  the remote shell's stdout as protocol data.
- **The packages installed only `example.toml`** from `rules.d/`, so any other
  rule file shipped would silently not exist on user systems.
- **Config keys are now validated everywhere**, including inside
  `[threat_intel]` and `[cache]`. A mistyped `virustotal_apikey` previously did
  nothing at all, which is the exact failure mode issue #25 was about.


### Added (since the section above was first drafted)

- **Static binary analysis** (`BIN-001`..`BIN-005`). A hand-written, bounds-checked
  ELF reader — no new dependency in a supply-chain tool — parses the header,
  section table, `DT_NEEDED`, `DT_RPATH`/`RUNPATH`, imported symbol names and
  section entropy. Nothing is executed. `ldd` is specifically off-limits and the
  acceptance suite asserts it: on glibc it is a shell script that
  `eval`-executes its target through the loader, so calling it on a hostile
  `-bin` payload runs that payload.
- **`SRC-010`** — a source that fetches the same repository name under a
  *different owner* than the declared `url=`. `SRC-008` structurally could not
  see this: it compares forge hosts and skips VCS sources.
- **`DEEP-003`** — Unicode bidi controls (Trojan Source, CVE-2021-42574), which
  make the code a reviewer reads differ from the code that runs.
- **`ESCAPE-001`** — extraction or installation outside `$srcdir`/`$pkgdir`.
- **Local `source=()` files are now read.** A payload in a build-fix `.patch`, or
  a sidecar script the PKGBUILD sources, was previously invisible.
- **`aur-scan version` validates the configuration** and exits 2 if it is broken,
  so an operator can check before upgrading rather than finding out when the
  pacman hook aborts a transaction.

### Fixed (since the section above was first drafted)

- **`aur-scan check --no-confirm` exited 0 on a Critical finding.** The gate was
  only ever evaluated when `--fail-on` was passed, and the shell integrations
  invoke `check --severity <sev> --no-confirm` with no `--fail-on` — `--severity`
  is a display floor, not a gate. With `AUR_SCAN_INTERACTIVE=0` the primary
  documented protection was a no-op. Both sides fixed.
- **Registry context reached only `check`.** `install`, the AUR-helper wrapper,
  `system` and the hook all ran a strictly smaller analyzer set, so `SQUAT-*`,
  `OWN-*`, `DIFF-*` and `[[owned_namespaces]]` were inert on every path that
  gates an installation. The convenience overload that defaulted to no registry
  is gone; the choice is now a required argument.
- **`AUR_SCAN_MODE=install` was the weaker mode** while documented as stronger.
- **Two false-positive classes in `DIFF-003`**: local patch files recorded as
  upstream origins, and version-in-path URLs where a routine bump looked like an
  upstream move.
- **Scan history** — poisoning via a `--local` directory's self-declared name,
  a torn-write race between concurrent scans, unbounded growth, a
  world-writable fallback path, discarding computed findings when the store
  could not be written, and reporting "orphaned" when a lookup had merely
  failed.
- **`SQUAT-001` emitted High from one of its two paths** while the catalog and
  every `--fail-on critical` gate treated it as Critical.
- **Non-ASCII detection no longer depends on a hand-written table** — AUR names
  are ASCII by policy, so any non-ASCII glyph is anomalous.
- **Terminal escape injection.** Findings quote package-controlled text; printed
  raw, an escape sequence let the scanned file drive the reviewer's display.
- **Config keys are validated inside every table**, including `[threat_intel]`
  and `[cache]`.

### Notes for testers

Known gaps, named rather than hidden: decompression bombs and hostile
`makedepends` are not detected, and VirusTotal lookups still key off the
PKGBUILD's declared `sha256sums` rather than hashing a committed binary.

Thresholds in this release were set by measuring against the live corpus — all
15,436 official package names and all 119,170 AUR packages — not by intuition.
Two rules were deleted outright after measurement and one was demoted from High
to an informational note. If you see a false positive, that number is wrong and
we want the report.


## [2.1.0] - 2026-09-10

Promotes `2.1.0-rc.2` unchanged. No detection, rule, or behaviour differences
**between rc.2 and this tag** — the RC soaked for six weeks and the code is the
code that was tested, so the tag is a promotion rather than a new build.

Everything under 2.1.0-rc.1 and 2.1.0-rc.2 below is part of this release.

### Security

- `Cargo.lock` carries `anyhow` 1.0.104, which is past **RUSTSEC-2026-0190**
  (unsoundness in `Error::downcast_mut()`, fixed in 1.0.103). `main` still held
  1.0.100 until this release merged, which is why the weekly cargo-deny
  advisories job had been failing.

  The window was longer than first recorded here. The last green *scheduled*
  run on `main` was **2026-06-29**; it then failed every week from 2026-07-06
  through 2026-09-07 — ten consecutive weekly failures, about ten weeks. The
  earlier "failing since 2026-08-03" note read the second visible streak in a
  truncated run list as the start; the green runs dated 2026-07-28 in between
  were all `push` events on release branches and tags, never `main`.

### Changed

- `actions/checkout@v5` across CI and the advisories workflow (Node 24 Actions
  runtime); `main` was still on `@v4` and warning about the Node 20 deprecation.

## [2.1.0-rc.2] - 2026-07-28

Same candidate as 2.1.0-rc.1 plus packaging/CI hygiene. The `v2.1.0-rc.1` tag is
**immutable** (repo rules block tag deletion/move); this RC re-points testers at
the clean tip.

### Changed

- Repo-wide `cargo fmt --all`; CI rustfmt is now a hard gate (was non-blocking).
- CI/audit workflows: `actions/checkout@v4` → `@v5` (Node 24 Actions runtime).
- `aur-scanner-rc` tracks `v2.1.0-rc.2`.

No detection/rule behaviour changes vs 2.1.0-rc.1.

## [2.1.0-rc.1] - 2026-07-28

Release candidate focused on correctness and Atomic Arch coverage depth. External
pull requests are treated as untrusted input: only reimplemented, adversarially
tested changes land. The pacman hook remains fail-closed on Critical findings
in multi-package transactions (PR #23's soft-continue default is not accepted).

### Added

- **Configurable text output via an `[output]` config table.** Each finding's
  rendered fields are user-controllable: `line`, `snippet`, `recommendation`,
  and `cwe`. Rich by default; mistyped keys are hard errors
  (`deny_unknown_fields`). Display-only — never changes findings, exit codes, or
  gates. `check` compact output now shows `file:line` (discussion #16).
- **Default config discovery.** Without `-c`, the CLI and hook load the first
  existing path among `$XDG_CONFIG_HOME/aur-scanner/config.toml` (or
  `~/.config/...`) and `/etc/aur-scanner/config.toml`. A present-but-malformed
  file is a hard error. Fixes threat-intel appearing dead when keys lived only
  in the system config (issue #25). `check` now applies the full config (not
  only the display table).
- **ALPM `*.hook` side-script scanning.** Package-dir `.hook` files are read as
  text and analyzed with the install-scriptlet rule surface (Atomic Arch wave 4
  delivery path). Never executed.
- **ATOMIC-004** — `~/.local/bin/sudo` (and similar) credential-stealer shim
  detection.
- **ATOMIC-001** expanded with wave-3 package names (`nextfile-js`,
  `ansi-colors-nextfile-js`).
- **ENV-003** expanded to fish/zsh/profile.d startup paths (still subject to the
  pure-printer / heredoc informational filter).

### Fixed

- **`aur-scan-wrap` / plugin / `install` config discovery** — those paths used
  built-in `ScanConfig::default()` only, so XDG/`/etc` settings (including
  threat-intel) never applied when scanning through the wrapper. They now share
  `ScanConfig::resolve` via `Scanner::with_system_config()` (same contract as the
  CLI and hook). Pure built-in defaults remain available for unit tests.
- **SRC-004 false positive on `raw.githubusercontent.com`** — shortener match is
  host-label-boundary via `neturl`, not a substring (issue #22; `t.co` inside
  `githubusercontent.com`).
- **CHK-006 false positive on commented-out sources** — `#` after an unquoted
  `(` is a shell comment, matching bash (`source=(#"old"` …) (issue #24).
- **PRIV-002 false positive on clearing SUID** — symbolic modes that *remove*
  the bit (`u-s`, `g-s`, `-s`) no longer fire; only set forms (`u+s`, `=s`,
  octal 2–7xxx) do (issue #21).
- **ENV-003 / HIDDEN-001 on printed install messages** — path-prefixed pure
  printers (`/bin/cat <<EOF`) are recognized so documentation heredocs that
  mention `~/.bashrc` do not fire (issue #15).
- **PERSIST-003 on cron removal** — requires a write/install verb (or
  `crontab -e` / file install); `rm /etc/cron.d/...` and `crontab -l`/`-r` do
  not fire (issue #21).
- **`aur-scanner-git` prepare()** — GitHub merge commits signed by GitHub's key
  fall back to verifying the first parent against `validpgpkeys` (issue #20).

### Security

- Hook multi-package policy: **unchanged fail-closed**. A Critical finding still
  aborts the entire transaction. Soft-skip of the offending package only is not
  the default; it would let a malicious package ride alongside clean ones.
- `anyhow` bumped past RUSTSEC-2026-0190 (unsound `downcast_mut`).

### Deferred (not this RC)

- Offline analysis of prebuilt `-bin` artifacts (planned follow-up; opt-in threat
  intel already covers declared hashes when enabled).

## [2.0.0] - 2026-06-17

Major release: optional, opt-in threat-intelligence lookups (VirusTotal +
URLhaus), an active verdict cache, broader AUR-helper coverage (cache discovery
+ shell wrappers + a Nushell integration), and a global `--no-color` flag. The
default scan is unchanged — fully offline and static; threat intelligence stays
off until you enable it and supply your own keys.

### Added — opt-in threat intelligence

- **VirusTotal & URLhaus lookups, wired in for real.** The previously inert
  provider stubs are now working: with `enable_threat_intel` set and a key
  supplied (config or `VT_API_KEY`/`VIRUSTOTAL_API_KEY`/`URLHAUS_AUTH_KEY`), a new
  networked analyzer checks each declared `sha256sums` against VirusTotal and each
  `source=` URL against abuse.ch/URLhaus, emitting `TI-VT-001` / `TI-URLHAUS-001`
  on a malicious verdict. **Off by default** — a default scan stays fully
  offline/static. Only data already public in the PKGBUILD (hashes, source URLs)
  is ever transmitted; every lookup fails open so a provider outage never blocks a
  scan. All third-party network code is isolated in a single auditable file
  (`threat_intel/remote.rs`). URLhaus requires the now-mandatory abuse.ch
  `Auth-Key`.

  The VirusTotal-by-hash approach is credited to **@SuitablyMysterious**, whose
  `vt_lookup` in [PR #9](https://github.com/KiefStudioMA/ks-aur-scanner/pull/9)
  was the reference implementation.

- **Verdict caching is now active.** The hardened, MAC-authenticated `DiskCache`
  (owner-only dir, per-user keyed integrity) — previously built but unwired — now
  caches threat-intel verdicts, so repeat lookups respect VirusTotal's 4-req/min
  public quota. Gated by `CacheConfig`; lookups are also capped per scan.

### Added — broader AUR helper coverage

- **`system` audit and the pacman hook now cover every maintained AUR helper.**
  Cache discovery spans yay, paru, pikaur, aura, pakku, trizen, aurutils, rua, and
  pat-aur — at each helper's real PKGBUILD location (e.g. pikaur's
  `~/.local/share/pikaur/aur_repos`, rua's `~/.config/rua/pkg`, trizen's
  `~/.cache/trizen/sources`), with XDG `*_HOME` overrides honored.
- **Shell integration wraps more helpers** ([#6](https://github.com/KiefStudioMA/ks-aur-scanner/issues/6); diagnosis from [@nikoraasu](https://github.com/nikoraasu) in [#12](https://github.com/KiefStudioMA/ks-aur-scanner/issues/12)).
  `pikaur`, `trizen`, and `pakku` join `paru`/`yay` as pre-build gates (they share
  pacman's `-S`/`-Syu` grammar); helpers with a different model (`aura -A`, and the
  subcommand tools aurutils/rua/pat-aur) are covered by the pacman hook instead.
- **Nushell integration** (`install/integration.nu`, [#5](https://github.com/KiefStudioMA/ks-aur-scanner/issues/5)) — routes
  helper installs through the `aur-scan-wrap` gate; honors `AUR_SCAN_ENABLED=0` and
  provides `<helper>-unsafe` bypasses. Verified on nushell 0.113.
- **pacman hook** now sets `NeedsTargets`, so the transaction's package names reach
  the hook (it reads targets from stdin to locate each PKGBUILD).

### Changed

- Added a global `--no-color` flag; colored output also honors the `NO_COLOR`
  environment variable and auto-disables when not writing to a terminal.

## [1.1.0] - 2026-06-15

Stable promotion of the 1.1.0 release-candidate line, plus a second hardening
wave that closes the residual evasion classes surfaced by an adversarial
self-audit. **Stable.**

### Detection — evasion classes closed

- **Variable-indirection (taint pass).** A fetch/exec hidden behind a shell
  variable (`dl=curl; $dl …`, a `$(printf …)`-assembled command name) is now
  resolved and matched in addition to the raw and de-obfuscated forms — it used to
  evade every rule. Resolution only ever adds a finding, never suppresses one.
- **Case-insensitive analyzers.** The structural analyzers (privilege, remote-exec,
  deep, source) match command/shell/interpreter tokens case-insensitively, so a
  cased-up payload no longer slips a finding. Canonical-casing tokens (env-var
  NAMEs, the `R` interpreter, base64/hex alphabets) stay case-sensitive to avoid
  false positives.
- **Host-aware URL/IOC matching.** Domain and source-host checks parse the real URL
  authority instead of a naive substring, closing a `github.com\@evil.tld` /
  defanged-host evasion and a path-segment-as-host false positive.
- **Supply-chain & packaging-metadata analyzer.** New structural checks over
  `provides`/`replaces`/`epoch`/`backup`/`install`/`validpgpkeys`/checksums
  (dependency confusion, core-package displacement, signature theatre, sensitive
  `backup=`, malformed hashes).
- The printed-message filter is quote-aware: a `;` inside a quoted `echo` no longer
  trips `HIDDEN-001`.

### Hardening

- **Cache verdicts are authenticated** with a per-user keyed MAC — a local writer
  can no longer flip a malicious verdict to benign; a MAC failure is a miss, not
  trusted data.
- The `makepkg` build environment is allowlisted (a poisoned `PATH`/`LD_*`/`GIT_*`
  cannot redirect trusted helpers); `--force` can never override an *unscannable*
  package; a `--local` scan only attributes a cached verdict to a node whose name
  provably matches.
- A community rule that omits `file_types` now defaults to the scanned types
  instead of loading inert.

### Quality

- A **self-adversarial evasion fuzzer** runs as a release gate: every malicious
  fixture is mutated through a library of semantics-preserving evasion transforms
  and the gate must still block each variant — a slip fails the build.

### Credits

The install-hook package-manager detection (`ATOMIC-002`) and the de-obfuscation
pass this release hardens were prompted by community threat reports:
[@LunarEclipse363](https://github.com/LunarEclipse363)
([#2](https://github.com/KiefStudioMA/ks-aur-scanner/issues/2) — the
orphaned-package takeover that pulled the `atomic-lockfile` infostealer through an
install hook) and [@zebulon2](https://github.com/zebulon2)
([#10](https://github.com/KiefStudioMA/ks-aur-scanner/issues/10) — the obfuscated
`bun add` (`nextfile-js`) variant the de-obfuscation pass now sees through).
[@Disklo](https://github.com/Disklo) independently reported the same evasion
against `ATOMIC-002`, with a patch
([GHSA-79wh-jgjx-rrjg](https://github.com/KiefStudioMA/ks-aur-scanner/security/advisories/GHSA-79wh-jgjx-rrjg)).

## [1.1.0-rc3] - 2026-06-15

Security-hardening release: an adversarial pre-ship review of the rc2 code closed
six real defects across the gate, parser, and detection layers, plus an
exhaustive expansion of shell/interpreter download-exec coverage. **Release
candidate.**

### Gate — fail closed
- The AUR-membership classifier no longer treats a network/lookup error as
  "not an AUR package" (which could let an install proceed unscanned); an
  indeterminate result now fails closed and is scanned. The `install` consent
  prompt requires a TTY — a piped `y` no longer counts as consent.

### Parser — no silent evasion, no panic
- Closed a quote-state desync between the array terminator and the inline-comment
  stripper that could silently drop a crafted `source=()`/`sha256sums=()`
  continuation line, hiding a source from every analyzer. An unterminated array is
  now flushed to the analyzers (and warned), never dropped.
- Fixed a panic on a CRLF + multibyte `.install` (byte offset could land
  mid-codepoint).

### Detection
- The privilege analyzer now shares the informational-line filter, so a printed
  `sudo`/`setcap`/`sudoers` message or heredoc no longer raises a Critical finding.
- The printed-message filter is now **quote-aware**: a `;`/`|`/`&`/`>` *inside* a
  quoted `echo`/`msg` string is literal text, so a benign note like
  `echo "config lives in ~/.config; ..."` no longer trips `HIDDEN-001`. An
  unquoted chain (`echo x; touch ~/.evilrc`) and in-string command substitution
  (`"$(curl …)"`) are still scanned.
- De-obfuscation now decodes 2-char quote-splitting and backslash escapes, catches
  `dash` and other shells the old alternation missed, and runs in the deep /
  remote-exec / IOC analyzers too.
- **Exhaustive download-exec sink coverage** — every common shell and interpreter
  reachable via `curl | …`, `<(curl)`, `-c/-e/-r "$(curl)"`, here-strings, path
  prefixes (`/bin/sh`), launchers (`busybox`/`env`/…), and double-launchers
  (24 shells + 20+ interpreters). `npx`/`bunx` lifecycle runners (`ATOMIC-002`).
  New `EXEC-006` (`sqlite3 .shell/.system/.import`) and `EXEC-007`
  (`make -f -` / `make -f /dev/stdin`).
- `HIDDEN-002`/`INSTALL-002` now require an execution context (no longer fire on
  `TMPDIR=/tmp/…`, `mktemp -d /tmp/…`, `./configure`).

### Pacman hook
- The privilege-drop decision/guard logic is now test-covered: it refuses a uid-0
  *or* gid-0 drop target, refuses a symlinked/non-regular PKGBUILD, and fails
  closed on a scan error or a critical finding.

## [1.1.0-rc2] - 2026-06-14

Proactive detection expansion, driven by a live obfuscated AUR campaign and an
adversarial gap analysis of the catalog. **Release candidate.**

### Anti-evasion (the multiplier)

- **De-obfuscation pass.** A new wave hid a `bun add <js-payload>` in a
  `post_install` hook using ANSI-C quoting (`$'\x63'`) and adjacent-quote
  word-splitting (`"b"'u''n'`), which evaded the targeted rules — rc1 caught it
  only as a generic high "hex payload." The scanner now **decodes** ANSI-C
  escapes and **collapses** quote-splitting, and runs *every* rule against the
  decoded text. The whole catalog now resists this evasion at once: that sample
  is correctly flagged **critical** (`ATOMIC-002`, package-manager-in-install-hook).
- `OBF-006` flags the quote-splitting technique itself; `OBF-007/008/011` add
  printf-assembly, base32/16 decode, and interpreter here-strings.

### Detection — +28 rules across six threat classes (catalog 72 → 106)

- **Reverse/bind shells:** `SHELL-005..011` — perl, php, ruby/lua/awk, node,
  openssl `s_client`, `mkfifo` backpipe, busybox-nc/telnet/ncat-ssl.
- **Exfiltration:** `EXFIL-004` (DNS), `EXFIL-006/007` (curl/wget upload),
  `EXFIL-008` (Slack/Teams webhooks), `EXFIL-009` (file-drop/tunnel hosts),
  `CRED-004/005/008` (cloud/CI creds, keyrings/wallets, env dump).
- **Auth/system tampering:** `PRIV-007/008` (privileged account, password),
  `TAMPER-001/002/005/011/013/017` (auth-db write, doas/NOPASSWD, PAM, pacman
  `SigLevel=Never`, disabling security controls, CA trust anchor).
- **Supply-chain trust:** `TRUST-001/002` (pacman-key / gpg import),
  `DEP-003` (index/registry override), `SRC-009` (obfuscated IP in URL).
- **RCE:** `EXEC-002` (`sh -c "$(curl)"`), `EXEC-005` (detached `setsid`/`nohup`).

### Other

- `aur-scan install` now tidies its own build directory after a successful
  install (`--keep-build` to retain).
- Packaging: `options=('!debug' '!strip')` — the release binaries are already
  stripped by cargo, so makepkg's split-debug + re-strip passes were redundant
  (and produced an empty `-debug` package + `gdb-add-index`/libfakeroot noise).
- The fail-closed wrapper and the privilege-dropping pacman hook gained unit
  tests for their deny/refuse/validation paths.

## [1.1.0-rc1] - 2026-06-13

Security-hardening release resolving a full security & quality audit of the
scanner. **Release candidate** — see "Behavior changes" below before upgrading
automation, and the validation checklist in the PR before promoting to stable.

### ⚠️ Behavior changes (read before upgrading)

- **The scanner now fails *closed*.** The `paru`/`yay` wrapper and the pacman
  hook previously continued past a fetch/scan error, a timeout, or a
  non-interactive prompt; they now **deny** in those cases. If you drive
  `paru`/`yay` from a script, cron, or CI (no TTY), an install that cannot be
  fully analyzed will be refused rather than silently proceeding. This is
  intentional — a security gate that fails open is not a gate.
- **`scan --format json` / `--format sarif` now emit only the machine document
  on stdout.** The human-readable summary moved to **stderr**, so
  `aur-scan scan --format json | jq` works. If you were scraping the summary
  text out of stdout, read stderr instead (or use the JSON fields).

### Security

- **Input validation chokepoint** for package names/bases: illegal identifiers
  are rejected before they can become URL path segments or filesystem paths,
  closing a path-traversal vector (`package_base` → `remove_dir_all`) and
  request-injection into the AUR RPC.
- **Network hardening:** redirects refused, HTTPS-only enforced, response bodies
  size-capped (streaming), and all RPC URLs percent-encoded.
- **Pacman hook drops root** (supplementary groups → gid → uid, verified
  irreversible) before reading user cache files, validates names, and refuses
  symlinked PKGBUILDs.
- **Detection-evasion fixes:** backslash-newline line-continuation splicing;
  quote- and comment-aware brace scanning (no more `echo "}"` / `# }`
  truncation); broadened reverse-shell (`/dev/(tcp|udp)/<host>`) and bare
  crypto-address detection; checksum SKIP-laundering across all hash arrays.
- Dependency advisory **RUSTSEC-2026-0007** resolved (`bytes` → 1.11.1).

### Added

- `SRC-007`: warns when a VCS source is not pinned to a commit (Low — a
  reproducibility nudge, since branch-tracking is normal for `-git` packages).
- `Severity::is_at_least()` gate helper with an order-pinning test.
- CLI integration test suite that runs the real binary against the PKGBUILD
  fixtures (JSON/SARIF validity, detection matrix, catalog coverage, exit codes).
- CI (format, clippy-as-error, full tests, release build) and `cargo-deny`
  supply-chain gating, plus a weekly advisory scan.
- The rolling `-git` package now verifies the signed HEAD commit at build time.

### Fixed

- **False positive:** a printed `note "...~/.config/..."` message in an install
  script no longer trips `HIDDEN-001` (it mentions a path; it does not write
  one) — observed on `google-chrome` and `visual-studio-code-bin`.
- `scan` machine-format output no longer corrupted by the summary footer.
- Parser: `source+=(...)` appends are no longer dropped; inline comments are
  handled quote-aware (a `#commit=` fragment in a quoted value is preserved);
  single-line function bodies are captured.
- Cache writes are atomic (`0600`) in an owner-only (`0700`) directory, entries
  are key-bound, and a corrupt entry is a miss rather than trusted data.
- Provenance store distinguishes an absent baseline from a corrupt one (the
  latter is preserved as `.corrupt` and warned, not silently reset).
- Removed a panicking `AurClient::default()` and a response `unwrap`.

### Notes

- The `--locked` updates to the tagged-package PKGBUILDs live in their own AUR
  repositories and are released separately.

## [1.0.3]

See the project history prior to the introduction of this changelog.

[Unreleased]: https://github.com/KiefStudioMA/ks-aur-scanner/compare/v4.0.0-rc.1...HEAD
[4.0.0-rc.1]: https://github.com/KiefStudioMA/ks-aur-scanner/releases/tag/v4.0.0-rc.1
[3.0.0]: https://github.com/KiefStudioMA/ks-aur-scanner/releases/tag/v3.0.0
[2.2.2]: https://github.com/KiefStudioMA/ks-aur-scanner/releases/tag/v2.2.2
[2.2.1]: https://github.com/KiefStudioMA/ks-aur-scanner/releases/tag/v2.2.1
[2.2.0]: https://github.com/KiefStudioMA/ks-aur-scanner/releases/tag/v2.2.0
[2.2.0-rc.2]: https://github.com/KiefStudioMA/ks-aur-scanner/releases/tag/v2.2.0-rc.2
[2.1.1]: https://github.com/KiefStudioMA/ks-aur-scanner/releases/tag/v2.1.1
[2.2.0-rc.1]: https://github.com/KiefStudioMA/ks-aur-scanner/releases/tag/v2.2.0-rc.1
[2.1.0]: https://github.com/KiefStudioMA/ks-aur-scanner/releases/tag/v2.1.0
[2.1.0-rc.2]: https://github.com/KiefStudioMA/ks-aur-scanner/releases/tag/v2.1.0-rc.2
[2.1.0-rc.1]: https://github.com/KiefStudioMA/ks-aur-scanner/releases/tag/v2.1.0-rc.1
[2.0.0]: https://github.com/KiefStudioMA/ks-aur-scanner/releases/tag/v2.0.0
[1.1.0]: https://github.com/KiefStudioMA/ks-aur-scanner/releases/tag/v1.1.0
[1.1.0-rc3]: https://github.com/KiefStudioMA/ks-aur-scanner/releases/tag/v1.1.0-rc3
[1.1.0-rc2]: https://github.com/KiefStudioMA/ks-aur-scanner/releases/tag/v1.1.0-rc2
[1.1.0-rc1]: https://github.com/KiefStudioMA/ks-aur-scanner/releases/tag/v1.1.0-rc1
[1.0.3]: https://github.com/KiefStudioMA/ks-aur-scanner/releases/tag/v1.0.3
