# Changelog

## [1.8.2] — 2026-12-20

From Jean Berrios's security review of December 9, 2026, which found nothing that needed fixing in Shell Scanner and suggested this as an extra.

### Changed
- **Fleet replay protection.** A hub already checked each report's HMAC-SHA256 signatures (fleet key and the site's pinned key) and refused timestamps more than 10 minutes old, but a captured report or check-in could be re-sent within those 10 minutes. The hub now remembers each accepted request (a hash of the site, timestamp and signature) in a site transient for `MAX_SKEW + MAX_AHEAD` seconds and answers a second copy with HTTP 409 *"This report was already received."* The check runs only after both signatures pass, so unsigned requests can't fill the store. Members sign every send afresh, so they never hit it. Uninstall removes the stored entries.

### Fixed
- **False alarm on text inside strings.** WP All Import's latest release ships telemetry tests (`vendor/soflyy/wpai-telemetry/tests/`) whose expected error messages contain `system($_GET[x])`, and the scan reported them as Critical *"Runs shell commands taken from a web request"*. The two "calls" signatures (eval and shell functions fed from a web request) now check whether the match survives with every quoted string blanked out (`WP2SS_Scanner::blank_strings()`; variables interpolated into double-quoted strings are kept as code). A match that exists only as text is lowered to a Medium note, *"… (only as text inside a string)"*, unless the file has a way to run text: `eval`, `assert`, `create_function`, `call_user_func(_array)`, `file_put_contents`, `fwrite` or `fputs`. Any other High or Critical signature outside strings still wins. Tests: `tests/string-literals.php` (ten cases, including payloads kept in a string and then eval-ed, written to a file or passed to a callback), run in CI.

### Changed
- Tested up to WordPress 7.2 (the CI matrix already runs WordPress latest).

## [1.8.1] — 2026-11-29

### Fixed
- JAT Site Shield's two-factor key file (`wp-content/jatss-key.php`, or `anshield-key.php` from before its rename) was reported as High, *"PHP doesn't normally live here"*, which alarmed people over a file their own security plugin wrote. `WP2SS_Scanner::is_site_shield_key()` now recognises its exact layout (an optional `ABSPATH` guard, comment lines and a single `return '<64 hex characters>';`) and lists it under **Everything** as "JAT Site Shield's key file (expected)". A file with one of those names and any other contents is still reported as before. Found on jeremyanderson.tech, which runs both plugins. Tests: `tests/site-shield-key.php`, run in CI.

## [1.8.0] — 2026-11-23

Both changes were suggested on Bluesky; thank you.

### Added
- **A summary to send your host or developer** (suggested by Varun Dubey, [@vapvarun.bsky.social](https://bsky.app/profile/vapvarun.bsky.social)). **Copy summary**, next to **Download report** on the scanner page, copies a plain-language summary of the whole scan to paste into a support ticket as it is:
  - The result in one sentence.
  - Each Critical and High finding in plain words: what was found, where (a path from the site folder) and what to do, worded for whoever does the work rather than for the scanner page. It also says when you've already quarantined an item or removed an account's admin rights.
  - A count of Medium items, plus your site address, WordPress and PHP versions, scan date (UTC), the CVE numbers checked and the scanner version.
  - **No file contents, passwords or personal data.** Account names, email addresses and IP addresses are replaced with *[account name]*, *[email address]* and *[IP address]*, and Low and Info findings and anything you've ignored are left out.
  - When the scan finds signs of a break-in, **What to do next** gets a **Tell your host or developer** step with the same button and a **Download as text** link. The download checks a nonce and the administrator capability.
  - From WP-CLI: `wp jat-shell scan --format=host`.
- **"Protections on, PHP still unpatched" warning** (suggested by Kira AI, [@hey-kira.bsky.social](https://bsky.app/profile/hey-kira.bsky.social)). When every temporary protection from PHP's advisory is on but PHP is still certainly unpatched, the result now adds: *"Your host has turned on the temporary protections, but PHP itself is still vulnerable. Ask them to update PHP."* Before, a server with every protection on could look handled.
  - The protections note, the message for your host and the summary use the same wording.
  - The result stays **Vulnerable**.
  - It isn't shown for operating-system builds that may already carry the fix, for a patched PHP, or once you've dismissed the PHP finding.

### Tests
- 238 integration checks. New ones cover:
  - The warning: all protections on with an unpatched PHP, missing protections, a distribution build, and a patched PHP.
  - The summary's contents.
  - That the summary contains no file contents, account names, email or IP addresses, and doesn't mistake a time for an IP address.
  - The download's nonce and capability checks.

## [1.7.1] — 2026-11-16

### Added
- Spanish (es_ES) translation of the whole interface (296 strings), by **Jean Berrios** ([@jeanberrios](https://profiles.wordpress.org/jeanberrios/) on WordPress.org, [@CyberJean98](https://github.com/CyberJean98) on GitHub). It's bundled in `languages/`, and WordPress 6.8 or newer loads it through the plugin's `Domain Path` header when the site is set to Spanish. Scan findings stay in English, as before.
- Jean is listed as a contributor on the WordPress.org plugin page.

## [1.7.0] — 2026-11-05

### Fewer false alarms
Newly installed plugins and some hosts put files where the scanner looked for backdoors, and a few code signatures matched ordinary plugin code. A false "Suspicious" or "Compromised" verdict on a clean site was the result. Now:

- **Plugin data folders.** PHP in a folder under uploads or cache named exactly after an installed plugin or theme (`uploads/wpallimport/` for WP All Import, for example) says which plugin it probably belongs to. Older files there are low. Files changed since July 17, 2026, or that handle web requests, are medium ("needs review") instead of high, because an attacker could name a folder after a plugin too. Code signatures still apply to every file. Generic names (cache, files, backups…) never count as a plugin's folder.
- **Interrupted updates.** Plugin, theme and core packages left half-unpacked in `wp-content/upgrade/` are reported once per folder (medium, "delete it if no update is running") instead of once per PHP file as high. This applies only to the layout WordPress actually uses: `upgrade/wordpress-<version>/wordpress/…`, or `upgrade/<slug>[.<version>]/<slug>/…` for an installed plugin or theme.
- **Must-use files and drop-ins** that load an installed plugin are recognised (low). A must-use file counts only if it does nothing but `require` that plugin's files; one that also logs people in or handles requests is still medium. More known names: ManageWP (`0-worker.php`), Health Check, WP Migrate, WP Staging, WP Cerber, SpinupWP; Jetpack Boost, Super Page Cache, Endurance, APCu, Hyper Cache, Simple Cache, FlyingPress, Cachify and NitroPack drop-ins.
- **Code loaded before every page.** The firewalls of Wordfence, All In One WP Security (`aios-bootstrap.php`) and MalCare are trusted only at the site root and while that plugin is installed. The same file name anywhere else stays high, and is low at the root if the plugin is gone. `auto_prepend_file` into a vendor folder under `/usr/local`, `/opt`, `/usr/share` or `/var/imunify360` (host security agents) or into an installed plugin's folder is low. Session files, temp folders, paths with `..` and the site's own data folders stay high. (Before this release, any path merely containing `imunify`, `malcare` or `wordfence-waf.php` was trusted.)
- **Site root:** `wordfence-waf.php`, `aios-bootstrap.php` and `malcare-waf.php` are known files while their plugin is installed, and GoDaddy's `gd-config.php` when GoDaddy's must-use plugin is present.
- **Code signatures:** a method *named* `exec()` or `system()` is no longer read as running shell commands. `file_put_contents()` with form input (saving custom CSS, imports) is medium. It stays high when the file name comes from the request, a PHP file is written, or decoded (base64, gzip, URL-encoded…) request input is written. Trade-off: a dropper that writes request input to a PHP file named through a variable is now medium.
- CI's false-alarm test now also runs over the zips of about 55 of the most-installed wordpress.org plugins and 7 themes. Across 42,658 PHP files it found one more false alarm (WPForms Lite), from a code comment.
- **Comments are ignored.** A signature that matches only inside a comment ("fields that require $_POST data") no longer counts, since comments never run. The re-check only happens when something matched, so scans aren't slower. Markers attackers deliberately put in comments, like `WP_Core_Integrity`, still count.
- An independent adversarial review of these changes found ways an attacker could have hidden a webshell behind them (folder names chosen to look like a plugin, fake update folders, session files as "system" files, a firewall file name anywhere). All are closed and covered by integration tests.

### New indicators
- **PHP2Shell** (honeypot captures October 22–24, [0x4D31](https://gist.github.com/0x4D31/6b1e7b5fb7a10219af187be91335c96f); Defused/Prophet Security): probe and exploit markers in logs (`PHP2SHELL_CORE_…`, `PHP2SHELL_CHAIN_OK`, `PHP2SHELL_CHECK`, the p2s_v2 "alive" probe, `shellflow_canary`, `recon0xdeadbeef`, `p2s-rider`, fixed session IDs and multipart boundaries, `/pwn-<ip>`), webshell names `shell_<8 hex>.php`, response markers in code, session files, and 26 more addresses.
- **wp2shell persistence** ([Dosdediez incident report](https://github.com/Dosdediez/wordpress-db-backdoor-iocs)): fake plugin folders `advanced-cache-handler-<hex>`, `database-repair-assistant-<hex>`, `wp2shell-<hex>` (critical); `w2s_` / `wpsvc_` admin accounts; the `_site_transient_health_<hex>` option; `WP_Core_Integrity` markers in code; `wp_compat_<hex>` blocks in `.htaccess`; `class-wp-cache-<hex>.php` restore copies. On multisite, the network table is checked for the option too.
- **WordPress's October 28, 2026 security release** ([7.1.4](https://wordpress.org/support/wordpress-version/version-7-1-4/) and backports 7.0.8, 6.9.11, 6.8.12…): sites below it get a medium reminder. It fixes 22 issues, including a race condition during core updates that could allow remote code execution.

## [1.6.0] — 2026-10-28

### JAT Shell Scanner
The plugin is now called **JAT Shell Scanner** everywhere, credited to Jeremy Anderson Tech:

- WordPress.org slug and text domain `jat-shell-scanner`.
- Menu: **Tools → JAT Shell Scanner**; the page address is now `page=jat-shell-scanner`, and alert emails say JAT Shell Scanner.
- GitHub: the repository is now [CptNope/JAT-Shell-Scanner](https://github.com/CptNope/JAT-Shell-Scanner) (old links redirect), and the release zip is `jat-shell-scanner.zip`, with folder `jat-shell-scanner` and main file `jat-shell-scanner.php`.
- WP-CLI: `wp jat-shell`. The old `wp php2shell` and `wp wp2shell` still work.

Copies installed from GitHub before 1.6 don't update to 1.6 by themselves, because the zip and folder names changed. Install 1.6 once by hand; the [README](https://github.com/CptNope/JAT-Shell-Scanner#readme) explains how to keep your settings. Settings, scan history and fleet keys carry over.

### Changes from the WordPress.org review
- **Quarantine moved into uploads.** Flagged files now go into the plugin's own folder, `uploads/jat-shell-scanner/quarantine-<random>/` (the main site's uploads on multisite), which is blocked from the web on Apache, LiteSpeed and IIS, has an empty index, and holds only renamed files that can't run. Nothing is written into wp-content itself any more. Items quarantined by earlier GitHub builds stay in the old wp-content folder and can still be restored or deleted from the Quarantine tab; uninstall removes both.
- **Folders from WordPress's functions.** A new `WP2SS_Paths` class finds plugins (from the plugin's own location), must-use plugins (`wp_get_mu_plugins()`), themes (`get_theme_root()`, per theme), uploads (`wp_upload_dir()`) and the debug log (PHP's `error_log` setting). Only WordPress's core folder and the content folder, which have no function, come from `ABSPATH` and `WP_CONTENT_DIR`, read in that one class. Sites that moved wp-content, plugins or themes are scanned in the right places, and theme folders registered with `register_theme_directory()` are scanned too.
- **Fleet endpoints:** the signature check now runs as the REST route's `permission_callback`.
- Removed `load_plugin_textdomain()`; WordPress loads translations for the slug itself.

### Hardening for the next review round
- Every form and AJAX handler checks its nonce itself, right where it reads the request (no shared helper), and AJAX handlers check the capability first.
- SQL table names go through `%i` placeholders, so **WordPress 6.2 or newer is now required**.
- No more `phpinfo()`: PHP's build date comes from the date on PHP's own files.
- No `set_time_limit()` (scans already run in slices within the server's limit), no base64 for stored paths (hex), the public `get_dropins()` instead of a private core function, and WordPress's list of removed core files is read as text instead of loading `update-core.php`.
- `wp_delete_file()` and `wp_is_writable()` instead of `unlink()` and `is_writable()`.
- The WordPress.org build has no updater code at all: everything marked `<github-only>` (the GitHub updater and its checksum download) is removed by the build script.
- The readme's External services section now lists everything a fleet member sends, including the hourly check-in.

## [1.5.1] — 2026-10-24

### Latest PHP2Shell intel (October 22–24)
From Wordfence, Arctic Wolf, Hunt.io, SOCRadar, ReliaQuest, Datadog and PHP's October 23 advisory:

- **Second stage:** the Potassium botnet (a Mirai variant) is fetched into `/tmp` as `nfs`, `nfs-setup`, `mountpoint` or `cCmono`. Those names are flagged (High), and any program in a temporary folder matching either published Potassium hash is Critical (one new SHA-256 from Arctic Wolf).
- **Kit webshells:** PHP files named `wp2s.php`, `php2shell.php`, `php-to-shell…`, `autologin_fd.php` or `axiom_*.php` (High), `tebaran_*.php` (Medium), anywhere the file scan or the temp-folder check looks. New code signatures: printing the kits' `P2S_OK`/`SHL_OK` success markers (High), and addresses of the botnet's servers and C2 domains (Critical).
- **Poisoned sessions:** session files with the kits' fixed IDs (`sess_p2sopchain…`, `sess_fprint…`) or markers (`NxSP…`, `P2S_OK`, `MARKER_….txt`) — High.
- **Logs:** the kits' payload markers (`P2S_OK`, `SHL_OK`, `NxSP…`, `ADV618BOUNDARY`, the `p2s0adf525faa` boundary), the botnet's download URLs and domains, and `PHPSESSID` cookies carrying percent-encoded bytes (leaked memory) where cookies are logged. Apache `AH00052 … exit signal Abort (6)` worker aborts now count as crashes alongside segfaults.
- **Addresses:** 34 more addresses seen attempting PHP2Shell (Hunt.io, Arctic Wolf, and the 20 busiest sources Wordfence blocked), reported like the Amazon ones (Medium, a lead to check).
- **CVE-2026-115560:** a related flaw PHP announced on October 23 with no fix in any version yet. While session upload progress is on, the scanner now says so, even on patched PHP, with PHP's advice to turn it off (Info).

## [1.5.0] — 2026-10-24

### Backdoors that survive cleaning the files
Code execution through PHP2Shell or wp2shell lets an attacker read the database password from `wp-config.php`. Backdoors kept in the database, or written into a real plugin's file, outlive deleting the webshell. New checks:

- **Settings (options table):** PHP that decodes or runs other code, scripts that decode and run hidden JavaScript, scripts built from long runs of character codes, `document.write(unescape(…))`, and scripts loaded from a bare IP address — High, or Medium for the last. Ordinary analytics and tag-manager snippets aren't flagged. Transients and WP-Cron's own setting are skipped. On multisite, up to 100 sites are checked.
- **Posts and pages changed since July 17:** the same script patterns, invisible iframes (High), and blocks of three or more links hidden from visitors with `display:none` and similar (SEO spam, Medium). Embeds like tweets are fine. At most 20 listed per site, then a count.
- **Scheduled tasks (WP-Cron):** arguments carrying code (High) or a script download (Medium); random-looking task names nothing handles (Low).
- **Plugin files against wordpress.org:** each plugin from wordpress.org is compared with the official checksums for its version (`downloads.wordpress.org/plugin-checksums`, cached a day). A changed PHP file is High, a PHP file the release doesn't have is Medium. A plugin where most files differ is reported as Medium rather than one finding per file: that's usually a Pro edition in the same folder, but also what malware that infects every file looks like. Plugins with an Update URI elsewhere, or that WordPress updates from somewhere else, are skipped. Resumable like the core check, its own scan phase, and covered by the same setting as core files (now labelled "Core and plugin files") and by `--skip-core`.
- **Drop-ins:** `advanced-cache.php`, `object-cache.php`, `db.php`, `sunrise.php` and the rest, added or changed since July 17, that don't name the plugin that wrote them (Medium). Cache, object-cache and database plugins are recognised.

New findings appear under a **Database** heading on the scanner page.

## [1.4.0] — 2026-10-23

### Available on WordPress.org
- **WordPress.org edition**, built from the same code by `.github/scripts/build-wporg.sh`: it leaves out the GitHub updater and the `Update URI` header (WordPress.org plugins may only update through WordPress.org) and checks its own files against the checksums WordPress.org publishes for each version. The GitHub release zip is unchanged and still updates itself from GitHub.
- Listed as **Anderson Shell Scanner** (slug and text domain `anderson-shell-scanner`): WordPress.org doesn't allow "wp" anywhere in a plugin's name or slug, and asks that names lead with the author's own brand rather than someone else's term ("PHP2Shell Scanner" is also already a commercial product's name). In WordPress the menu is still **Tools → PHP2Shell Scanner**. It still checks for both PHP2Shell and wp2shell; the scanner page keeps its full title. The translation template is renamed to match.
- `readme.txt` rewritten for the directory: short description, an **External services** section listing every outside request, screenshots, upgrade notice.
- CI runs WordPress's **Plugin Check** on the WordPress.org build; a deploy workflow commits each release to WordPress.org SVN once the plugin is approved and SVN secrets are set.

### Links
- Plugins screen: **Documentation**, **Support** and **Hire the author** links under the plugin's description.
- A short "about" footer on the scanner page (only there) linking to the author's site, services and support. No dashboard-wide notices.
- Plugin URI now points to the plugin's page on jeremyanderson.tech.

### Privacy
- The GitHub update check no longer sends the site's address in its User-Agent.
- The GitHub updater now reports the real minimum PHP version (7.0, was 7.4).

## [1.3.2] — 2026-10-22

### Fewer false alarms on hosted sites
- **Installatron Worker (`it-api.php`):** the temporary script that Installatron — the one-click installer IONOS and many other hosts use — puts in the site root. It was reported twice (Medium). It's now recognised by its structure rather than its name: Installatron's header, a single signature check using Installatron's pinned public key, and no command handling before unsigned requests are turned away. It's then listed as information. Look-alikes with another key, or with extra code, are still flagged.
- **Inert "data" PHP files:** files that only answer "404 Not Found" (or exit) and stop, followed by plain data — the way plugins store keys and settings out of the web's reach, e.g. `.htXXXXXX.appconfig.php`. A hidden one in the site root was reported as a High "classic backdoor"; it's now Low with an explanation, and its contents aren't scanned as code (they can never run). A file with any real PHP after the guard is still High.

## [1.3.1] — 2026-10-22

### Fewer false alarms
- **`temp-write-test-…` files:** WordPress itself creates these when checking it can write files, and leaves them behind if deleting fails. The scanner now reads the creation time built into the name: files made before the wp2shell attacks (July 17, 2026) are reported as harmless leftovers (Low), later ones as Medium with an honest explanation, and only files that don't follow WordPress's naming stay High.
- **`wp-includes/collaboration/…`:** three files from WordPress 7.0's real-time collaboration feature, which later versions removed (changeset 62334). WordPress updates don't delete old files, so sites updated from 7.0.x keep them. They were reported as "very likely a backdoor"; now, if a file matches one of the official 7.0 versions (checked by fingerprint), it's a harmless leftover (Low). A file using one of those names with other contents is still flagged (Medium).

## [1.3.0] — 2026-10-22

### Security (from an independent review of 1.2.0)
- **Fleet: each member now has its own identity.** A member makes its own secret and registers it with its first report; after that, only that site can report for its address. Before, anyone holding the shared fleet key (for example, from one hacked member) could overwrite any site's row, including the hub's own. Reports for the hub's own address are refused.
- Fleet reports "from the future" are refused (they could lock a member's real reports out); an "open scanner" link is kept only if it's on the member's own address; smaller limits on report size and number of sites.
- Members send reports with redirects off and, by default, only to public addresses (`WP2SS_FLEET_PRIVATE_HUB` allows a private hub); only the hub's own error message is shown back.
- **Quarantine never follows links:** a file swapped for a link after the scan, or changed since the scan, is refused. Restore refuses if the original folder was replaced by a link.
- Quarantined names never contain `.php` (some servers run any file with `.php` anywhere in its name); every file inside a quarantined plugin is renamed, `.htaccess` included.
- More files that are never moved: `wp-login.php` and other core root files, the site's `.htaccess` / `.user.ini`, drop-ins (`db.php`, `object-cache.php`, `advanced-cache.php`, `sunrise.php`), this plugin's own files.
- The last administrator is never demoted.
- Error messages are no longer passed in the page address.

### Fleet alerts and remote rescans
- The hub sends one digest by email and/or a Slack or Discord webhook when a site gets worse, joins in trouble, has new serious findings, stops reporting (adjustable) or reports again. Test button included.
- **Scan again** per site and **Ask all sites to scan**: members check in hourly and start a scan when asked.
- **Empty the list** on the hub. Members' fleet key field no longer shows the saved key.
- WP-CLI: `fleet rescan`, `fleet alerts`, `fleet test-alert`, `fleet check-in`; `fleet join` can read the key from `WP2SS_FLEET_KEY` or standard input.

### Latest PHP2Shell intel
- Ubuntu ESM fixed packages for PHP 7.4 (20.04), 7.2 (18.04) and 7.0 (16.04); README corrected: `8.5.4-0ubuntu1.5` is Ubuntu 26.04, `8.5.9-0ubuntu2.1` is 26.10. Debian 12/13 and RHEL 9 documented.
- New checks: "Maximum execution time exceeded in Unknown on line 0" in the error log; programs in `/dev/shm` (and in `/tmp` since the attacks began); PHP files written to `/tmp`; `/etc/ld.so.preload`; PHP code in session files.
- Mitigation advice now matches PHP's advisory: `memory_limit=-1` enforced with `php_admin_value`, `pm.max_requests=1`, no OS memory limits — and says plainly that they only partly protect.

### Easier to use
- After a fix, the page stays where you were; tabs and messages land in view instead of at the top of the page.
- Every finding about a quarantined file counts as handled (not only the one you clicked).
- File locations are shown from the site's folder (`wp-content/…`) instead of the full server path.
- README: screenshots and an animated walkthrough.

## [1.2.0] — 2026-10-22

### One-click fixes (optional, undoable)
- **Quarantine file / Quarantine plugin** buttons move flagged files and plugin folders into a private, locked quarantine folder where they can't run. **Remove admin rights** turns an unknown administrator into a Subscriber, revokes Super Admin and logs them out.
- **Quarantine them all** for every critical/high file finding at once.
- New **Quarantine** tab with **Restore**, **Undo** and **Delete**. Fix records are signed, so they can't be forged to move files elsewhere.
- Refuses core folders, `wp-config.php`, the main `wp-content` folders, whole themes and the scanner itself; respects `DISALLOW_FILE_MODS`. Scans themselves still never change anything.
- WP-CLI: `wp php2shell fix`, `wp php2shell quarantine list|restore|delete`.

### Fleet dashboard
- Make one site the **hub**; others report their verdict, versions, counts and serious findings to it after every scan (HMAC-signed, timestamped, sanitised; off by default).
- Hub **Fleet** tab: every site worst-first, stale sites marked, CSV export, key rotation.
- WP-CLI: `wp php2shell fleet hub|join|leave|send|status|list`.

### Latest PHP2Shell intel
- Reads the installed **Debian/Ubuntu PHP package version** and knows the first fixed Ubuntu builds (22.04, 24.04, 25.10, 26.04), so "same version number, patched package" is settled automatically.
- PHP built after October 21, 2026 is reported as "probably patched".
- Access-log detection of the public exploit and scanner tools (`php2shell-scan`, `php2shell-verify`, `JACKALPOC`), their payload server, and addresses reported attacking PHP2Shell.
- Looks for the reported `/tmp/nfs` second stage, with a known malware hash.
- "Failed to decode session object" is informational on patched 8.4.27/8.5.12, which log it more often (php-src #24493).
- Temporary php.ini protections are now described as partial, with `post_max_size` and `max_input_nesting_level` added; the host message includes the package version.
- Docs: no longer tie memory leaks to one CVE — 109618 is out-of-memory corruption, 109619 is stale request state; either can lead to a leak or code execution.

### Redesigned scanner page
- A one-sentence verdict with three panels (PHP2Shell, wp2shell, signs of a break-in) and a personal "What to do next" list.
- Findings grouped by area with Needs action / Everything / Ignored filters; tabs for Findings, Quarantine, Fleet and Settings.
- Accessible: keyboard focus, reduced motion, works on phones.

## [1.1.0] — 2026-10-22

Now covers **PHP2Shell** (CVE-2026-109618 / CVE-2026-109619), the critical PHP engine vulnerabilities disclosed on October 21, 2026, alongside wp2shell. Renamed to **PHP2Shell & wp2shell Scanner** (the plugin folder, update channel and `wp wp2shell` command are unchanged).

### PHP2Shell
- Checks the PHP your **website** runs (recorded from the dashboard, so WP-CLI scans judge the right PHP) against the fixed releases 8.2.35, 8.3.36, 8.4.27 and 8.5.12; flags source-backport-only branches (7.4–8.1) and branches that will never be fixed.
- Recognises OS-packaged PHP (Ubuntu, Debian, RHEL family, CloudLinux…) that may be patched without a version change, and says "ask your host" instead of "vulnerable".
- Reports the temporary php.ini protections (`session.upload_progress.enabled`, `memory_limit`, `fatal_error_backtraces`) and flags Apache mod_php as highest risk.
- Remembers PHP version history and warns if the site ran an unpatched PHP after October 17, 2026, with advice to rotate secrets.
- Reads the PHP error log and `debug.log` for "Allowed memory size … in Unknown on line 0", "Failed to decode session object" and worker crashes since October 17; flags out-of-memory errors that shouldn't be possible with `memory_limit=-1`.
- Spots bursts of POSTs answered with 500/502 from one address in the access log.
- New **"Your host needs to update PHP"** box with a ready-to-send support message.
- New verdict wording: "Vulnerable — PHP needs updating" / "update WordPress" / both.

### New checks
- Webshells across the whole site: `system($_GET…)`, `$_GET['f'](…)`, images included as PHP, large base64 payloads, split `$_POST` names, `create_function`; REST shells with any permission callback.
- PHP hidden inside uploaded images; PHP loose in `wp-content`; hidden PHP in the site root; `auto_prepend_file`/`auto_append_file` in `.user.ini`/`.htaccess`; code in `wp-config.php`.
- Existing or backdated accounts that became administrators since the previous scan (signed baseline); non-admin roles given admin powers.
- Plugin and upload folders outside `wp-content`; symlinked folders.
- Self-integrity: every file of this plugin is checked against the release's SHA-256 manifest published on GitHub.

### Fixes (from an independent review)
- WordPress "7.0", "6.9", "6.8" (no `.0` suffix) were not recognised as vulnerable.
- The official Performance Lab plugin was flagged as a critical webshell.
- Wordfence's protective uploads `.htaccess` and WordPress's `upgrade-temp-backup` folder were flagged.
- A file name that isn't valid UTF-8 could stall a scan forever.
- Multisite scheduled a separate scan for every subsite.
- Dismissing the admin notice didn't stick.
- PHP warnings printed by a host could break the progress bar.
- Ignored findings came back when a date or count in them changed; log-count findings re-sent alert emails every week.
- URL-encoded batch-API requests were missed in access logs.

### Robustness
- Scan state is depth-first with one open folder per level: tiny saved state, resumable mid-folder, no re-reading huge folders.
- Database lock so two tabs or a tab plus a scheduled scan can't trample each other; cancelled scans stay cancelled.
- Steps that can hang (e.g. fetching checksums from a host that drops connections) are tried at most twice.
- Checks that throw are reported and the rest of the scan continues.
- Scheduled scans use the whole cron request and survive long pauses on quiet sites (abandoned only after 24 h without progress).
- Ignore list signed with `wp-config.php` secrets; an ignored file that changes is flagged again.
- Files over 5 MB: first and last 1 MB checked. Each file is read once.
- Alert emails forced to plain text. `Update URI` header so no other plugin can hijack updates. Site Health warns when the last clean scan is stale.
- Requires PHP 7.0+ (was 7.4) so older, most-at-risk servers can run it.

### Tooling
- CI: PHP 7.0–8.5 lint; integration tests on WP latest/7.0/7.0.1/6.9.4/6.4 with ~90 checks; false-positive run over WordPress core and six popular plugins (16,000+ files); README diagram validation. Actions pinned to commit SHAs.
- Releases publish `manifest.json` and a SHA-256 checksum alongside the zip.
- Translation template in `languages/`.

## [1.0.0] — 2026-10-22

First public release (wp2shell only).
