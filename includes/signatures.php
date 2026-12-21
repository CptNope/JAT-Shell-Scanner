<?php
/**
 * Indicators for the two attacks this plugin looks for.
 *
 *  PHP2Shell — CVE-2026-109618 / CVE-2026-109619, memory-safety bugs in the PHP
 *  engine itself (disclosed 2026-10-21, exploitation seen from 2026-10-17).
 *  Fixed in PHP 8.2.35, 8.3.36, 8.4.27 and 8.5.12.
 *
 *  wp2shell — CVE-2026-63030 / CVE-2026-60137, a pre-auth RCE chain in
 *  WordPress core (disclosed 2026-07-17). Fixed in 6.8.6, 6.9.5 and 7.0.2.
 *
 * Kept separate from the scanner logic so they are easy to review and update.
 * Add your own with the `wp2ss_signatures` filter.
 *
 * Sources: php.net / GitHub php-src advisories, Wiz, Tenable, Sansec, Help Net
 * Security, Detection Opportunities gist (Blevene) for PHP2Shell; Wiz,
 * Elastic Security Labs and MalwareBazaar for wp2shell. See README.md.
 *
 * @package WP2Shell_Scanner
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

return array(

	/* ------------------------------------------------------------------ */
	/* PHP2Shell (PHP engine)                                              */
	/* ------------------------------------------------------------------ */

	// Earliest exploitation seen (Amazon MadPot honeypot): 2026-10-17 00:00 UTC.
	'php2shell_ts'      => 1792195200,

	// First fixed release per branch. Branches below 8.2 got no official release.
	'php_fixed'         => array(
		'8.2' => '8.2.35',
		'8.3' => '8.3.36',
		'8.4' => '8.4.27',
		'8.5' => '8.5.12',
	),

	// Branches for which the PHP team published source-only backports.
	'php_backport_only' => array( '7.4', '8.0', '8.1' ),

	// Distribution packages that keep the old PHP version number but carry the fix:
	// [ package version prefix, first fixed revision ]. Ubuntu USN-8948-1 / USN-8948-2 (ESM).
	// Debian (DSA-6574-1, DLA-4848-1) and RHEL (RHSA-2026:87072) moved to the fixed upstream versions.
	'php_fixed_pkg'     => array(
		array( '8.1.2-1ubuntu2.', 28 ),                // Ubuntu 22.04
		array( '8.3.6-0ubuntu0.24.04.', 13 ),          // Ubuntu 24.04
		array( '8.5.4-0ubuntu1.', 5 ),                 // Ubuntu 26.04
		array( '8.5.9-0ubuntu2.', 1 ),                 // Ubuntu 26.10
		array( '7.4.3-4ubuntu2.29+esm', 5 ),           // Ubuntu 20.04 ESM
		array( '7.2.24-0ubuntu0.18.04.17+esm', 14 ),   // Ubuntu 18.04 ESM
		array( '7.0.33-0ubuntu0.16.04.16+esm', 22 ),   // Ubuntu 16.04 ESM
	),

	// The fix was published 2026-10-21; a PHP built on or after this date may carry a backport.
	'php_fix_date'      => 1792540800,

	// PHP error-log lines that point at PHP2Shell attempts: [ key, severity, regex, description ].
	'php_error_log'     => array(
		// A request-startup out-of-memory fatal names no script ("in Unknown on line 0");
		// ordinary out-of-memory errors in WordPress name a file.
		array( 'oom_unknown', 'medium', '/Allowed memory size of \d+ bytes exhausted.*\bin (<b>)?Unknown(<\/b>)? on line (<b>)?0\b/i', 'out-of-memory errors raised before any script ran ("in Unknown on line 0")' ),
		// Also logged by the *patched* 8.4.27 / 8.5.12 (php-src #24493), so it only counts on unpatched PHP.
		array( 'session_decode', 'medium', '/Failed to decode session object/i', '"Failed to decode session object" errors' ),
		// Time limits hit before any script ran (CVE-2026-109619 advisory).
		array( 'timeout_unknown', 'medium', '/Maximum execution time of \d+ seconds? exceeded in (<b>)?Unknown(<\/b>)? on line (<b>)?0\b/i', '"Maximum execution time exceeded" errors raised before any script ran' ),
		// Apache's AH00052 "exit signal Segmentation fault (11)" / "exit signal Abort(ed) (6)" too (ReliaQuest, Datadog, 2026-10-22).
		array( 'segfault', 'high', '/exited on signal (11|6)\b|\bSIGSEGV\b|\bSIGABRT\b|segfault at [0-9a-f]+ .*php|zend_mm_heap corrupted|exit signal (Segmentation fault|Abort(ed)?) \((11|6)\)/i', 'PHP worker crashes (segmentation faults, aborts, heap corruption)' ),
	),

	// Probe and exploit markers from honeypot captures of October 22–24 (0x4D31): PHP2SHELL_CORE_/CHAIN_OK/CHECK,
	// the p2s_v2 "alive" probe, shellflow_canary, recon0xdeadbeef, fixed session IDs and boundaries; p2s-rider and /pwn-<ip> (Defused, Prophet).
	// Exploit tools and payloads reported for PHP2Shell, matched in any log line: scanner user agents
	// (ELLIO, Hunt.io), test canaries and payload markers (Wordfence, 2026-10-22), second-stage downloads
	// and the Potassium (Mirai) botnet's hosts (Arctic Wolf, Hunt.io, 2026-10-22), the session file the
	// published session-poisoning chain includes, and a PHPSESSID cookie carrying percent-encoded bytes
	// (leaked memory, Wiz) where cookies are logged.
	'php2shell_log'     => '/php2shell-(scan|verify|109618)|JACKALPOC|\bP2S_OK\b|\bSHL_OK\b|\bNxSP\d+|ADV618BOUNDARY|p2s0adf525faa|sess_p2sopchain|92\.118\.112\.100|45\.115\.26\.26|\/tmp\/nfs\b|\/nfs-setup\b|\/mountpoint\b|\/cCmono\b|botlesscucks\.st|godofthunder\.st|gettingheadfromduckysmom\.st|maste\.mangsud\.org|PHPSESSID=[^;"\s]*%[0-9A-Fa-f]{2}[^;"\s]*%[0-9A-Fa-f]{2}|p2s-rider|PHP2SHELL_(CORE_|CHAIN_OK|CHECK)|p2s_v2_(?:alive)|shellflow_canary|recon0xdeadbeef|attacksessionid0001|p2sca35689de5a64ce4|Php2Shell22fe580e9|\/pwn-\d{1,3}(\.\d{1,3}){3}\b/i',

	// Addresses seen attempting PHP2Shell. Many are anonymisation services or rented servers: investigate, don't just block.
	'php2shell_ips'     => array(
		// Amazon MadPot (2026-10-17 to 21).
		'103.216.220.92', '31.223.184.166', '37.19.200.5', '134.209.159.64', '103.114.163.188', '95.217.98.37',
		// Hunt.io (2026-10-21/22): scanners, the mass-exploitation server, operators with custom tooling, public-PoC reuse.
		'45.198.224.169', '85.11.167.243', '206.188.197.105', '102.210.149.166', '122.10.110.72', '122.10.17.49', '58.221.60.160', '41.223.30.7', '157.230.117.70', '104.219.251.31', '107.150.31.151', '217.160.132.82',
		// Honeypot captures, October 22–24 (0x4D31): crash/OOM sources, the core/serializer wave and a canary. A hunting list, not proof.
		'178.249.214.6', '89.167.27.27', '103.151.173.212', '45.14.71.20', '91.107.150.150', '192.42.116.21', '172.86.85.171', '138.199.22.106', '106.192.102.115', '190.47.59.9',
		'27.100.38.10', '46.144.20.186', '152.59.222.169', '185.177.72.45', '84.32.50.51', '144.31.90.233', '46.166.168.18', '31.185.105.123', '185.252.177.175', '193.178.226.197',
		'130.78.219.18', '144.31.90.126', '88.216.36.31', '146.255.189.4', '80.47.18.86', '46.250.228.73',
		// Arctic Wolf (2026-10-22): Potassium botnet hosts.
		'45.115.26.26', '5.175.189.76',
		// Wordfence (2026-10-22): the 20 busiest sources of blocked PHP2Shell attempts.
		'87.121.84.174', '181.215.186.252', '185.196.220.132', '185.161.210.29', '152.233.51.69', '45.134.225.16', '107.189.14.87', '193.47.62.24', '2409:40d2:204e:4be:2a1f:f9c9:a055:e00b', '103.147.220.17', '143.246.223.124', '52.74.54.75', '65.49.200.56', '193.142.147.111', '85.137.56.188', '85.137.53.26', '167.254.242.130', '217.112.152.168', '203.78.119.133', '140.245.32.169',
	),

	// Second-stage malware (SHA-256): the Potassium Mirai variant, fetched into /tmp (ELLIO; Arctic Wolf, 2026-10-22).
	'php2shell_files'   => array(
		'0c5486f06620e26e316f4b33f318b0d646d5e1133789331aa2fed012360d1486' => 'PHP2Shell second-stage ELF, Potassium botnet (ELLIO, Arctic Wolf)',
		'e2529d4afa39ae4db2eb05d5176317c906289abf09660c75bdeec43e54c55aa3' => 'PHP2Shell second-stage ELF, Potassium botnet (Arctic Wolf)',
	),

	// Names the second stage is saved under in temporary folders (wget -O): nfs, nfs-setup, mountpoint, cCmono.
	'php2shell_tmp_names' => '/^(nfs(\..*)?|nfs-setup|mountpoint|ccmono)$/i',

	// Session files: the session-poisoning chain's fixed IDs and markers (Arctic Wolf, Wordfence, SOCRadar).
	'php2shell_sess_names' => '/^sess_(p2sopchain|fprint|p2sca35689de5a64ce4|attacksessionid0001)/i',
	'php2shell_sess_data'  => '/\bNxSP\d+|\bP2S_OK\b|\bSHL_OK\b|MARKER_[0-9a-f]{8}\.txt|PHP2SHELL_CORE_/i',

	// PHP file names reported as PHP2Shell drops: [ severity, regex on the file name, description ].
	'php2shell_names'   => array(
		array( 'high', '/^(wp2s|php2shell|php-to-shell[\w-]*|autologin_fd)\.php$/i', 'Named like a webshell PHP2Shell attackers drop (Wordfence, Hunt.io)' ),
		array( 'high', '/^axiom_\w*\.php$/i', 'Named like a webshell PHP2Shell attackers drop (axiom_*.php, Wordfence)' ),
		array( 'medium', '/^tebaran_\w*\.php$/i', 'Named like the mass-deployment scripts on a PHP2Shell attacker server (Hunt.io)' ),
		array( 'high', '/^shell_[0-9a-f]{8}\.(php\d?|phtml|phar)$/i', 'Named like the webshells PHP2Shell exploit attempts tried to write (shell_<8 hex>, honeypot captures)' ),
		array( 'high', '/^class-wp-cache-(?=[0-9a-f]*\d)[0-9a-f]{6,}\.php$/i', 'Named like the hidden copy a wp2shell backdoor restores itself from (class-wp-cache-<hex>.php, Dosdediez incident report)' ),
	),

	// Thresholds (count since php2shell_ts) at which an error-log pattern escalates to high.
	'php_error_burst'   => 5,

	// Access log: POSTs answered with these statuses, from one IP, at or above this count.
	'post_fail_status'  => array( '500', '502' ),
	'post_fail_burst'   => 20,

	/* ------------------------------------------------------------------ */
	/* wp2shell (WordPress core)                                           */
	/* ------------------------------------------------------------------ */

	// Public disclosure: 2026-07-17 00:00 UTC. Changes after this are worth a look.
	'disclosure_ts'     => 1784246400,

	// Installatron (the one-click installer many hosts use, IONOS included) drops a temporary
	// "Installatron Worker" script in the site root. It only runs commands signed with this RSA key:
	// SHA-256 of the key's base64 body.
	'installatron_keys' => array( 'f2f895bae0a1d5598c665828385a62366b289e7a12263e818f5211dfdf1bacf2' ),

	// WordPress 7.0's real-time collaboration files, removed from later versions (changeset 62334).
	// Updates don't delete them, so sites that ran 7.0.x keep them. SHA-1 of every official
	// version, from wordpress-develop's 7.0 branch history.
	'core_removed'      => array(
		'wp-includes/collaboration/class-wp-http-polling-sync-server.php' => array( '01e1a64182e49fc3f60c84b85b3a54e02e291ec5', '06d81cd7405ff354dbf0fb6bf4a3463fbc007abf', '3431f06b1c4014333f9a8f2ff4866cb8b907951a', '95e97548ea1bff8a289b4f5f0ed007f98c08fd97', 'b913c26dc6bc1485cae723e928bd03efeca8df05', 'bec1e14cbdfa39e8863f9a76c04d78324aeb4a60', 'cf0a75674ddc97d7505a0b5623c45ce6282542a4' ),
		'wp-includes/collaboration/class-wp-sync-post-meta-storage.php'   => array( '30c81cefbe3635a8207324bf9f2043213a800b72', '31f2a4fa7b6fa0280941ceb27366d02d78bd9bf2', '8c9981c9ba12a393d7b40e4a8359dd80eaa7730a', 'a96a5fb2a98ef6fe799fa68ee453cf843ab9d85e' ),
		'wp-includes/collaboration/interface-wp-sync-storage.php'         => array( '21d2bfa1fdf69a8b73551c9c7c89f118983a39f1' ),
	),

	// Affected WordPress ranges: [ min inclusive, max exclusive, severity, label, fixed in ].
	// WordPress names major releases "7.0", not "7.0.0", so lower bounds are written that way.
	'vulnerable'        => array(
		array( '6.9', '6.9.5', 'critical', 'the full wp2shell RCE chain', '6.9.5' ),
		array( '7.0', '7.0.2', 'critical', 'the full wp2shell RCE chain', '7.0.2' ),
		array( '6.8', '6.8.6', 'high', 'the wp2shell SQL injection (CVE-2026-60137)', '6.8.6' ),
	),

	// WordPress's October 28, 2026 security release (7.1.4 and backports): 22 fixes, including a race condition
	// during core updates that could lead to remote code execution. Branch => first fixed version.
	'wp_security'       => array(
		'7.1' => '7.1.4', '7.0' => '7.0.8', '6.9' => '6.9.11', '6.8' => '6.8.12', '6.7' => '6.7.11',
		'6.6' => '6.6.11', '6.5' => '6.5.14', '6.4' => '6.4.14', '6.3' => '6.3.14', '6.2' => '6.2.15',
	),

	// Published webshell SHA1 hashes.
	'sha1'              => array(
		'2a1410d8e2a8337ac2171cedea8c0fdc47c647a0' => 'wp2shell webshell (Wiz)',
		'58eca847e9eae9e6b08cc211f1559817b71bc4cc' => 'wp2shell webshell (Wiz)',
		'ebea44890f434d5d67ede22009a3f4bb5cac33f8' => 'wp2shell webshell (Wiz)',
		'd9a220c8039f1c4d72cae7ccb8b3a33dec8815be' => 'wp2shell webshell (Wiz)',
		'e9756e2338f84746007235e4cab7a70d5b3ca47f' => 'wp2shell webshell (Wiz)',
		'c12f2993e618a1ae1b9964876facc196221371fb' => 'wp2shell wp-static-cache webshell (MalwareBazaar)',
	),

	// wp2shell attacker infrastructure (access-log checks only).
	'ips'               => array(
		'34.81.132.62',
		'79.177.131.206',
		'15.157.135.170',
		'94.100.52.128',
		'172.235.128.52',
	),

	// Persistence left after wp2shell break-ins (Dosdediez incident report, June–August 2026): fake plugin folders,
	// admin accounts, an option, and marked .htaccess blocks.
	'wp2shell_plugin_slugs' => '/^(advanced-cache-handler|database-repair-assistant|wp2shell)-[0-9a-f]{4,}$/i',
	'admin_login_iocs'      => '/^(w2s|wpsvc)_/i',
	'option_iocs'           => '/^_site_transient_health_[0-9a-f]{6,}$/i',
	'htaccess_iocs'         => '/\bwp_compat_[0-9a-f]{6,}\b/i',

	// wp2shell exploit-tool user agents.
	'user_agents'       => '/\b(rez)?wp2shell\b|cve-2026-63030/i',

	// REST namespaces registered by known webshell plugins.
	'rest_namespaces'   => array( 'morning/v1' ),

	/* ------------------------------------------------------------------ */
	/* Webshells in general (what either attack leaves behind)             */
	/* ------------------------------------------------------------------ */

	// Code signatures: [ severity, regex, description, optional 'comments' ]. The most severe match per file is reported.
	// Matches only inside comments don't count (comments never run), unless the signature is flagged 'comments'.
	'code'              => array(
		array( 'critical', '/\b(botlesscucks|godofthunder|gettingheadfromduckysmom)\.st\b|maste\.mangsud\.org|92\.118\.112\.100\/(nfs|mountpoint)|45\.115\.26\.26:8000/i', 'Contacts infrastructure of the botnet behind PHP2Shell attacks (Potassium / Mirai)' ),
		array( 'high', '/\becho\s*\(?\s*[\'"](P2S_OK|SHL_OK)[\'"]/', 'Prints the success marker PHP2Shell exploit kits check for' ),
		array( 'high', '/==SHELL(?:USER)==|==PASS(?:WD)==|PHP2SHELL_(?:CHAIN)_OK|p2s_v2_(?:alive)/', 'Prints the markers PHP2Shell exploit kits look for in the response' ),
		array( 'high', '/\/\*\s*WP_Core_Integ(?:rity)\s+[0-9a-f]{4,}\s*\*\//', 'Code wrapped in the WP_Core_Integrity markers a wp2shell backdoor adds to wp-config.php (Dosdediez incident report)', 'comments' ),
		array( 'critical', '/eval\s*\(\s*\$_(POST|GET|REQUEST|COOKIE|SERVER)\s*\[[^\]]+\]\s*\?\?\s*[\'"]http_response_code\(\s*404\s*\)/i', 'Webshell one-liner that hides behind a 404 (seen with wp2shell)' ),
		array( 'critical', '/\b(eval|assert)\s*\(\s*(stripslashes\s*\(\s*)?\$_(POST|GET|REQUEST|COOKIE)\b/i', 'Executes code straight from a web request', 'calls' ),
		array( 'critical', '/(?<![\w>:$])(?<!function )(?<!function\t)(system|passthru|shell_exec|exec|popen|proc_open|pcntl_exec)\s*\(\s*(base64_decode\s*\(\s*)?\$(_GET|_POST|_REQUEST|_COOKIE|_SERVER|request|req|r)\b/i', 'Runs shell commands taken from a web request', 'calls' ),
		array( 'high', '/\$_(GET|POST|REQUEST|COOKIE)\s*\[[^\]]{1,40}\]\s*\(/', 'Calls a function whose name comes from a web request' ),
		array( 'high', '/\beval\s*\(\s*(gzuncompress|gzinflate|gzdecode|str_rot13)\s*\(\s*base64_decode\s*\(/i', 'Packed/obfuscated eval payload (CMSmap-style webshell)' ),
		array( 'high', '/\b(eval|assert)\s*\([^;]{0,80}base64_decode\s*\(\s*[\'"][A-Za-z0-9+\/=\s]{400,}/i', 'Evaluates a large hidden (base64) payload' ),
		array( 'high', '/\bcreate_function\s*\([^;]{0,120}\$_(POST|GET|REQUEST|COOKIE)\b/i', 'Builds a function from web-request input' ),
		array( 'high', '/\$\{\s*[\'"]_(P|G|R|C)[\'"]\s*\.\s*[\'"]/', 'Hides a $_POST/$_GET reference by splitting its name' ),
		array( 'high', '/\b(include|require)(_once)?\s*\(?\s*\$_(GET|POST|REQUEST|COOKIE)\b/i', 'Includes a file named by a web request' ),
		array( 'high', '/\b(include|require)(_once)?\s*\(?\s*[\'"][^\'"]+\.(ico|png|jpe?g|gif|webp|bmp)[\'"]/i', 'Includes an image file as PHP code' ),
		array( 'high', '/\bfile_put_contents\s*\(\s*[^,;]{0,120}?\$_(POST|GET|REQUEST|COOKIE)\b[^,;]{0,120},/i', 'Writes a file whose name comes from a web request' ),
		array( 'high', '/\bfile_put_contents\s*\(\s*[^,;]{0,120}\.(php\d?|phtml|pht|phar|inc)[\'"][^,;]{0,40},[^;]{0,200}\$_(POST|GET|REQUEST|COOKIE)\b/i', 'Writes web-request input into a PHP file' ),
		array( 'high', '/\bfile_put_contents\s*\([^;]{0,200}\b(base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin|urldecode|rawurldecode)\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)\b/i', 'Writes decoded web-request input to disk' ),
		array( 'medium', '/\bfile_put_contents\s*\([^;]{0,200}\$_(POST|GET|REQUEST)\b/i', 'Writes web-request input to a file (plugins that save custom CSS or imports do this too)' ),
		array( 'medium', '/\$[a-z_]\w*\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)\s*\[\s*[\'"][^\'"]+[\'"]\s*\]\s*\)\s*;/i', 'Calls a function named by a variable with web-request input' ),
	),

	// PHP-executable extensions.
	'php_ext'           => '/\.(php\d?|phtml|pht|phar|inc)$/i',

	// Image types checked for hidden PHP when they sit in uploads.
	'image_ext'         => '/\.(jpe?g|png|gif|ico|webp|bmp)$/i',

	// Folders under wp-content that should hold data, not PHP.
	'data_dirs'         => array( 'uploads', 'cache', 'upgrade' ),

	// Legit PHP that cache and other plugins keep in data folders (path relative to wp-content).
	'data_allow'        => '#^(cache/(object|db|page_enhanced|wp-rocket|min|autoptimize|litespeed|w3tc-config|minify|busting|wpfc-minified|breeze|swift-performance|comet-cache|supercache|acorn|twig|blade|wp-cache-[^/]+\.php|meta/wp-cache-)|uploads/(sucuri|matomo|wpml/twig|wp-staging|ithemes-security|backwpup|wpo-cache|elementor/twig|siteground-optimizer-assets))#i',

	// Files that may legitimately sit directly in wp-content.
	'content_root_allow' => array( 'index.php', 'advanced-cache.php', 'object-cache.php', 'db.php', 'db-error.php', 'sunrise.php', 'maintenance.php', 'php-error.php', 'fatal-error-handler.php', 'install.php', 'blog-deleted.php', 'blog-inactive.php', 'blog-suspended.php', 'wp-cache-config.php', 'wflogs', 'debug.log' ),

	// Upload-folder .htaccess lines that make PHP executable (Wordfence's protective "AddHandler cgi-script .php" is fine).
	'htaccess_php'      => '/^\s*(?:(?:AddHandler|SetHandler)\s+\S*(?:x-httpd-\S*php|php\d*-script|lsphp|php\d*-cgi|application\/x-httpd-php)|AddType\s+application\/x-httpd-php|php_flag\s+engine\s+on)/im',

	// PHP settings that load a file into every request.
	'auto_prepend'      => '/^\s*(?:php_value\s+)?(auto_prepend_file|auto_append_file)\s*[= ]\s*["\']?([^"\'\s]+)/im',
	// Security plugins whose firewall loads a file from the site root before every page: file => plugin folder.
	// Trusted only at the site root and only while that plugin is installed.
	'prepend_firewalls' => array(
		'wordfence-waf.php'  => 'wordfence',
		'aios-bootstrap.php' => 'all-in-one-wp-security-and-firewall',
		'malcare-waf.php'    => 'malcare-security',
	),

	// auto_prepend_file pointing into a vendor's folder under system directories a site can't write to: set by the host
	// (BitNinja, Imunify360, monitoring agents). Session and temp folders never count, even under these.
	'auto_prepend_system' => '#^/(usr/local|opt|usr/share|var/imunify360)/[\w.-]+/#',

	// Must-use plugins that hosts (and a few well-known plugins: ManageWP, Health Check, WP Migrate, WP Staging, WP Cerber) install and update themselves.
	'host_mu_plugins'   => '/^(mu-plugin|wpengine-common|wpe-|slt-force-strong|force-strong-passwords|kinsta-mu-plugins|gd-system-plugin|sso|endurance-|bluehost|wpcomsh|wpcom|pantheon|object-cache|redis-cache|batcache|wp-cache-memcached|siteground|sg-|hostinger|flywheel|wpaas|pressable|nexcess|cloudways|breeze|godaddy|onecom|dreamhost|ionos|liquidweb|spinupwp|0-worker|health-check-troubleshooting-mode|wp-migrate-db(-pro)?-compatibility|wp-staging-optimizer|wpstg-optimizer|aaa-wp-cerber)[\w.-]*\.php$/i',

	// Non-core PHP commonly found in the site root.
	'root_allow'        => array( 'wp-config.php', 'wp-cli.php', 'local-config.php', 'wp-config-local.php' ),

	/* ------------------------------------------------------------------ */
	/* The database (where backdoors hide once files are cleaned)          */
	/* ------------------------------------------------------------------ */

	// Cheap substring filters for the SQL query; rows that match are then checked with the patterns below.
	'db_needles'        => array( 'eval(', 'base64_decode', 'gzinflate', 'gzuncompress', 'str_rot13', '<?php', 'fromCharCode', 'atob(', 'unescape(' ),
	'post_needles'      => array( '<script', '<iframe', 'display:none', 'display: none', 'visibility:hidden', 'visibility: hidden', '<?php' ),

	// Stored content patterns: [ severity, regex, description ]. Plain <script> tags are fine
	// (analytics snippets live in options and widgets); only hidden or self-decoding code is flagged.
	'db_code'           => array(
		array( 'high', '/<\?php[\s\S]{0,4000}?\b(eval|assert|system|shell_exec|passthru|proc_open|popen|base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(/i', 'PHP code that decodes or runs other code' ),
		array( 'high', '/<script\b[^>]*>[\s\S]{0,4000}?\beval\s*\(\s*(atob|unescape|decodeURIComponent|String\.fromCharCode|function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k)\b/i', 'Script that decodes hidden JavaScript and runs it' ),
		array( 'high', '/String\.fromCharCode\s*\(\s*\d+\s*(,\s*\d+\s*){24,}\)/i', 'Script built from character codes (a common way to hide a malicious redirect)' ),
		array( 'high', '/document\.write\s*\(\s*(unescape|atob|decodeURIComponent)\s*\(/i', 'Writes hidden (encoded) HTML into the page' ),
		array( 'medium', '/<script\b[^>]*\bsrc\s*=\s*[\'"]?(https?:)?\/\/\d{1,3}(\.\d{1,3}){3}[\/:\'"]/i', 'Loads a script from a bare IP address' ),
	),

	// Posts only: links hidden from visitors (SEO spam) and invisible frames.
	'hidden_block'      => '/style\s*=\s*["\'][^"\']*(?:display\s*:\s*none|visibility\s*:\s*hidden|(?:left|top)\s*:\s*-\d{3,}px)[^"\']*["\'][^>]*>([\s\S]{0,6000}?)<\/(?:div|span|p)>/i',
	'hidden_iframe'     => '/<iframe\b[^>]*(?:\b(?:width|height)\s*=\s*["\']?[01]["\'\s>\/]|display\s*:\s*none|visibility\s*:\s*hidden)/i',

	// WP-Cron: scheduled events whose arguments carry code or fetch a script.
	'cron_code'         => '/<\?php|\b(eval|assert|base64_decode|gzinflate|system|shell_exec|passthru|proc_open|popen|create_function)\s*\(/i',
	'cron_fetch'        => '/\b(wget|curl)\s+(-\S+\s+)*https?:|https?:\/\/[^\s"\']+\.(sh|txt|bin)\b|pastebin\.com\/raw|raw\.githubusercontent\.com/i',

	// Hook names that look generated rather than chosen by a developer.
	'cron_random_hook'  => '/^(?=[a-z0-9]*\d)(?=[a-z0-9]*[a-z])[a-z0-9]{16,}$/i',

	// Drop-ins (advanced-cache.php, object-cache.php, db.php…) written by well-known plugins and hosts.
	'dropin_known'      => '/\b(WP Rocket|W3 Total Cache|W3TC|LiteSpeed|WP Super Cache|WP-Cache|Redis Object Cache|Object Cache Pro|Memcached|Docket Cache|Query Monitor|HyperDB|LudicrousDB|SQLite (?:Database )?Integration|WP Fastest Cache|Breeze|SiteGround|Cache Enabler|Comet Cache|Swift Performance|WP-Optimize|Powered Cache|Hummingbird|WP Engine|Kinsta|Pantheon|Pressable|Batcache|Atomic|Jetpack Boost|Super Page Cache|Endurance|APCu|Hyper Cache|Simple Cache|FlyingPress|Cachify|NitroPack)\b/i',

	// Capabilities that only administrators should have.
	'admin_caps'        => array( 'install_plugins', 'edit_plugins', 'activate_plugins', 'edit_users', 'promote_users', 'create_users', 'unfiltered_upload', 'edit_files', 'update_core' ),
);
