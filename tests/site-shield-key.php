<?php
/**
 * Checks that JAT Site Shield's key file is recognised and look-alikes are not.
 *
 *   php tests/site-shield-key.php
 */

define( 'ABSPATH', __DIR__ . '/' );
function apply_filters( $hook, $value ) { return $value; }
require dirname( __DIR__ ) . '/includes/class-scanner.php';

$key   = str_repeat( 'a1b2c3d4', 8 );
$cases = array(
	// name, contents, expected.
	array( 'jatss-key.php', "<?php\n// JAT Site Shield two-factor encryption key. Keep it with your backups; without it, two-factor must be reset for every user.\nreturn '$key';\n", true ),
	array( 'anshield-key.php', "<?php\n// Anderson Site Shield two-factor encryption key. Keep it with your backups; without it, two-factor must be reset for every user.\nreturn '$key';\n", true ),
	array( 'jatss-key.php', "<?php\ndefined( 'ABSPATH' ) || exit;\nreturn '$key';\n", true ),
	array( 'jatss-key.php', "<?php\r\n// key\r\nreturn '$key';\r\n", true ),
	array( 'jatss-key.php', "<?php\n// key\nreturn '$key'; eval(\$_POST['x']);\n", false ),
	array( 'jatss-key.php', "<?php\n@eval(\$_POST['x']);\nreturn '$key';\n", false ),
	array( 'jatss-key.php', "<?php\n// key\nreturn '" . substr( $key, 0, 63 ) . "';\n", false ),
	array( 'jatss-key.php', "<?php\n/* hidden\n*/ system(\$_GET['c']);\nreturn '$key';\n", false ),
	array( 'jatss-key.php', "<?php\n// key\nreturn '$key';\n?>\n<?php system(\$_GET['c']);", false ),
	array( 'other-key.php', "<?php\n// key\nreturn '$key';\n", false ),
);

$fail = 0;
foreach ( $cases as $i => $c ) {
	$got = WP2SS_Scanner::is_site_shield_key( $c[0], $c[1] );
	if ( $got !== $c[2] ) {
		$fail++;
		printf( "FAIL case %d (%s): expected %s\n", $i, $c[0], $c[2] ? 'recognised' : 'rejected' );
	}
}
printf( "%d cases, %d failures.\n", count( $cases ), $fail );
exit( $fail ? 1 : 0 );
