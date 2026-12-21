<?php
/**
 * Shell or eval calls that appear only as text inside a quoted string (test fixtures,
 * error messages) are a medium note, not a critical finding, unless the file could
 * run that text. Real calls stay critical.
 *
 *   php tests/string-literals.php
 */

define( 'ABSPATH', __DIR__ . '/' );
function apply_filters( $hook, $value ) { return $value; }
require dirname( __DIR__ ) . '/includes/class-scanner.php';

$cases = array(
	// name, contents, expected severity (null = no finding).
	array( 'test exception message (WP All Import telemetry tests)', "<?php\nclass ClientTest {\n\tfunction test_redact() {\n\t\tthrow new FailureForTest('Invalid customer Alice Smith; formula system(\$_GET[x])');\n\t}\n}\n", 'medium' ),
	array( 'double-quoted text with interpolated request var', "<?php\n\$msg = \"formula system(\$_GET[x]) was redacted\";\necho \$msg;\n", 'medium' ),
	array( 'eval text in a test string', "<?php\n\$this->assertSame( 'eval(\$_POST[1])', \$redacted );\n", 'medium' ),
	array( 'real shell call', "<?php\nsystem(\$_GET['c']);\n", 'critical' ),
	array( 'real eval', "<?php\n@eval(\$_POST['x']);\n", 'critical' ),
	array( 'payload in a string that is eval-ed', "<?php\n\$p = 'system(\$_GET[c]);';\neval(\$p);\n", 'critical' ),
	array( 'payload in a string written to a file', "<?php\nfile_put_contents('x.php', '<?php system(\$_GET[c]);');\n", 'critical' ),
	array( 'payload via callback', "<?php\n\$f = 'system(\$_GET[c])';\ncall_user_func('assert', \$f);\n", 'critical' ),
	array( 'text in string plus a real shell call', "<?php\n\$t = 'system(\$_GET[x])';\nshell_exec(\$_POST['cmd']);\n", 'critical' ),
	array( 'plain file', "<?php\necho 'hello';\n", null ),
);

$fail = 0;
foreach ( $cases as $i => $c ) {
	$hit = WP2SS_Scanner::match_code( $c[1] );
	$got = $hit ? $hit[0] : null;
	if ( $got !== $c[2] ) {
		$fail++;
		printf( "FAIL case %d (%s): expected %s, got %s\n", $i, $c[0], var_export( $c[2], true ), var_export( $got, true ) );
	}
}
printf( "%d cases, %d failures.\n", count( $cases ), $fail );
exit( $fail ? 1 : 0 );
