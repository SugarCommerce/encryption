<?php
/**
 * Site encryption key tests.
 *
 * @package SugarCommerce\Encryption
 */

declare( strict_types=1 );

namespace SugarCommerce\Encryption\Tests;

use PHPUnit\Framework\TestCase;
use SugarCommerce\Encryption\Key;

/**
 * Where a cipher's 32 bytes come from. The cases that define wp-config
 * constants run in their own process, in SiteKeyTest.
 */
final class KeyTest extends TestCase {

	/**
	 * Give the site a healthy salt.
	 */
	protected function setUp(): void {
		$GLOBALS['st_salt'] = str_repeat( 'k', 64 );
	}

	/**
	 * Put it back.
	 */
	protected function tearDown(): void {
		unset( $GLOBALS['st_salt'] );
	}

	/**
	 * A key of the caller's own is hashed to 32 bytes; without one it comes
	 * from the site, the same way every time.
	 */
	public function test_a_key_is_32_bytes_and_stable(): void {
		$this->assertSame( hash( 'sha256', 'mine', true ), Key::resolve( 'mine' ) );
		$this->assertSame( 32, strlen( Key::resolve() ) );
		$this->assertSame( Key::resolve(), Key::resolve( null ) );
		$this->assertSame( Key::resolve(), Key::resolve( '' ) );
		$this->assertNotSame( Key::resolve(), Key::resolve( 'mine' ) );
	}

	/**
	 * Without the wp-config constants, the key comes from the salts the way
	 * it always has, so values already stored still decrypt.
	 */
	public function test_the_site_key_is_the_one_values_were_stored_under(): void {
		$this->assertSame( hash( 'sha256', wp_salt() . wp_salt( 'secure_auth' ), true ), Key::resolve() );
	}

	/**
	 * A site on real salts, or a caller with its own key, has no older key
	 * to try.
	 */
	public function test_there_is_no_previous_key_without_placeholder_constants(): void {
		$this->assertSame( array(), Key::previous() );
		$this->assertSame( array(), Key::previous( 'mine' ) );
	}
}
