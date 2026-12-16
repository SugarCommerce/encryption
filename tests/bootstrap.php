<?php
/**
 * PHPUnit bootstrap.
 *
 * A library, not a plugin. The WordPress functions it calls are stubbed
 * over globals a test can set and read:
 *
 *  - $GLOBALS['st_salt']       what wp_salt() answers; unset, a healthy 64 characters;
 *  - $GLOBALS['ts_hooks']      callbacks added with add_filter/add_action, run by apply_filters;
 *  - $GLOBALS['ts_options']    the options table;
 *  - $GLOBALS['ts_transients'] transients, and $GLOBALS['ts_meta'] user and post meta.
 *
 * @package SugarCommerce\Encryption
 */

declare( strict_types=1 );

if ( ! defined( 'ABSPATH' ) ) {
	define( 'ABSPATH', __DIR__ . '/' );
}

require_once dirname( __DIR__ ) . '/vendor/autoload.php';

if ( ! class_exists( 'WP_Error' ) ) {
	class WP_Error {
		public array $errors     = array();
		public array $error_data = array();

		public function __construct( $code = '', $message = '', $data = '' ) {
			if ( '' !== $code ) {
				$this->errors[ $code ][] = $message;

				if ( '' !== $data ) {
					$this->error_data[ $code ] = $data;
				}
			}
		}

		public function get_error_code() {
			return array_key_first( $this->errors ) ?? '';
		}

		public function get_error_message() {
			return $this->errors[ $this->get_error_code() ][0] ?? '';
		}

		public function get_error_data() {
			return $this->error_data[ $this->get_error_code() ] ?? null;
		}
	}
}

/**
 * Forget everything a test may have left behind.
 *
 * @return void
 */
function ts_reset(): void {
	$GLOBALS['ts_hooks']      = array();
	$GLOBALS['ts_options']    = array();
	$GLOBALS['ts_transients'] = array();
	$GLOBALS['ts_meta']       = array();
}

/**
 * A key of the caller's own, long enough for the cipher.
 *
 * Padded, so a test can still say `ts_key( 'old' )` and `ts_key( 'new' )`.
 *
 * @param string $name What tells it apart.
 *
 * @return string At least 32 bytes.
 */
function ts_key( string $name ): string {
	return str_pad( $name, 32, '.' );
}

ts_reset();

function is_wp_error( $thing ) {
	return $thing instanceof WP_Error;
}

function add_filter( $hook, $callback, $priority = 10, $args = 1 ) {
	$GLOBALS['ts_hooks'][ $hook ][] = $callback;

	return true;
}

function remove_filter( $hook, $callback, $priority = 10 ) {
	foreach ( $GLOBALS['ts_hooks'][ $hook ] ?? array() as $i => $added ) {
		if ( $added === $callback ) {
			unset( $GLOBALS['ts_hooks'][ $hook ][ $i ] );

			return true;
		}
	}

	return false;
}

function current_filter() {
	return $GLOBALS['ts_current_filter'] ?? '';
}

function add_action( $hook, $callback, $priority = 10, $args = 1 ) {
	return add_filter( $hook, $callback, $priority, $args );
}

function apply_filters( $hook, $value, ...$args ) {
	foreach ( $GLOBALS['ts_hooks'][ $hook ] ?? array() as $callback ) {
		$value = $callback( $value, ...$args );
	}

	return $value;
}

function __( $text, $domain = 'default' ) {
	return $text;
}

function esc_html( $text ) {
	return htmlspecialchars( (string) $text, ENT_QUOTES );
}

function get_option( $name, $fallback = false ) {
	$pre = apply_filters( 'pre_option_' . $name, false, $name, $fallback );

	return false !== $pre ? $pre : ( $GLOBALS['ts_options'][ $name ] ?? $fallback );
}

// As core's: get_option() says whether there is a row, and a row that is
// not there is not updated.
function update_option( $name, $value, $autoload = null ) {
	$old = get_option( $name );

	if ( $value === $old || ( false !== $old && ! isset( $GLOBALS['ts_options'][ $name ] ) ) ) {
		return false;
	}

	$GLOBALS['ts_options'][ $name ] = $value;

	return true;
}

function delete_option( $name ) {
	$had = isset( $GLOBALS['ts_options'][ $name ] );

	unset( $GLOBALS['ts_options'][ $name ] );

	return $had;
}

function set_transient( $name, $value, $expiration = 0 ) {
	$GLOBALS['ts_transients'][ $name ] = $value;

	return true;
}

function get_transient( $name ) {
	return $GLOBALS['ts_transients'][ $name ] ?? false;
}

function delete_transient( $name ) {
	$had = isset( $GLOBALS['ts_transients'][ $name ] );

	unset( $GLOBALS['ts_transients'][ $name ] );

	return $had;
}

function update_user_meta( $id, $key, $value ) {
	$GLOBALS['ts_meta']['user'][ $id ][ $key ] = $value;

	return true;
}

function get_user_meta( $id, $key, $single = false ) {
	return $GLOBALS['ts_meta']['user'][ $id ][ $key ] ?? '';
}

function update_post_meta( $id, $key, $value ) {
	$GLOBALS['ts_meta']['post'][ $id ][ $key ] = $value;

	return true;
}

function get_post_meta( $id, $key, $single = false ) {
	return $GLOBALS['ts_meta']['post'][ $id ][ $key ] ?? '';
}

/**
 * Core's salt accessor: $GLOBALS['st_salt'] for the auth salt when a test
 * sets one, so a suite can exercise a site still on the placeholder salts.
 */
function wp_salt( $scheme = 'auth' ) {
	if ( 'auth' === $scheme && isset( $GLOBALS['st_salt'] ) ) {
		return $GLOBALS['st_salt'];
	}

	return str_repeat( 'a', 64 ) . '-' . $scheme;
}
