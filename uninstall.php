<?php
/**
 * Uninstall cleanup for ForgeHub Two-Factor Email OTP Login.
 *
 * @package ForgeHub_Email_2FA
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

delete_option( 'wpfh_e2fa_settings' );
delete_option( 'wpfh_e2fa_stats' );
delete_option( 'wpfh_e2fa_review_nudge' );
delete_metadata( 'user', 0, '_wpfh_e2fa_recovery_codes', '', true );
delete_metadata( 'user', 0, '_wpfh_e2fa_trusted_devices', '', true );
