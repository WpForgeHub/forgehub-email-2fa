<?php
/**
 * Settings management for ForgeHub Two-Factor Email OTP Login.
 *
 * @package ForgeHub_Email_2FA
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class WPFH_E2FA_Settings
 */
class WPFH_E2FA_Settings {

	/**
	 * Option name in wp_options.
	 *
	 * @var string
	 */
	const OPTION_NAME = 'wpfh_e2fa_settings';

	/**
	 * Stats option name in wp_options.
	 *
	 * @var string
	 */
	const STATS_OPTION = 'wpfh_e2fa_stats';

	/**
	 * Return default plugin settings.
	 *
	 * @return array
	 */
	public static function get_defaults() {
		return array(
			'enabled'                 => false,
			'otp_expiry_minutes'      => 10,
			'max_attempts'            => 5,
			'resend_cooldown'         => 60,
			'email_subject'           => '[{site_name}] Your One-Time Login Verification Code',
			'email_body'              => "Hello {user_login},\n\nYour 6-digit login verification code for {site_name} is:\n\n{code}\n\nThis code expires in {expiry_minutes} minutes.\nRequest IP: {ip_address}\n\nIf you did not attempt to log in, please change your password immediately.",
			'fail_open_on_mail_error' => false,
			'enforced_roles'          => array( 'administrator' ),
			'remember_device_enabled' => true,
			'remember_device_days'    => 30,
			'recovery_codes_enabled'  => true,
		);
	}

	/**
	 * Retrieve merged settings.
	 *
	 * @return array
	 */
	public static function get_all() {
		$saved = get_option( self::OPTION_NAME, array() );
		if ( ! is_array( $saved ) ) {
			$saved = array();
		}
		return wp_parse_args( $saved, self::get_defaults() );
	}

	/**
	 * Retrieve a single setting value.
	 *
	 * @param string $key     Setting key.
	 * @param mixed  $default Fallback value.
	 * @return mixed
	 */
	public static function get( $key, $default = null ) {
		$all = self::get_all();
		return array_key_exists( $key, $all ) ? $all[ $key ] : $default;
	}

	/**
	 * Sanitize and save settings.
	 *
	 * @param array $raw Raw submitted input.
	 * @return array Sanitized settings.
	 */
	public static function save( $raw ) {
		$defaults = self::get_defaults();
		$existing = self::get_all();

		$otp_expiry = isset( $raw['otp_expiry_minutes'] ) ? absint( $raw['otp_expiry_minutes'] ) : $defaults['otp_expiry_minutes'];
		$otp_expiry = max( 2, min( 30, $otp_expiry ) );

		$max_attempts = isset( $raw['max_attempts'] ) ? absint( $raw['max_attempts'] ) : $defaults['max_attempts'];
		$max_attempts = max( 3, min( 10, $max_attempts ) );

		$resend_cooldown = isset( $raw['resend_cooldown'] ) ? absint( $raw['resend_cooldown'] ) : $defaults['resend_cooldown'];
		$resend_cooldown = max( 30, min( 300, $resend_cooldown ) );

		$email_subject = isset( $raw['email_subject'] ) ? sanitize_text_field( (string) $raw['email_subject'] ) : $defaults['email_subject'];
		if ( '' === trim( $email_subject ) ) {
			$email_subject = $defaults['email_subject'];
		}

		$email_body = isset( $raw['email_body'] ) ? sanitize_textarea_field( (string) $raw['email_body'] ) : $defaults['email_body'];
		if ( '' === trim( $email_body ) ) {
			$email_body = $defaults['email_body'];
		}

		$sanitized = array(
			'enabled'                 => ! empty( $raw['enabled'] ),
			'otp_expiry_minutes'      => $otp_expiry,
			'max_attempts'            => $max_attempts,
			'resend_cooldown'         => $resend_cooldown,
			'email_subject'           => $email_subject,
			'email_body'              => $email_body,
			'fail_open_on_mail_error' => ! empty( $raw['fail_open_on_mail_error'] ),
			'enforced_roles'          => $existing['enforced_roles'],
			'remember_device_enabled' => (bool) $existing['remember_device_enabled'],
			'remember_device_days'    => (int) $existing['remember_device_days'],
			'recovery_codes_enabled'  => (bool) $existing['recovery_codes_enabled'],
		);

		if ( wpfh_e2fa_is_pro() ) {
			$available_roles = self::get_available_role_slugs();
			$submitted_roles = isset( $raw['enforced_roles'] ) && is_array( $raw['enforced_roles'] )
				? array_map( 'sanitize_key', $raw['enforced_roles'] )
				: array();
			$valid_roles     = array_values( array_intersect( $submitted_roles, $available_roles ) );
			if ( empty( $valid_roles ) ) {
				$valid_roles = array( 'administrator' );
			}
			$sanitized['enforced_roles']          = $valid_roles;
			$sanitized['remember_device_enabled'] = ! empty( $raw['remember_device_enabled'] );

			$remember_days = isset( $raw['remember_device_days'] ) ? absint( $raw['remember_device_days'] ) : $defaults['remember_device_days'];
			$sanitized['remember_device_days']   = max( 1, min( 90, $remember_days ) );
			$sanitized['recovery_codes_enabled'] = ! empty( $raw['recovery_codes_enabled'] );
		} else {
			$sanitized['enforced_roles'] = array( 'administrator' );
		}

		update_option( self::OPTION_NAME, $sanitized, false );
		return $sanitized;
	}

	/**
	 * Return all registered WordPress role slugs.
	 *
	 * @return array
	 */
	public static function get_available_role_slugs() {
		if ( ! function_exists( 'wp_roles' ) ) {
			return array( 'administrator' );
		}
		$roles = wp_roles();
		if ( ! is_object( $roles ) || empty( $roles->roles ) || ! is_array( $roles->roles ) ) {
			return array( 'administrator' );
		}
		return array_keys( $roles->roles );
	}

	/**
	 * Retrieve verification statistics.
	 *
	 * @return array
	 */
	public static function get_stats() {
		$stats = get_option( self::STATS_OPTION, array() );
		if ( ! is_array( $stats ) ) {
			$stats = array();
		}
		return wp_parse_args(
			$stats,
			array(
				'verified'        => 0,
				'failed'          => 0,
				'recovery_used'   => 0,
				'trusted_skipped' => 0,
			)
		);
	}

	/**
	 * Increment a stats counter.
	 *
	 * @param string $metric Metric key.
	 * @return void
	 */
	public static function increment_stat( $metric ) {
		$metric = sanitize_key( $metric );
		$stats  = self::get_stats();
		if ( isset( $stats[ $metric ] ) ) {
			$stats[ $metric ] = (int) $stats[ $metric ] + 1;
			update_option( self::STATS_OPTION, $stats, false );
		}
	}
}
