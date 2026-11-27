<?php
/**
 * Pro features for ForgeHub Two-Factor Email OTP Login:
 * - Role-based 2FA enforcement (all WordPress & WooCommerce roles)
 * - 30-day "Remember this device" trusted cookie with revocation
 * - 8 single-use cryptographically random recovery codes
 *
 * @package ForgeHub_Email_2FA
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class WPFH_E2FA_Pro
 */
class WPFH_E2FA_Pro {

	/**
	 * Singleton instance.
	 *
	 * @var WPFH_E2FA_Pro|null
	 */
	private static $instance = null;

	/**
	 * Cookie name for trusted devices.
	 *
	 * @var string
	 */
	const COOKIE_NAME = 'wpfh_e2fa_trusted_device';

	/**
	 * User meta key storing hashed single-use recovery codes.
	 *
	 * @var string
	 */
	const RECOVERY_META_KEY = '_wpfh_e2fa_recovery_codes';

	/**
	 * User meta key storing trusted device tokens.
	 *
	 * @var string
	 */
	const DEVICES_META_KEY = '_wpfh_e2fa_trusted_devices';

	/**
	 * Number of single-use recovery codes generated per batch.
	 *
	 * @var int
	 */
	const RECOVERY_CODE_COUNT = 8;

	/**
	 * Return singleton instance.
	 *
	 * @return WPFH_E2FA_Pro
	 */
	public static function get_instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	/**
	 * Constructor.
	 */
	private function __construct() {
		add_filter( 'wpfh_e2fa_user_requires_2fa', array( $this, 'filter_user_requires_2fa' ), 10, 2 );
		add_filter( 'wpfh_e2fa_is_trusted_device', array( $this, 'check_trusted_device' ), 10, 2 );
		add_action( 'wpfh_e2fa_set_trusted_device', array( $this, 'set_trusted_device_cookie' ), 10, 1 );
		add_filter( 'wpfh_e2fa_verify_recovery_code', array( $this, 'verify_and_consume_recovery_code' ), 10, 3 );
		add_action( 'wpfh_e2fa_otp_form_fields', array( $this, 'render_otp_pro_fields' ), 10, 1 );
		add_action( 'wpfh_e2fa_render_pro_settings', array( $this, 'render_pro_settings_card' ), 10, 1 );
		add_action( 'wpfh_e2fa_render_pro_user_tools', array( $this, 'render_user_security_card' ), 10, 1 );
		add_action( 'show_user_profile', array( $this, 'render_profile_section' ) );
		add_action( 'edit_user_profile', array( $this, 'render_profile_section' ) );
		add_action( 'wp_ajax_wpfh_e2fa_generate_recovery_codes', array( $this, 'ajax_generate_recovery_codes' ) );
		add_action( 'wp_ajax_wpfh_e2fa_revoke_trusted_devices', array( $this, 'ajax_revoke_trusted_devices' ) );
	}

	/**
	 * Enforce 2FA for any role selected in Pro settings.
	 *
	 * @param bool    $required Default requirement.
	 * @param WP_User $user     User object.
	 * @return bool
	 */
	public function filter_user_requires_2fa( $required, $user ) {
		unset( $required );

		$enforced_roles = WPFH_E2FA_Settings::get( 'enforced_roles', array( 'administrator' ) );
		if ( ! is_array( $enforced_roles ) || empty( $enforced_roles ) ) {
			$enforced_roles = array( 'administrator' );
		}

		$user_roles = is_array( $user->roles ) ? $user->roles : array();
		$matched    = array_intersect( $user_roles, $enforced_roles );

		return ! empty( $matched );
	}

	/**
	 * Check whether the incoming request presents a valid trusted device cookie for this user.
	 *
	 * @param bool    $is_trusted Default trusted state.
	 * @param WP_User $user       Authenticated user object.
	 * @return bool
	 */
	public function check_trusted_device( $is_trusted, $user ) {
		if ( $is_trusted ) {
			return true;
		}

		if ( ! WPFH_E2FA_Settings::get( 'remember_device_enabled', true ) ) {
			return false;
		}

		if ( empty( $_COOKIE[ self::COOKIE_NAME ] ) ) {
			return false;
		}

		$raw_cookie = sanitize_text_field( wp_unslash( $_COOKIE[ self::COOKIE_NAME ] ) );
		return $this->validate_trusted_device_token( (int) $user->ID, $raw_cookie );
	}

	/**
	 * Validate a trusted device cookie string against stored hashed tokens.
	 *
	 * @param int    $user_id    User ID.
	 * @param string $raw_cookie Cookie string formatted as user_id|selector|validator.
	 * @return bool
	 */
	public function validate_trusted_device_token( $user_id, $raw_cookie ) {
		$parts = explode( '|', (string) $raw_cookie );
		if ( 3 !== count( $parts ) ) {
			return false;
		}

		$cookie_uid = absint( $parts[0] );
		$selector   = sanitize_key( $parts[1] );
		$validator  = (string) $parts[2];

		if ( $cookie_uid !== (int) $user_id || '' === $selector || '' === $validator ) {
			return false;
		}

		$devices = get_user_meta( $user_id, self::DEVICES_META_KEY, true );
		if ( ! is_array( $devices ) || empty( $devices[ $selector ] ) ) {
			return false;
		}

		$entry = $devices[ $selector ];
		if ( empty( $entry['expires'] ) || time() > (int) $entry['expires'] ) {
			unset( $devices[ $selector ] );
			update_user_meta( $user_id, self::DEVICES_META_KEY, $devices );
			return false;
		}

		$expected_hash = (string) $entry['hash'];
		$actual_hash   = hash( 'sha256', $validator );

		return hash_equals( $expected_hash, $actual_hash );
	}

	/**
	 * Create and store a trusted device token and send the HttpOnly cookie.
	 *
	 * @param WP_User $user Verified user object.
	 * @return string Generated cookie value (useful for testing).
	 */
	public function set_trusted_device_cookie( $user ) {
		if ( ! WPFH_E2FA_Settings::get( 'remember_device_enabled', true ) ) {
			return '';
		}

		$days      = max( 1, min( 90, (int) WPFH_E2FA_Settings::get( 'remember_device_days', 30 ) ) );
		$expires   = time() + ( $days * DAY_IN_SECONDS );
		$selector  = strtolower( wp_generate_password( 16, false, false ) );
		$validator = wp_generate_password( 32, false, false );
		$devices   = get_user_meta( $user->ID, self::DEVICES_META_KEY, true );

		if ( ! is_array( $devices ) ) {
			$devices = array();
		}

		// Prune expired entries and cap stored devices at 10 per user.
		$now = time();
		foreach ( $devices as $sel => $item ) {
			if ( empty( $item['expires'] ) || (int) $item['expires'] < $now ) {
				unset( $devices[ $sel ] );
			}
		}

		$ua = isset( $_SERVER['HTTP_USER_AGENT'] )
			? substr( sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ), 0, 120 )
			: '';

		$devices[ $selector ] = array(
			'hash'    => hash( 'sha256', $validator ),
			'expires' => $expires,
			'created' => $now,
			'ua'      => $ua,
		);

		if ( count( $devices ) > 10 ) {
			$devices = array_slice( $devices, -10, 10, true );
		}

		update_user_meta( $user->ID, self::DEVICES_META_KEY, $devices );

		$cookie_value = $user->ID . '|' . $selector . '|' . $validator;

		if ( ! headers_sent() ) {
			setcookie(
				self::COOKIE_NAME,
				$cookie_value,
				array(
					'expires'  => $expires,
					'path'     => defined( 'COOKIEPATH' ) && COOKIEPATH ? COOKIEPATH : '/',
					'domain'   => defined( 'COOKIE_DOMAIN' ) ? COOKIE_DOMAIN : '',
					'secure'   => is_ssl(),
					'httponly' => true,
					'samesite' => 'Lax',
				)
			);
		}

		return $cookie_value;
	}

	/**
	 * Generate 8 cryptographically random single-use recovery codes and save their hashes.
	 *
	 * @param int $user_id Target user ID.
	 * @return array Plaintext recovery codes (shown once to the user).
	 */
	public function generate_recovery_codes( $user_id ) {
		$charset = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
		$max_idx = strlen( $charset ) - 1;
		$plain   = array();
		$hashes  = array();

		for ( $i = 0; $i < self::RECOVERY_CODE_COUNT; $i++ ) {
			$part1 = '';
			$part2 = '';
			for ( $c = 0; $c < 4; $c++ ) {
				$part1 .= $charset[ $this->secure_index( $max_idx ) ];
				$part2 .= $charset[ $this->secure_index( $max_idx ) ];
			}
			$code     = $part1 . '-' . $part2;
			$plain[]  = $code;
			$hashes[] = wp_hash_password( $this->normalize_recovery_code( $code ) );
		}

		update_user_meta( (int) $user_id, self::RECOVERY_META_KEY, $hashes );

		return $plain;
	}

	/**
	 * Return a cryptographically secure random integer between 0 and $max.
	 *
	 * @param int $max Upper bound.
	 * @return int
	 */
	private function secure_index( $max ) {
		if ( function_exists( 'random_int' ) ) {
			try {
				return random_int( 0, $max );
			} catch ( Exception $e ) {
				unset( $e );
			}
		}
		return wp_rand( 0, $max );
	}

	/**
	 * Normalize a recovery code for comparison (uppercase, strip hyphens/spaces).
	 *
	 * @param string $code Raw recovery code.
	 * @return string
	 */
	public function normalize_recovery_code( $code ) {
		return strtoupper( preg_replace( '/[^A-Za-z0-9]/', '', (string) $code ) );
	}

	/**
	 * Verify a recovery code and consume it immediately on match.
	 *
	 * @param bool    $is_valid   Previous filter state.
	 * @param WP_User $user       User object.
	 * @param string  $input_code Submitted code.
	 * @return bool
	 */
	public function verify_and_consume_recovery_code( $is_valid, $user, $input_code ) {
		if ( $is_valid ) {
			return true;
		}

		if ( ! WPFH_E2FA_Settings::get( 'recovery_codes_enabled', true ) ) {
			return false;
		}

		$normalized = $this->normalize_recovery_code( $input_code );
		if ( 8 !== strlen( $normalized ) ) {
			return false;
		}

		$hashes = get_user_meta( $user->ID, self::RECOVERY_META_KEY, true );
		if ( ! is_array( $hashes ) || empty( $hashes ) ) {
			return false;
		}

		foreach ( $hashes as $idx => $hash ) {
			if ( is_string( $hash ) && wp_check_password( $normalized, $hash ) ) {
				unset( $hashes[ $idx ] );
				update_user_meta( $user->ID, self::RECOVERY_META_KEY, array_values( $hashes ) );
				return true;
			}
		}

		return false;
	}

	/**
	 * Count remaining unused recovery codes for a user.
	 *
	 * @param int $user_id User ID.
	 * @return int
	 */
	public function count_remaining_recovery_codes( $user_id ) {
		$hashes = get_user_meta( (int) $user_id, self::RECOVERY_META_KEY, true );
		return is_array( $hashes ) ? count( $hashes ) : 0;
	}

	/**
	 * Count active non-expired trusted devices for a user.
	 *
	 * @param int $user_id User ID.
	 * @return int
	 */
	public function count_trusted_devices( $user_id ) {
		$devices = get_user_meta( (int) $user_id, self::DEVICES_META_KEY, true );
		if ( ! is_array( $devices ) ) {
			return 0;
		}
		$now   = time();
		$count = 0;
		foreach ( $devices as $item ) {
			if ( ! empty( $item['expires'] ) && (int) $item['expires'] > $now ) {
				++$count;
			}
		}
		return $count;
	}

	/**
	 * Render Pro fields on the wp-login.php OTP verification form.
	 *
	 * @param WP_User $user User attempting to log in.
	 * @return void
	 */
	public function render_otp_pro_fields( $user ) {
		$settings = WPFH_E2FA_Settings::get_all();

		if ( ! empty( $settings['remember_device_enabled'] ) ) {
			$days = max( 1, (int) $settings['remember_device_days'] );
			?>
			<p class="forgetmenot" style="float:none;margin:10px 0 14px;">
				<label for="wpfh_e2fa_remember_device">
					<input name="wpfh_e2fa_remember_device" type="checkbox" id="wpfh_e2fa_remember_device" value="1" />
					<?php
					printf(
						/* translators: %d: number of days to trust the device. */
						esc_html( _n( 'Remember this device for %d day', 'Remember this device for %d days', $days, 'forgehub-email-2fa' ) ),
						(int) $days
					);
					?>
				</label>
			</p>
			<?php
		}

		if ( ! empty( $settings['recovery_codes_enabled'] ) && $this->count_remaining_recovery_codes( $user->ID ) > 0 ) {
			?>
			<p style="font-size:12px;color:#50575e;margin:0 0 12px;">
				<?php esc_html_e( 'Lost access to your email? Enter one of your 8-character single-use recovery codes (e.g. ABCD-2345) in the field above.', 'forgehub-email-2fa' ); ?>
			</p>
			<?php
		}
	}

	/**
	 * Render Pro settings card inside Settings > Email 2FA.
	 *
	 * @param array $settings Current settings.
	 * @return void
	 */
	public function render_pro_settings_card( $settings ) {
		$wp_roles       = wp_roles();
		$all_roles      = is_object( $wp_roles ) && is_array( $wp_roles->roles ) ? $wp_roles->roles : array();
		$enforced_roles = isset( $settings['enforced_roles'] ) && is_array( $settings['enforced_roles'] )
			? $settings['enforced_roles']
			: array( 'administrator' );
		?>
		<div class="wpfh-e2fa-card">
			<h2><?php esc_html_e( 'Pro Role Enforcement, Trusted Devices & Recovery Codes', 'forgehub-email-2fa' ); ?></h2>

			<table class="form-table" role="presentation">
				<tr>
					<th scope="row"><?php esc_html_e( 'Enforce 2FA for Roles', 'forgehub-email-2fa' ); ?></th>
					<td>
						<div class="wpfh-e2fa-roles-grid">
							<?php foreach ( $all_roles as $slug => $role_data ) : ?>
								<label class="wpfh-e2fa-role-item">
									<input
										type="checkbox"
										name="enforced_roles[]"
										value="<?php echo esc_attr( $slug ); ?>"
										<?php checked( in_array( $slug, $enforced_roles, true ) ); ?>
									/>
									<span><?php echo esc_html( translate_user_role( $role_data['name'] ) ); ?></span>
								</label>
							<?php endforeach; ?>
						</div>
						<p class="description">
							<?php esc_html_e( 'Select every WordPress or WooCommerce role (Editor, Shop Manager, Customer, etc.) that must verify logins with Email OTP.', 'forgehub-email-2fa' ); ?>
						</p>
					</td>
				</tr>

				<tr>
					<th scope="row">
						<label for="wpfh_e2fa_remember_enabled"><?php esc_html_e( 'Trusted Device Cookie', 'forgehub-email-2fa' ); ?></label>
					</th>
					<td>
						<label class="wpfh-e2fa-toggle">
							<input type="checkbox" id="wpfh_e2fa_remember_enabled" name="remember_device_enabled" value="1" <?php checked( ! empty( $settings['remember_device_enabled'] ) ); ?> />
							<span><?php esc_html_e( 'Show "Remember this device" checkbox on the verification screen', 'forgehub-email-2fa' ); ?></span>
						</label>
						<div style="margin-top:8px;">
							<label for="wpfh_e2fa_remember_days"><?php esc_html_e( 'Trust duration (days):', 'forgehub-email-2fa' ); ?></label>
							<input type="number" id="wpfh_e2fa_remember_days" name="remember_device_days" min="1" max="90" value="<?php echo esc_attr( (string) $settings['remember_device_days'] ); ?>" class="small-text" />
						</div>
					</td>
				</tr>

				<tr>
					<th scope="row">
						<label for="wpfh_e2fa_recovery_enabled"><?php esc_html_e( 'Single-Use Recovery Codes', 'forgehub-email-2fa' ); ?></label>
					</th>
					<td>
						<label class="wpfh-e2fa-toggle">
							<input type="checkbox" id="wpfh_e2fa_recovery_enabled" name="recovery_codes_enabled" value="1" <?php checked( ! empty( $settings['recovery_codes_enabled'] ) ); ?> />
							<span><?php esc_html_e( 'Allow users to generate and log in with 8 single-use backup recovery codes', 'forgehub-email-2fa' ); ?></span>
						</label>
						<p class="description">
							<?php esc_html_e( 'Codes are stored as one-way salted hashes and invalidated immediately after a single use.', 'forgehub-email-2fa' ); ?>
						</p>
					</td>
				</tr>
			</table>
		</div>
		<?php
	}

	/**
	 * Render personal recovery codes & trusted devices card on the Settings page.
	 *
	 * @param WP_User $user Target user.
	 * @return void
	 */
	public function render_user_security_card( $user ) {
		$remaining = $this->count_remaining_recovery_codes( $user->ID );
		$devices   = $this->count_trusted_devices( $user->ID );
		?>
		<div class="wpfh-e2fa-card" id="wpfh-e2fa-user-security">
			<h2><?php esc_html_e( 'Your Recovery Codes & Trusted Devices', 'forgehub-email-2fa' ); ?></h2>
			<p class="wpfh-e2fa-desc">
				<?php
				printf(
					/* translators: 1: remaining recovery codes count, 2: total batch size (8). */
					esc_html__( 'Unused recovery codes remaining: %1$d of %2$d. Keep them in a password manager in case you lose access to email.', 'forgehub-email-2fa' ),
					(int) $remaining,
					(int) self::RECOVERY_CODE_COUNT
				);
				?>
			</p>

			<div class="wpfh-e2fa-actions-row">
				<button type="button" id="wpfh-e2fa-gen-codes-btn" class="button button-secondary" data-user-id="<?php echo esc_attr( (string) $user->ID ); ?>">
					<?php echo $remaining > 0 ? esc_html__( 'Regenerate 8 Recovery Codes', 'forgehub-email-2fa' ) : esc_html__( 'Generate 8 Recovery Codes', 'forgehub-email-2fa' ); ?>
				</button>
				<button type="button" id="wpfh-e2fa-revoke-devices-btn" class="button button-secondary" data-user-id="<?php echo esc_attr( (string) $user->ID ); ?>">
					<?php
					printf(
						/* translators: %d: number of active trusted devices. */
						esc_html__( 'Revoke Trusted Devices (%d)', 'forgehub-email-2fa' ),
						(int) $devices
					);
					?>
				</button>
				<span id="wpfh-e2fa-pro-action-status" class="wpfh-e2fa-inline-status" aria-live="polite"></span>
			</div>

			<div id="wpfh-e2fa-codes-box" class="wpfh-e2fa-codes-box" hidden>
				<p class="wpfh-e2fa-codes-warning">
					<?php esc_html_e( 'Save these 8 single-use recovery codes now. For your security, they will not be displayed again.', 'forgehub-email-2fa' ); ?>
				</p>
				<pre id="wpfh-e2fa-codes-list" class="wpfh-e2fa-codes-list"></pre>
				<div class="wpfh-e2fa-actions-row">
					<button type="button" id="wpfh-e2fa-copy-codes-btn" class="button button-secondary">
						<?php esc_html_e( 'Copy Codes', 'forgehub-email-2fa' ); ?>
					</button>
					<button type="button" id="wpfh-e2fa-download-codes-btn" class="button button-secondary">
						<?php esc_html_e( 'Download .txt', 'forgehub-email-2fa' ); ?>
					</button>
				</div>
			</div>
		</div>
		<?php
	}

	/**
	 * Render Recovery Codes & Trusted Devices section on WordPress User Profile pages.
	 *
	 * @param WP_User $user Profile user.
	 * @return void
	 */
	public function render_profile_section( $user ) {
		if ( ! ( $user instanceof WP_User ) ) {
			return;
		}
		if ( get_current_user_id() !== (int) $user->ID && ! current_user_can( 'edit_user', $user->ID ) ) {
			return;
		}
		?>
		<h2><?php esc_html_e( 'Two-Factor Email OTP Security', 'forgehub-email-2fa' ); ?></h2>
		<?php
		$this->render_user_security_card( $user );
	}

	/**
	 * AJAX handler: generate 8 new single-use recovery codes.
	 *
	 * @return void
	 */
	public function ajax_generate_recovery_codes() {
		check_ajax_referer( 'wpfh_e2fa_admin_nonce', 'nonce' );

		$target_user_id = isset( $_POST['user_id'] ) ? absint( wp_unslash( $_POST['user_id'] ) ) : get_current_user_id();
		if ( $target_user_id <= 0 ) {
			$target_user_id = get_current_user_id();
		}

		if ( get_current_user_id() !== $target_user_id && ! current_user_can( 'edit_user', $target_user_id ) ) {
			wp_send_json_error( array( 'message' => __( 'Insufficient permissions.', 'forgehub-email-2fa' ) ), 403 );
		}

		$codes = $this->generate_recovery_codes( $target_user_id );

		wp_send_json_success(
			array(
				'codes'   => $codes,
				'message' => __( '8 new single-use recovery codes generated.', 'forgehub-email-2fa' ),
			)
		);
	}

	/**
	 * AJAX handler: revoke all trusted devices for a user.
	 *
	 * @return void
	 */
	public function ajax_revoke_trusted_devices() {
		check_ajax_referer( 'wpfh_e2fa_admin_nonce', 'nonce' );

		$target_user_id = isset( $_POST['user_id'] ) ? absint( wp_unslash( $_POST['user_id'] ) ) : get_current_user_id();
		if ( $target_user_id <= 0 ) {
			$target_user_id = get_current_user_id();
		}

		if ( get_current_user_id() !== $target_user_id && ! current_user_can( 'edit_user', $target_user_id ) ) {
			wp_send_json_error( array( 'message' => __( 'Insufficient permissions.', 'forgehub-email-2fa' ) ), 403 );
		}

		delete_user_meta( $target_user_id, self::DEVICES_META_KEY );

		wp_send_json_success(
			array(
				'message' => __( 'All trusted devices have been revoked. Next login will require a 6-digit email code.', 'forgehub-email-2fa' ),
			)
		);
	}
}
