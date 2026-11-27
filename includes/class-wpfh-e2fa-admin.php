<?php
/**
 * Admin settings page and AJAX handlers for ForgeHub Two-Factor Email OTP Login.
 *
 * @package ForgeHub_Email_2FA
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class WPFH_E2FA_Admin
 */
class WPFH_E2FA_Admin {

	/**
	 * Singleton instance.
	 *
	 * @var WPFH_E2FA_Admin|null
	 */
	private static $instance = null;

	/**
	 * Admin page slug.
	 *
	 * @var string
	 */
	const PAGE_SLUG = 'forgehub-email-2fa';

	/**
	 * Return singleton instance.
	 *
	 * @return WPFH_E2FA_Admin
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
		add_action( 'admin_menu', array( $this, 'register_menu' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_assets' ) );
		add_action( 'admin_post_wpfh_e2fa_save_settings', array( $this, 'handle_save_settings' ) );
		add_action( 'wp_ajax_wpfh_e2fa_send_test_email', array( $this, 'ajax_send_test_email' ) );
	}

	/**
	 * Register Settings > Email 2FA submenu page.
	 *
	 * @return void
	 */
	public function register_menu() {
		add_options_page(
			__( 'ForgeHub Email 2FA', 'forgehub-email-2fa' ),
			__( 'Email 2FA', 'forgehub-email-2fa' ),
			'manage_options',
			self::PAGE_SLUG,
			array( $this, 'render_page' )
		);
	}

	/**
	 * Enqueue admin stylesheet and script with filemtime cache-busting.
	 *
	 * @param string $hook Current admin page hook.
	 * @return void
	 */
	public function enqueue_assets( $hook ) {
		if ( 'settings_page_' . self::PAGE_SLUG !== $hook && 'profile.php' !== $hook && 'user-edit.php' !== $hook ) {
			return;
		}

		$css_file = WPFH_E2FA_PATH . 'assets/css/admin.css';
		$js_file  = WPFH_E2FA_PATH . 'assets/js/admin.js';

		wp_enqueue_style(
			'wpfh-e2fa-admin',
			WPFH_E2FA_URL . 'assets/css/admin.css',
			array(),
			file_exists( $css_file ) ? (string) filemtime( $css_file ) : WPFH_E2FA_VERSION
		);

		wp_enqueue_script(
			'wpfh-e2fa-admin',
			WPFH_E2FA_URL . 'assets/js/admin.js',
			array(),
			file_exists( $js_file ) ? (string) filemtime( $js_file ) : WPFH_E2FA_VERSION,
			true
		);

		wp_localize_script(
			'wpfh-e2fa-admin',
			'wpfhE2faAdmin',
			array(
				'ajaxUrl' => admin_url( 'admin-ajax.php' ),
				'nonce'   => wp_create_nonce( 'wpfh_e2fa_admin_nonce' ),
				'i18n'    => array(
					'sending'          => __( 'Sending test email...', 'forgehub-email-2fa' ),
					'generating'       => __( 'Generating recovery codes...', 'forgehub-email-2fa' ),
					'revoking'         => __( 'Revoking trusted devices...', 'forgehub-email-2fa' ),
					'copied'           => __( 'Recovery codes copied to clipboard.', 'forgehub-email-2fa' ),
					'confirmRegen'     => __( 'Generate 8 new recovery codes? Any previously unused codes will be invalidated immediately.', 'forgehub-email-2fa' ),
					'requestFailed'    => __( 'Request failed. Please try again.', 'forgehub-email-2fa' ),
					'downloadFilename' => 'forgehub-email-2fa-recovery-codes.txt',
				),
			)
		);
	}

	/**
	 * Handle settings form submission.
	 *
	 * @return void
	 */
	public function handle_save_settings() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to manage Email 2FA settings.', 'forgehub-email-2fa' ), 403 );
		}

		check_admin_referer( 'wpfh_e2fa_save_settings_action', 'wpfh_e2fa_settings_nonce' );

		$raw = array(
			'enabled'                 => ! empty( $_POST['enabled'] ),
			'otp_expiry_minutes'      => isset( $_POST['otp_expiry_minutes'] ) ? absint( wp_unslash( $_POST['otp_expiry_minutes'] ) ) : 10,
			'max_attempts'            => isset( $_POST['max_attempts'] ) ? absint( wp_unslash( $_POST['max_attempts'] ) ) : 5,
			'resend_cooldown'         => isset( $_POST['resend_cooldown'] ) ? absint( wp_unslash( $_POST['resend_cooldown'] ) ) : 60,
			'email_subject'           => isset( $_POST['email_subject'] ) ? sanitize_text_field( wp_unslash( $_POST['email_subject'] ) ) : '',
			'email_body'              => isset( $_POST['email_body'] ) ? sanitize_textarea_field( wp_unslash( $_POST['email_body'] ) ) : '',
			'fail_open_on_mail_error' => ! empty( $_POST['fail_open_on_mail_error'] ),
			'enforced_roles'          => isset( $_POST['enforced_roles'] ) && is_array( $_POST['enforced_roles'] )
				? array_map( 'sanitize_key', wp_unslash( $_POST['enforced_roles'] ) )
				: array(),
			'remember_device_enabled' => ! empty( $_POST['remember_device_enabled'] ),
			'remember_device_days'    => isset( $_POST['remember_device_days'] ) ? absint( wp_unslash( $_POST['remember_device_days'] ) ) : 30,
			'recovery_codes_enabled'  => ! empty( $_POST['recovery_codes_enabled'] ),
		);

		WPFH_E2FA_Settings::save( $raw );

		wp_safe_redirect(
			add_query_arg(
				array(
					'page'    => self::PAGE_SLUG,
					'updated' => '1',
				),
				admin_url( 'options-general.php' )
			)
		);
		exit;
	}

	/**
	 * AJAX handler: send a test 6-digit OTP email to the currently logged-in administrator.
	 *
	 * @return void
	 */
	public function ajax_send_test_email() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( array( 'message' => __( 'Insufficient permissions.', 'forgehub-email-2fa' ) ), 403 );
		}

		check_ajax_referer( 'wpfh_e2fa_admin_nonce', 'nonce' );

		$user = wp_get_current_user();
		if ( ! ( $user instanceof WP_User ) || empty( $user->user_email ) ) {
			wp_send_json_error( array( 'message' => __( 'Your admin account does not have a valid email address.', 'forgehub-email-2fa' ) ), 400 );
		}

		$otp  = WPFH_E2FA_OTP::get_instance();
		$code = $otp->generate_otp_code();
		$sent = $otp->send_otp_email( $user, $code );

		if ( $sent ) {
			wp_send_json_success(
				array(
					'message' => sprintf(
						/* translators: %s: administrator email address. */
						__( 'Test verification email sent to %s. Check your inbox (and spam folder) before enabling 2FA.', 'forgehub-email-2fa' ),
						$user->user_email
					),
				)
			);
		}

		wp_send_json_error(
			array(
				'message' => __( 'wp_mail() returned false. Please configure an SMTP mailer before enabling Email 2FA.', 'forgehub-email-2fa' ),
			),
			500
		);
	}

	/**
	 * Render the Settings > Email 2FA admin page.
	 *
	 * @return void
	 */
	public function render_page() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		$settings    = WPFH_E2FA_Settings::get_all();
		$stats       = WPFH_E2FA_Settings::get_stats();
		$is_pro      = wpfh_e2fa_is_pro();
		$is_disabled = defined( 'WPFH_E2FA_DISABLE' ) && WPFH_E2FA_DISABLE;
		$user        = wp_get_current_user();
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only display of settings-saved query flag.
		$was_updated = ! empty( $_GET['updated'] );
		$roles_count = $is_pro ? count( (array) $settings['enforced_roles'] ) : 1;
		?>
		<div class="wrap wpfh-e2fa-wrap">
			<div class="wpfh-e2fa-header">
				<div>
					<h1><?php esc_html_e( 'ForgeHub Two-Factor Email OTP Login', 'forgehub-email-2fa' ); ?></h1>
					<p class="wpfh-e2fa-subtitle">
						<?php esc_html_e( 'Lightweight 6-digit single-use email verification for WordPress login—zero external SaaS or authenticator apps required.', 'forgehub-email-2fa' ); ?>
					</p>
				</div>
				<span class="wpfh-e2fa-badge <?php echo $is_pro ? 'wpfh-e2fa-badge-pro' : 'wpfh-e2fa-badge-free'; ?>">
					<?php echo $is_pro ? esc_html__( 'Pro Active', 'forgehub-email-2fa' ) : esc_html__( 'Free Edition', 'forgehub-email-2fa' ); ?>
					&middot; v<?php echo esc_html( WPFH_E2FA_VERSION ); ?>
				</span>
			</div>

			<?php if ( $was_updated ) : ?>
				<div class="notice notice-success is-dismissible">
					<p><?php esc_html_e( 'Email 2FA settings saved.', 'forgehub-email-2fa' ); ?></p>
				</div>
			<?php endif; ?>

			<?php if ( $is_disabled ) : ?>
				<div class="notice notice-warning">
					<p>
						<?php esc_html_e( 'Emergency bypass is currently active via WPFH_E2FA_DISABLE in wp-config.php. Email OTP checks are paused until that constant is removed.', 'forgehub-email-2fa' ); ?>
					</p>
				</div>
			<?php endif; ?>

			<div class="wpfh-e2fa-kpi-grid">
				<div class="wpfh-e2fa-kpi-card">
					<span class="wpfh-e2fa-kpi-label"><?php esc_html_e( 'Protection Status', 'forgehub-email-2fa' ); ?></span>
					<strong class="wpfh-e2fa-kpi-value <?php echo ( ! empty( $settings['enabled'] ) && ! $is_disabled ) ? 'is-active' : 'is-inactive'; ?>">
						<?php echo ( ! empty( $settings['enabled'] ) && ! $is_disabled ) ? esc_html__( 'Active', 'forgehub-email-2fa' ) : esc_html__( 'Inactive', 'forgehub-email-2fa' ); ?>
					</strong>
				</div>
				<div class="wpfh-e2fa-kpi-card">
					<span class="wpfh-e2fa-kpi-label"><?php esc_html_e( 'Protected Roles', 'forgehub-email-2fa' ); ?></span>
					<strong class="wpfh-e2fa-kpi-value">
						<?php
						if ( $is_pro ) {
							echo esc_html( (string) $roles_count );
						} else {
							esc_html_e( 'Administrator', 'forgehub-email-2fa' );
						}
						?>
					</strong>
				</div>
				<div class="wpfh-e2fa-kpi-card">
					<span class="wpfh-e2fa-kpi-label"><?php esc_html_e( 'Verified Logins', 'forgehub-email-2fa' ); ?></span>
					<strong class="wpfh-e2fa-kpi-value"><?php echo esc_html( number_format_i18n( (int) $stats['verified'] ) ); ?></strong>
				</div>
				<div class="wpfh-e2fa-kpi-card">
					<span class="wpfh-e2fa-kpi-label"><?php esc_html_e( 'Blocked Invalid Codes', 'forgehub-email-2fa' ); ?></span>
					<strong class="wpfh-e2fa-kpi-value"><?php echo esc_html( number_format_i18n( (int) $stats['failed'] ) ); ?></strong>
				</div>
			</div>

			<div class="wpfh-e2fa-card">
				<h2><?php esc_html_e( 'Step 1: Verify Email Delivery Before Enabling', 'forgehub-email-2fa' ); ?></h2>
				<p class="wpfh-e2fa-desc">
					<?php
					printf(
						/* translators: %s: current administrator email address. */
						esc_html__( 'Send a test 6-digit verification code to your account email (%s) to confirm wp_mail() delivers messages reliably.', 'forgehub-email-2fa' ),
						'<strong>' . esc_html( $user->user_email ) . '</strong>'
					);
					?>
				</p>
				<div class="wpfh-e2fa-test-row">
					<button type="button" id="wpfh-e2fa-test-email-btn" class="button button-secondary">
						<?php esc_html_e( 'Send Test Verification Email', 'forgehub-email-2fa' ); ?>
					</button>
					<span id="wpfh-e2fa-test-email-status" class="wpfh-e2fa-inline-status" aria-live="polite"></span>
				</div>
			</div>

			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="wpfh_e2fa_save_settings" />
				<?php wp_nonce_field( 'wpfh_e2fa_save_settings_action', 'wpfh_e2fa_settings_nonce' ); ?>

				<div class="wpfh-e2fa-card">
					<h2><?php esc_html_e( 'Email OTP Security Settings', 'forgehub-email-2fa' ); ?></h2>

					<table class="form-table" role="presentation">
						<tr>
							<th scope="row">
								<label for="wpfh_e2fa_enabled"><?php esc_html_e( 'Enable Email 2FA', 'forgehub-email-2fa' ); ?></label>
							</th>
							<td>
								<label class="wpfh-e2fa-toggle">
									<input type="checkbox" id="wpfh_e2fa_enabled" name="enabled" value="1" <?php checked( ! empty( $settings['enabled'] ) ); ?> />
									<span><?php esc_html_e( 'Require a 6-digit email verification code on login', 'forgehub-email-2fa' ); ?></span>
								</label>
								<p class="description">
									<?php esc_html_e( 'In the Free edition, Administrator accounts are protected automatically. Always test email delivery first.', 'forgehub-email-2fa' ); ?>
								</p>
							</td>
						</tr>

						<tr>
							<th scope="row">
								<label for="wpfh_e2fa_otp_expiry"><?php esc_html_e( 'Code Expiry (Minutes)', 'forgehub-email-2fa' ); ?></label>
							</th>
							<td>
								<input type="number" id="wpfh_e2fa_otp_expiry" name="otp_expiry_minutes" min="2" max="30" value="<?php echo esc_attr( (string) $settings['otp_expiry_minutes'] ); ?>" class="small-text" />
								<p class="description"><?php esc_html_e( 'How long each 6-digit code remains valid (2–30 minutes). Default: 10.', 'forgehub-email-2fa' ); ?></p>
							</td>
						</tr>

						<tr>
							<th scope="row">
								<label for="wpfh_e2fa_max_attempts"><?php esc_html_e( 'Maximum Failed Attempts', 'forgehub-email-2fa' ); ?></label>
							</th>
							<td>
								<input type="number" id="wpfh_e2fa_max_attempts" name="max_attempts" min="3" max="10" value="<?php echo esc_attr( (string) $settings['max_attempts'] ); ?>" class="small-text" />
								<p class="description"><?php esc_html_e( 'Invalidate the pending OTP session after this many wrong attempts (3–10). Default: 5.', 'forgehub-email-2fa' ); ?></p>
							</td>
						</tr>

						<tr>
							<th scope="row">
								<label for="wpfh_e2fa_resend_cooldown"><?php esc_html_e( 'Resend Cooldown (Seconds)', 'forgehub-email-2fa' ); ?></label>
							</th>
							<td>
								<input type="number" id="wpfh_e2fa_resend_cooldown" name="resend_cooldown" min="30" max="300" value="<?php echo esc_attr( (string) $settings['resend_cooldown'] ); ?>" class="small-text" />
								<p class="description"><?php esc_html_e( 'Minimum wait time between Resend Code requests (30–300 seconds). Default: 60.', 'forgehub-email-2fa' ); ?></p>
							</td>
						</tr>

						<tr>
							<th scope="row">
								<label for="wpfh_e2fa_email_subject"><?php esc_html_e( 'Email Subject Template', 'forgehub-email-2fa' ); ?></label>
							</th>
							<td>
								<input type="text" id="wpfh_e2fa_email_subject" name="email_subject" value="<?php echo esc_attr( (string) $settings['email_subject'] ); ?>" class="large-text" />
								<p class="description"><?php esc_html_e( 'Supported placeholder: {site_name}', 'forgehub-email-2fa' ); ?></p>
							</td>
						</tr>

						<tr>
							<th scope="row">
								<label for="wpfh_e2fa_email_body"><?php esc_html_e( 'Email Message Template', 'forgehub-email-2fa' ); ?></label>
							</th>
							<td>
								<textarea id="wpfh_e2fa_email_body" name="email_body" rows="6" class="large-text code"><?php echo esc_textarea( (string) $settings['email_body'] ); ?></textarea>
								<p class="description"><?php esc_html_e( 'Supported placeholders: {code}, {site_name}, {user_login}, {expiry_minutes}, {ip_address}', 'forgehub-email-2fa' ); ?></p>
							</td>
						</tr>

						<tr>
							<th scope="row">
								<label for="wpfh_e2fa_fail_open"><?php esc_html_e( 'Mail Failure Safeguard', 'forgehub-email-2fa' ); ?></label>
							</th>
							<td>
								<label class="wpfh-e2fa-toggle">
									<input type="checkbox" id="wpfh_e2fa_fail_open" name="fail_open_on_mail_error" value="1" <?php checked( ! empty( $settings['fail_open_on_mail_error'] ) ); ?> />
									<span><?php esc_html_e( 'Allow login if wp_mail() fails to send (fail-open)', 'forgehub-email-2fa' ); ?></span>
								</label>
								<p class="description"><?php esc_html_e( 'Leave unchecked for strict security. If you are ever locked out due to mail server issues, add define( \'WPFH_E2FA_DISABLE\', true ); to wp-config.php.', 'forgehub-email-2fa' ); ?></p>
							</td>
						</tr>
					</table>
				</div>

				<?php
				/**
				 * Render Pro settings section (All Roles, 30-Day Remember Device, Recovery Codes).
				 *
				 * @param array $settings Current plugin settings.
				 */
				do_action( 'wpfh_e2fa_render_pro_settings', $settings );
				?>

				<p class="submit">
					<button type="submit" class="button button-primary button-large">
						<?php esc_html_e( 'Save Settings', 'forgehub-email-2fa' ); ?>
					</button>
				</p>
			</form>

			<?php
			/**
			 * Render Pro personal recovery codes & trusted devices management card.
			 *
			 * @param WP_User $user Current admin user.
			 */
			do_action( 'wpfh_e2fa_render_pro_user_tools', $user );
			?>

			<div class="wpfh-e2fa-footer">
				<span>
					<?php esc_html_e( 'Emergency bypass: add define( \'WPFH_E2FA_DISABLE\', true ); to wp-config.php if mail delivery is interrupted.', 'forgehub-email-2fa' ); ?>
				</span>
				<?php if ( ! $is_pro ) : ?>
					<a href="<?php echo esc_url( wpfh_e2fa_get_upgrade_url() ); ?>" target="_blank" rel="noopener noreferrer">
						<?php esc_html_e( 'Priority Support & Pro (All Roles, 30-Day Trusted Devices & Recovery Codes)', 'forgehub-email-2fa' ); ?>
					</a>
				<?php endif; ?>
			</div>
		</div>
		<?php
	}
}
