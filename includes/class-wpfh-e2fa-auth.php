<?php
/**
 * Core Email OTP Login Interceptor & Verification Flow for ForgeHub Two-Factor Email OTP Login.
 *
 * @package ForgeHub_Email_2FA
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class WPFH_E2FA_Auth
 */
class WPFH_E2FA_Auth {

	const TRANSIENT_PREFIX = 'wpfh_e2fa_tok_';

	/**
	 * Singleton instance.
	 *
	 * @var WPFH_E2FA_Auth|null
	 */
	private static $instance = null;

	/**
	 * Flag to prevent recursive interception when completing verified login.
	 *
	 * @var bool
	 */
	private $completing_login = false;

	/**
	 * Return singleton instance.
	 *
	 * @return WPFH_E2FA_Auth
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
		add_action( 'wp_login', array( $this, 'intercept_login' ), 10, 2 );
		add_action( 'login_form_wpfh_e2fa', array( $this, 'handle_otp_screen' ) );
	}

	/**
	 * Determine whether a user requires Email 2FA.
	 *
	 * Free enforces Email 2FA for administrators; Pro filters this for all configured roles.
	 *
	 * @param WP_User $user Authenticated user object.
	 * @return bool
	 */
	public function user_requires_2fa( $user ) {
		if ( ! $user instanceof WP_User ) {
			return false;
		}
		$roles    = is_array( $user->roles ) ? $user->roles : array();
		$required = in_array( 'administrator', $roles, true );

		/**
		 * Filter whether a user requires Email 2FA (used by Pro role-based enforcement).
		 *
		 * @param bool    $required Default requirement (true for administrators).
		 * @param WP_User $user     User object.
		 */
		return (bool) apply_filters( 'wpfh_e2fa_user_requires_2fa', $required, $user );
	}

	/**
	 * Generate a cryptographically secure 6-digit numeric OTP code.
	 *
	 * @return string
	 */
	public static function generate_otp_code() {
		return str_pad( (string) random_int( 0, 999999 ), 6, '0', STR_PAD_LEFT );
	}

	/**
	 * Build transient storage key from pending login token.
	 *
	 * @param string $token Pending login token.
	 * @return string
	 */
	private function get_transient_key( $token ) {
		return self::TRANSIENT_PREFIX . substr( hash( 'sha256', (string) $token ), 0, 32 );
	}

	/**
	 * Send the 6-digit OTP email via wp_mail().
	 *
	 * @param WP_User $user User object.
	 * @param string  $code 6-digit OTP code.
	 * @return bool
	 */
	public static function send_otp_email( $user, $code ) {
		$settings  = WPFH_E2FA_Settings::get_all();
		$site_name = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );

		$replacements = array(
			'{code}'       => $code,
			'{site_name}'  => $site_name,
			'{user_login}' => $user->user_login,
			'{expiry}'     => (string) (int) $settings['otp_expiry_minutes'],
		);

		$subject = strtr( (string) $settings['email_subject'], $replacements );
		$body    = strtr( (string) $settings['email_body'], $replacements );

		return (bool) wp_mail( $user->user_email, $subject, $body );
	}

	/**
	 * Intercept standard WordPress login, pause the session, send OTP, and redirect to OTP screen.
	 *
	 * @param string  $user_login Username.
	 * @param WP_User $user       Authenticated WP_User.
	 * @return void
	 */
	public function intercept_login( $user_login, $user ) {
		unset( $user_login );

		if ( $this->completing_login ) {
			return;
		}
		if ( defined( 'DOING_AJAX' ) && DOING_AJAX ) {
			return;
		}
		if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
			return;
		}
		if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
			return;
		}

		$settings = WPFH_E2FA_Settings::get_all();
		if ( empty( $settings['enabled'] ) ) {
			return;
		}
		if ( ! $this->user_requires_2fa( $user ) ) {
			return;
		}

		/**
		 * Filter whether the current browser is a trusted 30-day device (Pro feature).
		 *
		 * @param bool    $is_trusted Default false.
		 * @param WP_User $user       User object.
		 */
		if ( apply_filters( 'wpfh_e2fa_is_trusted_device', false, $user ) ) {
			return;
		}

		// Pause session immediately by clearing the auth cookie before headers finish.
		wp_clear_auth_cookie();

		$token  = wp_generate_password( 32, false, false );
		$code   = self::generate_otp_code();
		$ttl    = max( 120, (int) $settings['otp_expiry_minutes'] * MINUTE_IN_SECONDS );
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Standard wp-login.php redirect_to & rememberme fields.
		$remember = ! empty( $_POST['rememberme'] );
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Standard wp-login.php redirect_to parameter.
		$redirect_to = isset( $_REQUEST['redirect_to'] ) ? esc_url_raw( wp_unslash( $_REQUEST['redirect_to'] ) ) : admin_url();
		if ( '' === $redirect_to ) {
			$redirect_to = admin_url();
		}

		set_transient(
			$this->get_transient_key( $token ),
			array(
				'user_id'     => (int) $user->ID,
				'otp_hash'    => wp_hash_password( $code ),
				'remember'    => $remember,
				'redirect_to' => $redirect_to,
				'attempts'    => 0,
				'last_sent'   => time(),
			),
			$ttl
		);

		self::send_otp_email( $user, $code );

		$otp_url = add_query_arg(
			array(
				'action'     => 'wpfh_e2fa',
				'wpfh_token' => rawurlencode( $token ),
			),
			wp_login_url()
		);

		wp_safe_redirect( $otp_url );
		exit;
	}

	/**
	 * Handle OTP verification, resend request, and render the wp-login.php OTP form.
	 *
	 * @return void
	 */
	public function handle_otp_screen() {
		$settings = WPFH_E2FA_Settings::get_all();
		$token    = '';
		$error    = '';
		$notice   = '';

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Token lookup from query/form before POST nonce check.
		if ( isset( $_REQUEST['wpfh_token'] ) ) {
			// phpcs:ignore WordPress.Security.NonceVerification.Recommended
			$token = sanitize_text_field( wp_unslash( $_REQUEST['wpfh_token'] ) );
		}

		$key  = $this->get_transient_key( $token );
		$data = '' !== $token ? get_transient( $key ) : false;

		if ( ! is_array( $data ) || empty( $data['user_id'] ) ) {
			$this->render_otp_page( '', __( 'Your verification session has expired. Please sign in again.', 'forgehub-email-2fa' ), '', null );
			exit;
		}

		$user = get_user_by( 'id', (int) $data['user_id'] );
		if ( ! $user instanceof WP_User ) {
			delete_transient( $key );
			$this->render_otp_page( '', __( 'Invalid user account. Please sign in again.', 'forgehub-email-2fa' ), '', null );
			exit;
		}

		$req_method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : 'GET';

		if ( 'POST' === $req_method ) {
			$nonce = isset( $_POST['wpfh_e2fa_nonce'] ) ? sanitize_text_field( wp_unslash( $_POST['wpfh_e2fa_nonce'] ) ) : '';
			if ( ! wp_verify_nonce( $nonce, 'wpfh_e2fa_verify_' . $token ) ) {
				$error = __( 'Security check failed. Please try again.', 'forgehub-email-2fa' );
			} elseif ( isset( $_POST['wpfh_e2fa_resend'] ) ) {
				$cooldown = (int) $settings['resend_cooldown_sec'];
				$elapsed  = time() - (int) $data['last_sent'];
				if ( $elapsed < $cooldown ) {
					$wait = $cooldown - $elapsed;
					/* translators: %d: seconds remaining before resend is allowed */
					$error = sprintf( __( 'Please wait %d seconds before requesting a new code.', 'forgehub-email-2fa' ), $wait );
				} else {
					$new_code          = self::generate_otp_code();
					$data['otp_hash']  = wp_hash_password( $new_code );
					$data['last_sent'] = time();
					$ttl               = max( 120, (int) $settings['otp_expiry_minutes'] * MINUTE_IN_SECONDS );
					set_transient( $key, $data, $ttl );
					self::send_otp_email( $user, $new_code );
					$notice = __( 'A new 6-digit verification code has been sent to your email address.', 'forgehub-email-2fa' );
				}
			} else {
				$submitted_code = isset( $_POST['wpfh_e2fa_code'] ) ? trim( sanitize_text_field( wp_unslash( $_POST['wpfh_e2fa_code'] ) ) ) : '';
				$digits_only    = preg_replace( '/\s+/', '', $submitted_code );
				$is_valid       = ( '' !== $digits_only && wp_check_password( $digits_only, (string) $data['otp_hash'] ) );

				if ( ! $is_valid && '' !== $submitted_code ) {
					/**
					 * Allow Pro module to verify and consume a single-use recovery code.
					 *
					 * @param bool    $is_valid       Current validation result.
					 * @param WP_User $user           User object.
					 * @param string  $submitted_code User-entered code.
					 */
					$is_valid = (bool) apply_filters( 'wpfh_e2fa_verify_recovery_code', false, $user, $submitted_code );
				}

				if ( $is_valid ) {
					delete_transient( $key );
					$remember_device = ! empty( $_POST['wpfh_e2fa_remember_device'] );

					/**
					 * Fires immediately after OTP or recovery code verification succeeds.
					 *
					 * @param WP_User $user            Verified user.
					 * @param bool    $remember_device Whether user checked "Remember this device for 30 days".
					 */
					do_action( 'wpfh_e2fa_login_verified', $user, $remember_device );

					$this->completing_login = true;
					wp_set_auth_cookie( (int) $user->ID, ! empty( $data['remember'] ) );

					$nudge = WPFH_Email_2FA::get_instance()->get_review_nudge();
					if ( $nudge ) {
						$nudge->record_action();
					}

					$redirect_to = ! empty( $data['redirect_to'] ) ? (string) $data['redirect_to'] : admin_url();
					wp_safe_redirect( $redirect_to );
					exit;
				}

				$data['attempts'] = (int) $data['attempts'] + 1;
				$max_attempts     = (int) $settings['max_attempts'];
				if ( $data['attempts'] >= $max_attempts ) {
					delete_transient( $key );
					$this->render_otp_page( '', __( 'Too many invalid attempts. Please sign in again to receive a new code.', 'forgehub-email-2fa' ), '', null );
					exit;
				}

				$ttl = max( 120, (int) $settings['otp_expiry_minutes'] * MINUTE_IN_SECONDS );
				set_transient( $key, $data, $ttl );
				$remaining = $max_attempts - $data['attempts'];
				/* translators: %d: remaining verification attempts */
				$error = sprintf( __( 'Invalid verification code. %d attempt(s) remaining.', 'forgehub-email-2fa' ), $remaining );
			}
		}

		$this->render_otp_page( $token, $error, $notice, $user );
		exit;
	}

	/**
	 * Mask email address for privacy on the OTP screen.
	 *
	 * @param string $email User email.
	 * @return string
	 */
	private function mask_email( $email ) {
		$parts = explode( '@', (string) $email );
		if ( 2 !== count( $parts ) ) {
			return '***';
		}
		$local  = $parts[0];
		$domain = $parts[1];
		$prefix = strlen( $local ) > 2 ? substr( $local, 0, 2 ) : substr( $local, 0, 1 );
		return $prefix . '***@' . $domain;
	}

	/**
	 * Render the wp-login.php OTP verification page.
	 *
	 * @param string       $token  Pending token.
	 * @param string       $error  Error message.
	 * @param string       $notice Info notice.
	 * @param WP_User|null $user   User object.
	 * @return void
	 */
	private function render_otp_page( $token, $error, $notice, $user ) {
		$wp_error = new WP_Error();
		if ( '' !== $error ) {
			$wp_error->add( 'wpfh_e2fa_error', $error );
		}

		login_header( __( 'Two-Factor Verification', 'forgehub-email-2fa' ), '', $wp_error );

		if ( '' !== $notice ) {
			echo '<p class="message">' . esc_html( $notice ) . '</p>';
		}

		if ( '' === $token || ! $user instanceof WP_User ) {
			echo '<p class="submit"><a class="button button-primary button-large" href="' . esc_url( wp_login_url() ) . '">' . esc_html__( 'Back to Login', 'forgehub-email-2fa' ) . '</a></p>';
			login_footer();
			return;
		}
		?>
		<form name="wpfh_e2fa_form" id="wpfh_e2fa_form" action="<?php echo esc_url( add_query_arg( 'action', 'wpfh_e2fa', wp_login_url() ) ); ?>" method="post">
			<?php wp_nonce_field( 'wpfh_e2fa_verify_' . $token, 'wpfh_e2fa_nonce' ); ?>
			<input type="hidden" name="wpfh_token" value="<?php echo esc_attr( $token ); ?>" />

			<p style="margin-bottom:14px;color:#0f172a;">
				<?php
				/* translators: %s: masked user email address */
				echo esc_html( sprintf( __( 'Enter the 6-digit verification code sent to %s.', 'forgehub-email-2fa' ), $this->mask_email( $user->user_email ) ) );
				?>
			</p>

			<p>
				<label for="wpfh_e2fa_code"><?php esc_html_e( 'Verification Code', 'forgehub-email-2fa' ); ?></label>
				<input type="text" name="wpfh_e2fa_code" id="wpfh_e2fa_code" class="input" value="" size="20" autocomplete="one-time-code" inputmode="text" autofocus="autofocus" placeholder="<?php esc_attr_e( '123456', 'forgehub-email-2fa' ); ?>" />
			</p>

			<?php
			/**
			 * Allow Pro module to render "Remember this device for 30 days" checkbox and recovery code hint.
			 *
			 * @param WP_User $user Pending user object.
			 */
			do_action( 'wpfh_e2fa_otp_form_fields', $user );
			?>

			<p class="submit" style="display:flex;gap:8px;align-items:center;justify-content:space-between;">
				<button type="submit" name="wpfh_e2fa_resend" value="1" class="button button-secondary">
					<?php esc_html_e( 'Resend Code', 'forgehub-email-2fa' ); ?>
				</button>
				<input type="submit" name="wp-submit" id="wp-submit" class="button button-primary button-large" value="<?php esc_attr_e( 'Verify & Sign In', 'forgehub-email-2fa' ); ?>" />
			</p>
		</form>
		<?php
		login_footer( 'wpfh_e2fa_code' );
	}
}
