<?php
/**
 * Core 6-digit Email OTP login interception and verification engine.
 *
 * @package ForgeHub_Email_2FA
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class WPFH_E2FA_OTP
 */
class WPFH_E2FA_OTP {

	/**
	 * Singleton instance.
	 *
	 * @var WPFH_E2FA_OTP|null
	 */
	private static $instance = null;

	/**
	 * Transient prefix for pending OTP login sessions.
	 *
	 * @var string
	 */
	const TRANSIENT_PREFIX = 'wpfh_e2fa_pending_';

	/**
	 * Login action query parameter value.
	 *
	 * @var string
	 */
	const LOGIN_ACTION = 'wpfh_e2fa_verify';

	/**
	 * Nonce action for OTP verification form.
	 *
	 * @var string
	 */
	const NONCE_ACTION = 'wpfh_e2fa_verify_otp';

	/**
	 * Return singleton instance.
	 *
	 * @return WPFH_E2FA_OTP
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
		add_action( 'login_form_' . self::LOGIN_ACTION, array( $this, 'handle_verification_request' ) );
	}

	/**
	 * Check whether 2FA is disabled globally via constant or settings.
	 *
	 * @return bool
	 */
	public function is_enabled() {
		if ( defined( 'WPFH_E2FA_DISABLE' ) && WPFH_E2FA_DISABLE ) {
			return false;
		}
		return (bool) WPFH_E2FA_Settings::get( 'enabled', false );
	}

	/**
	 * Determine whether a given user must complete Email OTP verification.
	 *
	 * Free edition enforces 2FA for administrators. Pro extends enforcement to all configured roles.
	 *
	 * @param WP_User $user Authenticated user object.
	 * @return bool
	 */
	public function user_requires_2fa( $user ) {
		if ( ! ( $user instanceof WP_User ) || empty( $user->ID ) || empty( $user->user_email ) ) {
			return false;
		}

		$roles    = is_array( $user->roles ) ? $user->roles : array();
		$required = in_array( 'administrator', $roles, true ) || user_can( $user, 'manage_options' );

		/**
		 * Filter whether a user requires Email OTP 2FA.
		 *
		 * @param bool    $required Default requirement (true for administrators).
		 * @param WP_User $user     User object.
		 */
		return (bool) apply_filters( 'wpfh_e2fa_user_requires_2fa', $required, $user );
	}

	/**
	 * Generate a cryptographically secure 6-digit numeric OTP.
	 *
	 * @return string
	 */
	public function generate_otp_code() {
		if ( function_exists( 'random_int' ) ) {
			try {
				return str_pad( (string) random_int( 0, 999999 ), 6, '0', STR_PAD_LEFT );
			} catch ( Exception $e ) {
				// Fallback to wp_rand below if OS entropy source is unavailable.
				unset( $e );
			}
		}
		return str_pad( (string) wp_rand( 0, 999999 ), 6, '0', STR_PAD_LEFT );
	}

	/**
	 * Generate a cryptographically secure pending session token.
	 *
	 * @return string
	 */
	public function generate_session_token() {
		if ( function_exists( 'random_bytes' ) ) {
			try {
				return bin2hex( random_bytes( 24 ) );
			} catch ( Exception $e ) {
				unset( $e );
			}
		}
		return wp_generate_password( 48, false, false );
	}

	/**
	 * Return transient key for a session token.
	 *
	 * @param string $token Raw session token.
	 * @return string
	 */
	private function get_transient_key( $token ) {
		return self::TRANSIENT_PREFIX . substr( hash( 'sha256', (string) $token ), 0, 32 );
	}

	/**
	 * Return client IP address safely for email context.
	 *
	 * @return string
	 */
	public function get_client_ip() {
		if ( ! empty( $_SERVER['REMOTE_ADDR'] ) ) {
			return sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) );
		}
		return 'unknown';
	}

	/**
	 * Send the 6-digit OTP code via wp_mail.
	 *
	 * @param WP_User $user User receiving the OTP.
	 * @param string  $code 6-digit numeric OTP.
	 * @return bool
	 */
	public function send_otp_email( $user, $code ) {
		$settings   = WPFH_E2FA_Settings::get_all();
		$site_name  = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		$expiry_min = (int) $settings['otp_expiry_minutes'];
		$ip_address = $this->get_client_ip();

		$replacements = array(
			'{site_name}'      => $site_name,
			'{user_login}'     => $user->user_login,
			'{code}'           => $code,
			'{expiry_minutes}' => (string) $expiry_min,
			'{ip_address}'     => $ip_address,
		);

		$subject = strtr( (string) $settings['email_subject'], $replacements );
		$body    = strtr( (string) $settings['email_body'], $replacements );

		$headers = array( 'Content-Type: text/plain; charset=UTF-8' );

		/**
		 * Filter OTP email payload before calling wp_mail.
		 *
		 * @param array   $payload Array with to, subject, body, headers.
		 * @param WP_User $user    User object.
		 * @param string  $code    6-digit OTP code.
		 */
		$payload = apply_filters(
			'wpfh_e2fa_otp_email_payload',
			array(
				'to'      => $user->user_email,
				'subject' => $subject,
				'body'    => $body,
				'headers' => $headers,
			),
			$user,
			$code
		);

		return (bool) wp_mail( $payload['to'], $payload['subject'], $payload['body'], $payload['headers'] );
	}

	/**
	 * Create a pending OTP session and send the email.
	 *
	 * @param WP_User $user        User object.
	 * @param string  $redirect_to Redirect target after login.
	 * @param bool    $rememberme  Whether user checked Remember Me on wp-login.
	 * @return array{token:string,sent:bool,expires_at:int}
	 */
	public function create_pending_challenge( $user, $redirect_to = '', $rememberme = false ) {
		$settings   = WPFH_E2FA_Settings::get_all();
		$ttl        = max( 2, (int) $settings['otp_expiry_minutes'] ) * MINUTE_IN_SECONDS;
		$token      = $this->generate_session_token();
		$code       = $this->generate_otp_code();
		$now        = time();
		$expires_at = $now + $ttl;

		$payload = array(
			'user_id'      => (int) $user->ID,
			'otp_hash'     => wp_hash_password( $code ),
			'attempts'     => 0,
			'created_at'   => $now,
			'last_sent_at' => $now,
			'expires_at'   => $expires_at,
			'redirect_to'  => $redirect_to ? esc_url_raw( $redirect_to ) : admin_url(),
			'rememberme'   => (bool) $rememberme,
		);

		set_transient( $this->get_transient_key( $token ), $payload, $ttl );

		$sent = $this->send_otp_email( $user, $code );

		return array(
			'token'      => $token,
			'sent'       => $sent,
			'expires_at' => $expires_at,
		);
	}

	/**
	 * Intercept successful WordPress logins and require 6-digit Email OTP verification.
	 *
	 * @param string  $user_login Username.
	 * @param WP_User $user       Authenticated user object.
	 * @return void
	 */
	public function intercept_login( $user_login, $user ) {
		unset( $user_login );

		if ( ! $this->is_enabled() ) {
			return;
		}

		if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
			return;
		}

		if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
			return;
		}

		if ( ! $this->user_requires_2fa( $user ) ) {
			return;
		}

		/**
		 * Allow Pro trusted device cookie to bypass OTP verification.
		 *
		 * @param bool    $is_trusted Whether the current device is trusted.
		 * @param WP_User $user       Authenticated user object.
		 */
		if ( apply_filters( 'wpfh_e2fa_is_trusted_device', false, $user ) ) {
			WPFH_E2FA_Settings::increment_stat( 'trusted_skipped' );
			return;
		}

		// Hold the session pending by clearing the auth cookie immediately.
		wp_clear_auth_cookie();

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing -- WordPress core wp-login.php handles login POST nonce/auth.
		$redirect_to = isset( $_REQUEST['redirect_to'] ) ? sanitize_url( wp_unslash( $_REQUEST['redirect_to'] ) ) : admin_url();
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing -- WordPress core wp-login.php handles login POST.
		$rememberme = ! empty( $_REQUEST['rememberme'] );

		$challenge = $this->create_pending_challenge( $user, $redirect_to, $rememberme );

		if ( ! $challenge['sent'] && WPFH_E2FA_Settings::get( 'fail_open_on_mail_error', false ) ) {
			delete_transient( $this->get_transient_key( $challenge['token'] ) );
			wp_set_auth_cookie( $user->ID, $rememberme );
			return;
		}

		$error_message = '';
		if ( ! $challenge['sent'] ) {
			$error_message = __( 'We could not send the verification email. Please check your site mail configuration or ask an administrator to verify wp_mail().', 'forgehub-email-2fa' );
		}

		$this->render_otp_screen( $user, $challenge['token'], $error_message );

		if ( ! defined( 'WPFH_TESTING' ) ) {
			exit;
		}
	}

	/**
	 * Verify a submitted OTP or recovery code against a pending session token.
	 *
	 * @param string $token           Pending login session token.
	 * @param string $submitted_code  User-entered OTP or recovery code.
	 * @param bool   $remember_device Whether user requested 30-day trusted device (Pro).
	 * @return array{ok:bool,error:string,user_id:int,redirect_to:string,method:string,expired:bool}
	 */
	public function verify_challenge( $token, $submitted_code, $remember_device = false ) {
		$key     = $this->get_transient_key( $token );
		$pending = get_transient( $key );

		if ( ! is_array( $pending ) || empty( $pending['user_id'] ) || empty( $pending['otp_hash'] ) ) {
			return array(
				'ok'          => false,
				'error'       => __( 'Your verification session has expired. Please log in again to receive a new code.', 'forgehub-email-2fa' ),
				'user_id'     => 0,
				'redirect_to' => '',
				'method'      => '',
				'expired'     => true,
			);
		}

		if ( time() > (int) $pending['expires_at'] ) {
			delete_transient( $key );
			return array(
				'ok'          => false,
				'error'       => __( 'This verification code has expired. Please log in again to request a new code.', 'forgehub-email-2fa' ),
				'user_id'     => (int) $pending['user_id'],
				'redirect_to' => '',
				'method'      => '',
				'expired'     => true,
			);
		}

		$user = get_userdata( (int) $pending['user_id'] );
		if ( ! ( $user instanceof WP_User ) ) {
			delete_transient( $key );
			return array(
				'ok'          => false,
				'error'       => __( 'Unable to locate user account. Please log in again.', 'forgehub-email-2fa' ),
				'user_id'     => 0,
				'redirect_to' => '',
				'method'      => '',
				'expired'     => true,
			);
		}

		$clean_code   = trim( (string) $submitted_code );
		$digits_only  = preg_replace( '/\s+/', '', $clean_code );
		$max_attempts = max( 3, (int) WPFH_E2FA_Settings::get( 'max_attempts', 5 ) );
		$matched      = false;
		$method       = 'otp';

		if ( preg_match( '/^\d{6}$/', $digits_only ) && wp_check_password( $digits_only, (string) $pending['otp_hash'] ) ) {
			$matched = true;
			$method  = 'otp';
		} elseif ( '' !== $clean_code ) {
			/**
			 * Allow Pro single-use recovery codes to validate the login challenge.
			 *
			 * @param bool    $is_valid   Whether recovery code matched and was consumed.
			 * @param WP_User $user       User object.
			 * @param string  $clean_code Submitted code string.
			 */
			$recovery_ok = (bool) apply_filters( 'wpfh_e2fa_verify_recovery_code', false, $user, $clean_code );
			if ( $recovery_ok ) {
				$matched = true;
				$method  = 'recovery_code';
			}
		}

		if ( ! $matched ) {
			$pending['attempts'] = (int) $pending['attempts'] + 1;
			WPFH_E2FA_Settings::increment_stat( 'failed' );

			if ( $pending['attempts'] >= $max_attempts ) {
				delete_transient( $key );
				return array(
					'ok'          => false,
					'error'       => __( 'Too many incorrect attempts. Your verification code has been invalidated. Please log in again.', 'forgehub-email-2fa' ),
					'user_id'     => (int) $user->ID,
					'redirect_to' => '',
					'method'      => '',
					'expired'     => true,
				);
			}

			$remaining_ttl = max( 60, (int) $pending['expires_at'] - time() );
			set_transient( $key, $pending, $remaining_ttl );

			$remaining_tries = $max_attempts - (int) $pending['attempts'];
			return array(
				'ok'          => false,
				'error'       => sprintf(
					/* translators: %d: number of remaining verification attempts. */
					_n(
						'Invalid verification code. You have %d attempt remaining.',
						'Invalid verification code. You have %d attempts remaining.',
						$remaining_tries,
						'forgehub-email-2fa'
					),
					$remaining_tries
				),
				'user_id'     => (int) $user->ID,
				'redirect_to' => '',
				'method'      => '',
				'expired'     => false,
			);
		}

		// Verification succeeded: delete pending token and complete login.
		delete_transient( $key );
		wp_set_auth_cookie( $user->ID, ! empty( $pending['rememberme'] ) );
		wp_set_current_user( $user->ID );

		WPFH_E2FA_Settings::increment_stat( 'verified' );
		if ( 'recovery_code' === $method ) {
			WPFH_E2FA_Settings::increment_stat( 'recovery_used' );
		}

		WPFH_Review_Nudge::track_success( 'wpfh_e2fa', 1 );

		if ( $remember_device ) {
			/**
			 * Set a Pro trusted device cookie after successful verification.
			 *
			 * @param WP_User $user Verified user object.
			 */
			do_action( 'wpfh_e2fa_set_trusted_device', $user );
		}

		/**
		 * Fires after a user successfully completes Email OTP 2FA verification.
		 *
		 * @param int    $user_id User ID.
		 * @param string $method  Verification method ('otp' or 'recovery_code').
		 */
		do_action( 'wpfh_e2fa_verified', $user->ID, $method );

		$redirect_to = ! empty( $pending['redirect_to'] )
			? wp_validate_redirect( (string) $pending['redirect_to'], admin_url() )
			: admin_url();

		return array(
			'ok'          => true,
			'error'       => '',
			'user_id'     => (int) $user->ID,
			'redirect_to' => $redirect_to,
			'method'      => $method,
			'expired'     => false,
		);
	}

	/**
	 * Handle OTP verification or resend POST submissions on wp-login.php?action=wpfh_e2fa_verify.
	 *
	 * @return void
	 */
	public function handle_verification_request() {
		if ( ! isset( $_SERVER['REQUEST_METHOD'] ) || 'POST' !== strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) ) {
			wp_safe_redirect( wp_login_url() );
			if ( ! defined( 'WPFH_TESTING' ) ) {
				exit;
			}
			return;
		}

		$nonce = isset( $_POST['wpfh_e2fa_nonce'] ) ? sanitize_text_field( wp_unslash( $_POST['wpfh_e2fa_nonce'] ) ) : '';
		if ( ! wp_verify_nonce( $nonce, self::NONCE_ACTION ) ) {
			wp_die(
				esc_html__( 'Security check failed. Please go back and log in again.', 'forgehub-email-2fa' ),
				esc_html__( 'Verification Error', 'forgehub-email-2fa' ),
				array( 'response' => 403 )
			);
		}

		$token = isset( $_POST['wpfh_e2fa_token'] ) ? sanitize_text_field( wp_unslash( $_POST['wpfh_e2fa_token'] ) ) : '';
		$key   = $this->get_transient_key( $token );

		// Handle Resend Code request.
		if ( ! empty( $_POST['wpfh_e2fa_resend'] ) ) {
			$pending = get_transient( $key );
			if ( ! is_array( $pending ) || empty( $pending['user_id'] ) ) {
				$this->render_expired_screen( __( 'Your verification session has expired. Please log in again.', 'forgehub-email-2fa' ) );
				if ( ! defined( 'WPFH_TESTING' ) ) {
					exit;
				}
				return;
			}

			$user     = get_userdata( (int) $pending['user_id'] );
			$cooldown = max( 30, (int) WPFH_E2FA_Settings::get( 'resend_cooldown', 60 ) );
			$elapsed  = time() - (int) $pending['last_sent_at'];

			if ( ! ( $user instanceof WP_User ) ) {
				$this->render_expired_screen( __( 'User session not found. Please log in again.', 'forgehub-email-2fa' ) );
				if ( ! defined( 'WPFH_TESTING' ) ) {
					exit;
				}
				return;
			}

			if ( $elapsed < $cooldown ) {
				$wait = $cooldown - $elapsed;
				$this->render_otp_screen(
					$user,
					$token,
					sprintf(
						/* translators: %d: seconds remaining before resending code. */
						__( 'Please wait %d seconds before requesting another verification code.', 'forgehub-email-2fa' ),
						$wait
					)
				);
				if ( ! defined( 'WPFH_TESTING' ) ) {
					exit;
				}
				return;
			}

			$new_code                = $this->generate_otp_code();
			$ttl                     = max( 2, (int) WPFH_E2FA_Settings::get( 'otp_expiry_minutes', 10 ) ) * MINUTE_IN_SECONDS;
			$pending['otp_hash']     = wp_hash_password( $new_code );
			$pending['attempts']     = 0;
			$pending['last_sent_at'] = time();
			$pending['expires_at']   = time() + $ttl;
			set_transient( $key, $pending, $ttl );

			$sent = $this->send_otp_email( $user, $new_code );
			if ( $sent ) {
				$this->render_otp_screen( $user, $token, '', __( 'A new 6-digit verification code has been sent to your email.', 'forgehub-email-2fa' ) );
			} else {
				$this->render_otp_screen( $user, $token, __( 'Could not send a new verification email. Please check your mail server.', 'forgehub-email-2fa' ) );
			}

			if ( ! defined( 'WPFH_TESTING' ) ) {
				exit;
			}
			return;
		}

		$submitted_code  = isset( $_POST['wpfh_e2fa_code'] ) ? sanitize_text_field( wp_unslash( $_POST['wpfh_e2fa_code'] ) ) : '';
		$remember_device = ! empty( $_POST['wpfh_e2fa_remember_device'] );

		$result = $this->verify_challenge( $token, $submitted_code, $remember_device );

		if ( $result['ok'] ) {
			wp_safe_redirect( $result['redirect_to'] );
			if ( ! defined( 'WPFH_TESTING' ) ) {
				exit;
			}
			return;
		}

		if ( ! empty( $result['expired'] ) ) {
			$this->render_expired_screen( $result['error'] );
		} else {
			$user = get_userdata( (int) $result['user_id'] );
			if ( $user instanceof WP_User ) {
				$this->render_otp_screen( $user, $token, $result['error'] );
			} else {
				$this->render_expired_screen( $result['error'] );
			}
		}

		if ( ! defined( 'WPFH_TESTING' ) ) {
			exit;
		}
	}

	/**
	 * Mask an email address for display on the login screen (e.g. a***n@example.com).
	 *
	 * @param string $email Raw email address.
	 * @return string
	 */
	public function mask_email( $email ) {
		$parts = explode( '@', (string) $email );
		if ( 2 !== count( $parts ) ) {
			return '***';
		}
		$local  = $parts[0];
		$domain = $parts[1];
		$len    = strlen( $local );

		if ( $len <= 2 ) {
			$masked_local = substr( $local, 0, 1 ) . '***';
		} else {
			$masked_local = substr( $local, 0, 1 ) . str_repeat( '*', min( 5, $len - 2 ) ) . substr( $local, -1 );
		}

		return $masked_local . '@' . $domain;
	}

	/**
	 * Render the WordPress login-styled OTP verification page.
	 *
	 * @param WP_User $user            User attempting to log in.
	 * @param string  $token           Pending session token.
	 * @param string  $error_message   Optional error message.
	 * @param string  $success_message Optional success notice.
	 * @return void
	 */
	public function render_otp_screen( $user, $token, $error_message = '', $success_message = '' ) {
		if ( ! function_exists( 'login_header' ) ) {
			require_once ABSPATH . 'wp-login.php';
		}

		$masked_email = $this->mask_email( $user->user_email );
		$action_url   = add_query_arg( 'action', self::LOGIN_ACTION, wp_login_url() );
		$wp_error     = new WP_Error();

		if ( '' !== $error_message ) {
			$wp_error->add( 'wpfh_e2fa_error', $error_message );
		}

		login_header(
			__( 'Two-Factor Email Verification', 'forgehub-email-2fa' ),
			'<p class="message">' . sprintf(
				/* translators: %s: masked email address where the verification code was sent. */
				esc_html__( 'We sent a 6-digit verification code to %s. Enter it below to complete your login.', 'forgehub-email-2fa' ),
				'<strong>' . esc_html( $masked_email ) . '</strong>'
			) . '</p>',
			$wp_error
		);

		if ( '' !== $success_message ) {
			echo '<p class="message" style="border-left-color:#16a34a;">' . esc_html( $success_message ) . '</p>';
		}
		?>
		<form name="wpfh_e2fa_form" id="wpfh_e2fa_form" action="<?php echo esc_url( $action_url ); ?>" method="post" autocomplete="off">
			<?php wp_nonce_field( self::NONCE_ACTION, 'wpfh_e2fa_nonce' ); ?>
			<input type="hidden" name="wpfh_e2fa_token" value="<?php echo esc_attr( $token ); ?>" />

			<p>
				<label for="wpfh_e2fa_code"><?php esc_html_e( 'Verification Code', 'forgehub-email-2fa' ); ?></label>
				<input
					type="text"
					name="wpfh_e2fa_code"
					id="wpfh_e2fa_code"
					class="input"
					value=""
					size="20"
					maxlength="12"
					inputmode="text"
					autocomplete="one-time-code"
					placeholder="<?php echo esc_attr__( '123456', 'forgehub-email-2fa' ); ?>"
					autofocus="autofocus"
					style="font-size:22px;letter-spacing:4px;text-align:center;"
				/>
			</p>

			<?php
			/**
			 * Allow Pro module to render Remember Device checkbox and Recovery Code hint.
			 *
			 * @param WP_User $user User attempting to log in.
			 */
			do_action( 'wpfh_e2fa_otp_form_fields', $user );
			?>

			<p class="submit">
				<input type="submit" name="wpfh_e2fa_submit" id="wp-submit" class="button button-primary button-large" value="<?php echo esc_attr__( 'Verify & Log In', 'forgehub-email-2fa' ); ?>" />
			</p>

			<p style="margin-top:16px;padding-top:12px;border-top:1px solid #dcdcde;display:flex;justify-content:space-between;align-items:center;">
				<button type="submit" name="wpfh_e2fa_resend" value="1" class="button button-secondary">
					<?php esc_html_e( 'Resend Code', 'forgehub-email-2fa' ); ?>
				</button>
				<a href="<?php echo esc_url( wp_login_url() ); ?>"><?php esc_html_e( 'Back to Login', 'forgehub-email-2fa' ); ?></a>
			</p>
		</form>
		<?php
		login_footer( 'wpfh_e2fa_code' );
	}

	/**
	 * Render an expired-session screen with a clean link back to wp-login.php.
	 *
	 * @param string $message Error message.
	 * @return void
	 */
	private function render_expired_screen( $message ) {
		if ( ! function_exists( 'login_header' ) ) {
			require_once ABSPATH . 'wp-login.php';
		}

		$wp_error = new WP_Error( 'wpfh_e2fa_expired', $message );
		login_header( __( 'Verification Expired', 'forgehub-email-2fa' ), '', $wp_error );
		?>
		<p style="text-align:center;margin-top:16px;">
			<a class="button button-primary button-large" href="<?php echo esc_url( wp_login_url() ); ?>">
				<?php esc_html_e( 'Return to Login', 'forgehub-email-2fa' ); ?>
			</a>
		</p>
		<?php
		login_footer();
	}
}
