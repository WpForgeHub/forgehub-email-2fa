<?php
/**
 * Plugin Name:       ForgeHub Two-Factor Email OTP Login
 * Plugin URI:        https://wpforgehub.com/product/email-2fa/
 * Description:       Protect administrator logins with a 6-digit single-use email OTP code sent via wp_mail, with zero external dependencies or app setup.
 * Version:           1.0.0
 * Requires at least: 6.0
 * Requires PHP:      7.4
 * Author:            WPForgeHub
 * Author URI:        https://wpforgehub.com
 * License:           GPLv2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       forgehub-email-2fa
 * Domain Path:       /languages
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'WPFH_E2FA_VERSION', '1.0.0' );
define( 'WPFH_E2FA_FILE', __FILE__ );
define( 'WPFH_E2FA_PATH', plugin_dir_path( __FILE__ ) );
define( 'WPFH_E2FA_URL', plugin_dir_url( __FILE__ ) );

// <wpfh-pro-only>
/**
 * Freemius SDK helper wrapper (included only in the Pro build).
 *
 * @return object
 */
if ( ! function_exists( 'wpfh_e2fa_fs' ) ) {
	function wpfh_e2fa_fs() {
		global $wpfh_e2fa_fs;

		if ( ! isset( $wpfh_e2fa_fs ) ) {
			$fs_config = apply_filters(
				'wpfh_e2fa_fs_config',
				array(
					'id'         => get_option( 'wpfh_e2fa_fs_id', '46584' ),
					'public_key' => get_option( 'wpfh_e2fa_fs_public_key', 'pk_097d141153703afcd2523e71ea02a' ),
				)
			);
			$force_pro = defined( 'WPFH_E2FA_FORCE_PRO' ) && WPFH_E2FA_FORCE_PRO;
			$fs_path   = WPFH_E2FA_PATH . 'freemius/start.php';

			if ( ! $force_pro && ! empty( $fs_config['id'] ) && ! empty( $fs_config['public_key'] ) && file_exists( $fs_path ) ) {
				require_once $fs_path;
				$wpfh_e2fa_fs = fs_dynamic_init(
					array(
						'id'             => (string) $fs_config['id'],
						'slug'           => 'forgehub-email-2fa',
						'type'           => 'plugin',
						'public_key'     => (string) $fs_config['public_key'],
						'is_premium'     => false,
						'has_addons'     => false,
						'has_paid_plans' => true,
						'menu'           => array(
							'slug'       => 'forgehub-email-2fa',
							'first-path' => 'options-general.php?page=forgehub-email-2fa',
							'parent'     => array(
								'slug' => 'options-general.php',
							),
						),
					)
				);
				$wpfh_e2fa_fs->add_action( 'after_uninstall', 'wpfh_e2fa_uninstall_cleanup' );
			} else {
				$wpfh_e2fa_fs = new class( $force_pro ) {
					private $force_pro;

					public function __construct( $force_pro = false ) {
						$this->force_pro = (bool) $force_pro;
					}

					public function can_use_premium_code() {
						if ( $this->force_pro ) {
							return true;
						}
						// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound
						return (bool) apply_filters( 'fs_can_use_premium_code__forgehub-email-2fa', false );
					}

					public function is__premium_only() {
						return $this->can_use_premium_code();
					}

					public function is_plan( $plan ) {
						// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound
						return (bool) apply_filters( 'fs_is_plan__forgehub-email-2fa', false, $plan );
					}

					public function get_upgrade_url() {
						return 'https://wpforgehub.com/product/email-2fa/#pricing';
					}
				};
			}
		}

		return $wpfh_e2fa_fs;
	}

	wpfh_e2fa_fs();
}

/**
 * Cleanup plugin data on uninstall (Pro build via after_uninstall hook).
 *
 * @return void
 */
function wpfh_e2fa_uninstall_cleanup() {
	delete_option( 'wpfh_e2fa_settings' );
	delete_option( 'wpfh_e2fa_stats' );
	delete_option( 'wpfh_e2fa_review_nudge' );
	delete_metadata( 'user', 0, '_wpfh_e2fa_recovery_codes', '', true );
	delete_metadata( 'user', 0, '_wpfh_e2fa_trusted_devices', '', true );
}
// </wpfh-pro-only>

/**
 * Return the canonical upgrade URL.
 *
 * @return string
 */
function wpfh_e2fa_get_upgrade_url() {
	$url = 'https://wpforgehub.com/product/email-2fa/#pricing';
	// <wpfh-pro-only>
	if ( function_exists( 'wpfh_e2fa_fs' ) ) {
		$url = wpfh_e2fa_fs()->get_upgrade_url();
	}
	// </wpfh-pro-only>
	return $url;
}

/**
 * Check whether Pro features are available and licensed.
 *
 * @return bool
 */
function wpfh_e2fa_is_pro() {
	$is_pro = false;
	// <wpfh-pro-only>
	$is_pro = file_exists( WPFH_E2FA_PATH . 'includes/pro/class-wpfh-e2fa-pro.php' )
		&& function_exists( 'wpfh_e2fa_fs' )
		&& wpfh_e2fa_fs()->can_use_premium_code();
	// </wpfh-pro-only>
	return $is_pro;
}

/**
 * Main Plugin Bootstrap Class.
 */
final class WPFH_Email_2FA {

	/**
	 * Singleton instance.
	 *
	 * @var WPFH_Email_2FA|null
	 */
	private static $instance = null;

	/**
	 * Review nudge instance.
	 *
	 * @var WPFH_Review_Nudge|null
	 */
	private $review_nudge = null;

	/**
	 * Return singleton instance.
	 *
	 * @return WPFH_Email_2FA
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
		add_action( 'plugins_loaded', array( $this, 'init' ), 10 );
		add_filter( 'plugin_action_links_' . plugin_basename( WPFH_E2FA_FILE ), array( $this, 'action_links' ) );
		register_activation_hook( WPFH_E2FA_FILE, array( $this, 'on_activate' ) );
	}

	/**
	 * Initialize default options on first activation.
	 *
	 * @return void
	 */
	public function on_activate() {
		require_once WPFH_E2FA_PATH . 'includes/class-wpfh-e2fa-settings.php';
		if ( false === get_option( WPFH_E2FA_Settings::OPTION_NAME, false ) ) {
			add_option( WPFH_E2FA_Settings::OPTION_NAME, WPFH_E2FA_Settings::get_defaults() );
		}
	}

	/**
	 * Initialize plugin modules.
	 *
	 * @return void
	 */
	public function init() {
		require_once WPFH_E2FA_PATH . 'includes/class-wpfh-review-nudge.php';
		require_once WPFH_E2FA_PATH . 'includes/class-wpfh-e2fa-settings.php';
		require_once WPFH_E2FA_PATH . 'includes/class-wpfh-e2fa-otp.php';
		require_once WPFH_E2FA_PATH . 'includes/class-wpfh-e2fa-admin.php';

		$this->review_nudge = new WPFH_Review_Nudge(
			array(
				'plugin_slug'   => 'forgehub-email-2fa',
				'plugin_name'   => 'ForgeHub Two-Factor Email OTP Login',
				'option_prefix' => 'wpfh_e2fa',
				'github_url'    => 'https://github.com/WpForgeHub/forgehub-email-2fa',
				'min_actions'   => 5,
				'min_days'      => 7,
				'trigger_mode'  => 'or',
				'screens'       => array( 'settings_page_forgehub-email-2fa' ),
			)
		);
		$this->review_nudge->register();

		WPFH_E2FA_OTP::get_instance();
		WPFH_E2FA_Admin::get_instance();

		// <wpfh-pro-only>
		if ( wpfh_e2fa_is_pro() ) {
			$pro_file = WPFH_E2FA_PATH . 'includes/pro/class-wpfh-e2fa-pro.php';
			if ( file_exists( $pro_file ) ) {
				require_once $pro_file;
				WPFH_E2FA_Pro::get_instance();
			}
		}
		// </wpfh-pro-only>
	}

	/**
	 * Return review nudge instance.
	 *
	 * @return WPFH_Review_Nudge|null
	 */
	public function get_review_nudge() {
		return $this->review_nudge;
	}

	/**
	 * Add Settings and calm Priority Support & Pro links to the Plugins screen.
	 *
	 * @param array $links Existing action links.
	 * @return array
	 */
	public function action_links( $links ) {
		$settings_url = admin_url( 'options-general.php?page=forgehub-email-2fa' );
		$custom       = array(
			'<a href="' . esc_url( $settings_url ) . '">' . esc_html__( 'Settings', 'forgehub-email-2fa' ) . '</a>',
		);

		if ( ! wpfh_e2fa_is_pro() ) {
			$custom[] = '<a href="' . esc_url( wpfh_e2fa_get_upgrade_url() ) . '" target="_blank" rel="noopener noreferrer">' . esc_html__( 'Priority Support & Pro', 'forgehub-email-2fa' ) . '</a>';
		}

		return array_merge( $custom, $links );
	}
}

WPFH_Email_2FA::get_instance();
