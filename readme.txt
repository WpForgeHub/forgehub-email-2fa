=== ForgeHub Two-Factor Email OTP Login ===
Contributors: wpforgehub
Tags: two-factor, 2fa, email otp, login security, authentication
Requires at least: 6.0
Tested up to: 7.1
Requires PHP: 7.4
Stable tag: 1.0.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Protect administrator logins with a 6-digit single-use email OTP code sent via wp_mail, with zero external dependencies or app setup.

== Description ==

**ForgeHub Two-Factor Email OTP Login** adds lightweight, zero-friction two-factor authentication to your login screen. Whenever an administrator signs in, their session is held pending and a cryptographically random 6-digit single-use verification code is emailed via `wp_mail()`. Login completes only after the code is verified.

### Key Features (Free Version)
* **6-Digit Single-Use Email OTP for Administrators**: Automatically intercepts administrator logins, clears the auth cookie until verified, and sends a hashed, expiring 6-digit code via `wp_mail()`.
* **Brute-Force & Expiry Controls**: Configure code expiration (2–30 minutes), maximum failed attempts (3–10), and resend cooldown (30–300 seconds).
* **Built-In Test Email Verification**: Verify that `wp_mail()` delivers to your inbox with one click before activating 2FA enforcement.
* **Customizable Email Templates**: Tailor the OTP email subject and body with `{code}`, `{site_name}`, `{user_login}`, `{expiry_minutes}`, and `{ip_address}` placeholders.
* **Emergency Bypass Safeguard**: Add `define( 'WPFH_E2FA_DISABLE', true );` in `wp-config.php` if your hosting mail server ever goes offline.
* **Zero External Dependencies**: 100% local verification with zero SaaS fees, no phone apps required, and zero frontend bloat.

### Pro Features (Separate Commercial Plugin)
Need 2FA across your entire team, shop managers, and customers, plus trusted devices and emergency backup codes? The separate commercial Pro edition is available at [WPForgeHub](https://wpforgehub.com/product/email-2fa/) and is not bundled in this free plugin:
* **All User Roles Enforcement**: Enforce Email OTP 2FA for any WordPress or WooCommerce role (Editor, Author, Shop Manager, Customer, Subscriber, and custom roles).
* **30-Day "Remember This Device" Cookie**: Let verified users trust their browser for 1–90 days (default 30) using HttpOnly, hashed selector/validator cookies with one-click device revocation.
* **8 Single-Use Recovery Codes**: Generate 8 cryptographically random backup codes (`XXXX-XXXX`) stored as one-way salted hashes, copyable or downloadable as `.txt`, and consumed immediately upon single use.

== Installation ==

1. Upload the `forgehub-email-2fa` folder to the `/wp-content/plugins/` directory.
2. Activate the plugin through the **Plugins** menu.
3. Navigate to **Settings > Email 2FA**, click **Send Test Verification Email** to verify delivery, then enable Email 2FA and save.

== Frequently Asked Questions ==

= What if my hosting server's email stops working and I get locked out? =
Add `define( 'WPFH_E2FA_DISABLE', true );` to your `wp-config.php` file via FTP or hosting file manager. Email OTP checks pause immediately so you can log in and fix your SMTP configuration.

= Does this plugin require an authenticator app or external API? =
No. It uses your site's existing `wp_mail()` delivery (including any SMTP plugin you already use) and requires zero external accounts or mobile apps.

= How are OTP codes and recovery codes stored? =
Every 6-digit OTP code is stored as a one-way salted hash (`wp_hash_password`) inside a short-lived transient and deleted immediately after verification or after reaching the maximum failed attempts. Pro recovery codes are also stored strictly as salted hashes and invalidated after a single use.

= Does it break REST API or XML-RPC requests? =
No. Login interception runs strictly on interactive `wp-login.php` sessions and skips `REST_REQUEST` and `XMLRPC_REQUEST`.

== Screenshots ==

1. ForgeHub Two-Factor Email OTP Login settings dashboard showing protection KPI cards, one-click test email verification, OTP expiry/attempt controls, and customizable email templates.

== Changelog ==

= 1.0.0 =
* Initial stable release with Administrator 6-digit Email OTP login interception, brute-force attempt limits, resend cooldown, customizable email templates, one-click test email check, emergency `WPFH_E2FA_DISABLE` bypass, and Pro All-Roles Enforcement + 30-Day Trusted Device Cookie + 8 Single-Use Recovery Codes.
