![ForgeHub Two-Factor Email OTP Login](assets/banner-1544x500.png)

# ForgeHub Two-Factor Email OTP Login

![Version](https://img.shields.io/badge/version-1.0.0-blue)
![License](https://img.shields.io/badge/license-GPLv2%20or%20later-green)
![PHP](https://img.shields.io/badge/PHP-7.4%2B-777BB4)
![WordPress](https://img.shields.io/badge/WordPress-6.0%2B-21759B)
![WP.org](https://img.shields.io/badge/WP.org-Ready-21759B)
![Freemius](https://img.shields.io/badge/Pro-Freemius-orange)
![Zero Bloat](https://img.shields.io/badge/Frontend%20JS-Zero%20Bloat-10B981)
![WCAG](https://img.shields.io/badge/Accessibility-WCAG%202.1%20AA-6366F1)

Protect administrator logins with a cryptographically random 6-digit single-use email OTP code sent via `wp_mail()`—with built-in brute-force protection, one-click email delivery testing, emergency bypass, and zero external dependencies.

## Free vs Pro

| Feature | Free | Pro |
| :--- | :---: | :---: |
| 6-digit Email OTP verification for Administrators | Yes | Yes |
| Configurable code expiry, max attempts & resend cooldown | Yes | Yes |
| One-click Test Verification Email before enabling | Yes | Yes |
| Customizable email subject & body templates | Yes | Yes |
| Emergency `WPFH_E2FA_DISABLE` wp-config safeguard | Yes | Yes |
| Enforce 2FA across all roles (Editor, Shop Manager, Customer, etc.) | — | Yes |
| 30-day "Remember this device" HttpOnly trusted cookie + revocation | — | Yes |
| 8 single-use hashed recovery codes (Copy / Download `.txt`) | — | Yes |
| Priority Support | — | Yes |

---

## 📸 Admin Preview

<p align="center">
  <img src="assets/screenshot-1.png" alt="ForgeHub Two-Factor Email OTP Login WordPress Admin Settings" width="100%" />
</p>

## Installation

1. Download the latest `forgehub-email-2fa-free.zip` from [GitHub Releases](https://github.com/WpForgeHub/forgehub-email-2fa/releases).
2. In WordPress admin, go to **Plugins > Add New > Upload Plugin** and activate.
3. Open **Settings > Email 2FA**, click **Send Test Verification Email**, then enable Email 2FA and save.

## Links

- Product Page & Pro: https://wpforgehub.com/product/email-2fa/
- Support: support@wpforgehub.com

---

## 🔗 Links & Resources

- **Plugin Page:** [https://wpforgehub.com/product/email-2fa/](https://wpforgehub.com/product/email-2fa/)
- **Documentation & Help:** [wpforgehub.com/docs](https://wpforgehub.com/docs/)
- **More Free WordPress Plugins:** [wpforgehub.com](https://wpforgehub.com/#products)
