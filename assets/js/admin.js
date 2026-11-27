(function () {
	'use strict';

	if (typeof window.wpfhE2faAdmin === 'undefined') {
		return;
	}

	var cfg = window.wpfhE2faAdmin;
	var latestCodes = [];

	function setStatus(el, text, type) {
		if (!el) {
			return;
		}
		el.textContent = text;
		el.classList.remove('is-success', 'is-error');
		if (type === 'success') {
			el.classList.add('is-success');
		} else if (type === 'error') {
			el.classList.add('is-error');
		}
	}

	function postAjax(action, extra) {
		var fd = new FormData();
		fd.append('action', action);
		fd.append('nonce', cfg.nonce);
		if (extra) {
			Object.keys(extra).forEach(function (k) {
				fd.append(k, extra[k]);
			});
		}
		return fetch(cfg.ajaxUrl, {
			method: 'POST',
			credentials: 'same-origin',
			body: fd
		}).then(function (resp) {
			return resp.json();
		});
	}

	document.addEventListener('DOMContentLoaded', function () {
		var testBtn = document.getElementById('wpfh-e2fa-test-email-btn');
		var testStatus = document.getElementById('wpfh-e2fa-test-email-status');

		if (testBtn) {
			testBtn.addEventListener('click', function () {
				testBtn.disabled = true;
				setStatus(testStatus, cfg.i18n.sending, '');
				postAjax('wpfh_e2fa_send_test_email')
					.then(function (res) {
						if (res && res.success && res.data && res.data.message) {
							setStatus(testStatus, res.data.message, 'success');
						} else {
							var errMsg = (res && res.data && res.data.message) ? res.data.message : cfg.i18n.requestFailed;
							setStatus(testStatus, errMsg, 'error');
						}
					})
					.catch(function () {
						setStatus(testStatus, cfg.i18n.requestFailed, 'error');
					})
					.finally(function () {
						testBtn.disabled = false;
					});
			});
		}

		var genBtn = document.getElementById('wpfh-e2fa-gen-codes-btn');
		var revokeBtn = document.getElementById('wpfh-e2fa-revoke-devices-btn');
		var proStatus = document.getElementById('wpfh-e2fa-pro-action-status');
		var codesBox = document.getElementById('wpfh-e2fa-codes-box');
		var codesList = document.getElementById('wpfh-e2fa-codes-list');
		var copyBtn = document.getElementById('wpfh-e2fa-copy-codes-btn');
		var downloadBtn = document.getElementById('wpfh-e2fa-download-codes-btn');

		if (genBtn) {
			genBtn.addEventListener('click', function () {
				if (!window.confirm(cfg.i18n.confirmRegen)) {
					return;
				}
				genBtn.disabled = true;
				setStatus(proStatus, cfg.i18n.generating, '');
				postAjax('wpfh_e2fa_generate_recovery_codes', {
					user_id: genBtn.getAttribute('data-user-id') || ''
				})
					.then(function (res) {
						if (res && res.success && res.data && Array.isArray(res.data.codes)) {
							latestCodes = res.data.codes;
							if (codesList) {
								codesList.textContent = latestCodes.join('\n');
							}
							if (codesBox) {
								codesBox.hidden = false;
							}
							setStatus(proStatus, res.data.message || '', 'success');
						} else {
							var errMsg = (res && res.data && res.data.message) ? res.data.message : cfg.i18n.requestFailed;
							setStatus(proStatus, errMsg, 'error');
						}
					})
					.catch(function () {
						setStatus(proStatus, cfg.i18n.requestFailed, 'error');
					})
					.finally(function () {
						genBtn.disabled = false;
					});
			});
		}

		if (revokeBtn) {
			revokeBtn.addEventListener('click', function () {
				revokeBtn.disabled = true;
				setStatus(proStatus, cfg.i18n.revoking, '');
				postAjax('wpfh_e2fa_revoke_trusted_devices', {
					user_id: revokeBtn.getAttribute('data-user-id') || ''
				})
					.then(function (res) {
						if (res && res.success && res.data && res.data.message) {
							setStatus(proStatus, res.data.message, 'success');
						} else {
							var errMsg = (res && res.data && res.data.message) ? res.data.message : cfg.i18n.requestFailed;
							setStatus(proStatus, errMsg, 'error');
						}
					})
					.catch(function () {
						setStatus(proStatus, cfg.i18n.requestFailed, 'error');
					})
					.finally(function () {
						revokeBtn.disabled = false;
					});
			});
		}

		if (copyBtn) {
			copyBtn.addEventListener('click', function () {
				if (!latestCodes.length) {
					return;
				}
				var text = latestCodes.join('\n');
				if (navigator.clipboard && navigator.clipboard.writeText) {
					navigator.clipboard.writeText(text).then(function () {
						setStatus(proStatus, cfg.i18n.copied, 'success');
					});
				}
			});
		}

		if (downloadBtn) {
			downloadBtn.addEventListener('click', function () {
				if (!latestCodes.length) {
					return;
				}
				var blob = new Blob([latestCodes.join('\n') + '\n'], { type: 'text/plain;charset=utf-8' });
				var url = URL.createObjectURL(blob);
				var a = document.createElement('a');
				a.href = url;
				a.download = cfg.i18n.downloadFilename || 'recovery-codes.txt';
				document.body.appendChild(a);
				a.click();
				document.body.removeChild(a);
				URL.revokeObjectURL(url);
			});
		}
	});
})();
