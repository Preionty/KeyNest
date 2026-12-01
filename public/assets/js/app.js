(function ($, C, A, F, QR) {
  'use strict';

  const state = {
    csrf: '',
    user: null,
    vault: null,
    pending: null,
    key: null,
    newKey: null,
    items: [],
    view: 'dashboard',
    recoveryMode: false,
    copyTimer: null,
    copyValue: null,
    analysis: null,
    hibpEnabled: false,
    twofaFaceAvailable: false,
    faceAbort: null,
    backupCodesCache: []
  };

  const api = (action, data, method) => {
    method = method || (data !== undefined ? 'POST' : 'GET');
    const send = () => $.ajax({
      url: `api.php?action=${encodeURIComponent(action)}`,
      method,
      contentType: 'application/json',
      headers: method === 'GET' ? {} : { 'X-CSRF-Token': state.csrf },
      data: data !== undefined ? JSON.stringify(data) : undefined
    });
    const refreshCsrf = () => $.ajax({ url: 'api.php?action=csrf', method: 'GET' }).then((r) => { state.csrf = r.csrf || ''; });
    if (method === 'GET' || action === 'csrf') return send();
    const request = state.csrf ? $.Deferred().resolve().promise() : refreshCsrf();
    return request.then(() => send()).then(undefined, (xhr) => {
      if (xhr?.status !== 419 || action === 'csrf') return $.Deferred().reject(xhr).promise();
      return refreshCsrf().then(() => send());
    });
  };

  function showDialog(id) {
    const dialog = document.getElementById(id);
    if (dialog && !dialog.open) dialog.showModal();
  }
  function closeDialog(id) {
    const dialog = document.getElementById(id);
    if (dialog?.open) dialog.close();
  }

  const esc = (v) => $('<div>').text(v == null ? '' : String(v)).html();
  const toast = (message) => {
    $('#toast').text(message).addClass('show');
    clearTimeout(toast.timer);
    toast.timer = setTimeout(() => $('#toast').removeClass('show'), 5000);
  };
  const errText = (xhr) => xhr?.responseJSON?.error || (xhr?.status === 0 ? 'Cannot reach the KeyNest PHP server. Start Apache and MySQL in XAMPP, then retry.' : 'The request could not be completed.');
  const dateText = (s) => s ? new Date(String(s).replace(' ', 'T') + (String(s).includes('Z') ? '' : 'Z')).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) : '—';
  const uuid = C.uuid;

  function safeUrl(v) {
    try {
      const u = new URL(v);
      return ['https:', 'http:'].includes(u.protocol) ? u.href : '#';
    } catch (e) {
      return '#';
    }
  }

  function downloadBlob(blob, name) {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = name;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }

  function generateStrongPassword(opts = {}) {
    const len = opts.length || 18;
    const sets = [];
    if (opts.upper !== false) sets.push(opts.noAmbiguous ? 'ABCDEFGHJKLMNPQRSTUVWXYZ' : 'ABCDEFGHIJKLMNOPQRSTUVWXYZ');
    if (opts.lower !== false) sets.push(opts.noAmbiguous ? 'abcdefghijkmnopqrstuvwxyz' : 'abcdefghijklmnopqrstuvwxyz');
    if (opts.number !== false) sets.push(opts.noAmbiguous ? '23456789' : '0123456789');
    if (opts.symbol !== false) sets.push('!@#$%^&*()-_=+[]{}:,.?');
    if (!sets.length) return '';
    const randomIndex = (max) => {
      const limit = Math.floor(0x100000000 / max) * max;
      const a = new Uint32Array(1);
      do { crypto.getRandomValues(a); } while (a[0] >= limit);
      return a[0] % max;
    };
    const all = sets.join('');
    const out = [];
    for (const s of sets) out.push(s[randomIndex(s.length)]);
    while (out.length < len) out.push(all[randomIndex(all.length)]);
    for (let i = out.length - 1; i > 0; i--) {
      const j = randomIndex(i + 1);
      [out[i], out[j]] = [out[j], out[i]];
    }
    return out.join('');
  }

  function updateStrengthMeter(password, barSelector, textSelector) {
    const res = A.evaluatePassword(password || '');
    const color = res.tier === 'strong' ? '#1ea87e' : (res.tier === 'fair' ? '#d6a23e' : '#cc5252');
    $(barSelector).css({ width: `${password ? Math.max(10, res.score) : 0}%`, backgroundColor: color });
    if (textSelector) {
      $(textSelector).text(password ? `Strength: ${res.tier.toUpperCase()} (${res.score}/100 · ~${res.entropy} bits)` : '');
    }
  }

  function authNotice(message, linkText, linkHref, devOtp) {
    const box = $('#auth-notice').empty().removeClass('hidden');
    $('<p>').text(message).appendTo(box);
    if (devOtp) {
      $('<div style="margin-top:8px;padding:8px 10px;border-radius:8px;background:var(--paper);border:1px solid var(--line);font-family:monospace;font-weight:800;letter-spacing:4px">')
        .text(`Dev OTP: ${devOtp}`)
        .appendTo(box);
    }
    if (linkHref) {
      try {
        const target = new URL(linkHref, location.href);
        if (target.origin === location.origin) $('<a>').attr('href', target.href).text(linkText || 'Open link').appendTo(box);
      } catch (e) {}
    }
  }
  function clearAuthNotice() { $('#auth-notice').empty().addClass('hidden'); }

  function showAuth(screen) {
    $('#app').addClass('hidden');
    $('#auth-screen').removeClass('hidden');
    $('.auth-form').addClass('hidden');
    $('#auth-tabs').toggle(screen === 'login' || screen === 'register');
    $('.auth-tab').removeClass('active').filter(`[data-auth-tab="${screen === 'register' ? 'register' : 'login'}"]`).addClass('active');
    const formMap = {
      login: '#login-form',
      register: '#register-form',
      verify: '#verify-otp-form',
      twofa: '#twofa-form',
      forgot: '#forgot-form',
      reset: '#reset-otp-form'
    };
    $(formMap[screen] || '#login-form').removeClass('hidden');
  }

  function updateVaultStatus() {
    const unlocked = Boolean(state.key);
    $('.vault-status b').text(unlocked ? 'Vault unlocked' : 'Vault locked');
    $('.vault-status small').text(unlocked ? 'AES-256-GCM active' : 'Unlock to view your items');
    $('#lock-button').attr('title', unlocked ? 'Lock vault' : 'Unlock vault');
    $('#vault-dot').css('background', unlocked ? '#35ad89' : '#d6a23e');
  }

  function updateSidebarCounts() {
    const logins = state.items.filter((x) => x.data.kind === 'login');
    const notes = state.items.filter((x) => x.data.kind === 'note');
    const favs = state.items.filter((x) => x.data.favorite);
    $('#item-count').text(logins.length);
    $('#note-count').text(notes.length);
    $('#fav-count').text(favs.length);

    const folders = Array.from(new Set(state.items.map((x) => (x.data.folder || '').trim()).filter(Boolean))).sort();
    $('#folder-datalist').html(folders.map((f) => `<option value="${esc(f)}">`).join(''));

    const alerts = state.analysis ? (state.analysis.weakCount + state.analysis.reusedGroups + state.analysis.compromisedCount) : 0;
    $('#alert-count').text(alerts).toggleClass('hidden', alerts === 0);

    const unread = Number(state.user?.unread_notifications || 0);
    $('#notif-badge').text(unread).toggleClass('hidden', unread === 0);
    $('#nav-notif-count').text(unread).toggleClass('hidden', unread === 0);
  }

  async function refreshAnalysis() {
    if (!state.key) {
      state.analysis = null;
      updateSidebarCounts();
      return null;
    }
    state.analysis = await A.analyzeVault(state.items, { checkHibp: state.hibpEnabled });
    updateSidebarCounts();
    return state.analysis;
  }

  async function enterApp(user) {
    state.user = user;
    $('#auth-screen').addClass('hidden');
    $('#app').removeClass('hidden');
    $('#profile-avatar').text((user.name || user.email || 'K').slice(0, 1).toUpperCase());
    $('#admin-nav').toggleClass('hidden', user.role !== 'admin');
    state.view = 'dashboard';
    $('.nav-item').removeClass('active').filter('[data-view="dashboard"]').addClass('active');
    await loadVault();
  }

  async function loadVault() {
    const result = await api('vault');
    state.vault = result.vault;
    state.pending = result;
    state.key = null;
    state.items = [];
    state.analysis = null;
    updateVaultStatus();
    if (!result.vault) {
      openUnlock(true, null);
      return;
    }
    openUnlock(false, result);
    render();
  }

  function openUnlock(setup, result) {
    state.pending = result;
    state.recoveryMode = false;
    $('#unlock-title').text(setup ? 'Set up your vault' : 'Unlock your vault');
    $('#secret-label').text('Master Password');
    updateVaultStatus();
    $('#unlock-status').text(setup
      ? 'Account signed in. Create a separate Master Password to initialize your encrypted vault.'
      : 'Enter your Master Password to decrypt your vault locally in this browser.');
    $('#unlock-copy').text(setup
      ? 'Your Master Password is never sent to the server and cannot be reset by KeyNest.'
      : 'Zero-knowledge unlock: decryption happens strictly on your device.');
    $('#confirm-wrap').toggle(setup);
    $('#confirm-wrap input').prop('required', setup);
    $('#recovery-setup').toggle(setup);
    $('#unlock-form button[type=submit]').text(setup ? 'Set up vault' : 'Unlock vault');
    $('#unlock-form [name=master_password]').attr('autocomplete', setup ? 'new-password' : 'current-password').attr('placeholder', setup ? 'At least 12 characters' : 'Master Password');
    $('#unlock-error').text('');
    $('#unlock-dialog').attr('data-setup', setup ? '1' : '0');
    showDialog('unlock-dialog');
    if (!setup) {
      if (!$('#use-recovery').length) {
        $('<button id="use-recovery" class="text-button" type="button" style="display:block;margin-top:10px">Use recovery key instead</button>').insertBefore('#unlock-error');
      }
    } else {
      $('#use-recovery').remove();
    }
  }

  function showRecoverySecret(secret) {
    $('#recovery-key-value').text(secret);
    showDialog('recovery-key-dialog');
    $('#ack-recovery').off('click').on('click', function () {
      $('#recovery-key-value').empty();
      closeDialog('recovery-key-dialog');
      closeDialog('unlock-dialog');
      if (state.newKey) {
        state.key = state.newKey;
        state.newKey = null;
      }
      render();
    });
    $('#download-recovery').off('click').on('click', function () {
      const blob = new Blob([`KeyNest Vault Recovery Key\n\n${secret}\n\nKeep this secret offline. Anyone with it can decrypt your vault.\n`], { type: 'text/plain' });
      downloadBlob(blob, 'keynest-recovery-key.txt');
    });
  }

  async function decryptItems(rows) {
    const out = [];
    for (const row of rows) {
      try {
        const data = await C.decryptItem(state.key, state.user.id, row);
        out.push({ id: row.item_id, created_at: row.created_at, updated_at: row.updated_at, data });
      } catch (e) {
        console.error('Encrypted item integrity check failed:', row.item_id);
      }
    }
    state.items = out;
    await refreshAnalysis();
  }

  async function saveItem(data, silent = false) {
    const id = data.id || uuid();
    const copyData = { ...data };
    delete copyData.id;

    // Maintain encrypted password history when login password changes
    if (copyData.kind === 'login') {
      const existing = state.items.find((x) => x.id === id);
      if (existing && existing.data.password && existing.data.password !== copyData.password) {
        const hist = Array.isArray(existing.data.password_history) ? [...existing.data.password_history] : [];
        hist.unshift({ password: existing.data.password, changed_at: new Date().toISOString() });
        copyData.password_history = hist.slice(0, 6);
      } else if (existing?.data.password_history) {
        copyData.password_history = existing.data.password_history;
      }
      if (!copyData.created) {
        copyData.created = existing?.data.created || new Date().toISOString();
      }
      if (existing?.data.last_accessed_at && !copyData.last_accessed_at) {
        copyData.last_accessed_at = existing.data.last_accessed_at;
        copyData.access_count = existing.data.access_count || 0;
      }
    }

    const encrypted = await C.encryptItem(state.key, state.user.id, id, copyData);
    await api('item-save', { item_id: id, ciphertext: encrypted.ciphertext, nonce: encrypted.nonce });
    const nowIso = new Date().toISOString();
    if (state.pending) {
      const serverItem = { item_id: id, payload_ciphertext: encrypted.ciphertext, nonce: encrypted.nonce, payload_version: 1, created_at: nowIso, updated_at: nowIso };
      const idx = state.pending.items.findIndex((x) => x.item_id === id);
      if (idx < 0) state.pending.items.unshift(serverItem);
      else state.pending.items[idx] = serverItem;
    }
    const localIdx = state.items.findIndex((x) => x.id === id);
    const record = { id, created_at: localIdx >= 0 ? state.items[localIdx].created_at : nowIso, updated_at: nowIso, data: copyData };
    if (localIdx < 0) state.items.unshift(record);
    else state.items[localIdx] = record;

    await refreshAnalysis();
    if (!silent) render();
  }

  async function recordItemAccess(row) {
    if (!row || !state.key) return;
    row.data.last_accessed_at = new Date().toISOString();
    row.data.access_count = (row.data.access_count || 0) + 1;
    try {
      await saveItem({ ...row.data, id: row.id }, true);
    } catch (e) {}
  }

  async function clearClipboardIfMatching(value) {
    if (!value || !navigator.clipboard?.readText || !navigator.clipboard?.writeText) return;
    try {
      if (await navigator.clipboard.readText() === value) await navigator.clipboard.writeText('');
    } catch (e) {}
  }
  function scheduleClipboardClear(value) {
    clearTimeout(state.copyTimer);
    state.copyValue = value;
    state.copyTimer = setTimeout(() => {
      if (state.copyValue === value) {
        state.copyValue = null;
        clearClipboardIfMatching(value);
      }
    }, 30000);
  }

  function clearVaultUi() {
    ['item-dialog', 'note-dialog', 'unlock-dialog', 'recovery-key-dialog', 'face-dialog', 'totp-dialog', 'view-item-dialog'].forEach(closeDialog);
    $('#item-form,#note-form,#unlock-form').each(function () { this.reset(); });
    $('#view-item-body').empty();
    $('#login-form [name="password"]').val('');
    $('#content').empty();
    $('#recovery-key-value').empty();
    state.newKey = null;
    clearTimeout(state.copyTimer);
    const copied = state.copyValue;
    state.copyValue = null;
    clearClipboardIfMatching(copied);
  }

  function lockVault(message) {
    state.key = null;
    state.items = [];
    state.pending = null;
    state.analysis = null;
    clearVaultUi();
    updateVaultStatus();
    updateSidebarCounts();
    if (state.user) loadVault().catch(() => showAuth('login'));
    if (message) toast(message);
  }

  // Idle auto-lock based on user preference (default 5 min)
  let idleTimer;
  const resetIdle = () => {
    clearTimeout(idleTimer);
    if (state.key) {
      const mins = Math.max(1, Math.min(60, Number(state.user?.auto_lock_minutes || 5)));
      idleTimer = setTimeout(() => lockVault(`Vault auto-locked after ${mins} minute(s) of inactivity.`), mins * 60 * 1000);
    }
  };
  ['pointerdown', 'keydown', 'touchstart'].forEach((ev) => document.addEventListener(ev, resetIdle, { passive: true }));
  document.addEventListener('visibilitychange', () => {
    if (document.hidden && state.key) {
      setTimeout(() => { if (document.hidden && state.key) lockVault('Vault locked while tab was inactive.'); }, 90000);
    }
  });

  // Face Auth Modal Runner
  function openFaceCaptureModal({ title, eyebrow, description, fallbackLabel, onCapture }) {
    const compat = F.getCompatibility();
    $('#face-title').text(title || 'Face Authentication');
    $('#face-eyebrow').text(eyebrow || 'BIOMETRIC VERIFICATION');
    $('#face-desc').text(description || 'Position your face inside the guide and follow the liveness prompt.');
    $('#face-fallback-btn').text(fallbackLabel || 'Use password instead');
    $('#face-error').text('');
    $('#face-progress-bar').css('width', '0%');
    $('#face-status-text').text(compat.summary);
    $('#face-retry-btn').hide();

    if (!compat.supported) {
      $('#face-error').text(compat.summary);
      showDialog('face-dialog');
      return;
    }

    showDialog('face-dialog');
    const run = async () => {
      if (state.faceAbort) state.faceAbort.abort();
      const ctrl = new AbortController();
      state.faceAbort = ctrl;
      $('#face-error').text('');
      $('#face-retry-btn').hide();
      try {
        const result = await F.captureWithLiveness({
          videoEl: document.getElementById('face-video'),
          overlayCanvas: document.getElementById('face-overlay'),
          abortSignal: ctrl.signal,
          onStage: ({ pct, label }) => {
            $('#face-progress-bar').css('width', `${pct}%`);
            $('#face-status-text').text(label);
          }
        });
        await onCapture(result);
        closeDialog('face-dialog');
      } catch (err) {
        if (err?.message !== 'Cancelled.') {
          $('#face-error').text(err?.message || errText(err));
          $('#face-retry-btn').show();
        }
      }
    };

    $('#face-retry-btn').off('click').on('click', run);
    $('#face-close-btn, #face-fallback-btn').off('click').on('click', () => {
      state.faceAbort?.abort();
      closeDialog('face-dialog');
    });
    run();
  }

  // Auth Event Bindings
  $('.auth-tab').on('click', function () { showAuth($(this).data('auth-tab')); clearAuthNotice(); });
  $('.forgot-link').on('click', () => { showAuth('forgot'); clearAuthNotice(); });
  $('#open-otp-verify').on('click', () => {
    const email = ($('#login-form [name=email]').val() || '').trim();
    if (email) $('#verify-otp-form [name=email]').val(email);
    showAuth('verify');
    clearAuthNotice();
  });
  $('#already-have-reset-otp').on('click', () => {
    const email = ($('#forgot-form [name=email]').val() || '').trim();
    if (email) $('#reset-otp-form [name=email]').val(email);
    showAuth('reset');
    clearAuthNotice();
  });
  $('.auth-form .back-link').on('click', () => { showAuth('login'); clearAuthNotice(); });
  $('#reg-password').on('input', function () { updateStrengthMeter(this.value, '#reg-strength-bar', '#reg-strength-text'); });

  $('#register-form').on('submit', async function (e) {
    e.preventDefault();
    const f = this;
    const email = f.email.value.trim();
    try {
      const r = await api('register', { full_name: f.full_name.value, email, password: f.password.value });
      f.reset();
      updateStrengthMeter('', '#reg-strength-bar', '#reg-strength-text');
      $('#verify-otp-form [name=email]').val(r.email || email);
      showAuth('verify');
      authNotice(r.message, r.development_verification_link ? 'Or click verification link' : null, r.development_verification_link, r.development_otp);
    } catch (x) {
      if (x.status === 409 && x.responseJSON?.code === 'account_exists') {
        f.reset();
        showAuth('login');
        $('#login-form [name=email]').val(email);
      }
      authNotice(errText(x));
    }
  });

  $('#verify-otp-form').on('submit', async function (e) {
    e.preventDefault();
    const f = this;
    try {
      const r = await api('verify-email', { email: f.email.value.trim(), otp: f.otp.value.trim() });
      const verifiedEmail = f.email.value.trim();
      f.reset();
      showAuth('login');
      $('#login-form [name=email]').val(verifiedEmail);
      authNotice(r.message);
    } catch (x) {
      authNotice(errText(x));
    }
  });

  $('#login-form').on('submit', async function (e) {
    e.preventDefault();
    const f = this;
    try {
      const r = await api('login', {
        email: f.email.value,
        password: f.password.value,
        device_label: navigator.userAgentData?.platform || navigator.platform || 'Browser'
      });
      state.csrf = r.csrf || state.csrf;
      if (r.requires_2fa) {
        state.twofaFaceAvailable = Boolean(r.face_available);
        $('#twofa-face-fallback').toggleClass('hidden', !state.twofaFaceAvailable);
        f.password.value = '';
        showAuth('twofa');
        clearAuthNotice();
        return;
      }
      f.reset();
      clearAuthNotice();
      await enterApp(r.user);
    } catch (x) {
      if (x.responseJSON?.code === 'unverified_email') {
        $('#verify-otp-form [name=email]').val(x.responseJSON.email || f.email.value.trim());
        showAuth('verify');
      }
      authNotice(errText(x));
    }
  });

  $('#twofa-form').on('submit', async function (e) {
    e.preventDefault();
    const f = this;
    try {
      const r = await api('login-2fa', { code: f.code.value.trim(), trust_device: f.trust_device.checked });
      state.csrf = r.csrf || state.csrf;
      f.reset();
      clearAuthNotice();
      await enterApp(r.user);
    } catch (x) {
      authNotice(errText(x));
    }
  });

  $('#face-login-btn, #twofa-face-fallback').on('click', function () {
    const isTwofa = this.id === 'twofa-face-fallback';
    const email = ($('#login-form [name=email]').val() || '').trim();
    if (!isTwofa && !email) {
      authNotice('Enter your account email address above before starting Face Authentication.');
      return;
    }
    openFaceCaptureModal({
      title: 'Face Sign-In',
      eyebrow: 'BIOMETRIC AUTHENTICATION',
      description: 'Look at the camera and follow the liveness instruction. Raw camera images are never stored.',
      fallbackLabel: 'Use password instead',
      onCapture: async (res) => {
        const r = await api('login-face', {
          email: isTwofa ? '' : email,
          descriptor: res.descriptor,
          liveness_passed: res.liveness_passed,
          device_label: navigator.userAgentData?.platform || navigator.platform || 'Browser'
        });
        state.csrf = r.csrf || state.csrf;
        $('#login-form')[0].reset();
        $('#twofa-form')[0].reset();
        clearAuthNotice();
        await enterApp(r.user);
      }
    });
  });

  async function handleResendVerification(email) {
    if (!email) { authNotice('Enter your email address first.'); return; }
    try {
      const r = await api('resend-verification', { email });
      authNotice(r.message, r.development_verification_link ? 'Open verification link' : null, r.development_verification_link, r.development_otp);
    } catch (x) {
      authNotice(errText(x));
    }
  }
  $('#resend-verification').on('click', () => handleResendVerification(($('#login-form [name=email]').val() || '').trim()));
  $('#resend-otp-inline').on('click', () => handleResendVerification(($('#verify-otp-form [name=email]').val() || '').trim()));

  $('#forgot-form').on('submit', async function (e) {
    e.preventDefault();
    const email = this.email.value.trim();
    try {
      const r = await api('forgot-account-password', { email });
      $('#reset-otp-form [name=email]').val(email);
      showAuth('reset');
      authNotice(r.message, r.development_reset_link ? 'Or open reset page' : null, r.development_reset_link, r.development_otp);
    } catch (x) {
      authNotice(errText(x));
    }
  });

  $('#reset-otp-form').on('submit', async function (e) {
    e.preventDefault();
    const f = this;
    try {
      const r = await api('reset-account-password', {
        email: f.email.value.trim(),
        otp: f.otp.value.trim(),
        password: f.password.value
      });
      const email = f.email.value.trim();
      f.reset();
      showAuth('login');
      $('#login-form [name=email]').val(email);
      authNotice(r.message);
    } catch (x) {
      authNotice(errText(x));
    }
  });

  // Unlock / Setup Vault
  $('#unlock-form').on('submit', async function (e) {
    e.preventDefault();
    const f = this;
    const setup = $('#unlock-dialog').attr('data-setup') === '1';
    const secret = f.master_password.value;
    $('#unlock-error').text('');
    if (setup && secret !== f.confirm_password.value) {
      $('#unlock-error').text('The Master Passwords do not match.');
      return;
    }
    const submit = $('#unlock-form button[type=submit]');
    submit.prop('disabled', true).text('Deriving Argon2id key…');
    try {
      if (setup) {
        const made = await C.makeVault(state.user.id, secret);
        await api('vault', made.vaultPayload);
        await api('recovery-save', made.recoveryPayload);
        state.vault = { vault_id: made.vaultId, ...made.vaultPayload, kdf_parameters_json: JSON.stringify(made.vaultPayload.kdf_parameters) };
        state.newKey = made.dek;
        state.pending = await api('vault');
        f.reset();
        closeDialog('unlock-dialog');
        showRecoverySecret(made.recoveryKey);
      } else {
        state.key = state.recoveryMode
          ? await C.unlockRecovery(state.user.id, state.vault.vault_id, state.pending.recovery, secret)
          : await C.unlockVault(state.user.id, state.vault, secret);
        f.reset();
        closeDialog('unlock-dialog');
        await decryptItems(state.pending.items);
        resetIdle();
        render();
      }
    } catch (x) {
      $('#unlock-error').text(setup ? 'Vault setup failed. Ensure Web Crypto is supported.' : 'Incorrect Master Password or Recovery Key.');
    } finally {
      submit.prop('disabled', false).text(setup ? 'Set up vault' : (state.recoveryMode ? 'Unlock with recovery key' : 'Unlock vault'));
    }
  });

  $(document).on('click', '#use-recovery', function () {
    if (!state.pending?.recovery) {
      $('#unlock-error').text('No recovery key is configured for this vault.');
      return;
    }
    state.recoveryMode = !state.recoveryMode;
    $('#unlock-title').text(state.recoveryMode ? 'Use recovery key' : 'Unlock your vault');
    $('#unlock-copy').text(state.recoveryMode ? 'Paste the recovery key saved during vault setup.' : 'Zero-knowledge unlock: decryption happens strictly on your device.');
    $('#secret-label').text(state.recoveryMode ? 'Recovery key' : 'Master Password');
    $('#unlock-form [name=master_password]').attr('placeholder', state.recoveryMode ? 'Recovery key' : 'Master Password');
    $('#unlock-form button[type=submit]').text(state.recoveryMode ? 'Unlock with recovery key' : 'Unlock vault');
    $('#use-recovery').text(state.recoveryMode ? 'Use Master Password instead' : 'Use recovery key instead');
    $('#unlock-error').text('');
  });

  // Navigation & Topbar Actions
  function switchView(view) {
    state.view = view;
    $('.nav-item').removeClass('active').filter(`[data-view="${view}"]`).addClass('active');
    render();
  }
  $('#main-nav').on('click', '.nav-item', function () { switchView($(this).data('view')); });
  $('#profile-avatar').on('click', () => switchView('profile'));
  $('#notif-bell-btn').on('click', () => switchView('activity'));
  $('#quick-add-btn').on('click', () => {
    if (!state.key) { openUnlock(!state.vault, state.pending); return; }
    openRecordForm('login');
  });
  $('#lock-button').on('click', () => lockVault('Vault locked.'));
  $('#logout-button').on('click', async () => {
    try { await api('logout', {}); } finally {
      state.key = null; state.items = []; state.pending = null; state.user = null; state.analysis = null; state.csrf = '';
      clearVaultUi(); showAuth('login');
      api('csrf').then((r) => { state.csrf = r.csrf || ''; }).catch(() => {});
    }
  });

  // Item & Note Modals
  function openRecordForm(kind, row, prefillPassword) {
    const isNote = kind === 'note';
    if (isNote) {
      const f = $('#note-form')[0];
      f.reset();
      f.item_id.value = row?.id || '';
      f.title.value = row?.data.title || '';
      f.folder.value = row?.data.folder || '';
      f.body.value = row?.data.body || '';
      $('#note-dialog-title').text(row ? 'Edit secure note' : 'New secure note');
      showDialog('note-dialog');
      return;
    }
    const f = $('#item-form')[0];
    f.reset();
    f.item_id.value = row?.id || '';
    f.kind.value = 'login';
    for (const k of ['title', 'category', 'folder', 'url', 'username', 'email', 'password', 'notes', 'recovery_url', 'recovery_email', 'recovery_phone', 'recovery_codes']) {
      if (row?.data[k] != null) f[k].value = row.data[k];
    }
    if (prefillPassword) f.password.value = prefillPassword;
    updateStrengthMeter(f.password.value, '#item-strength-bar', '#item-strength-text');

    const hist = Array.isArray(row?.data.password_history) ? row.data.password_history : [];
    if (hist.length) {
      $('#password-history-wrap').removeClass('hidden');
      $('#password-history-list').html(hist.map((h, idx) =>
        `<div class="history-row"><code>••••••••</code><span>${esc(dateText(h.changed_at))}</span><button type="button" class="password-table-button copy-hist-pwd" data-idx="${idx}">Copy</button></div>`
      ).join(''));
      $('#password-history-list').off('click').on('click', '.copy-hist-pwd', async function () {
        const entry = hist[Number($(this).data('idx'))];
        if (!entry) return;
        await navigator.clipboard.writeText(entry.password);
        scheduleClipboardClear(entry.password);
        toast('Previous password copied.');
      });
    } else {
      $('#password-history-wrap').addClass('hidden');
      $('#password-history-list').empty();
    }
    $('#dialog-title').text(row ? 'Edit password' : 'Add password');
    showDialog('item-dialog');
  }

  $('#item-password-input').on('input', function () { updateStrengthMeter(this.value, '#item-strength-bar', '#item-strength-text'); });
  $('#inline-gen-password').on('click', () => {
    const p = generateStrongPassword({ length: 18 });
    $('#item-password-input').val(p).attr('type', 'text');
    $('#item-password-input').siblings('.reveal-field').text('Hide');
    updateStrengthMeter(p, '#item-strength-bar', '#item-strength-text');
  });

  $('#item-form').on('submit', async function (e) {
    e.preventDefault();
    const f = this;
    const existing = state.items.find((x) => x.id === f.item_id.value);
    const data = {
      kind: 'login',
      title: f.title.value.trim(),
      category: f.category.value,
      folder: f.folder.value.trim(),
      url: f.url.value.trim(),
      username: f.username.value.trim(),
      email: f.email.value.trim(),
      password: f.password.value,
      notes: f.notes.value.trim(),
      recovery_url: f.recovery_url.value.trim(),
      recovery_email: f.recovery_email.value.trim(),
      recovery_phone: f.recovery_phone.value.trim(),
      recovery_codes: f.recovery_codes.value.trim(),
      favorite: existing?.data.favorite || false,
      created: existing?.data.created || new Date().toISOString(),
      updated: new Date().toISOString()
    };
    try {
      await saveItem({ ...data, id: f.item_id.value || undefined });
      closeDialog('item-dialog');
      toast('Password saved with AES-256-GCM encryption.');
    } catch (x) {
      toast(errText(x));
    }
  });

  $('#note-form').on('submit', async function (e) {
    e.preventDefault();
    const f = this;
    const existing = state.items.find((x) => x.id === f.item_id.value);
    const data = {
      kind: 'note',
      title: f.title.value.trim(),
      folder: f.folder.value.trim(),
      body: f.body.value,
      favorite: existing?.data.favorite || false,
      created: existing?.data.created || new Date().toISOString(),
      updated: new Date().toISOString()
    };
    try {
      await saveItem({ ...data, id: f.item_id.value || undefined });
      closeDialog('note-dialog');
      toast('Secure note encrypted and saved.');
    } catch (x) {
      toast(errText(x));
    }
  });

  $('[data-close]').on('click', function () { closeDialog($(this).data('close')); });
  $(document).on('click', '.reveal-field', function () {
    const input = $(this).siblings('input');
    const show = input.attr('type') === 'password';
    input.attr('type', show ? 'text' : 'password');
    $(this).text(show ? 'Hide' : 'Show');
  });

  function pageHead(title, subtitle, action) {
    return `<div class="page-head"><div><h1>${title}</h1><p>${subtitle}</p></div>${action || ''}</div>`;
  }

  function render() {
    updateVaultStatus();
    updateSidebarCounts();
    const view = state.view;
    const titles = {
      dashboard: 'Dashboard',
      vault: 'Passwords',
      favorites: 'Favorites',
      notes: 'Secure notes',
      generator: 'Password generator',
      health: 'Security analyzer',
      recovery: 'Recovery & emergency',
      backup: 'Backup & import',
      activity: 'Activity & alerts',
      profile: 'Security & devices',
      admin: 'Admin console'
    };
    $('#page-title').text(titles[view] || 'Dashboard');

    const unlockedNotRequired = ['generator', 'activity', 'profile', 'admin'];
    if (!state.key && !unlockedNotRequired.includes(view)) {
      $('#content').html(`${pageHead('Vault locked', 'Unlock your encrypted vault to access your dashboard, passwords, and notes.')}
        <div class="empty-state">
          <div class="empty-mark">◇</div>
          <h3>Zero-Knowledge Protection Active</h3>
          <p>Your credentials are encrypted with AES-256-GCM. Unlock with your Master Password to inspect your dashboard and vault.</p>
          <button class="button primary" id="unlock-vault-view">Unlock vault</button>
        </div>`);
      $('#unlock-vault-view').on('click', () => openUnlock(!state.vault, state.pending));
      return;
    }

    if (view === 'dashboard') return renderDashboard();
    if (view === 'vault') return renderVault('login', false);
    if (view === 'favorites') return renderVault('login', true);
    if (view === 'notes') return renderVault('note', false);
    if (view === 'generator') return renderGenerator();
    if (view === 'health') return renderHealth();
    if (view === 'recovery') return renderRecovery();
    if (view === 'backup') return renderBackup();
    if (view === 'activity') return renderActivity();
    if (view === 'profile') return renderProfile();
    if (view === 'admin') return renderAdmin();
  }

  // 1. Modern SaaS Dashboard
  async function renderDashboard() {
    const logins = state.items.filter((x) => x.data.kind === 'login');
    const notes = state.items.filter((x) => x.data.kind === 'note');
    const analysis = state.analysis || await refreshAnalysis();
    const score = analysis ? analysis.overallScore : 100;
    const warningsCount = analysis ? (analysis.weakCount + analysis.reusedGroups + analysis.compromisedCount) : 0;

    const total = Math.max(1, analysis?.totalLogins || 0);
    const pctStrong = analysis?.totalLogins ? Math.round((analysis.strongCount / total) * 100) : 100;
    const pctFair = analysis?.totalLogins ? Math.round((analysis.fairCount / total) * 100) : 0;
    const pctWeak = Math.max(0, 100 - pctStrong - pctFair);

    const recentAdded = [...logins].sort((a, b) => new Date(b.data.created || b.created_at || 0) - new Date(a.data.created || a.created_at || 0)).slice(0, 5);
    const recentAccessed = logins
      .filter((x) => x.data.last_accessed_at)
      .sort((a, b) => new Date(b.data.last_accessed_at) - new Date(a.data.last_accessed_at))
      .slice(0, 5);

    const flagged = (analysis?.results || []).filter((r) => r.compromised || r.reusedCount > 1 || r.tier === 'weak').slice(0, 4);

    $('#content').html(`
      ${pageHead(`Welcome back, ${esc(state.user.name.split(' ')[0])}`, 'Real-time overview of your encrypted vault, security score, and recent account activity.')}
      <div class="quick-actions-bar">
        <button class="button primary" id="dash-add-pwd">＋ Add password</button>
        <button class="button secondary" id="dash-gen-pwd">✳ Generate password</button>
        <button class="button secondary" id="dash-add-note">▧ New secure note</button>
        <button class="button secondary" id="dash-run-audit">◉ Security analyzer</button>
      </div>

      <div class="stats-grid-4">
        <div class="stat-card">
          <div class="stat-top">Saved passwords <span class="stat-icon">▤</span></div>
          <div class="stat-value">${logins.length}</div>
          <div class="stat-sub">${logins.filter((x) => x.data.favorite).length} favorites</div>
        </div>
        <div class="stat-card">
          <div class="stat-top">Secure notes <span class="stat-icon">▧</span></div>
          <div class="stat-value">${notes.length}</div>
          <div class="stat-sub">AES-256-GCM encrypted</div>
        </div>
        <div class="stat-card">
          <div class="stat-top">Security score <span class="stat-icon">◉</span></div>
          <div class="stat-value">${score}<small style="font-size:13px;color:var(--muted)">/100</small></div>
          <div class="stat-sub">${score >= 80 ? 'Strong posture' : score >= 55 ? 'Needs tuning' : 'Action required'}</div>
        </div>
        <div class="stat-card">
          <div class="stat-top">Security warnings <span class="stat-icon">⚠</span></div>
          <div class="stat-value" style="color:${warningsCount ? 'var(--red)' : 'var(--teal)'}">${warningsCount}</div>
          <div class="stat-sub">${analysis?.weakCount || 0} weak · ${analysis?.reusedGroups || 0} reused · ${analysis?.compromisedCount || 0} compromised</div>
        </div>
      </div>

      <div class="dash-grid">
        <section class="panel">
          <div class="panel-head">
            <h3>Password strength overview</h3>
            <button class="text-button" id="dash-open-health" type="button">Full report →</button>
          </div>
          <p class="muted" style="margin-bottom:10px">Distribution across ${logins.length} saved login(s).</p>
          <div class="stacked-bar" role="img" aria-label="Password strength breakdown">
            <div class="stacked-seg-strong" style="width:${pctStrong}%"></div>
            <div class="stacked-seg-fair" style="width:${pctFair}%"></div>
            <div class="stacked-seg-weak" style="width:${pctWeak}%"></div>
          </div>
          <div class="legend-row">
            <span class="legend-item"><i class="legend-dot" style="background:#1ea87e"></i> Strong (${analysis?.strongCount || 0})</span>
            <span class="legend-item"><i class="legend-dot" style="background:#d6a23e"></i> Fair (${analysis?.fairCount || 0})</span>
            <span class="legend-item"><i class="legend-dot" style="background:#cc5252"></i> Weak (${analysis?.weakCount || 0})</span>
          </div>
        </section>

        <section class="panel">
          <div class="panel-head">
            <h3>Weak, reused &amp; compromised warnings</h3>
            <span class="score-badge ${warningsCount ? 'weak' : 'strong'}">${warningsCount ? `${warningsCount} issue(s)` : 'All clear'}</span>
          </div>
          ${flagged.length ? flagged.map((f) => `
            <div class="event-row" style="padding:9px 0">
              <div class="item-main"><b>${esc(f.title)}</b><small>${esc(f.compromised ? 'Compromised password' : f.reusedCount > 1 ? `Reused across ${f.reusedCount} accounts` : (f.reasons[0] || 'Weak password'))}</small></div>
              <button class="password-table-button dash-fix-item" data-id="${esc(f.id)}" type="button">Fix</button>
            </div>
          `).join('') : '<p class="muted" style="margin:10px 0 0">No weak, reused, or compromised passwords detected.</p>'}
        </section>

        <section class="panel">
          <div class="panel-head">
            <h3>Recently added passwords</h3>
            <button class="text-button" id="dash-view-all" type="button">View all →</button>
          </div>
          ${recentAdded.length ? recentAdded.map((x) => `
            <div class="event-row" style="padding:9px 0">
              <div class="item-icon" style="width:32px;height:32px;flex-basis:32px;font-size:12px">${esc((x.data.title || '?').slice(0, 1).toUpperCase())}</div>
              <div class="item-main"><b>${esc(x.data.title)}</b><small>${esc(x.data.email || x.data.username || 'No login ID')}</small></div>
              <button class="password-table-button dash-copy" data-id="${esc(x.id)}" type="button">Copy</button>
            </div>
          `).join('') : '<p class="muted">No passwords saved yet.</p>'}
        </section>

        <section class="panel">
          <div class="panel-head">
            <h3>Recently accessed accounts</h3>
            <span class="muted" style="margin:0">Quick launch</span>
          </div>
          ${recentAccessed.length ? recentAccessed.map((x) => `
            <div class="event-row" style="padding:9px 0">
              <div class="item-icon" style="width:32px;height:32px;flex-basis:32px;font-size:12px">${esc((x.data.title || '?').slice(0, 1).toUpperCase())}</div>
              <div class="item-main"><b>${esc(x.data.title)}</b><small>Accessed ${esc(dateText(x.data.last_accessed_at))}</small></div>
              ${x.data.url ? `<a class="password-table-button" target="_blank" rel="noopener noreferrer" href="${esc(safeUrl(x.data.url))}">Open ↗</a>` : ''}
              <button class="password-table-button dash-copy" data-id="${esc(x.id)}" type="button">Copy</button>
            </div>
          `).join('') : '<p class="muted">Copy or reveal an account password to track recently accessed accounts.</p>'}
        </section>

        <section class="panel dash-span-2">
          <div class="panel-head">
            <h3>Recent login activity</h3>
            <button class="text-button" id="dash-open-activity" type="button">Full audit log →</button>
          </div>
          <div id="dash-login-activity"><p class="muted">Loading recent sign-in activity…</p></div>
        </section>
      </div>
    `);

    $('#dash-add-pwd').on('click', () => openRecordForm('login'));
    $('#dash-gen-pwd').on('click', () => switchView('generator'));
    $('#dash-add-note').on('click', () => openRecordForm('note'));
    $('#dash-run-audit, #dash-open-health').on('click', () => switchView('health'));
    $('#dash-view-all').on('click', () => switchView('vault'));
    $('#dash-open-activity').on('click', () => switchView('activity'));

    $('#content').off('click', '.dash-copy').on('click', '.dash-copy', async function () {
      const row = state.items.find((x) => x.id === $(this).data('id'));
      if (!row) return;
      await navigator.clipboard.writeText(row.data.password || '');
      scheduleClipboardClear(row.data.password || '');
      await recordItemAccess(row);
      toast('Password copied. Clipboard clears in 30s.');
    });
    $('#content').off('click', '.dash-fix-item').on('click', '.dash-fix-item', function () {
      const row = state.items.find((x) => x.id === $(this).data('id'));
      if (row) openRecordForm('login', row, generateStrongPassword({ length: 18 }));
    });

    try {
      const ev = await api('events');
      const loginsOnly = ev.events.filter((e) => /login|2fa|face/.test(e.event_type)).slice(0, 5);
      $('#dash-login-activity').html(loginsOnly.length
        ? loginsOnly.map((e) => `<div class="event-row"><div class="event-symbol">◷</div><div><b>${esc(e.event_type.replaceAll('_', ' '))}</b><small>${esc(`${e.browser_name} · ${e.os_name}`)}${e.ip_prefix ? ` · ${esc(e.ip_prefix)}` : ''}</small></div><time>${esc(dateText(e.created_at))}</time></div>`).join('')
        : '<p class="muted">No login events recorded yet.</p>');
    } catch (e) {
      $('#dash-login-activity').html('<p class="muted">Could not load recent login activity.</p>');
    }
  }

  // 2. Vault (Passwords, Favorites, Secure Notes)
  function renderVault(kind, onlyFavorites) {
    const isNote = kind === 'note';
    const allOfKind = state.items.filter((x) => x.data.kind === kind && (!onlyFavorites || x.data.favorite));
    const folders = Array.from(new Set(allOfKind.map((x) => (x.data.folder || '').trim()).filter(Boolean))).sort();
    const title = onlyFavorites ? 'Favorite accounts' : (isNote ? 'Secure notes' : 'Password vault');
    const action = `<button class="button primary primary-action" id="add-record">＋ ${isNote ? 'New note' : 'Add password'}</button>`;

    $('#content').html(`
      ${pageHead(title, isNote ? 'Private notes encrypted with AES-256-GCM before upload.' : 'Manage, organize, and quickly copy your encrypted website logins.', action)}
      <div class="search-row">
        <div class="search"><input id="record-search" placeholder="Search by service, URL, username, email, folder…" autocomplete="off"></div>
        ${!isNote ? `<select class="filter-select" id="category-filter"><option value="">All categories</option><option>Personal</option><option>Work</option><option>Finance</option><option>Shopping</option><option>Social</option><option>Development</option><option>Email</option><option>Other</option></select>` : ''}
        <select class="filter-select" id="folder-filter"><option value="">All folders</option>${folders.map((f) => `<option value="${esc(f)}">${esc(f)}</option>`).join('')}</select>
      </div>
      <div class="item-list" id="record-list">
        ${allOfKind.length
          ? (isNote ? allOfKind.map((x) => noteCardMarkup(x)).join('') : passwordTableMarkup(allOfKind))
          : `<div class="empty-state"><div class="empty-mark">${isNote ? '▧' : '▤'}</div><h3>${onlyFavorites ? 'No favorites yet' : (isNote ? 'No secure notes yet' : 'Your vault is ready')}</h3><p>${isNote ? 'Save private API keys, Wi-Fi codes, or confidential notes.' : 'Add your first encrypted login or import a CSV from Backup & import.'}</p><button class="button secondary" id="empty-add">${isNote ? 'Create a note' : 'Add password'}</button></div>`}
      </div>
    `);

    $('#add-record, #empty-add').on('click', () => openRecordForm(kind));
    $('#record-search, #category-filter, #folder-filter').on('input change', () => {
      const q = ($('#record-search').val() || '').toLowerCase();
      const cat = $('#category-filter').val() || '';
      const folder = $('#folder-filter').val() || '';
      $('#record-list [data-id]').each(function () {
        const row = state.items.find((x) => x.id === $(this).data('id'));
        const d = row?.data || {};
        const matchQ = !q || `${d.title || ''} ${d.url || ''} ${d.username || ''} ${d.email || ''} ${d.folder || ''} ${d.category || ''} ${d.notes || ''} ${d.body || ''}`.toLowerCase().includes(q);
        const matchCat = !cat || d.category === cat;
        const matchFolder = !folder || (d.folder || '') === folder;
        $(this).toggle(matchQ && matchCat && matchFolder);
      });
    });

    $('#record-list').on('click', '.view-record', async function () {
      const row = state.items.find((x) => x.id === $(this).closest('[data-id]').data('id'));
      if (!row) return;
      const d = row.data;
      const evalRes = A.evaluatePassword(d.password || '', d);
      $('#view-item-category').text(`${d.category || 'Personal'}${d.folder ? ` · ${d.folder}` : ''}`);
      $('#view-item-title').text(d.title || 'Untitled');
      const copyField = (label, val, secret = false) => val ? `
        <div class="event-row" style="padding:10px 0">
          <div class="item-main">
            <small style="margin:0">${esc(label)}</small>
            <b class="view-val" style="font-family:${secret ? 'monospace' : 'inherit'};margin-top:3px">${secret ? '••••••••••••' : esc(val)}</b>
          </div>
          ${secret ? `<button type="button" class="password-table-button view-toggle-secret" data-secret="${esc(val)}">Show</button>` : ''}
          <button type="button" class="password-table-button view-copy-val" data-copy="${esc(val)}" data-secret="${secret ? '1' : '0'}">Copy</button>
        </div>` : '';
      $('#view-item-body').html(`
        <div style="margin-bottom:10px"><span class="score-badge ${evalRes.tier}">Strength: ${evalRes.score}/100 (${evalRes.tier})</span></div>
        ${copyField('Website URL', d.url)}
        ${copyField('Username', d.username)}
        ${copyField('Email', d.email)}
        ${copyField('Password', d.password, true)}
        ${d.notes ? `<div class="history-box" style="margin-top:10px"><b>Private notes</b><p style="margin:6px 0 0;font-size:12px;white-space:pre-wrap">${esc(d.notes)}</p></div>` : ''}
        ${d.recovery_url || d.recovery_email || d.recovery_phone || d.recovery_codes ? `<div class="history-box" style="margin-top:10px"><b>Recovery details</b><small style="display:block;margin-top:4px">${esc([d.recovery_url, d.recovery_email, d.recovery_phone, d.recovery_codes].filter(Boolean).join(' · '))}</small></div>` : ''}
        <p class="form-hint">Updated ${esc(dateText(d.updated))}${d.last_accessed_at ? ` · Last accessed ${esc(dateText(d.last_accessed_at))}` : ''}</p>
      `);
      $('#view-item-body').off('click').on('click', '.view-toggle-secret', function () {
        const shown = $(this).text() === 'Hide';
        $(this).text(shown ? 'Show' : 'Hide');
        $(this).siblings('.item-main').find('.view-val').text(shown ? '••••••••••••' : $(this).data('secret'));
      }).on('click', '.view-copy-val', async function () {
        const v = String($(this).data('copy') || '');
        await navigator.clipboard.writeText(v);
        if ($(this).data('secret') === 1 || $(this).data('secret') === '1') scheduleClipboardClear(v);
        toast('Copied to clipboard.');
      });
      $('#view-item-edit-btn').off('click').on('click', () => {
        closeDialog('view-item-dialog');
        openRecordForm('login', row);
      });
      await recordItemAccess(row);
      showDialog('view-item-dialog');
    });
    $('#record-list').on('click', '.copy-username', async function () {
      const row = state.items.find((x) => x.id === $(this).closest('[data-id]').data('id'));
      if (!row) return;
      const loginId = row.data.username || row.data.email || '';
      if (!loginId) { toast('No username or email saved.'); return; }
      await navigator.clipboard.writeText(loginId);
      toast('Login ID copied.');
    });
    $('#record-list').on('click', '.edit-record', function () {
      const row = state.items.find((x) => x.id === $(this).closest('[data-id]').data('id'));
      if (row) openRecordForm(kind, row);
    });
    $('#record-list').on('click', '.delete-record', async function () {
      const id = $(this).closest('[data-id]').data('id');
      if (!confirm('Permanently delete this encrypted item?')) return;
      try {
        await api('item-delete', { item_id: id });
        state.items = state.items.filter((x) => x.id !== id);
        if (state.pending) state.pending.items = state.pending.items.filter((x) => x.item_id !== id);
        await refreshAnalysis();
        render();
        toast('Item deleted.');
      } catch (x) {
        toast(errText(x));
      }
    });
    $('#record-list').on('click', '.toggle-favorite', async function () {
      const row = state.items.find((x) => x.id === $(this).closest('[data-id]').data('id'));
      if (!row) return;
      try {
        row.data.favorite = !row.data.favorite;
        await saveItem({ ...row.data, id: row.id });
        toast(row.data.favorite ? 'Added to favorites.' : 'Removed from favorites.');
      } catch (x) {
        toast(errText(x));
      }
    });
    $('#record-list').on('click', '.copy-password', async function () {
      const row = state.items.find((x) => x.id === $(this).closest('[data-id]').data('id'));
      if (!row) return;
      try {
        const val = isNote ? (row.data.body || '') : (row.data.password || '');
        await navigator.clipboard.writeText(val);
        scheduleClipboardClear(val);
        await recordItemAccess(row);
        toast(isNote ? 'Note copied. Clipboard clears in 30s.' : 'Password copied. Clipboard clears in 30s.');
      } catch (e) {
        toast('Clipboard access is unavailable.');
      }
    });
    $('#record-list').on('click', '.reveal-password', async function () {
      const row = state.items.find((x) => x.id === $(this).closest('[data-id]').data('id'));
      if (!row) return;
      const shown = $(this).attr('aria-pressed') === 'true';
      $(this).attr('aria-pressed', shown ? 'false' : 'true').text(shown ? 'Show' : 'Hide');
      $(this).siblings('.password-display').text(shown ? '••••••••' : (row.data.password || 'No password'));
      if (!shown) await recordItemAccess(row);
    });
  }

  function passwordTableMarkup(records) {
    return `<div class="password-table-wrap"><table class="password-table">
      <thead><tr><th>Service &amp; URL</th><th>Username / Email</th><th>Password</th><th>Category &amp; Folder</th><th>Actions</th></tr></thead>
      <tbody>${records.map((x) => {
        const d = x.data;
        const evalRes = A.evaluatePassword(d.password || '', d);
        return `<tr class="password-row" data-id="${esc(x.id)}">
          <td><div class="password-service"><strong>${esc(d.title || 'Untitled')}</strong><small>${d.url ? `<a target="_blank" rel="noopener noreferrer" href="${esc(safeUrl(d.url))}">${esc(d.url)} ↗</a>` : 'No URL'}</small></div></td>
          <td><div class="password-service"><strong>${esc(d.username || d.email || '—')}</strong>${d.username && d.email ? `<small>${esc(d.email)}</small>` : ''}${d.username || d.email ? `<button type="button" class="text-button copy-username" style="font-size:10px;margin-top:2px">Copy ID</button>` : ''}</div></td>
          <td><div class="password-cell"><span class="password-display">••••••••</span><button type="button" class="password-table-button reveal-password" aria-pressed="false">Show</button><button type="button" class="password-table-button copy-password">Copy</button></div></td>
          <td><span class="item-category">${esc(d.category || 'Personal')}</span>${d.folder ? ` <span class="mini-tag">${esc(d.folder)}</span>` : ''} <span class="score-badge ${evalRes.tier}">${evalRes.tier}</span></td>
          <td><div class="password-actions"><button type="button" class="icon-button view-record" title="View details">👁</button><button type="button" class="icon-button toggle-favorite" title="Favorite">${d.favorite ? '★' : '☆'}</button><button type="button" class="icon-button edit-record" title="Edit">✎</button><button type="button" class="icon-button delete-record danger" title="Delete">×</button></div></td>
        </tr>`;
      }).join('')}</tbody></table></div>`;
  }

  function noteCardMarkup(x) {
    const d = x.data;
    return `<article class="item-card" data-id="${esc(x.id)}">
      <div class="item-icon">▧</div>
      <div class="item-main"><b>${esc(d.title)}</b><small>${esc((d.body || '').slice(0, 90))}</small></div>
      ${d.folder ? `<span class="mini-tag">${esc(d.folder)}</span>` : ''}
      <button class="icon-button toggle-favorite" title="Favorite">${d.favorite ? '★' : '☆'}</button>
      <button class="icon-button copy-password" title="Copy note">⧉</button>
      <button class="icon-button edit-record" title="Edit">✎</button>
      <button class="icon-button delete-record danger" title="Delete">×</button>
    </article>`;
  }

  // 3. Password Generator
  function renderGenerator() {
    $('#content').html(`
      ${pageHead('Password generator', 'Create cryptographically strong passwords locally with window.crypto.getRandomValues().')}
      <div class="generator-layout">
        <section class="panel">
          <h3>Generated password</h3>
          <p class="muted">Never transmitted until you encrypt and save it to your vault.</p>
          <div class="generated-password"><input id="generated-value" readonly><button class="button secondary copy-button" id="generate-copy">Copy</button></div>
          <div class="mini-meter" style="margin-top:12px"><span id="gen-strength-bar"></span></div>
          <small id="gen-strength-text" style="display:block;margin-top:6px;color:var(--muted)"></small>
          <div class="range-line"><span class="muted" style="margin:0">Length</span><input id="gen-length" type="range" min="8" max="64" value="20"><span class="range-value" id="gen-length-value">20</span></div>
          <div class="check-grid">
            <label class="check-option"><input type="checkbox" id="gen-upper" checked> Uppercase (A–Z)</label>
            <label class="check-option"><input type="checkbox" id="gen-lower" checked> Lowercase (a–z)</label>
            <label class="check-option"><input type="checkbox" id="gen-number" checked> Numbers (0–9)</label>
            <label class="check-option"><input type="checkbox" id="gen-symbol" checked> Symbols (!@#…)</label>
            <label class="check-option"><input type="checkbox" id="gen-ambiguous"> Exclude ambiguous (0/O, 1/l/I)</label>
          </div>
          <div class="modal-actions">
            <button class="button secondary" id="generate-again">Regenerate</button>
            <button class="button primary" id="save-generated" ${state.key ? '' : 'disabled'}>Save to vault</button>
          </div>
          ${state.key ? '' : '<p class="form-hint">Unlock your vault to save this password directly.</p>'}
        </section>
        <aside class="panel">
          <h3>Best practices</h3>
          <p class="muted">Use 16+ unique characters per account. Never reuse passwords across email, banking, and social accounts.</p>
          <div class="recovery-callout"><b>Zero-knowledge generation</b><span>Generated strictly in browser memory with uniform rejection sampling.</span></div>
        </aside>
      </div>
    `);

    const runGen = () => {
      const p = generateStrongPassword({
        length: Number($('#gen-length').val()),
        upper: $('#gen-upper').prop('checked'),
        lower: $('#gen-lower').prop('checked'),
        number: $('#gen-number').prop('checked'),
        symbol: $('#gen-symbol').prop('checked'),
        noAmbiguous: $('#gen-ambiguous').prop('checked')
      });
      if (!p) { toast('Select at least one character type.'); return; }
      $('#generated-value').val(p);
      updateStrengthMeter(p, '#gen-strength-bar', '#gen-strength-text');
    };
    $('#generate-again, #gen-upper, #gen-lower, #gen-number, #gen-symbol, #gen-ambiguous').on('click change', runGen);
    $('#gen-length').on('input', function () { $('#gen-length-value').text(this.value); runGen(); });
    $('#generate-copy').on('click', async () => {
      const p = $('#generated-value').val();
      await navigator.clipboard.writeText(p);
      scheduleClipboardClear(p);
      toast('Copied. Clipboard clears in 30s.');
    });
    $('#save-generated').on('click', () => {
      const p = $('#generated-value').val();
      switchView('vault');
      openRecordForm('login', null, p);
    });
    runGen();
  }

  // 4. Intelligent Password Security Analyzer
  async function renderHealth() {
    $('#content').html(`${pageHead('Password security analyzer', 'Detect weak, reused, and compromised passwords with local entropy analysis and privacy-preserving k-anonymity.')}<p class="muted">Analyzing vault…</p>`);
    const report = await refreshAnalysis();
    const renderFindings = (filter = 'all') => {
      const list = report.results.filter((r) => {
        if (filter === 'weak') return r.tier === 'weak';
        if (filter === 'reused') return r.reusedCount > 1;
        if (filter === 'compromised') return r.compromised;
        return true;
      });
      $('#analyzer-findings').html(list.length ? list.map((r) => `
        <div class="finding-card">
          <div class="finding-meta">
            <b>${esc(r.title)} <span class="score-badge ${r.tier}">${r.score}/100 · ${r.tier}</span></b>
            <small>${esc(r.username || 'No login ID')} · ${r.entropy} bits entropy</small>
            <div class="tag-row">
              ${r.compromised ? `<span class="mini-tag sev-critical">Compromised (${r.breachCount.toLocaleString()} exposures)</span>` : ''}
              ${r.reusedCount > 1 ? `<span class="mini-tag sev-warning">Reused (${r.reusedCount}×)</span>` : ''}
              ${r.isOld ? '<span class="mini-tag">Older than 6 months</span>' : ''}
              ${r.reasons.map((rs) => `<span class="mini-tag">${esc(rs)}</span>`).join('')}
            </div>
          </div>
          <button class="button secondary fix-finding" data-id="${esc(r.id)}" type="button">Update password</button>
        </div>
      `).join('') : '<p class="muted">No accounts match this filter.</p>');
    };

    $('#content').html(`
      ${pageHead('Password security analyzer', 'Inspect password strength, reuse, and breach exposure without sending plaintext passwords.', `<button class="button primary" id="run-hibp-btn">${state.hibpEnabled ? '↻ Re-check k-Anonymity Breaches' : '◉ Run Privacy Breach Check'}</button>`)}
      <div class="stats-grid-4">
        <div class="stat-card"><div class="stat-top">Security score</div><div class="stat-value">${report.overallScore}<small style="font-size:13px;color:var(--muted)">/100</small></div><div class="stat-sub">${report.totalLogins} analyzed logins</div></div>
        <div class="stat-card"><div class="stat-top">Weak passwords</div><div class="stat-value" style="color:${report.weakCount ? 'var(--red)' : 'var(--teal)'}">${report.weakCount}</div><div class="stat-sub">Low entropy or short</div></div>
        <div class="stat-card"><div class="stat-top">Reused groups</div><div class="stat-value" style="color:${report.reusedGroups ? 'var(--gold)' : 'var(--teal)'}">${report.reusedGroups}</div><div class="stat-sub">${report.reusedItems} affected accounts</div></div>
        <div class="stat-card"><div class="stat-top">Compromised</div><div class="stat-value" style="color:${report.compromisedCount ? 'var(--red)' : 'var(--teal)'}">${report.compromisedCount}</div><div class="stat-sub">${report.onlineChecked ? 'Offline + HIBP k-anon' : 'Local breach dataset'}</div></div>
      </div>

      ${report.onlineError ? `<div class="warning-callout" style="margin-bottom:16px">${esc(report.onlineError)}</div>` : ''}

      <div class="two-col" style="margin-bottom:18px">
        <section class="panel">
          <h3>Recommendations</h3>
          ${report.recommendations.map((rec) => `<div class="event-row"><span class="score-badge sev-${esc(rec.severity)}">${esc(rec.severity)}</span><div>${esc(rec.text)}</div></div>`).join('')}
        </section>
        <aside class="panel">
          <h3>How privacy-preserving checks work</h3>
          <p class="muted">Strength and reuse checks run 100% locally. When you click <b>Run Privacy Breach Check</b>, KeyNest hashes each password with SHA-1 in your browser and sends <b>only the first 5 characters</b> to the Have I Been Pwned k-Anonymity API — your passwords never leave your device.</p>
        </aside>
      </div>

      <section class="panel">
        <div class="panel-head"><h3>Account breakdown</h3></div>
        <div class="filter-pills">
          <button class="filter-chip active" data-filter="all">All (${report.results.length})</button>
          <button class="filter-chip" data-filter="weak">Weak (${report.weakCount})</button>
          <button class="filter-chip" data-filter="reused">Reused (${report.reusedItems})</button>
          <button class="filter-chip" data-filter="compromised">Compromised (${report.compromisedCount})</button>
        </div>
        <div id="analyzer-findings"></div>
      </section>
    `);

    renderFindings('all');
    $('.filter-chip').on('click', function () {
      $('.filter-chip').removeClass('active');
      $(this).addClass('active');
      renderFindings($(this).data('filter'));
    });
    $('#run-hibp-btn').on('click', async () => {
      state.hibpEnabled = true;
      await renderHealth();
      toast('Privacy-preserving k-anonymity breach check completed.');
    });
    $('#analyzer-findings').on('click', '.fix-finding', function () {
      const row = state.items.find((x) => x.id === $(this).data('id'));
      if (row) openRecordForm('login', row, generateStrongPassword({ length: 18 }));
    });
  }

  // 5. Recovery & Emergency Access
  async function renderRecovery() {
    const logins = state.items.filter((x) => x.data.kind === 'login');
    $('#content').html(`
      ${pageHead('Recovery & emergency access', 'Manage your Master Recovery Key, per-account recovery details, and trusted emergency contacts.')}
      <div class="dash-grid">
        <section class="panel">
          <h3>Master Vault Recovery Key</h3>
          <p class="muted">Rotate your recovery key if you lost your previous copy. Requires your current Master Password.</p>
          <form id="regen-recovery-form">
            <label>Current Master Password<input type="password" name="master_password" required></label>
            <button class="button primary" type="submit">Generate new recovery key</button>
          </form>
        </section>

        <section class="panel">
          <h3>Add trusted emergency contact</h3>
          <p class="muted">Designate someone you trust to request emergency access after a mandatory waiting period.</p>
          <form id="emergency-add-form">
            <label>Contact name<input name="contact_name" required minlength="2" maxlength="120" placeholder="Jane Doe"></label>
            <label>Contact email (KeyNest account)<input name="contact_email" type="email" required placeholder="trusted@example.com"></label>
            <label>Waiting period (hours)<select name="wait_hours"><option value="24">24 hours</option><option value="48" selected>48 hours</option><option value="72">72 hours</option><option value="168">7 days</option></select></label>
            <label>Emergency handoff note (optional)<input name="handoff_note" placeholder="Encrypted offline instructions"></label>
            <label>Handoff passphrase (share offline with contact)<input name="handoff_passphrase" type="password" minlength="8" placeholder="Optional passphrase to encrypt handoff"></label>
            <button class="button primary" type="submit">Save emergency contact</button>
          </form>
        </section>

        <section class="panel dash-span-2">
          <h3>Trusted emergency contacts &amp; requests</h3>
          <div id="emergency-lists"><p class="muted">Loading emergency access records…</p></div>
        </section>

        <section class="panel dash-span-2">
          <h3>Per-account recovery directory</h3>
          <div class="item-list">
            ${logins.length ? logins.map((x) => `
              <article class="item-card">
                <div class="item-icon">⌁</div>
                <div class="item-main"><b>${esc(x.data.title)}</b><small>${esc(x.data.recovery_url || x.data.recovery_email || 'No recovery metadata saved.')}</small></div>
                ${x.data.recovery_url ? `<a class="button secondary" target="_blank" rel="noopener noreferrer" href="${esc(safeUrl(x.data.recovery_url))}">Recovery page ↗</a>` : ''}
                <button class="icon-button edit-recovery-item" data-id="${esc(x.id)}" title="Edit">✎</button>
              </article>
            `).join('') : '<p class="muted">No saved logins yet.</p>'}
          </div>
        </section>
      </div>
    `);

    $('#regen-recovery-form').on('submit', async function (e) {
      e.preventDefault();
      try {
        const res = await C.regenerateRecoveryKey(state.user.id, state.vault, this.master_password.value);
        await api('recovery-save', res.recoveryPayload);
        state.pending = await api('vault');
        this.reset();
        showRecoverySecret(res.recoveryKey);
        toast('New recovery key generated.');
      } catch (err) {
        toast('Current Master Password did not match.');
      }
    });

    const loadEmergency = async () => {
      try {
        const res = await api('emergency-list');
        const outHtml = res.outgoing.length ? res.outgoing.map((c) => `
          <div class="event-row">
            <div class="event-symbol">⌁</div>
            <div>
              <b>${esc(c.contact_name)} (${esc(c.contact_email)})</b>
              <small>Status: <b>${esc(c.status)}</b> · Wait: ${c.wait_hours}h${c.grant_after ? ` · Grant after: ${esc(dateText(c.grant_after))}` : ''}</small>
            </div>
            ${c.status === 'requested' ? `<button class="button secondary em-respond" data-id="${c.emergency_id}" data-dec="approved">Approve</button><button class="button secondary em-respond danger" data-id="${c.emergency_id}" data-dec="rejected">Reject</button>` : ''}
            <button class="button secondary em-delete danger" data-id="${c.emergency_id}">Remove</button>
          </div>
        `).join('') : '<p class="muted">No outgoing emergency contacts configured.</p>';

        const inHtml = res.incoming.length ? res.incoming.map((c) => `
          <div class="event-row">
            <div class="event-symbol">⚑</div>
            <div>
              <b>From ${esc(c.owner_name)} (${esc(c.owner_email)})</b>
              <small>Status: <b>${esc(c.status)}</b> · Wait: ${c.wait_hours}h${c.grant_after ? ` · Ready: ${esc(dateText(c.grant_after))}` : ''}</small>
            </div>
            ${c.status === 'active' || c.status === 'rejected' ? `<button class="button primary em-request" data-id="${c.emergency_id}">Request access</button>` : ''}
            ${c.status === 'approved' ? `<button class="button primary em-claim" data-id="${c.emergency_id}">View handoff</button>` : ''}
          </div>
        `).join('') : '<p class="muted">No one has designated you as an emergency contact.</p>';

        $('#emergency-lists').html(`<h4 style="margin:6px 0">Your designated contacts</h4>${outHtml}<h4 style="margin:18px 0 6px">Incoming emergency designations</h4>${inHtml}`);
      } catch (x) {
        $('#emergency-lists').html(`<p class="muted">${esc(errText(x))}</p>`);
      }
    };
    await loadEmergency();

    $('#emergency-add-form').on('submit', async function (e) {
      e.preventDefault();
      const f = this;
      try {
        let encrypted_handoff = '';
        let handoff_nonce = '';
        if (f.handoff_note.value.trim() && f.handoff_passphrase.value) {
          const enc = await C.encryptWithPassphrase(f.handoff_passphrase.value, { note: f.handoff_note.value.trim() }, 'keynest-emergency:v1');
          encrypted_handoff = enc.envelope;
          handoff_nonce = enc.nonce;
        }
        await api('emergency-save', {
          contact_name: f.contact_name.value.trim(),
          contact_email: f.contact_email.value.trim(),
          wait_hours: Number(f.wait_hours.value),
          encrypted_handoff,
          handoff_nonce
        });
        f.reset();
        await loadEmergency();
        toast('Emergency contact saved.');
      } catch (x) {
        toast(errText(x));
      }
    });

    $('#emergency-lists').on('click', '.em-delete', async function () {
      await api('emergency-delete', { emergency_id: Number($(this).data('id')) });
      await loadEmergency();
      toast('Emergency contact removed.');
    });
    $('#emergency-lists').on('click', '.em-respond', async function () {
      await api('emergency-respond', { emergency_id: Number($(this).data('id')), decision: $(this).data('dec') });
      await loadEmergency();
      toast('Emergency request updated.');
    });
    $('#emergency-lists').on('click', '.em-request', async function () {
      try {
        const r = await api('emergency-request', { emergency_id: Number($(this).data('id')) });
        await loadEmergency();
        toast(r.message);
      } catch (x) { toast(errText(x)); }
    });
    $('#emergency-lists').on('click', '.em-claim', async function () {
      try {
        const r = await api('emergency-claim', { emergency_id: Number($(this).data('id')) });
        if (!r.encrypted_handoff) {
          toast('Emergency access granted (no encrypted handoff note attached).');
          return;
        }
        const pass = prompt('Enter the offline handoff passphrase shared by the vault owner:');
        if (!pass) return;
        const dec = await C.decryptWithPassphrase(pass, r.encrypted_handoff, r.handoff_nonce, 'keynest-emergency:v1');
        alert(`Emergency Handoff Note:\n\n${dec.note}`);
      } catch (x) {
        toast('Could not decrypt handoff note. Check the passphrase.');
      }
    });
    $('.edit-recovery-item').on('click', function () {
      const row = state.items.find((r) => r.id === $(this).data('id'));
      if (row) openRecordForm('login', row);
    });
  }

  // 6. Backup & CSV Import/Export
  function parseCsv(text) {
    const rows = [];
    let cur = [], val = '', inQuotes = false;
    for (let i = 0; i < text.length; i++) {
      const ch = text[i];
      if (inQuotes) {
        if (ch === '"' && text[i + 1] === '"') { val += '"'; i++; }
        else if (ch === '"') inQuotes = false;
        else val += ch;
      } else {
        if (ch === '"') inQuotes = true;
        else if (ch === ',') { cur.push(val); val = ''; }
        else if (ch === '\n' || ch === '\r') {
          if (ch === '\r' && text[i + 1] === '\n') i++;
          cur.push(val); val = '';
          if (cur.some((c) => c.trim() !== '')) rows.push(cur);
          cur = [];
        } else val += ch;
      }
    }
    if (val || cur.length) { cur.push(val); rows.push(cur); }
    return rows;
  }

  function renderBackup() {
    $('#content').html(`
      ${pageHead('Backup, import & export', 'Create portable AES-256-GCM backups or import credentials from standard CSV exports.')}
      <div class="two-col">
        <section class="panel">
          <h3>Encrypted vault backup (.keynest)</h3>
          <p class="muted">AES-256-GCM encrypted in your browser using your vault key. Safe to store offline.</p>
          <div class="modal-actions" style="justify-content:flex-start">
            <button class="button primary" id="export-backup">Download encrypted backup</button>
          </div>
          <hr style="border:0;border-top:1px solid var(--line);margin:20px 0">
          <h3>Restore encrypted backup</h3>
          <p class="muted">Verify and restore an encrypted <code>.keynest</code> backup to this vault.</p>
          <input id="backup-file" type="file" accept="application/json,.keynest" style="font-size:12px">
          <div class="modal-actions" style="justify-content:flex-start"><button class="button secondary" id="import-backup">Validate &amp; restore</button></div>
        </section>

        <section class="panel">
          <h3>Import / Export CSV</h3>
          <p class="muted">Import logins from Chrome, Edge, Bitwarden, or CSV (<code>title,url,username,email,password,category,folder,notes</code>). Every item is encrypted locally before upload.</p>
          <input id="csv-file" type="file" accept=".csv,text/csv" style="font-size:12px">
          <div class="modal-actions" style="justify-content:flex-start">
            <button class="button primary" id="import-csv-btn">Encrypt &amp; import CSV</button>
            <button class="button secondary" id="export-csv-btn">Export plaintext CSV</button>
          </div>
          <div class="warning-callout" style="margin-top:16px">Plaintext CSV exports are unencrypted. Delete exported CSV files immediately after migrating.</div>
        </section>
      </div>
    `);

    $('#export-backup').on('click', async () => {
      try {
        const payload = { format: 'KeyNestEncryptedBackupV1', user_id: state.user.id, vault: state.pending.vault, items: state.pending.items, recovery: state.pending.recovery, created_at: new Date().toISOString() };
        const encrypted = await C.encrypt(state.key, payload, `keynest-backup:v1:${state.user.id}`);
        downloadBlob(new Blob([JSON.stringify({ format: 'KeyNestBackupEnvelopeV1', ...encrypted }, null, 2)], { type: 'application/json' }), `keynest-backup-${new Date().toISOString().slice(0, 10)}.keynest`);
        toast('Encrypted backup downloaded.');
      } catch (e) { toast('Backup could not be created.'); }
    });

    $('#import-backup').on('click', async () => {
      const file = $('#backup-file')[0].files[0];
      if (!file) { toast('Choose a .keynest backup file first.'); return; }
      try {
        const envelope = JSON.parse(await file.text());
        if (envelope.format !== 'KeyNestBackupEnvelopeV1') throw new Error();
        const b = await C.decrypt(state.key, envelope.ciphertext, envelope.nonce, `keynest-backup:v1:${state.user.id}`);
        if (b.format !== 'KeyNestEncryptedBackupV1' || b.user_id !== state.user.id || b.vault.vault_id !== state.vault.vault_id || !Array.isArray(b.items)) throw new Error();
        if (!confirm(`Restore ${b.items.length} encrypted records?`)) return;
        for (const item of b.items) await api('item-save', { item_id: item.item_id, ciphertext: item.payload_ciphertext, nonce: item.nonce });
        state.pending = await api('vault');
        await decryptItems(state.pending.items);
        render();
        toast('Encrypted backup restored.');
      } catch (e) { toast('Invalid backup or wrong vault.'); }
    });

    $('#import-csv-btn').on('click', async () => {
      const file = $('#csv-file')[0].files[0];
      if (!file) { toast('Choose a CSV file first.'); return; }
      const rows = parseCsv(await file.text());
      if (rows.length < 2) { toast('CSV file has no data rows.'); return; }
      const headers = rows[0].map((h) => h.trim().toLowerCase());
      const col = (names) => headers.findIndex((h) => names.includes(h));
      const idxTitle = col(['title', 'name', 'service']);
      const idxUrl = col(['url', 'website', 'origin']);
      const idxUser = col(['username', 'login', 'user']);
      const idxEmail = col(['email']);
      const idxPass = col(['password', 'pass']);
      const idxCat = col(['category']);
      const idxFolder = col(['folder', 'group']);
      const idxNotes = col(['notes', 'note']);

      let count = 0;
      for (let i = 1; i < rows.length; i++) {
        const r = rows[i];
        const title = (idxTitle >= 0 ? r[idxTitle] : r[0]) || 'Imported Login';
        const password = (idxPass >= 0 ? r[idxPass] : '') || '';
        if (!title && !password) continue;
        await saveItem({
          kind: 'login',
          title: title.trim().slice(0, 100),
          url: (idxUrl >= 0 ? r[idxUrl] : '').trim(),
          username: (idxUser >= 0 ? r[idxUser] : '').trim(),
          email: (idxEmail >= 0 ? r[idxEmail] : '').trim(),
          password,
          category: (idxCat >= 0 && r[idxCat]) ? r[idxCat].trim() : 'Personal',
          folder: (idxFolder >= 0 ? r[idxFolder] : '').trim(),
          notes: (idxNotes >= 0 ? r[idxNotes] : '').trim(),
          favorite: false,
          updated: new Date().toISOString()
        }, true);
        count++;
      }
      render();
      toast(`Encrypted and imported ${count} login(s).`);
    });

    $('#export-csv-btn').on('click', () => {
      if (!confirm('Exporting plaintext CSV writes unencrypted passwords to disk. Continue?')) return;
      const csvEsc = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
      const logins = state.items.filter((x) => x.data.kind === 'login');
      const lines = ['title,url,username,email,password,category,folder,notes'];
      for (const x of logins) {
        const d = x.data;
        lines.push([d.title, d.url, d.username, d.email, d.password, d.category, d.folder, d.notes].map(csvEsc).join(','));
      }
      downloadBlob(new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8' }), `keynest-export-${new Date().toISOString().slice(0, 10)}.csv`);
      toast('CSV exported.');
    });
  }

  // 7. Security Activity & Notifications
  async function renderActivity() {
    $('#content').html(`${pageHead('Activity & security alerts', 'Review login history, security notifications, and account audit events.', '<button class="button secondary" id="mark-notifs-read">Mark alerts read</button>')}<div class="two-col"><section class="panel"><h3>Security notifications</h3><div id="notif-list">Loading…</div></section><section class="panel"><h3>Audit &amp; login log</h3><div id="event-list">Loading…</div></section></div>`);
    try {
      const [nRes, eRes] = await Promise.all([api('notifications'), api('events')]);
      state.user.unread_notifications = nRes.unread || 0;
      updateSidebarCounts();

      $('#notif-list').html(nRes.notifications.length ? nRes.notifications.map((n) => `
        <div class="event-row">
          <span class="score-badge sev-${esc(n.severity)}">${esc(n.severity)}</span>
          <div><b>${esc(n.title)} ${n.is_read ? '' : '<span class="mini-tag sev-info">New</span>'}</b><small>${esc(n.message)}</small><small>${esc(dateText(n.created_at))}</small></div>
        </div>
      `).join('') : '<p class="muted">No security alerts.</p>');

      $('#event-list').html(eRes.events.length ? eRes.events.map((e) => `
        <div class="event-row">
          <div class="event-symbol">◷</div>
          <div><b>${esc(e.event_type.replaceAll('_', ' '))}</b><small>${esc(`${e.browser_name} · ${e.os_name}`)}${e.ip_prefix ? ` · ${esc(e.ip_prefix)}` : ''}</small></div>
          <time>${esc(dateText(e.created_at))}</time>
        </div>
      `).join('') : '<p class="muted">No events recorded yet.</p>');

      $('#mark-notifs-read').on('click', async () => {
        await api('notifications-read', {});
        state.user.unread_notifications = 0;
        updateSidebarCounts();
        renderActivity();
        toast('All security notifications marked as read.');
      });
    } catch (x) {
      toast(errText(x));
    }
  }

  // 8. Profile, 2FA, Face Auth, Email Change, Key Management, Sessions & Trusted Devices
  async function renderProfile() {
    const compat = F.getCompatibility();
    $('#content').html(`
      ${pageHead('Security & devices', 'Configure 2FA, Face Authentication, email verification, passwords, trusted devices, and active sessions.')}
      <div class="settings-grid">
        <section class="panel">
          <h3>Profile &amp; security preferences</h3>
          <form id="profile-form">
            <label>Full name<input name="full_name" value="${esc(state.user.name)}" minlength="2" maxlength="120" required></label>
            <label>Current email<input value="${esc(state.user.email)}" disabled></label>
            <label>Auto-lock vault after inactivity (minutes)<input name="auto_lock_minutes" type="number" min="1" max="60" value="${Number(state.user.auto_lock_minutes || 5)}" required></label>
            <label class="check-option"><input type="checkbox" name="security_alerts_email" ${state.user.security_alerts_email ? 'checked' : ''}> Email me on suspicious logins and security changes</label>
            <button class="button primary" style="margin-top:12px">Save preferences</button>
          </form>
        </section>

        <section class="panel">
          <h3>Change verified email address</h3>
          <p class="muted">Requires your Account password and a 6-digit OTP sent to your new email.</p>
          <form id="email-change-req-form">
            <label>New email address<input name="new_email" type="email" required></label>
            <label>Current Account password<input name="current_password" type="password" required></label>
            <button class="button secondary" type="submit">Send verification OTP</button>
          </form>
          <form id="email-change-confirm-form" class="hidden" style="margin-top:14px">
            <div id="email-change-dev-otp" class="auth-notice hidden" style="margin:0 0 12px"></div>
            <label>6-digit OTP sent to new email<input name="otp" inputmode="numeric" pattern="\\d{6}" maxlength="6" class="otp-input" required></label>
            <button class="button primary" type="submit">Confirm new email</button>
          </form>
        </section>

        <section class="panel">
          <h3>Two-Factor Authentication (Authenticator App)</h3>
          <p class="muted">Protect sign-in with RFC 6238 TOTP codes (Google Authenticator, Authy, 1Password).</p>
          <div id="twofa-status-box">
            <p>Status: <span class="score-badge ${state.user.totp_enabled ? 'strong' : 'fair'}">${state.user.totp_enabled ? 'Enabled' : 'Not enabled'}</span> <small id="backup-codes-rem" class="muted"></small></p>
            ${state.user.totp_enabled ? `
              <form id="twofa-disable-form" style="margin-top:12px">
                <label>Current Account password<input name="password" type="password" required></label>
                <label>6-digit authenticator code (to disable)<input name="code" inputmode="numeric" maxlength="6" required></label>
                <div class="modal-actions" style="justify-content:flex-start">
                  <button type="button" class="button secondary" id="regen-backup-codes">New backup codes</button>
                  <button type="submit" class="button secondary danger">Disable 2FA</button>
                </div>
              </form>
            ` : `
              <form id="twofa-start-form" style="margin-top:12px">
                <label>Verify Account password to start<input name="password" type="password" required></label>
                <button class="button primary" type="submit">Set up Authenticator 2FA</button>
              </form>
            `}
          </div>
        </section>

        <section class="panel">
          <h3>Face Authentication (Biometric Liveness)</h3>
          <p class="muted">Optional biometric sign-in and step-up verification. Raw camera photos are never stored; only an AES-256-GCM encrypted gradient template is kept.</p>
          <div class="recovery-callout" style="margin:12px 0">
            <b>Browser compatibility</b>
            <span>${esc(compat.summary)} Password and 2FA remain available as fallbacks.</span>
          </div>
          <div id="face-profile-box"><p class="muted">Checking biometric status…</p></div>
        </section>

        <section class="panel">
          <h3>Change Account password</h3>
          <form id="change-acct-pwd-form">
            <label>Current Account password<input name="current_password" type="password" required></label>
            <label>New Account password<input name="new_password" type="password" minlength="12" maxlength="72" required></label>
            <button class="button secondary" type="submit">Update Account password</button>
          </form>
        </section>

        <section class="panel">
          <h3>Change Vault Master Password</h3>
          <p class="muted">${state.key ? 'Re-wraps your vault key locally with a new Argon2id salt.' : 'Unlock your vault first to rotate your Master Password.'}</p>
          <form id="change-master-pwd-form">
            <label>Current Master Password<input name="current_master" type="password" minlength="12" required ${state.key ? '' : 'disabled'}></label>
            <label>New Master Password<input name="new_master" type="password" minlength="12" required ${state.key ? '' : 'disabled'}></label>
            <button class="button secondary" type="submit" ${state.key ? '' : 'disabled'}>Update Master Password</button>
          </form>
        </section>

        <section class="panel">
          <div class="panel-head">
            <h3>Active sessions</h3>
            <button class="button secondary" id="revoke-other-sessions" type="button" style="min-height:32px;padding:6px 10px">Sign out others</button>
          </div>
          <div id="session-list">Loading…</div>
        </section>

        <section class="panel">
          <div class="panel-head">
            <h3>Trusted devices</h3>
            <button class="button secondary" id="trust-this-device" type="button" style="min-height:32px;padding:6px 10px">Trust this browser</button>
          </div>
          <div id="trusted-list">Loading…</div>
        </section>
      </div>
    `);

    $('#profile-form').on('submit', async function (e) {
      e.preventDefault();
      try {
        const payload = {
          full_name: this.full_name.value.trim(),
          auto_lock_minutes: Number(this.auto_lock_minutes.value),
          security_alerts_email: this.security_alerts_email.checked
        };
        await api('profile', payload);
        state.user.name = payload.full_name;
        state.user.auto_lock_minutes = payload.auto_lock_minutes;
        state.user.security_alerts_email = payload.security_alerts_email;
        $('#profile-avatar').text(state.user.name.slice(0, 1).toUpperCase());
        resetIdle();
        toast('Security preferences saved.');
      } catch (x) { toast(errText(x)); }
    });

    let pendingNewEmail = '';
    $('#email-change-req-form').on('submit', async function (e) {
      e.preventDefault();
      try {
        pendingNewEmail = this.new_email.value.trim();
        const r = await api('email-change-request', { new_email: pendingNewEmail, current_password: this.current_password.value });
        $('#email-change-confirm-form').removeClass('hidden');
        if (r.development_otp) {
          $('#email-change-dev-otp').removeClass('hidden').text(`Development OTP: ${r.development_otp}`);
        } else {
          $('#email-change-dev-otp').addClass('hidden');
        }
        toast(r.message);
      } catch (x) { toast(errText(x)); }
    });
    $('#email-change-confirm-form').on('submit', async function (e) {
      e.preventDefault();
      try {
        const r = await api('email-change-confirm', { new_email: pendingNewEmail, otp: this.otp.value.trim() });
        state.user.email = r.email;
        toast(r.message);
        renderProfile();
      } catch (x) { toast(errText(x)); }
    });

    // 2FA handlers
    $('#twofa-start-form').on('submit', async function (e) {
      e.preventDefault();
      try {
        const r = await api('2fa-setup', { password: this.password.value });
        $('#totp-qr-wrap').html(QR.renderSvg(r.otpauth_uri, 188));
        $('#totp-secret-text').text(r.secret);
        $('#totp-step-scan').removeClass('hidden');
        $('#totp-step-backups').addClass('hidden');
        $('#totp-error').text('');
        showDialog('totp-dialog');
      } catch (x) { toast(errText(x)); }
    });

    $('#totp-confirm-form').off('submit').on('submit', async function (e) {
      e.preventDefault();
      try {
        const r = await api('2fa-enable', { code: this.code.value.trim() });
        state.user.totp_enabled = true;
        state.backupCodesCache = r.backup_codes;
        $('#totp-backup-grid').html(r.backup_codes.map((c) => `<code>${esc(c)}</code>`).join(''));
        $('#totp-step-scan').addClass('hidden');
        $('#totp-step-backups').removeClass('hidden');
        this.reset();
        toast('Two-Factor Authentication enabled!');
        renderProfile();
      } catch (x) { $('#totp-error').text(errText(x)); }
    });
    $('#download-2fa-backups').off('click').on('click', () => {
      downloadBlob(new Blob([`KeyNest 2FA Backup Codes\n\n${state.backupCodesCache.join('\n')}\n`], { type: 'text/plain' }), 'keynest-2fa-backup-codes.txt');
    });

    $('#twofa-disable-form').on('submit', async function (e) {
      e.preventDefault();
      try {
        await api('2fa-disable', { password: this.password.value, code: this.code.value.trim() });
        state.user.totp_enabled = false;
        toast('Two-Factor Authentication disabled.');
        renderProfile();
      } catch (x) { toast(errText(x)); }
    });
    $('#regen-backup-codes').on('click', async () => {
      const pwd = $('#twofa-disable-form [name=password]').val();
      if (!pwd) { toast('Enter your current Account password first.'); return; }
      try {
        const r = await api('2fa-backup-regenerate', { password: pwd });
        state.backupCodesCache = r.backup_codes;
        $('#totp-backup-grid').html(r.backup_codes.map((c) => `<code>${esc(c)}</code>`).join(''));
        $('#totp-step-scan').addClass('hidden');
        $('#totp-step-backups').removeClass('hidden');
        showDialog('totp-dialog');
      } catch (x) { toast(errText(x)); }
    });

    // Face Auth Enrollment / Status
    try {
      const fRes = await api('face-status');
      if (fRes.enrolled) {
        $('#face-profile-box').html(`
          <p>Status: <span class="score-badge strong">Enrolled</span> <small class="muted">Consent recorded ${esc(dateText(fRes.details.consent_given_at))}</small></p>
          <div class="modal-actions" style="justify-content:flex-start;margin-top:10px">
            <button type="button" class="button secondary" id="test-face-stepup">Verify face now</button>
          </div>
          <form id="face-remove-form" style="margin-top:12px">
            <label>Account password (to delete biometric template)<input name="password" type="password" required></label>
            <button type="submit" class="button secondary danger">Delete face template</button>
          </form>
        `);
        $('#test-face-stepup').on('click', () => {
          openFaceCaptureModal({
            title: 'Verify Face Identity',
            eyebrow: 'STEP-UP CHECK',
            description: 'Verify your live face against your encrypted template.',
            fallbackLabel: 'Close',
            onCapture: async (res) => {
              const vr = await api('face-verify-stepup', res);
              toast(`Face verified (similarity ${(vr.similarity * 100).toFixed(1)}%).`);
            }
          });
        });
        $('#face-remove-form').on('submit', async function (e) {
          e.preventDefault();
          try {
            await api('face-remove', { password: this.password.value });
            state.user.face_auth_enabled = false;
            toast('Biometric template permanently deleted.');
            renderProfile();
          } catch (x) { toast(errText(x)); }
        });
      } else {
        $('#face-profile-box').html(`
          <form id="face-enroll-form">
            <label>Account password<input name="password" type="password" required></label>
            <label class="check-option"><input type="checkbox" name="consent" required> I consent to storing an encrypted mathematical face descriptor (no raw photos stored).</label>
            <button class="button primary" type="submit" style="margin-top:10px" ${compat.supported ? '' : 'disabled'}>Enroll Face Authentication</button>
          </form>
        `);
        $('#face-enroll-form').on('submit', function (e) {
          e.preventDefault();
          const pwd = this.password.value;
          const consent = this.consent.checked;
          openFaceCaptureModal({
            title: 'Enroll Face Authentication',
            eyebrow: 'LIVENESS ENROLLMENT',
            description: 'Center your face in the guide and perform the liveness check.',
            fallbackLabel: 'Cancel',
            onCapture: async (res) => {
              await api('face-enroll', {
                password: pwd,
                consent,
                liveness_passed: res.liveness_passed,
                descriptor: res.descriptor,
                device_hint: res.device_hint
              });
              state.user.face_auth_enabled = true;
              toast('Face authentication enrolled securely!');
              renderProfile();
            }
          });
        });
      }
    } catch (x) { $('#face-profile-box').html('<p class="muted">Could not load biometric status.</p>'); }

    // Passwords change
    $('#change-acct-pwd-form').on('submit', async function (e) {
      e.preventDefault();
      try {
        const r = await api('change-account-password', { current_password: this.current_password.value, new_password: this.new_password.value });
        this.reset();
        toast(r.message);
      } catch (x) { toast(errText(x)); }
    });
    $('#change-master-pwd-form').on('submit', async function (e) {
      e.preventDefault();
      try {
        const payload = await C.changeMasterPassword(state.user.id, state.vault, this.current_master.value, this.new_master.value);
        await api('vault-rekey', payload);
        state.vault = { ...state.vault, ...payload, kdf_parameters_json: JSON.stringify(payload.kdf_parameters) };
        this.reset();
        toast('Master Password rotated cleanly.');
      } catch (x) { toast('Current Master Password did not match.'); }
    });

    // Sessions & Trusted Devices
    try {
      const [pRes, sRes, dRes] = await Promise.all([api('profile'), api('sessions'), api('trusted-devices')]);
      if (state.user.totp_enabled && pRes.profile) {
        $('#backup-codes-rem').text(`(${Number(pRes.profile.backup_codes_remaining || 0)} backup code(s) unused)`);
      }
      $('#session-list').html(sRes.sessions.map((s) => `
        <div class="session-row">
          <div class="event-symbol">⌘</div>
          <div><b>${esc(`${s.browser_name} · ${s.os_name}`)}${s.current ? ' · Current' : ''}</b><small>IP: ${esc(s.ip_prefix || 'Local')} · Signed in ${esc(dateText(s.created_at))}</small><small>Last active ${esc(dateText(s.last_active_at))}</small></div>
          ${s.current ? '<span class="secure-chip">Current</span>' : `<button class="button secondary revoke-session" data-id="${s.session_row_id}">Revoke</button>`}
        </div>
      `).join('') || '<p class="muted">No active sessions.</p>');

      $('#trusted-list').html(dRes.devices.map((d) => `
        <div class="session-row">
          <div class="event-symbol">✓</div>
          <div><b>${esc(d.browser_summary || d.device_label)}${d.current ? ' · This browser' : ''}</b><small>Expires ${esc(dateText(d.trusted_until))}</small></div>
          <button class="button secondary revoke-trusted" data-id="${d.device_id}">Untrust</button>
        </div>
      `).join('') || '<p class="muted">No trusted devices registered.</p>');
    } catch (x) { toast(errText(x)); }

    $('#revoke-other-sessions').on('click', async () => {
      const r = await api('sessions-revoke-others', {});
      toast(`Revoked ${r.revoked} other session(s).`);
      renderProfile();
    });
    $('#trust-this-device').on('click', async () => {
      await api('trusted-device-trust-current', { device_label: navigator.userAgentData?.platform || navigator.platform || 'Browser' });
      toast('This browser is now trusted for 30 days.');
      renderProfile();
    });
    $('#session-list').on('click', '.revoke-session', async function () {
      await api('session-revoke', { session_id: Number($(this).data('id')) });
      toast('Session revoked.');
      renderProfile();
    });
    $('#trusted-list').on('click', '.revoke-trusted', async function () {
      await api('trusted-device-revoke', { device_id: Number($(this).data('id')) });
      toast('Trusted device removed.');
      renderProfile();
    });
  }

  // 9. Admin Console (Zero-Knowledge Safe)
  async function renderAdmin() {
    if (state.user.role !== 'admin') { switchView('dashboard'); return; }
    $('#content').html(`${pageHead('Administration console', 'User management and security telemetry. Decrypted vault contents are never accessible to admins.')}<p class="muted">Loading console…</p>`);
    try {
      const [ov, usr, ev] = await Promise.all([api('admin-overview'), api('admin-users'), api('admin-events')]);
      const st = ov.stats;
      $('#content').html(`
        ${pageHead('Administration console', 'Account governance and platform security monitoring. Zero-knowledge isolation strictly enforced.')}
        <div class="stats-grid-4">
          <div class="stat-card"><div class="stat-top">Total users</div><div class="stat-value">${st.total_users}</div><div class="stat-sub">${st.verified_users} verified · ${st.unverified_users} unverified</div></div>
          <div class="stat-card"><div class="stat-top">Active sessions</div><div class="stat-value">${st.active_sessions}</div><div class="stat-sub">${st.suspended_users} suspended account(s)</div></div>
          <div class="stat-card"><div class="stat-top">MFA &amp; Biometrics</div><div class="stat-value">${st.totp_users} / ${st.face_users}</div><div class="stat-sub">2FA TOTP / Face Auth users</div></div>
          <div class="stat-card"><div class="stat-top">Failed logins (24h)</div><div class="stat-value" style="color:${st.failed_logins_24h ? 'var(--red)' : 'var(--teal)'}">${st.failed_logins_24h}</div><div class="stat-sub">${st.vaults_initialized} initialized vaults</div></div>
        </div>

        <section class="panel" style="margin-bottom:18px">
          <div class="panel-head"><h3>User accounts</h3></div>
          <div class="search-row">
            <div class="search"><input id="admin-user-search" placeholder="Filter users by name or email…"></div>
            <select class="filter-select" id="admin-user-filter">
              <option value="all">All accounts</option>
              <option value="verified">Verified</option>
              <option value="unverified">Unverified</option>
              <option value="suspended">Suspended</option>
            </select>
          </div>
          <div class="password-table-wrap">
            <table class="password-table" id="admin-users-table">
              <thead><tr><th>User</th><th>Verification</th><th>Security</th><th>Vault items</th><th>Status</th><th>Actions</th></tr></thead>
              <tbody>${usr.users.map((u) => `
                <tr data-search="${esc((u.full_name + ' ' + u.email).toLowerCase())}" data-verified="${u.email_verified_at ? '1' : '0'}" data-status="${esc(u.account_status)}">
                  <td><div class="password-service"><strong>${esc(u.full_name)} <span class="mini-tag">${esc(u.role)}</span></strong><small>${esc(u.email)}</small></div></td>
                  <td><span class="score-badge ${u.email_verified_at ? 'strong' : 'fair'}">${u.email_verified_at ? 'Verified' : 'Pending'}</span></td>
                  <td><small>${u.totp_enabled ? '2FA ' : ''}${u.face_auth_enabled ? 'Face ' : ''}${!u.totp_enabled && !u.face_auth_enabled ? 'Password only' : ''}</small></td>
                  <td>${u.has_vault ? `${Number(u.item_count)} encrypted` : 'No vault'} · ${Number(u.active_sessions)} sess.</td>
                  <td><select class="filter-select admin-status" data-id="${u.user_id}" ${u.user_id == state.user.id || u.role === 'admin' ? 'disabled' : ''} style="height:34px"><option value="active" ${u.account_status === 'active' ? 'selected' : ''}>Active</option><option value="suspended" ${u.account_status === 'suspended' ? 'selected' : ''}>Suspended</option></select></td>
                  <td>${u.user_id != state.user.id ? `<button class="password-table-button admin-force-logout" data-id="${u.user_id}">Revoke sessions</button>` : '—'}</td>
                </tr>
              `).join('')}</tbody>
            </table>
          </div>
        </section>

        <div class="two-col">
          <section class="panel"><h3>System security events</h3>${ev.events.slice(0, 30).map((e) => `<div class="event-row"><div><b>${esc(e.event_type.replaceAll('_', ' '))}</b><small>${esc(e.email || 'System / Anonymous')} · ${esc(e.ip_prefix || 'Local')} · ${esc(dateText(e.created_at))}</small></div></div>`).join('')}</section>
          <section class="panel"><h3>Admin audit trail</h3>${ev.audit_events.length ? ev.audit_events.map((a) => `<div class="event-row"><div><b>${esc(a.action.replaceAll('_', ' '))}</b><small>By ${esc(a.admin_email)} → ${esc(a.target_email || 'User')} · ${esc(dateText(a.created_at))}</small></div></div>`).join('') : '<p class="muted">No admin actions recorded.</p>'}</section>
        </div>
      `);

      const filterUsers = () => {
        const q = ($('#admin-user-search').val() || '').toLowerCase();
        const f = $('#admin-user-filter').val();
        $('#admin-users-table tbody tr').each(function () {
          const s = $(this).data('search') || '';
          const v = String($(this).data('verified'));
          const stVal = $(this).data('status');
          const okQ = !q || s.includes(q);
          const okF = f === 'all' || (f === 'verified' && v === '1') || (f === 'unverified' && v === '0') || (f === 'suspended' && stVal === 'suspended');
          $(this).toggle(okQ && okF);
        });
      };
      $('#admin-user-search, #admin-user-filter').on('input change', filterUsers);
      $('#admin-users-table').on('change', '.admin-status', async function () {
        try {
          await api('admin-status', { user_id: Number(this.dataset.id), status: this.value });
          toast('Account status updated.');
          renderAdmin();
        } catch (x) { toast(errText(x)); renderAdmin(); }
      });
      $('#admin-users-table').on('click', '.admin-force-logout', async function () {
        try {
          const r = await api('admin-revoke-sessions', { user_id: Number($(this).data('id')) });
          toast(`Revoked ${r.revoked} session(s).`);
          renderAdmin();
        } catch (x) { toast(errText(x)); }
      });
    } catch (x) { toast(errText(x)); }
  }

  document.querySelectorAll('dialog').forEach((d) => d.addEventListener('click', (e) => {
    if (e.target === d && d.id !== 'recovery-key-dialog' && d.id !== 'unlock-dialog') {
      if (d.id === 'face-dialog') state.faceAbort?.abort();
      d.close();
    }
  }));
  document.querySelector('#recovery-key-dialog')?.addEventListener('cancel', (e) => e.preventDefault());

  async function init() {
    try {
      const csrf = await api('csrf');
      state.csrf = csrf.csrf;
      const r = await api('me');
      state.csrf = r.csrf || state.csrf;
      if (r.user) await enterApp(r.user);
      else showAuth('login');
    } catch (e) {
      showAuth('login');
      authNotice(errText(e));
    }
  }
  init();
})(jQuery, window.KeyNestCrypto, window.KeyNestAnalyzer, window.KeyNestFaceAuth, window.KeyNestQR);
