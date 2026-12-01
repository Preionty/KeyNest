<?php
declare(strict_types=1);
?><!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="theme-color" content="#f4f7f6">
  <meta name="color-scheme" content="light dark">
  <title>KeyNest — Zero-Knowledge Password Manager</title>
  <script>(()=>{let theme;try{theme=localStorage.getItem('keynest-theme')}catch(e){}if(theme!=='light'&&theme!=='dark')theme=window.matchMedia&&window.matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light';document.documentElement.dataset.theme=theme})()</script>
  <link rel="stylesheet" href="assets/css/app.css?v=20261201-saas">
  <link rel="stylesheet" href="assets/css/auth.css?v=20261201-saas">
  <link rel="stylesheet" href="assets/css/design.css?v=20261201-saas">
</head>
<body>
  <div id="toast" class="toast" role="status" aria-live="polite"></div>

  <!-- Authentication & Onboarding Screen -->
  <main id="auth-screen" class="auth-shell">
    <section class="auth-brand">
      <a class="brand" href="./">
        <span class="brand-mark"><img class="brand-logo" src="assets/images/keynest-mark.png" alt=""></span>
        KeyNest
      </a>
      <div class="auth-promo">
        <span class="eyebrow">ZERO-KNOWLEDGE SECURITY PLATFORM</span>
        <h1>Every credential,<br><em>sealed before upload.</em></h1>
        <p>AES-256-GCM client-side encryption, Argon2id key derivation, TOTP 2FA, and biometric liveness protection in one unified workspace.</p>
        <div class="auth-feature-pills">
          <span>✓ AES-256-GCM Vault</span>
          <span>✓ Argon2id KDF</span>
          <span>✓ SMTP OTP &amp; 2FA</span>
          <span>✓ Liveness Face Auth</span>
        </div>
        <div class="security-note">
          <span class="shield">◇</span>
          <span>
            <b>End-to-end encrypted by design</b>
            <small>Your Master Password and decrypted vault items never leave your browser.</small>
          </span>
        </div>
      </div>
      <small class="copyright">KeyNest SaaS Platform · Zero-Knowledge Vault</small>
    </section>

    <section class="auth-panel">
      <button class="theme-toggle" type="button" aria-label="Switch to dark theme">
        <span class="theme-glyph" aria-hidden="true">☾</span>
        <span class="theme-label">Dark theme</span>
      </button>

      <div class="auth-box">
        <div class="mobile-brand">
          <a class="brand" href="./">
            <span class="brand-mark"><img class="brand-logo" src="assets/images/keynest-mark.png" alt=""></span>
            KeyNest
          </a>
        </div>

        <div class="auth-tabs" id="auth-tabs">
          <button class="auth-tab active" data-auth-tab="login" type="button">Sign in</button>
          <button class="auth-tab" data-auth-tab="register" type="button">Create account</button>
        </div>

        <div id="auth-notice" class="auth-notice hidden" role="status" aria-live="polite"></div>

        <!-- Sign In Form -->
        <form id="login-form" class="auth-form">
          <h2>Welcome back</h2>
          <p class="muted">Sign in with your Account password or Face Authentication.</p>
          <label>Email address
            <input type="email" name="email" autocomplete="username" placeholder="you@example.com" required>
          </label>
          <label>Account password
            <div class="password-input">
              <input type="password" name="password" autocomplete="current-password" placeholder="Your account password" required>
              <button type="button" class="reveal-field">Show</button>
            </div>
          </label>
          <div class="auth-row-between">
            <button class="text-button forgot-link" type="button">Forgot account password?</button>
            <button id="open-otp-verify" class="text-button" type="button">Enter OTP code</button>
          </div>
          <button class="button primary full" type="submit">Sign in <span>→</span></button>
          <button id="face-login-btn" class="button secondary full" type="button" style="margin-top:10px">
            <span>◉</span> Sign in with Face Authentication
          </button>
          <button id="resend-verification" class="text-button resend-verification" type="button">Resend verification OTP</button>
          <p class="form-hint">Use your Account password here, not your vault Master Password.</p>
        </form>

        <!-- Register Form -->
        <form id="register-form" class="auth-form hidden">
          <h2>Create your account</h2>
          <p class="muted">We'll email a 6-digit verification code to activate your account.</p>
          <label>Full name
            <input type="text" name="full_name" autocomplete="name" minlength="2" maxlength="120" placeholder="Alex Morgan" required>
          </label>
          <label>Email address
            <input type="email" name="email" autocomplete="email" placeholder="alex@example.com" required>
          </label>
          <label>Account password
            <div class="password-input">
              <input type="password" name="password" id="reg-password" autocomplete="new-password" minlength="12" maxlength="72" placeholder="At least 12 characters" required>
              <button type="button" class="reveal-field">Show</button>
            </div>
            <div class="mini-meter" aria-hidden="true"><span id="reg-strength-bar"></span></div>
            <small id="reg-strength-text">12 to 72 bytes. Separate from your vault Master Password.</small>
          </label>
          <button class="button primary full" type="submit">Create secure account <span>→</span></button>
          <p class="form-hint">Email OTP verification is required before your first sign in.</p>
        </form>

        <!-- Email OTP Verification Form -->
        <form id="verify-otp-form" class="auth-form hidden">
          <button class="back-link" type="button">← Back to sign in</button>
          <h2>Verify your email</h2>
          <p class="muted">Enter the 6-digit OTP code sent to your email address.</p>
          <label>Email address
            <input type="email" name="email" required>
          </label>
          <label>6-digit verification code
            <input type="text" name="otp" inputmode="numeric" pattern="\d{6}" maxlength="6" placeholder="000000" class="otp-input" required>
          </label>
          <button class="button primary full" type="submit">Verify email &amp; continue</button>
          <button id="resend-otp-inline" class="text-button resend-verification" type="button">Resend 6-digit code</button>
        </form>

        <!-- Two-Factor Challenge Form -->
        <form id="twofa-form" class="auth-form hidden">
          <button class="back-link" type="button">← Cancel sign in</button>
          <h2>Two-factor verification</h2>
          <p class="muted">Enter the 6-digit code from your authenticator app or an 8-character backup code.</p>
          <label>Authenticator or backup code
            <input type="text" name="code" autocomplete="one-time-code" placeholder="123456 or ABCD-EFGH" class="otp-input" required>
          </label>
          <label class="check-option" style="margin:12px 0">
            <input type="checkbox" name="trust_device"> Trust this browser for 30 days
          </label>
          <button class="button primary full" type="submit">Verify &amp; sign in</button>
          <button id="twofa-face-fallback" class="button secondary full hidden" type="button" style="margin-top:10px">Verify with Face Authentication instead</button>
        </form>

        <!-- Forgot Password Form -->
        <form id="forgot-form" class="auth-form hidden">
          <button class="back-link" type="button">← Back to sign in</button>
          <h2>Reset account password</h2>
          <p class="muted">We will email a 6-digit reset code. This resets account sign-in only and cannot unlock your vault.</p>
          <label>Email address
            <input type="email" name="email" required>
          </label>
          <button class="button primary full" type="submit">Send reset OTP code</button>
          <button id="already-have-reset-otp" class="text-button resend-verification" type="button">I already have a 6-digit reset code</button>
        </form>

        <!-- Reset Password with OTP Form -->
        <form id="reset-otp-form" class="auth-form hidden">
          <button class="back-link" type="button">← Back to sign in</button>
          <h2>Enter reset code</h2>
          <p class="muted">Provide your 6-digit email code and choose a new Account password.</p>
          <label>Email address
            <input type="email" name="email" required>
          </label>
          <label>6-digit reset code
            <input type="text" name="otp" inputmode="numeric" pattern="\d{6}" maxlength="6" placeholder="000000" class="otp-input" required>
          </label>
          <label>New account password
            <div class="password-input">
              <input type="password" name="password" minlength="12" maxlength="72" placeholder="12 to 72 bytes" required>
              <button type="button" class="reveal-field">Show</button>
            </div>
          </label>
          <button class="button primary full" type="submit">Update account password</button>
        </form>

        <div class="auth-foot"><span class="lock-icon">▣</span> End-to-end encrypted · Zero-knowledge design</div>
      </div>
    </section>
  </main>

  <!-- Authenticated SaaS Workspace -->
  <div id="app" class="app hidden">
    <aside class="sidebar">
      <a class="brand side-brand" href="#dashboard">
        <span class="brand-mark"><img class="brand-logo" src="assets/images/keynest-mark.png" alt=""></span>
        KeyNest
      </a>

      <nav id="main-nav" aria-label="Workspace navigation">
        <div class="workspace-label">OVERVIEW <span class="live-dot"></span></div>
        <button class="nav-item active" data-view="dashboard"><span>◈</span> Dashboard</button>

        <div class="workspace-label" style="margin-top:10px">VAULT</div>
        <button class="nav-item" data-view="vault"><span>▤</span> Passwords <kbd id="item-count">0</kbd></button>
        <button class="nav-item" data-view="favorites"><span>★</span> Favorites <kbd id="fav-count">0</kbd></button>
        <button class="nav-item" data-view="notes"><span>▧</span> Secure notes <kbd id="note-count">0</kbd></button>

        <div class="workspace-label" style="margin-top:10px">SECURITY &amp; TOOLS</div>
        <button class="nav-item" data-view="generator"><span>✳</span> Generator</button>
        <button class="nav-item" data-view="health"><span>◉</span> Security analyzer <kbd id="alert-count" class="badge-warn hidden">0</kbd></button>
        <button class="nav-item" data-view="recovery"><span>⌁</span> Recovery &amp; emergency</button>
        <button class="nav-item" data-view="backup"><span>▣</span> Backup &amp; import</button>

        <div class="nav-separator"></div>
        <div class="workspace-label">ACCOUNT</div>
        <button class="nav-item" data-view="activity"><span>◷</span> Activity &amp; alerts <kbd id="nav-notif-count" class="badge-warn hidden">0</kbd></button>
        <button class="nav-item" data-view="profile"><span>◎</span> Security &amp; devices</button>
        <button class="nav-item hidden" data-view="admin" id="admin-nav"><span>⚙</span> Admin console</button>
      </nav>

      <div class="sidebar-bottom">
        <div class="vault-status">
          <span class="live-dot" id="vault-dot"></span>
          <span><b>Vault unlocked</b><small>AES-256-GCM active</small></span>
          <button id="lock-button" title="Lock vault" type="button">⌑</button>
        </div>
        <button id="logout-button" class="logout-button" type="button">↪ <span>Sign out</span></button>
      </div>
    </aside>

    <section class="main-area">
      <header class="topbar">
        <div class="breadcrumb">
          <span>Workspace</span><b>/</b><strong id="page-title">Dashboard</strong>
        </div>
        <div class="top-actions">
          <button class="icon-pill" id="quick-add-btn" type="button" title="Quick add password">＋ Add</button>
          <button class="icon-pill" id="notif-bell-btn" type="button" aria-label="Security notifications">
            🔔 <span id="notif-badge" class="pill-count hidden">0</span>
          </button>
          <button class="theme-toggle" type="button" aria-label="Switch to dark theme">
            <span class="theme-glyph" aria-hidden="true">☾</span>
            <span class="theme-label">Dark theme</span>
          </button>
          <span class="secure-chip"><i></i> Zero-knowledge</span>
          <button class="avatar" id="profile-avatar" type="button" aria-label="Security and profile settings">K</button>
        </div>
      </header>
      <div class="content-wrap">
        <div id="content" class="content"></div>
      </div>
    </section>
  </div>

  <!-- Add/Edit Login Modal -->
  <dialog id="item-dialog" class="modal">
    <form id="item-form" method="dialog">
      <div class="modal-head">
        <div>
          <span class="eyebrow" id="dialog-eyebrow">ENCRYPTED CREDENTIAL</span>
          <h2 id="dialog-title">Add password</h2>
        </div>
        <button type="button" class="icon-button" data-close="item-dialog">×</button>
      </div>
      <input type="hidden" name="item_id">
      <input type="hidden" name="kind" value="login">
      <div class="form-grid">
        <label>Website or service name
          <input name="title" maxlength="100" required placeholder="e.g. GitHub, Gmail, Bank">
        </label>
        <label>Category
          <select name="category">
            <option>Personal</option>
            <option>Work</option>
            <option>Finance</option>
            <option>Shopping</option>
            <option>Social</option>
            <option>Development</option>
            <option>Email</option>
            <option>Other</option>
          </select>
        </label>
        <label>Folder
          <input name="folder" list="folder-datalist" maxlength="60" placeholder="e.g. Work / Cloud">
          <datalist id="folder-datalist"></datalist>
        </label>
        <label>Website URL
          <input name="url" type="url" placeholder="https://example.com">
        </label>
        <label>Username
          <input name="username" autocomplete="off" placeholder="Username or handle">
        </label>
        <label>Email address
          <input name="email" type="email" autocomplete="off" placeholder="account@example.com">
        </label>
        <label class="wide">Password
          <div class="password-input">
            <input name="password" id="item-password-input" type="password" autocomplete="new-password" placeholder="Enter or generate a strong password">
            <button type="button" class="reveal-field">Show</button>
            <button type="button" class="inline-gen-btn" id="inline-gen-password">Generate</button>
          </div>
          <div class="mini-meter" aria-hidden="true"><span id="item-strength-bar"></span></div>
          <small id="item-strength-text"></small>
        </label>
        <label class="wide">Private notes
          <textarea name="notes" rows="2" placeholder="Encrypted account notes, security questions, etc."></textarea>
        </label>
        <label class="wide">Official recovery URL
          <input name="recovery_url" type="url" placeholder="https://example.com/recover">
        </label>
        <label>Recovery email
          <input name="recovery_email" type="email">
        </label>
        <label>Recovery phone
          <input name="recovery_phone" type="tel">
        </label>
        <label class="wide">Recovery codes or instructions
          <textarea name="recovery_codes" rows="2" placeholder="Backup codes or recovery steps"></textarea>
        </label>
      </div>
      <div id="password-history-wrap" class="history-box hidden">
        <div class="history-head"><b>Password history</b><small>Encrypted previous passwords</small></div>
        <div id="password-history-list"></div>
      </div>
      <div class="modal-actions">
        <button type="button" class="button secondary" data-close="item-dialog">Cancel</button>
        <button class="button primary" type="submit">Save encrypted item</button>
      </div>
    </form>
  </dialog>

  <!-- Add/Edit Secure Note Modal -->
  <dialog id="note-dialog" class="modal">
    <form id="note-form" method="dialog">
      <div class="modal-head">
        <div>
          <span class="eyebrow">PRIVATE CONTENT</span>
          <h2 id="note-dialog-title">New secure note</h2>
        </div>
        <button type="button" class="icon-button" data-close="note-dialog">×</button>
      </div>
      <input type="hidden" name="item_id">
      <div class="form-grid">
        <label>Title<input name="title" required maxlength="100" placeholder="e.g. Wi-Fi, Passport, Server key"></label>
        <label>Folder<input name="folder" list="folder-datalist" maxlength="60" placeholder="Optional folder"></label>
      </div>
      <label>Note content<textarea name="body" rows="8" required placeholder="Encrypted with AES-256-GCM in your browser"></textarea></label>
      <div class="modal-actions">
        <button type="button" class="button secondary" data-close="note-dialog">Cancel</button>
        <button class="button primary" type="submit">Save encrypted note</button>
      </div>
    </form>
  </dialog>

  <!-- Vault Setup / Unlock Modal -->
  <dialog id="unlock-dialog" class="modal compact">
    <form id="unlock-form" method="dialog">
      <div class="modal-head">
        <div>
          <span class="eyebrow">LOCAL ENCRYPTION</span>
          <h2 id="unlock-title">Set up your vault</h2>
        </div>
      </div>
      <p class="muted" id="unlock-copy">Create a strong Master Password. It is never sent to the server and cannot be reset by KeyNest.</p>
      <p class="unlock-status" id="unlock-status" role="status"></p>
      <label id="master-password-label">
        <span id="secret-label">Master Password</span>
        <div class="password-input">
          <input name="master_password" type="password" minlength="12" autocomplete="new-password" required>
          <button type="button" class="reveal-field">Show</button>
        </div>
      </label>
      <label id="confirm-wrap">Confirm Master Password
        <input name="confirm_password" type="password" minlength="12" autocomplete="new-password" required>
      </label>
      <div id="recovery-setup" class="recovery-callout">
        <b>Save your recovery key</b>
        <span>Your Account password cannot recover your vault. A unique Recovery Key will be generated after setup.</span>
      </div>
      <p class="inline-error" id="unlock-error"></p>
      <button class="button primary full" type="submit">Set up vault</button>
    </form>
  </dialog>

  <!-- Recovery Key Modal -->
  <dialog id="recovery-key-dialog" class="modal compact">
    <div class="modal-head">
      <div><span class="eyebrow">SAVE THIS ONCE</span><h2>Your recovery key</h2></div>
    </div>
    <p class="muted">Store this offline in a safe place. It is the only way to recover your vault if you forget your Master Password.</p>
    <div class="recovery-key" id="recovery-key-value"></div>
    <div class="modal-actions">
      <button id="download-recovery" class="button secondary" type="button">Download key</button>
      <button id="ack-recovery" class="button primary" type="button">I saved it safely</button>
    </div>
  </dialog>

  <!-- Face Authentication Modal -->
  <dialog id="face-dialog" class="modal compact">
    <div class="modal-head">
      <div>
        <span class="eyebrow" id="face-eyebrow">BIOMETRIC VERIFICATION</span>
        <h2 id="face-title">Face Authentication</h2>
      </div>
      <button type="button" class="icon-button" id="face-close-btn">×</button>
    </div>
    <p class="muted" id="face-desc">Position your face inside the guide. Liveness verification checks for natural movement to prevent photo spoofing.</p>
    <div class="face-stage">
      <video id="face-video" playsinline muted></video>
      <canvas id="face-overlay"></canvas>
    </div>
    <div class="face-progress-wrap">
      <div class="mini-meter"><span id="face-progress-bar" style="width:0%"></span></div>
      <small id="face-status-text">Initializing camera…</small>
    </div>
    <p class="inline-error" id="face-error"></p>
    <div class="modal-actions">
      <button type="button" class="button secondary" id="face-fallback-btn">Use password instead</button>
      <button type="button" class="button primary" id="face-retry-btn" style="display:none">Retry scan</button>
    </div>
  </dialog>

  <!-- 2FA TOTP Setup Modal -->
  <dialog id="totp-dialog" class="modal compact">
    <div class="modal-head">
      <div><span class="eyebrow">AUTHENTICATOR APP</span><h2>Set up Two-Factor Auth</h2></div>
      <button type="button" class="icon-button" data-close="totp-dialog">×</button>
    </div>
    <div id="totp-step-scan">
      <p class="muted">Scan this QR code with Google Authenticator, Authy, 1Password, or Microsoft Authenticator.</p>
      <div class="qr-box" id="totp-qr-wrap"></div>
      <div class="recovery-callout" style="margin:12px 0">
        <b>Manual setup key</b>
        <span id="totp-secret-text" style="font-family:monospace;word-break:break-all;font-size:12px;color:var(--ink)"></span>
      </div>
      <form id="totp-confirm-form">
        <label>Enter 6-digit code from app
          <input type="text" name="code" inputmode="numeric" pattern="\d{6}" maxlength="6" placeholder="123456" class="otp-input" required>
        </label>
        <p class="inline-error" id="totp-error"></p>
        <div class="modal-actions">
          <button type="button" class="button secondary" data-close="totp-dialog">Cancel</button>
          <button type="submit" class="button primary">Verify &amp; activate 2FA</button>
        </div>
      </form>
    </div>
    <div id="totp-step-backups" class="hidden">
      <p class="muted">Save these single-use backup codes somewhere safe. Each code works once if you lose your phone.</p>
      <div class="backup-codes-grid" id="totp-backup-grid"></div>
      <div class="modal-actions">
        <button type="button" class="button secondary" id="download-2fa-backups">Download codes</button>
        <button type="button" class="button primary" data-close="totp-dialog">Done</button>
      </div>
    </div>
  </dialog>

  <!-- View Credential Details Modal -->
  <dialog id="view-item-dialog" class="modal">
    <div class="modal-head">
      <div>
        <span class="eyebrow" id="view-item-category">CREDENTIAL</span>
        <h2 id="view-item-title">Account details</h2>
      </div>
      <button type="button" class="icon-button" data-close="view-item-dialog">×</button>
    </div>
    <div id="view-item-body"></div>
    <div class="modal-actions">
      <button type="button" class="button secondary" data-close="view-item-dialog">Close</button>
      <button type="button" class="button primary" id="view-item-edit-btn">Edit item</button>
    </div>
  </dialog>

  <script src="assets/vendor/jquery-3.7.1.min.js"></script>
  <script src="assets/vendor/argon2-browser-1.18.0.min.js"></script>
  <script src="assets/js/theme.js?v=20261201-saas"></script>
  <script src="assets/js/crypto.js?v=20261201-saas"></script>
  <script src="assets/js/qr.js?v=20261201-saas"></script>
  <script src="assets/js/analyzer.js?v=20261201-saas"></script>
  <script src="assets/js/face-auth.js?v=20261201-saas"></script>
  <script src="assets/js/app.js?v=20261201-saas"></script>
</body>
</html>
