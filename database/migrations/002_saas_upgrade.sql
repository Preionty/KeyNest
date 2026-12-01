-- KeyNest SaaS Upgrade Migration (MariaDB 10.4+ / MySQL 8+)
-- Safe to run on an existing `keynest` database created from 001_initial.sql.
-- Preserves all existing tables and data.

USE keynest;

ALTER TABLE users
  ADD COLUMN IF NOT EXISTS totp_enabled TINYINT(1) NOT NULL DEFAULT 0 AFTER role,
  ADD COLUMN IF NOT EXISTS totp_secret_enc VARBINARY(256) NULL AFTER totp_enabled,
  ADD COLUMN IF NOT EXISTS totp_secret_nonce VARBINARY(16) NULL AFTER totp_secret_enc,
  ADD COLUMN IF NOT EXISTS face_auth_enabled TINYINT(1) NOT NULL DEFAULT 0 AFTER totp_secret_nonce,
  ADD COLUMN IF NOT EXISTS security_alerts_email TINYINT(1) NOT NULL DEFAULT 1 AFTER face_auth_enabled,
  ADD COLUMN IF NOT EXISTS auto_lock_minutes SMALLINT UNSIGNED NOT NULL DEFAULT 5 AFTER security_alerts_email,
  ADD COLUMN IF NOT EXISTS last_login_at DATETIME NULL AFTER auto_lock_minutes,
  ADD COLUMN IF NOT EXISTS last_login_ip VARCHAR(64) NULL AFTER last_login_at;

CREATE TABLE IF NOT EXISTS email_otp_codes (
  otp_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id BIGINT UNSIGNED NULL,
  purpose ENUM('register_verify','password_reset','email_change','step_up') NOT NULL,
  target_email VARCHAR(254) NOT NULL,
  code_hash CHAR(64) NOT NULL,
  attempts TINYINT UNSIGNED NOT NULL DEFAULT 0,
  max_attempts TINYINT UNSIGNED NOT NULL DEFAULT 5,
  expires_at DATETIME NOT NULL,
  used_at DATETIME NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_otp_user_purpose (user_id, purpose, used_at),
  INDEX idx_otp_email_purpose (target_email, purpose, expires_at),
  CONSTRAINT fk_otp_user FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS user_2fa_backup_codes (
  backup_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id BIGINT UNSIGNED NOT NULL,
  code_hash CHAR(64) NOT NULL,
  used_at DATETIME NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_2fa_backup_user (user_id, used_at),
  CONSTRAINT fk_2fa_backup_user FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS face_templates (
  template_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id BIGINT UNSIGNED NOT NULL UNIQUE,
  template_ciphertext MEDIUMBLOB NOT NULL,
  template_nonce VARBINARY(16) NOT NULL,
  template_version SMALLINT UNSIGNED NOT NULL DEFAULT 1,
  consent_given_at DATETIME NOT NULL,
  device_hint VARCHAR(120) NULL,
  last_verified_at DATETIME NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  CONSTRAINT fk_face_user FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS trusted_devices (
  device_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id BIGINT UNSIGNED NOT NULL,
  token_hash CHAR(64) NOT NULL UNIQUE,
  device_label VARCHAR(120) NOT NULL,
  browser_summary VARCHAR(120) NULL,
  ip_prefix VARCHAR(64) NULL,
  trusted_until DATETIME NOT NULL,
  last_used_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  revoked_at DATETIME NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_trusted_owner (user_id, revoked_at, trusted_until),
  CONSTRAINT fk_trusted_user FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS emergency_contacts (
  emergency_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  owner_user_id BIGINT UNSIGNED NOT NULL,
  contact_name VARCHAR(120) NOT NULL,
  contact_email VARCHAR(254) NOT NULL,
  contact_email_normalized VARCHAR(254) NOT NULL,
  wait_hours SMALLINT UNSIGNED NOT NULL DEFAULT 48,
  status ENUM('active','requested','approved','rejected','revoked') NOT NULL DEFAULT 'active',
  access_token_hash CHAR(64) NULL,
  encrypted_handoff MEDIUMBLOB NULL,
  handoff_nonce VARBINARY(16) NULL,
  requested_at DATETIME NULL,
  grant_after DATETIME NULL,
  resolved_at DATETIME NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  UNIQUE KEY uq_emergency_owner_contact (owner_user_id, contact_email_normalized),
  INDEX idx_emergency_contact_email (contact_email_normalized, status),
  CONSTRAINT fk_emergency_owner FOREIGN KEY (owner_user_id) REFERENCES users(user_id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS security_notifications (
  notification_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id BIGINT UNSIGNED NOT NULL,
  severity ENUM('info','warning','critical') NOT NULL DEFAULT 'info',
  title VARCHAR(160) NOT NULL,
  message VARCHAR(500) NOT NULL,
  is_read TINYINT(1) NOT NULL DEFAULT 0,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_notif_user_read (user_id, is_read, created_at),
  CONSTRAINT fk_notif_user FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
) ENGINE=InnoDB;
