ALTER TABLE users
    ADD COLUMN email_verified BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN otp_purpose ENUM('register', 'reset') NULL,
    ADD COLUMN otp_digest BINARY(32) NULL,
    ADD COLUMN otp_expires_at DATETIME(6) NULL,
    ADD COLUMN otp_attempts TINYINT UNSIGNED NOT NULL DEFAULT 0;
