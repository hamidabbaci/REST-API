package handlers

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"math/big"
	"net/http"
)

const registerPurpose = "register"
const resetPurpose = "reset"

var errInvalidCode = errors.New("invalid or expired verification code")
var errDelivery = errors.New("mail delivery unavailable")

func (api *API) digest(purpose, code string) []byte {
	mac := hmac.New(sha256.New, api.JWTKey)
	fmt.Fprintf(mac, "REST-API/otp/v1/%s/%s", purpose, code)
	return mac.Sum(nil)
}

// The caller holds a lock on the account until delivery completes. A failed
// delivery rolls back the replacement and preserves the previous challenge.
func (api *API) issue(ctx context.Context, tx *sql.Tx, username, email, purpose string) error {
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return err
	}
	code := fmt.Sprintf("%06d", n.Int64())
	_, err = tx.ExecContext(ctx, `UPDATE users SET otp_purpose=?, otp_digest=?,
		otp_expires_at=UTC_TIMESTAMP(6) + INTERVAL 2 MINUTE, otp_attempts=5 WHERE username=?`,
		purpose, api.digest(purpose, code), username)
	if err != nil {
		return err
	}
	if err := sendCode(api.SMTPAddr, email, purpose, code); err != nil {
		return errDelivery
	}
	return tx.Commit()
}

func (api *API) consume(ctx context.Context, username, purpose, code string, passwordHash []byte) error {
	tx, err := api.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var digest []byte
	err = tx.QueryRowContext(ctx, `SELECT otp_digest FROM users WHERE username=? AND otp_purpose=?
		AND otp_expires_at > UTC_TIMESTAMP(6) AND otp_attempts > 0 FOR UPDATE`, username, purpose).Scan(&digest)
	if errors.Is(err, sql.ErrNoRows) {
		return errInvalidCode
	}
	if err != nil {
		return err
	}
	if !hmac.Equal(api.digest(purpose, code), digest) {
		if _, err := tx.ExecContext(ctx, "UPDATE users SET otp_attempts=otp_attempts-1 WHERE username=?", username); err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
		return errInvalidCode
	}
	const clearCode = "otp_purpose=NULL, otp_digest=NULL, otp_expires_at=NULL, otp_attempts=0 WHERE username=?"
	if purpose == registerPurpose {
		_, err = tx.ExecContext(ctx, "UPDATE users SET email_verified=TRUE, "+clearCode, username)
	} else {
		_, err = tx.ExecContext(ctx, "UPDATE users SET password=?, "+clearCode, passwordHash, username)
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

func authError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errInvalidCode):
		http.Error(w, err.Error(), http.StatusUnauthorized)
	case errors.Is(err, errDelivery):
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
	default:
		http.Error(w, "Account operation failed", http.StatusInternalServerError)
	}
}
