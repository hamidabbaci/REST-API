package handlers

import (
	"database/sql"
	"errors"
	"net/http"
)

func (api *API) ForgetPasswordHandler(w http.ResponseWriter, r *http.Request) {
	var data struct {
		Username string `json:"username"`
	}
	if !readPost(w, r, &data) {
		return
	}
	ctx := r.Context()
	tx, err := api.DB.BeginTx(ctx, nil)
	if err != nil {
		authError(w, err)
		return
	}
	defer tx.Rollback()
	const reply = "If the account is verified, check its registered email"
	var email string
	err = tx.QueryRowContext(ctx, "SELECT email FROM users WHERE username=? AND email_verified=TRUE FOR UPDATE", data.Username).Scan(&email)
	if errors.Is(err, sql.ErrNoRows) {
		message(w, reply)
		return
	}
	if err != nil {
		authError(w, err)
		return
	}
	if err := api.issue(ctx, tx, data.Username, email, resetPurpose); err != nil {
		authError(w, err)
		return
	}
	message(w, reply)
}
