package handlers

import (
	"net/http"
	"strings"

	"gotest1/models"

	"golang.org/x/crypto/bcrypt"
)

func (api *API) RegisterHandler(w http.ResponseWriter, r *http.Request) {
	var user models.User
	if !readPost(w, r, &user) {
		return
	}
	if strings.TrimSpace(user.Username) == "" || !validEmail(user.Email) || len(user.Password) == 0 || len(user.Password) > 72 {
		http.Error(w, "Provide a username, valid email and password of 1 to 72 bytes", http.StatusBadRequest)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(user.Password), bcrypt.DefaultCost)
	if err != nil {
		authError(w, err)
		return
	}
	ctx := r.Context()
	tx, err := api.DB.BeginTx(ctx, nil)
	if err != nil {
		authError(w, err)
		return
	}
	defer tx.Rollback()
	// A repeated registration can resend a code but cannot replace the original credentials.
	_, err = tx.ExecContext(ctx, `INSERT INTO users (username, email, password) VALUES (?, ?, ?)
		ON DUPLICATE KEY UPDATE username=users.username`, user.Username, user.Email, hash)
	if err != nil {
		authError(w, err)
		return
	}
	var email, savedHash string
	var verified bool
	err = tx.QueryRowContext(ctx, "SELECT email,password,email_verified FROM users WHERE username=? FOR UPDATE", user.Username).Scan(&email, &savedHash, &verified)
	if err != nil {
		authError(w, err)
		return
	}
	if verified || email != user.Email || bcrypt.CompareHashAndPassword([]byte(savedHash), []byte(user.Password)) != nil {
		http.Error(w, "Username unavailable", http.StatusConflict)
		return
	}
	if err := api.issue(ctx, tx, user.Username, email, registerPurpose); err != nil {
		authError(w, err)
		return
	}
	message(w, "Check your email to verify registration")
}
