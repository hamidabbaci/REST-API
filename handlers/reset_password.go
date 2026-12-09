package handlers

import (
	"net/http"

	"golang.org/x/crypto/bcrypt"
)

func (api *API) ResetPasswordHandler(w http.ResponseWriter, r *http.Request) {
	var data struct {
		Username    string `json:"username"`
		OTP         string `json:"otp"`
		NewPassword string `json:"new_password"`
	}
	if !readPost(w, r, &data) {
		return
	}
	if len(data.NewPassword) == 0 || len(data.NewPassword) > 72 {
		http.Error(w, "Provide a password of 1 to 72 bytes", http.StatusBadRequest)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(data.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		authError(w, err)
		return
	}
	if err := api.consume(r.Context(), data.Username, resetPurpose, data.OTP, hash); err != nil {
		authError(w, err)
		return
	}
	message(w, "Password reset successful")
}
