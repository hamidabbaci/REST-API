package handlers

import "net/http"

func (api *API) VerifyOTPHandler(w http.ResponseWriter, r *http.Request) {
	var data struct {
		Username string `json:"username"`
		OTP      string `json:"otp"`
	}
	if !readPost(w, r, &data) {
		return
	}
	if err := api.consume(r.Context(), data.Username, registerPurpose, data.OTP, nil); err != nil {
		authError(w, err)
		return
	}
	message(w, "Email verified successfully")
}
