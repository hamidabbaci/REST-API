package handlers

import (
	"database/sql"
	"encoding/json"
	"net/http"
)

type API struct {
	DB       *sql.DB
	JWTKey   []byte
	SMTPAddr string
}

func readPost(w http.ResponseWriter, r *http.Request, data any) bool {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "Only POST allowed", http.StatusMethodNotAllowed)
		return false
	}
	if err := json.NewDecoder(r.Body).Decode(data); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return false
	}
	return true
}

func message(w http.ResponseWriter, text string) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"message": text})
}
