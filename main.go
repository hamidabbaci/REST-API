package main

import (
	"database/sql"
	"encoding/hex"
	"errors"
	"log"
	"net/http"
	"os"

	"gotest1/handlers"

	"github.com/go-sql-driver/mysql"
)

func setting(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func run() error {
	key, err := hex.DecodeString(os.Getenv("JWT_SECRET_HEX"))
	if err != nil || len(key) < 32 {
		return errors.New("JWT_SECRET_HEX must contain at least 32 hex-encoded random bytes")
	}
	cfg := mysql.NewConfig()
	cfg.Net = "tcp"
	cfg.Addr = setting("DB_ADDR", "127.0.0.1:8077")
	cfg.User, cfg.DBName = "appuser", "myapp"
	cfg.Passwd = os.Getenv("DB_PASSWORD")
	if cfg.Passwd == "" {
		return errors.New("DB_PASSWORD is required")
	}
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		return errors.New("invalid database configuration")
	}
	db := sql.OpenDB(connector)
	defer db.Close()
	if err := db.Ping(); err != nil {
		return err
	}
	api := handlers.API{DB: db, JWTKey: key, SMTPAddr: setting("SMTP_ADDR", "127.0.0.1:11025")}
	mux := http.NewServeMux()
	mux.HandleFunc("/register", api.RegisterHandler)
	mux.HandleFunc("/verify_otp", api.VerifyOTPHandler)
	mux.HandleFunc("/login", api.LoginHandler)
	mux.HandleFunc("/forget_password", api.ForgetPasswordHandler)
	mux.HandleFunc("/reset_password", api.ResetPasswordHandler)
	address := setting("HTTP_ADDR", "127.0.0.1:8080")
	log.Printf("Listening on %s", address)
	return http.ListenAndServe(address, mux)
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
