package handlers

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
)

func TestValidEmail(t *testing.T) {
	for address, want := range map[string]bool{
		"reviewer@example.test":            true,
		"":                                 false,
		"Reviewer <reviewer@example.test>": false,
		"user@example.test\r\nBcc: other@example.test": false,
	} {
		if got := validEmail(address); got != want {
			t.Errorf("validEmail(%q) = %t, want %t", address, got, want)
		}
	}
}

// Run against a disposable MySQL database initialized with the repository schema.
func TestVerificationConsumesCodeOnce(t *testing.T) {
	addr := os.Getenv("REST_API_TEST_DB_ADDR")
	if addr == "" {
		t.Skip("set REST_API_TEST_DB_ADDR to run the MySQL integration test")
	}
	cfg := mysql.NewConfig()
	cfg.Net, cfg.Addr, cfg.User, cfg.DBName = "tcp", addr, "appuser", "myapp"
	cfg.Passwd = os.Getenv("DB_PASSWORD")
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	db := sql.OpenDB(connector)
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	api := API{DB: db, JWTKey: key}
	username := "test-" + hex.EncodeToString(key[:12])
	_, err = db.ExecContext(ctx, `INSERT INTO users
		(username,email,password,otp_purpose,otp_digest,otp_expires_at,otp_attempts)
		VALUES (?, 'reviewer@example.test', 'fixture', 'register', ?, UTC_TIMESTAMP() + INTERVAL 2 MINUTE, 5)`,
		username, api.digest(registerPurpose, "012345"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := db.Exec("DELETE FROM users WHERE username=?", username); err != nil {
			t.Error(err)
		}
	}()
	start := make(chan struct{})
	results := make(chan error, 2)
	for i := 0; i < cap(results); i++ {
		go func() {
			<-start
			results <- api.consume(ctx, username, registerPurpose, "012345", nil)
		}()
	}
	close(start)
	accepted := 0
	for i := 0; i < cap(results); i++ {
		err := <-results
		if err == nil {
			accepted++
		} else if !errors.Is(err, errInvalidCode) {
			t.Error(err)
		}
	}
	if accepted != 1 {
		t.Fatalf("expected one successful verification, got %d", accepted)
	}
	var verified bool
	if err := db.QueryRowContext(ctx, "SELECT email_verified FROM users WHERE username=?", username).Scan(&verified); err != nil || !verified {
		t.Fatalf("verification was not saved: verified=%t, err=%v", verified, err)
	}
}
