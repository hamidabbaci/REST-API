# REST-API

A Go HTTP API for email-verified account registration, login and password recovery. It uses the standard library for HTTP, bcrypt for password hashing, MySQL for account storage and a signed JWT for login. Mailpit provides a local inbox for the demo.

## Run locally

Use Go 1.25.1 or later, Docker Compose v2, OpenSSL and curl. From the repository directory, run the following in a macOS or Linux shell. Keep the generated `.env` file for subsequent runs.

```sh
if [ ! -f .env ]; then
  (umask 077 && printf 'DB_PASSWORD=%s\nJWT_SECRET_HEX=%s\n' "$(openssl rand -hex 24)" "$(openssl rand -hex 32)" > .env)
fi
set -a
. ./.env
set +a
docker compose up -d --wait mysql mailpit
go run .
```

MySQL runs the scripts in `db/` on the first startup of an empty data directory. The API listens at `http://127.0.0.1:8080`. Keep that terminal open and use a second terminal for the examples below.

## Register and sign in

```sh
api=http://127.0.0.1:8080
post() {
  curl -fsS -H 'Content-Type: application/json' --data "$2" "$api/$1"
}
post register '{"username":"reviewer","email":"reviewer@example.test","password":"demo-pass-123"}'
```

Open the [local Mailpit inbox](http://127.0.0.1:18025) and find the registration email for `reviewer@example.test`. Enter its six-digit code at the prompt. Login returns HTTP 403 until the address is verified. A successful login returns a JWT valid for 24 hours.

```sh
printf 'Registration code: '
read -r code
post verify_otp "{\"username\":\"reviewer\",\"otp\":\"$code\"}"
post login '{"username":"reviewer","password":"demo-pass-123"}'
```

To resend an expired registration code for a pending account, repeat the original registration request with the same username, email and password. Use a fresh username to repeat the demo after verification.

## Recover a password

In the same terminal, request a recovery email. Open the new **reset** message in Mailpit and paste its code at the prompt.

```sh
post forget_password '{"username":"reviewer"}'
printf 'Recovery code: '
read -r code
post reset_password "{\"username\":\"reviewer\",\"otp\":\"$code\",\"new_password\":\"new-demo-pass-456\"}"
post login '{"username":"reviewer","password":"new-demo-pass-456"}'
```

Registration and recovery codes are specific to their purpose. Each expires after two minutes or five incorrect attempts. MySQL stores a keyed digest of the code and consumes it in the same transaction that verifies the email or changes the password. Mailpit is a shared development inbox on loopback. A real deployment needs private mail delivery.

Stop the API with Ctrl+C and run `docker compose stop mysql mailpit` to pause the demo.

## Existing installations

Back up the existing database and keep its data volume. Compose initialization only runs on an empty MySQL data directory. For an existing installation with the original `users` table, apply `db/02-email-verification.sql` once as a database administrator. Set `DB_PASSWORD` to the password for that installation's `appuser` account. Changing the environment file alone does not rotate an existing MySQL password.

Existing accounts start unverified. A user with the original credentials and access to the saved email address can request a registration code by repeating registration, then verify the address. Switching to a new JWT signing key invalidates tokens signed with the previous key in services configured to use the new key.

## Tests

Run `go test ./...` for the local checks. With the demo database running and `DB_PASSWORD` exported, run the MySQL integration test to check that two simultaneous confirmations consume a registration code exactly once.

```sh
REST_API_TEST_DB_ADDR=127.0.0.1:8077 go test -race -count=1 ./...
```
