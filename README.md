# REST-API

A Go HTTP API for account registration, one-time code verification, login and password recovery. It uses the Go standard library for routing, bcrypt for password hashing, MySQL for account storage and JWTs for login tokens. This version is a local learning project.

## Run a local demo

Use Go 1.25.1 or later and Docker Compose v2 on an isolated development machine. The API listens on port 8080. The supplied Compose file maps MySQL to port 8077. The example uses disposable credentials and data.

1. In a macOS or Linux shell, create local secrets once and start MySQL.

   ```sh
   if [ ! -f .env ]; then
     (umask 077 && printf 'DB_PASSWORD=%s\nJWT_SECRET_HEX=%s\n' "$(openssl rand -hex 24)" "$(openssl rand -hex 32)" > .env)
   fi
   set -a
   . ./.env
   set +a
   docker compose up -d --wait mysql
   ```

   On a new MySQL data directory, Compose runs `db/01-users.sql` automatically. For an existing database missing the table, run this script once with a database administrator account.

2. Run the server in the foreground.

   ```sh
   go run .
   ```

## Try the account flow

In another terminal, register a disposable account. Use a new username each time you repeat the demo.

```sh
api=http://127.0.0.1:8080
post() {
  curl -fsS -H 'Content-Type: application/json' --data "$2" "$api/$1"
}
post register '{"username":"reviewer","email":"reviewer@example.test","password":"demo-pass-123"}'
```

Copy the six-digit code from the registration response into the prompt, then sign in. The login response contains a token with a 24-hour expiry.

```sh
printf 'Registration code: '
read -r code
post verify_otp "{\"username\":\"reviewer\",\"otp\":\"$code\"}"
post login '{"username":"reviewer","password":"demo-pass-123"}'
```

Press Ctrl+C in the server terminal and run `docker compose stop mysql` to stop the demo.

## Implementation notes

Handlers live in `handlers/`, and `main.go` registers the routes and opens the database connection. OTPs expire after two minutes and are held in memory. Restarting the process clears them.

The current demo returns codes in HTTP responses, does not persist account verification. Use disposable accounts locally. Email delivery, enforced verification are needed before deploying this service for real users.
