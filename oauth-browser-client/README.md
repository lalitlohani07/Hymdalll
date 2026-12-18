# Hymdall browser OAuth verification client

This standalone Spring Boot application simulates a minimal DevPilot client. It binds to port 9001, which matches the callback URI used by Hymdall's existing integration test: `http://127.0.0.1:9001/callback`.

The client creates a high-entropy PKCE verifier and OAuth state per browser session, redirects to the Hymdall authorization endpoint, checks callback state, exchanges the code using the session verifier, and inspects the JWT payload locally. It never logs the code, verifier, credentials, or token. A JWT payload decode is for claim inspection; it does not independently verify the JWT signature.

Run from this directory with `mvn spring-boot:run`. Optional settings:

- `HYMDALL_ISSUER` (default `http://localhost:8080`)
- `HYMDALL_EXPECTED_SUBJECT` (optional UUID to require in the returned token)

Open `http://127.0.0.1:9001/` and click **Login with Hymdall**. Hymdall's database-backed registered redirect URI must be confirmed as the callback above before using the flow.
