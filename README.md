# Local Auth Lab

Run four web authentication and authorization demos on one computer. The browser is the client. A Python server serves the page and handles the session store, JWT validation, OAuth consent and token exchange, and protected APIs. The lab uses the Python standard library and keeps its data in memory. It needs no cloud account, database, Docker, or package install.

## Run it

1. Open PowerShell in this folder. Run `python --version` to confirm Python 3.10 or newer is available.
2. Start the server.

   ```powershell
   python auth_demo.py
   ```

3. Open `http://127.0.0.1:8000/` in your browser. Keep the terminal open and press `Ctrl+C` when done. If the port is busy, run `python auth_demo.py --port 8001` and use the address printed in the terminal. On systems where Python 3 is invoked with `python3`, use that command in place of `python`.

| Username | Password | Role |
| --- | --- | --- |
| `alice` | `alice-demo` | `member` |
| `bob` | `bob-demo` | `admin` |

Each action shows its response in **Latest result**. In Edge or Chrome, press `F12` and open **Network** to see request headers and response bodies. Turn on **Preserve log** before the OAuth demo to keep the redirect steps visible.

## 1. Web session

1. Click **Get session profile** while signed out. Expect `401`.
2. Enter Alice's details and click **Sign in with session**. `POST /session/login` sets the `demo_session` cookie. The server stores the username and expiry under that session ID.
3. Click **Get session profile**. Expect `200`. Inspect the `Cookie` request header to see the browser send the ID automatically. Inspect the login response's `Set-Cookie` header for the `HttpOnly` attribute, which keeps page JavaScript from reading the cookie.
4. Reload the page and click **Get session profile** again. The cookie still works. Click **Sign out**, then try the profile again. Expect `401` after the server removes the record and clears the cookie.

## 2. JWT in the web client

1. Enter Alice's details and click **Issue JWT**. `POST /jwt/login` returns a signed JWT in JSON. The page holds it in memory until you reload or forget it.
2. Click **Decode JWT** to see its header, claims, and signature. `sub` names the user and `exp` is the expiry time in Unix seconds. The header and claims are readable without the signing key. The server verifies the signature, issuer, audience, and expiry when it receives the token. [JWT specification](https://www.rfc-editor.org/rfc/rfc7519.html)
3. Click **Get JWT profile** within 60 seconds. Expect `200`. Look for `Authorization: Bearer …` on `GET /jwt/me` in Network.
4. Wait a full minute from issuance and click **Get JWT profile** again. Expect `401`. You can also issue a fresh JWT, click **Forget JWT**, and try the profile to see `401` when the browser omits the credential. Forgetting a JWT removes the browser's copy. A copy already issued remains valid until expiry or until the server restarts and creates a new signing key.

## 3. OAuth access and refresh tokens

1. Click **Sign in with session** as Alice. The simulated authorization server uses this cookie to identify the person approving access.
2. Click **Start consent**, then **Allow**. The consent endpoint redirects back with a one-time authorization code. The browser checks `state` and sends the code and its PKCE verifier to `POST /oauth/token`. The server checks the verifier against the earlier challenge and returns an access token and a refresh token. [OAuth 2.0 authorization code grant](https://www.rfc-editor.org/rfc/rfc6749.html#section-4.1) · [PKCE](https://www.rfc-editor.org/rfc/rfc7636.html)
3. Click **Read notes** within 20 seconds. Expect `200`. `GET /api/notes` receives the access token as a Bearer credential with the `notes:read` grant.
4. Wait 20 seconds or more from the token exchange, then click **Read notes** again. Expect `401` because the access token expired.
5. Click **Refresh access** within 10 minutes of receiving the refresh token. Expect `200` from `POST /oauth/token` with `grant_type=refresh_token`. Both token suffixes in **Latest result** change because the server issues a new pair and invalidates the used refresh token. Click **Read notes** promptly to get `200` again. The refresh token goes to the token endpoint. The notes API receives the access token. [OAuth 2.0 refresh flow](https://www.rfc-editor.org/rfc/rfc6749.html#section-6)
6. To see the denial path, click **Start consent**, then **Deny**. The callback shows `access_denied` and receives no code.

The OAuth tokens here are opaque random strings. The server looks up the access token's user and scope. JWT is a token format, and OAuth is a protocol for delegating access. This lab runs the authorization server and notes API under one local origin. Reloading the page clears the client's copy of the OAuth tokens, so start consent again if needed.

## 4. Authentication and authorization

Click **Open admin resource** in each of these states. The browser sends the same `GET /session/admin` request each time.

| Browser state | Result | What the server checked |
| --- | --- | --- |
| Signed out | `401 Unauthorized` | No authenticated user for this request |
| Signed in as Alice | `403 Forbidden` | Alice is authenticated and has the `member` role |
| Signed in as Bob | `200 OK` | Bob is authenticated and has the required `admin` role |

Authentication establishes who made the request. Authorization decides whether that identity is allowed to use the resource. You can sign in as Bob directly after Alice. A successful login replaces the existing browser session.

## Files and scope

- `auth_demo.py` contains the HTTP server, demo accounts, signing logic, and API routes.
- `auth_client.html` contains the browser interface and the OAuth client.

This is a loopback teaching lab with fixed demo passwords, plain HTTP, a small JWT implementation, and in-memory state. Use the supplied demo accounts. Restarting the server clears sessions, OAuth grants, and the JWT signing key.
