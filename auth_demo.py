"""Loopback-only authentication demos, using the Python standard library."""

import argparse
import base64
import hashlib
import hmac
import json
import re
import secrets
import time
from html import escape
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit


USERS = {"alice": ("alice-demo", "member"), "bob": ("bob-demo", "admin")}
CLIENT_ID = "auth-lab-browser"
SCOPE = "notes:read"
SESSION_TTL = 1800
JWT_TTL = 60
ACCESS_TTL = 20
REFRESH_TTL = 600
CODE_TTL = 60
JWT_KEY = secrets.token_bytes(32)
ROOT = Path(__file__).resolve().parent
PKCE_CHALLENGE = re.compile(r"[A-Za-z0-9_-]{43}")
PKCE_VERIFIER = re.compile(r"[A-Za-z0-9._~-]{43,128}")

SESSIONS = {}
CONSENTS = {}
CODES = {}
ACCESS_TOKENS = {}
REFRESH_TOKENS = {}
STORES = (SESSIONS, CONSENTS, CODES, ACCESS_TOKENS, REFRESH_TOKENS)


def now():
    return int(time.time())


def issue(store, value, ttl):
    key = secrets.token_urlsafe(32)
    store[key] = (now() + ttl, value)
    return key


def prune_expired():
    current = now()
    for store in STORES:
        for key, (expiry, _) in list(store.items()):
            if expiry <= current:
                del store[key]


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def json_segment(value):
    return b64(json.dumps(value, separators=(",", ":")).encode("utf-8"))


JWT_HEADER = json_segment({"alg": "HS256", "typ": "JWT"})


def jwt_signature(message):
    return b64(hmac.digest(JWT_KEY, message.encode("ascii"), "sha256"))


def issue_jwt(user):
    claims = {
        "iss": "auth-lab", "aud": "jwt-profile", "sub": user,
        "role": USERS[user][1], "iat": now(), "exp": now() + JWT_TTL,
    }
    message = f"{JWT_HEADER}.{json_segment(claims)}"
    return f"{message}.{jwt_signature(message)}"


def read_jwt(token):
    try:
        header, payload, signature = token.split(".")
        if header != JWT_HEADER or not re.fullmatch(r"[A-Za-z0-9_-]{43}", signature):
            return None
        if not hmac.compare_digest(jwt_signature(f"{header}.{payload}"), signature):
            return None
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except ValueError:
        return None
    if claims["iss"] != "auth-lab" or claims["aud"] != "jwt-profile":
        return None
    return claims if claims["exp"] > now() else None


class DemoHandler(BaseHTTPRequestHandler):
    def log_request(self, code="-", size="-"):
        # Keep OAuth codes and state out of the console log.
        self.log_message("%s %s -> %s", self.command, urlsplit(self.path).path, code)

    def send_body(self, status, body, content_type, *, referrer_policy="no-referrer", **headers):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", referrer_policy)
        for name, value in headers.items():
            self.send_header(name.replace("_", "-"), value)
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, status, data, **headers):
        self.send_body(status, json.dumps(data).encode(), "application/json", **headers)

    def error(self, status, message, **headers):
        self.send_json(status, {"error": message}, **headers)

    def session_id(self):
        try:
            cookie = SimpleCookie(self.headers.get("Cookie", "")).get("demo_session")
        except CookieError:
            return ""
        return cookie.value if cookie else ""

    def session_user(self):
        return SESSIONS.get(self.session_id(), (0, None))[1]

    def bearer(self):
        scheme, _, token = self.headers.get("Authorization", "").partition(" ")
        return token if scheme.lower() == "bearer" else ""

    def do_GET(self):
        prune_expired()
        url = urlsplit(self.path)
        if url.path in ("/", "/oauth/callback"):
            self.send_body(200, (ROOT / "auth_client.html").read_bytes(), "text/html; charset=utf-8")
        elif url.path in ("/session/me", "/session/admin"):
            user = self.session_user()
            if user is None:
                self.error(401, "Sign in to start a session")
                return
            role = USERS[user][1]
            if url.path == "/session/admin" and role != "admin":
                self.error(403, "Admin role required")
                return
            self.send_json(200, {"user": user, "role": role, "resource": url.path})
        elif url.path == "/jwt/me":
            claims = read_jwt(self.bearer())
            if claims is None:
                self.error(401, "Missing, invalid or expired JWT", WWW_Authenticate="Bearer")
                return
            self.send_json(200, {"user": claims["sub"], "role": claims["role"], "claims": claims})
        elif url.path == "/oauth/authorize":
            self.authorize(dict(parse_qsl(url.query)))
        elif url.path == "/api/notes":
            grant = ACCESS_TOKENS.get(self.bearer())
            if grant is None:
                self.error(401, "Missing, invalid or expired access token", WWW_Authenticate="Bearer")
                return
            _, (user, scope) = grant
            if scope != SCOPE:
                self.error(403, "notes:read scope required")
                return
            self.send_json(200, {"user": user, "scope": scope, "notes": [f"Sample note for {user}"]})
        else:
            self.error(404, "Route not found")

    def do_POST(self):
        prune_expired()
        if self.headers.get("Origin") != self.server.origin:
            self.error(403, "Open the demo at the printed origin")
            return
        if self.headers.get_content_type() != "application/x-www-form-urlencoded":
            self.error(415, "Expected form-encoded input")
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 <= size <= 4096:
                self.error(413, "Form is too large")
                return
            form = dict(parse_qsl(self.rfile.read(size).decode("utf-8"), max_num_fields=20))
        except ValueError:
            self.error(400, "Invalid form")
            return

        path = urlsplit(self.path).path
        if path in ("/session/login", "/jwt/login"):
            self.login(path, form)
        elif path == "/session/logout":
            SESSIONS.pop(self.session_id(), None)
            self.send_json(200, {"message": "Session ended"},
                           Set_Cookie="demo_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax")
        elif path == "/oauth/consent":
            self.consent(form)
        elif path == "/oauth/token":
            self.token(form)
        else:
            self.error(404, "Route not found")

    def login(self, path, form):
        user = form.get("username", "")
        password = form.get("password", "").encode("utf-8")
        account = USERS.get(user)
        if account is None or not hmac.compare_digest(password, account[0].encode()):
            self.error(401, "Invalid demo credentials")
            return
        if path == "/jwt/login":
            self.send_json(200, {"jwt": issue_jwt(user), "expires_in": JWT_TTL})
            return
        SESSIONS.pop(self.session_id(), None)
        session = issue(SESSIONS, user, SESSION_TTL)
        self.send_json(200, {"user": user, "role": account[1], "expires_in": SESSION_TTL},
                       Set_Cookie=f"demo_session={session}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_TTL}")

    def authorize(self, params):
        challenge = params.get("code_challenge", "")
        state = params.get("state", "")
        if (params.get("client_id") != CLIENT_ID
                or params.get("redirect_uri") != self.server.redirect_uri
                or params.get("response_type") != "code" or params.get("scope") != SCOPE
                or params.get("code_challenge_method") != "S256"
                or not PKCE_CHALLENGE.fullmatch(challenge) or not PKCE_CHALLENGE.fullmatch(state)):
            self.error(400, "invalid_authorization_request")
            return
        user = self.session_user()
        if user is None:
            self.error(401, "Sign in under Web session before starting OAuth")
            return
        ticket = issue(CONSENTS, (self.session_id(), user, challenge, state), 300)
        page = f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>OAuth consent</title><body><main>
<h1>OAuth consent</h1><p>Signed in as <strong>{escape(user)}</strong>.</p>
<p>Allow <strong>{CLIENT_ID}</strong> to read your sample notes (<code>{SCOPE}</code>)?</p>
<form method="post" action="/oauth/consent">
<input type="hidden" name="ticket" value="{ticket}">
<button name="decision" value="allow">Allow</button>
<button name="decision" value="deny">Deny</button>
</form></main></body></html>"""
        # Chrome omits the form POST's origin under a no-referrer policy.
        self.send_body(200, page.encode(), "text/html; charset=utf-8", referrer_policy="strict-origin")

    def consent(self, form):
        ticket = form.get("ticket", "")
        pending = CONSENTS.get(ticket)
        if pending is None or pending[1][0] != self.session_id() or self.session_user() is None:
            self.error(400, "Consent request expired. Start OAuth again from the home page.")
            return
        del CONSENTS[ticket]
        _, user, challenge, state = pending[1]
        params = {"state": state}
        if form.get("decision") == "allow":
            params["code"] = issue(CODES, (user, challenge), CODE_TTL)
        else:
            params["error"] = "access_denied"
        self.send_body(303, b"", "text/plain", Location=f"{self.server.redirect_uri}?{urlencode(params)}")

    def token(self, form):
        if form.get("client_id") != CLIENT_ID:
            self.error(400, "invalid_client")
            return
        grant_type = form.get("grant_type")
        if grant_type == "authorization_code":
            code = form.get("code", "")
            pending = CODES.get(code)
            verifier = form.get("code_verifier", "")
            if (pending is None or form.get("redirect_uri") != self.server.redirect_uri
                    or not PKCE_VERIFIER.fullmatch(verifier)
                    or not hmac.compare_digest(b64(hashlib.sha256(verifier.encode()).digest()), pending[1][1])):
                self.error(400, "invalid_grant")
                return
            del CODES[code]
            user = pending[1][0]
            scope = SCOPE
        elif grant_type == "refresh_token":
            pending = REFRESH_TOKENS.pop(form.get("refresh_token", ""), None)
            if pending is None:
                self.error(400, "invalid_grant")
                return
            user, scope = pending[1]
        else:
            self.error(400, "unsupported_grant_type")
            return

        grant = (user, scope)
        self.send_json(200, {
            "access_token": issue(ACCESS_TOKENS, grant, ACCESS_TTL),
            "refresh_token": issue(REFRESH_TOKENS, grant, REFRESH_TTL),
            "token_type": "Bearer", "expires_in": ACCESS_TTL, "scope": scope,
        })


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8000, help="Loopback port (default: 8000)")
    args = parser.parse_args()
    with HTTPServer(("127.0.0.1", args.port), DemoHandler) as server:
        server.origin = f"http://127.0.0.1:{server.server_port}"
        server.redirect_uri = f"{server.origin}/oauth/callback"
        print(f"Open {server.origin}/ in your browser. Press Ctrl+C to stop.", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
