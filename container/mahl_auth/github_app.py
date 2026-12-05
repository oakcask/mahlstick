"""Proxy-local installation token cache. Never expose issuer credentials to flows."""

import base64
from datetime import datetime, timezone
import json
from pathlib import Path
import threading
import time
import urllib.request


class TokenUnavailable(RuntimeError):
    pass


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def encode(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


class InstallationToken:
    def __init__(self, config, *, fetch=None, clock=time.monotonic, wall=time.time):
        self.config = config
        self.clock, self.wall = clock, wall
        self.deadline = clock() + config.get("session_seconds", 259200)
        self._fetch = fetch or self._issue
        self._token = None
        self._expires = 0
        self._next_attempt = 0
        self._failures = 0
        self._lock = threading.Lock()
        self._refresh_lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = None
        self._key = None
        if fetch is None:
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric import rsa
            try:
                with Path(config["private_key_file"]).open("rb") as stream:
                    data = stream.read(65537)
                if len(data) > 65536:
                    raise ValueError()
                self._key = serialization.load_pem_private_key(data, password=None)
                if not isinstance(self._key, rsa.RSAPrivateKey):
                    raise ValueError()
            except Exception:
                raise TokenUnavailable("Cannot load GitHub App signing key.") from None
        self.refresh()

    def _issue(self):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding
        now = int(self.wall())
        header = encode(b'{"alg":"RS256","typ":"JWT"}')
        claims = encode(json.dumps({"iat": now - 60, "exp": now + 540,
                                    "iss": self.config["client_id"]}).encode())
        unsigned = f"{header}.{claims}"
        signature = self._key.sign(unsigned.encode(), padding.PKCS1v15(), hashes.SHA256())
        jwt = f"{unsigned}.{encode(signature)}"
        body = json.dumps({"repository_ids": self.config["repository_ids"],
                           "permissions": self.config["permissions"]}).encode()
        request = urllib.request.Request(
            f'https://api.github.com/app/installations/{self.config["installation_id"]}/access_tokens',
            data=body, headers={"Authorization": "Bearer " + jwt,
                                "Accept": "application/vnd.github+json",
                                "X-GitHub-Api-Version": "2022-11-28",
                                "User-Agent": "mahl-auth-proxy"}, method="POST")
        # Issuance bypasses the interception proxy and never forwards JWTs on redirects.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        with opener.open(request, timeout=10) as response:
            if response.status != 201:
                raise ValueError()
            data = response.read(4 * 1024 * 1024 + 1)
            if len(data) > 4 * 1024 * 1024:
                raise ValueError()
            return json.loads(data)

    def refresh(self):
        # One issuer request per instance, including concurrent refresh calls.
        with self._refresh_lock:
            if self._stop.is_set() or self.clock() >= self.deadline:
                raise TokenUnavailable("GitHub App session ended.")
            if self.clock() < self._next_attempt:
                return
            try:
                result = self._fetch()
                token = result["token"]
                if (not isinstance(token, str) or not token or len(token) > 65536
                        or any(ord(c) < 33 or ord(c) > 126 for c in token)):
                    raise ValueError()
                expiry = datetime.fromisoformat(result["expires_at"].replace("Z", "+00:00"))
                if expiry.tzinfo is None:
                    raise ValueError()
                lifetime = expiry.astimezone(timezone.utc).timestamp() - self.wall()
                if lifetime <= 30:
                    raise ValueError()
                repos = result["repositories"]
                if {r["id"] for r in repos} != set(self.config["repository_ids"]):
                    raise ValueError()
                granted = dict(result["permissions"])
                if granted.get("metadata") == "read":
                    granted.pop("metadata")
                requested = dict(self.config["permissions"])
                requested.pop("metadata", None)
                if granted != requested:
                    raise ValueError()
                with self._lock:
                    if self._stop.is_set() or self.clock() >= self.deadline:
                        raise ValueError()
                    self._token = token
                    self._expires = min(self.clock() + lifetime - 10, self.deadline)
                    self._wall_expiry = expiry.timestamp() - 10
                    self._next_attempt = self.clock() + max(1, lifetime - min(300, lifetime / 2))
                    self._failures = 0
            except Exception:
                self._failures = min(self._failures + 1, 6)
                self._next_attempt = self.clock() + min(300, 5 * 2 ** (self._failures - 1))
                # Do not retain HTTP exceptions: their headers/bodies can contain secrets.
                raise TokenUnavailable("GitHub App token refresh failed.") from None

    def credentials(self):
        with self._lock:
            if (self._token is None or self.clock() >= self._expires
                    or self.wall() >= self._wall_expiry):
                raise TokenUnavailable("GitHub App token unavailable.")
            return {"token": self._token}

    def start(self):
        if self._thread is not None or self._stop.is_set():
            return
        self._thread = threading.Thread(target=self._run, name="mahl-token-refresh", daemon=True)
        self._thread.start()

    def _run(self):
        while not self._stop.is_set() and self.clock() < self.deadline:
            delay = max(0.1, min(self._next_attempt, self.deadline) - self.clock())
            if self._stop.wait(delay) or self.clock() >= self.deadline:
                break
            try:
                self.refresh()
            except TokenUnavailable:
                pass

    def close(self):
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=11)
        with self._lock:
            self._token = None
            self._key = None
