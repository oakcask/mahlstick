"""Small immutable provider API, independent of mitmproxy and process startup."""

import base64
from dataclasses import dataclass, field
import re
from typing import Mapping, Protocol
from urllib.parse import urlsplit


class ConfigError(ValueError):
    """Messages must describe fields, never include configuration or secret values."""


class AuthError(ValueError):
    pass


ENV_NAME = re.compile(r"[A-Z_][A-Z0-9_]*")
HOST_NAME = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*")


def secret_env(value):
    if not isinstance(value, str) or not ENV_NAME.fullmatch(value):
        raise ConfigError("Invalid token_env name.")
    # Secret names must not change container startup or dynamic loading.
    if value.startswith(("MAHL_", "LD_", "PYTHON")) or value in {
        "PATH", "HOME", "TERM", "ENV", "BASH_ENV", "SHELLOPTS", "BASHOPTS", "IFS", "TAR_OPTIONS",
    }:
        raise ConfigError("Reserved token_env name.")
    return value


@dataclass(frozen=True)
class Origin:
    host: str
    port: int
    prefix: str = ""

    @classmethod
    def parse(cls, value, *, api=False):
        if not isinstance(value, str) or not value or any(ord(c) < 33 or ord(c) > 126 for c in value):
            raise ConfigError("Origins must be HTTPS URLs.")
        try:
            url = urlsplit(value)
            host = (url.hostname or "").lower()
            port = 443 if url.port is None else url.port
        except ValueError:
            raise ConfigError("Invalid origin authority.") from None
        if (url.scheme != "https" or not HOST_NAME.fullmatch(host) or len(host) > 253
                or url.username is not None or url.password is not None or url.query or url.fragment
                or not 1 <= port <= 65535 or url.netloc.endswith(":") or "?" in value or "#" in value):
            raise ConfigError("Invalid HTTPS origin.")
        prefix = url.path.rstrip("/")
        if (not api and prefix) or not re.fullmatch(r"(?:/[A-Za-z0-9_.-]+)*", prefix):
            raise ConfigError("Invalid origin path.")
        if any(segment in {".", ".."} for segment in prefix.split("/")):
            raise ConfigError("Invalid origin path.")
        return cls(host, port, prefix)

    @property
    def authority(self):
        return self.host if self.port == 443 else f"{self.host}:{self.port}"

    @property
    def url(self):
        return f"https://{self.authority}{self.prefix}"

    @property
    def address(self):
        return self.host, self.port


def under(path, prefix):
    return not prefix or path == prefix or path.startswith(prefix + "/")


@dataclass(frozen=True)
class RequestView:
    scheme: str
    host: str
    port: int
    path: str
    method: str


@dataclass(frozen=True)
class Rule:
    id: str
    origin: Origin
    pattern: re.Pattern | None = None
    exclude_prefixes: tuple[str, ...] = ()

    def matches(self, request: RequestView):
        path = request.path.split("?", 1)[0]
        return (request.scheme == "https" and (request.host.lower(), request.port) == self.origin.address
                and under(path, self.origin.prefix)
                and not any(under(path, prefix) for prefix in self.exclude_prefixes)
                and (self.pattern is None or self.pattern.fullmatch(path) is not None))


@dataclass(frozen=True)
class ClientSettings:
    env: tuple[tuple[str, str], ...] = ()
    # (SSH prefix, HTTPS base URL), never executable setup commands.
    git_rewrites: tuple[tuple[str, str], ...] = ()

    def as_dict(self):
        return {"env": dict(self.env), "git_rewrites": [list(item) for item in self.git_rewrites]}


def merge_clients(settings):
    env, rewrites = {}, {}
    for client in settings:
        for pairs, destination in ((client.env, env), (client.git_rewrites, rewrites)):
            for key, value in pairs:
                if key in destination and destination[key] != value:
                    raise ConfigError("Conflicting public client settings.")
                destination[key] = value
    return ClientSettings(tuple(sorted(env.items())), tuple(sorted(rewrites.items())))


@dataclass(frozen=True)
class ProviderSpec:
    rules: tuple[Rule, ...]
    # Logical secret name -> host environment variable. No secret values here.
    secrets: tuple[tuple[str, str], ...]
    client: ClientSettings = ClientSettings()
    # Configuration field names containing host-side secret file references.
    secret_files: tuple[str, ...] = ()


@dataclass(frozen=True)
class HeaderPatch:
    headers: tuple[tuple[str, str], ...] = field(repr=False)
    remove: tuple[str, ...] = ()


def bearer(token):
    return HeaderPatch((("Authorization", "Bearer " + token),))


def basic(username, token):
    value = base64.b64encode(f"{username}:{token}".encode()).decode()
    return HeaderPatch((("Authorization", "Basic " + value),))


class AuthProvider(Protocol):
    def describe(self, config: Mapping) -> ProviderSpec: ...

    def authenticate(self, rule_id: str, request: RequestView,
                     secrets: Mapping[str, str]) -> HeaderPatch: ...


def provider_options(config, *, web_default, api_default, token_default):
    if set(config) - {"provider", "web_origin", "api_origin", "token_env"}:
        raise ConfigError("Unknown provider option.")
    web = Origin.parse(config.get("web_origin", web_default))
    if web != Origin.parse(web_default) and "api_origin" not in config:
        raise ConfigError("Custom web_origin requires an explicit api_origin.")
    api = Origin.parse(config.get("api_origin", api_default), api=True)
    env = secret_env(config.get("token_env", token_default))
    return web, api, env


def git_rewrites(web):
    return tuple((prefix, web.url + "/") for prefix in
                 (f"git@{web.host}:", f"ssh://git@{web.host}/"))
