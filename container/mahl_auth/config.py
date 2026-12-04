"""Validate configuration once using the same provider definitions everywhere."""

from dataclasses import dataclass
import json
import re
import tomllib

from .model import AuthProvider, ConfigError, ProviderSpec, merge_clients, secret_env
from .registry import PROVIDERS


DEFAULT_CONFIG = {"auth": {"github": {"provider": "github"}}}


@dataclass(frozen=True)
class Instance:
    name: str
    provider: AuthProvider
    spec: ProviderSpec


@dataclass(frozen=True)
class Plan:
    config: dict
    instances: tuple[Instance, ...]

    @property
    def secret_envs(self):
        return tuple(sorted({env for instance in self.instances for _, env in instance.spec.secrets}))

    @property
    def client(self):
        return merge_clients(instance.spec.client for instance in self.instances)

    @property
    def allow_hosts(self):
        authorities = sorted({f"{rule.origin.host}:{rule.origin.port}"
                              for instance in self.instances for rule in instance.spec.rules})
        return "^(?:" + "|".join(re.escape(host) for host in authorities) + ")$" if authorities else r"(?!)"


def make_plan(config=None, *, registry=None):
    registry = PROVIDERS if registry is None else registry
    config = DEFAULT_CONFIG if config is None else config
    if not isinstance(config, dict) or set(config) != {"auth"} or not isinstance(config["auth"], dict):
        raise ConfigError("Expected an auth table and no other top-level options.")
    instances, claimed = [], {}
    for name, options in config["auth"].items():
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]*", name):
            raise ConfigError("Invalid auth instance name.")
        if not isinstance(options, dict) or not isinstance(options.get("provider"), str):
            raise ConfigError("Each auth instance needs a provider.")
        provider = registry.get(options["provider"])
        if provider is None:
            raise ConfigError("Unknown auth provider.")
        spec = provider.describe(options)
        # Keep configuration unambiguous: an authority belongs to one instance.
        # Different rules within that instance are still checked at request time.
        for address in {rule.origin.address for rule in spec.rules}:
            if address in claimed:
                raise ConfigError("An HTTPS authority is assigned to multiple auth instances.")
            claimed[address] = name
        ids = [rule.id for rule in spec.rules]
        if len(ids) != len(set(ids)):
            raise ConfigError("Duplicate auth rule ID.")
        for _, env in spec.secrets:
            secret_env(env)
        instances.append(Instance(name, provider, spec))
    plan = Plan(config, tuple(instances))
    plan.client  # Detect public setting conflicts before starting any process.
    return plan


def load_toml(path=None):
    if path is None:
        return make_plan()
    try:
        with open(path, "rb") as source:
            config = tomllib.load(source)
    except (OSError, ValueError):
        raise ConfigError("Cannot read authentication TOML configuration.") from None
    return make_plan(config)


def load_proxy_plan(path=None):
    if path is None:
        return make_plan()
    try:
        with open(path) as source:
            config = json.load(source)
    except (OSError, ValueError):
        raise ConfigError("Cannot read proxy authentication plan.") from None
    return make_plan(config)


def read_secrets(plan, environ, *, consume=False):
    values = {}
    # Pop all selected names before validating any value, even on failure.
    for env in plan.secret_envs:
        values[env] = environ.pop(env, "") if consume else environ.get(env, "")
    for env, value in values.items():
        if not value:
            raise ConfigError(f"Online mode requires {env} on the host (for example via ghtkn exec), or --offline.")
        if any(ord(char) < 32 or ord(char) == 127 for char in value):
            raise ConfigError(f"Invalid credential in {env}.")
    return values
