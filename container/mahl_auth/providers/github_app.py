"""GitHub App configuration; runtime dependencies load only inside the proxy."""

from dataclasses import replace
import re

from .github import GitHubProvider
from ..model import ConfigError


class GitHubAppProvider(GitHubProvider):
    def describe(self, config):
        allowed = {"provider", "client_id", "installation_id", "private_key_file",
                   "repository_ids", "permissions", "session_seconds"}
        if set(config) - allowed:
            raise ConfigError("Unknown GitHub App option.")
        if not isinstance(config.get("client_id"), str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", config["client_id"]):
            raise ConfigError("GitHub App requires client_id.")
        installation = config.get("installation_id")
        if type(installation) is not int or installation <= 0:
            raise ConfigError("GitHub App requires a positive installation_id.")
        key = config.get("private_key_file")
        if not isinstance(key, str) or not key or any(ord(c) < 32 or ord(c) == 127 for c in key):
            raise ConfigError("GitHub App requires private_key_file.")
        repos = config.get("repository_ids")
        if (not isinstance(repos, list) or not 1 <= len(repos) <= 500
                or any(type(repo) is not int or repo <= 0 for repo in repos)
                or len(set(repos)) != len(repos)):
            raise ConfigError("GitHub App requires distinct positive repository_ids (1 to 500).")
        permissions = config.get("permissions")
        levels = {"contents": {"read", "write"}, "pull_requests": {"read", "write"},
                  "actions": {"read", "write"}, "workflows": {"write"}, "metadata": {"read"}}
        if (not isinstance(permissions, dict) or not permissions
                or any(k not in levels or not isinstance(v, str) or v not in levels[k]
                       for k, v in permissions.items())):
            raise ConfigError("Invalid GitHub App permissions.")
        duration = config.get("session_seconds", 259200)
        if type(duration) is not int or not 1 <= duration <= 2592000:
            raise ConfigError("session_seconds must be between 1 and 2592000.")
        return replace(super().describe({"provider": "github"}), secrets=(),
                       secret_files=("private_key_file",))

    def runtime(self, config):
        from ..github_app import InstallationToken
        return InstallationToken(config)
