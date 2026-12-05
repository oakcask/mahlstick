"""Apply a declarative public plan; never load providers or execute setup scripts."""

import json

from .model import ClientSettings, ConfigError, ENV_NAME, Origin


def load_client(path):
    try:
        data = json.loads(path.read_text())
        if not isinstance(data, dict) or set(data) != {"env", "git_rewrites"}:
            raise ValueError
        env, rewrites = data["env"], data["git_rewrites"]
        if not isinstance(env, dict) or not isinstance(rewrites, list):
            raise ValueError
        for key, value in env.items():
            if not ENV_NAME.fullmatch(key) or not isinstance(value, str) or "\x00" in value:
                raise ValueError
        parsed = []
        for rewrite in rewrites:
            if not isinstance(rewrite, list) or len(rewrite) != 2:
                raise ValueError
            prefix, target = rewrite
            origin = Origin.parse(target)
            if prefix not in (f"git@{origin.host}:", f"ssh://git@{origin.host}/") or target != origin.url + "/":
                raise ValueError
            parsed.append((prefix, target))
        return ClientSettings(tuple(env.items()), tuple(parsed))
    except (OSError, ValueError, TypeError):
        raise ConfigError("Invalid public client plan.") from None


def apply_client(settings, environ):
    # Home persists across runs. Keep proxy-specific rewrites out of the user's
    # .gitconfig so they neither accumulate nor survive into offline/later runs.
    count = int(environ.get("GIT_CONFIG_COUNT", "0"))
    for prefix, target in settings.git_rewrites:
        environ[f"GIT_CONFIG_KEY_{count}"] = f"url.{target}.insteadOf"
        environ[f"GIT_CONFIG_VALUE_{count}"] = prefix
        count += 1
    if settings.git_rewrites:
        environ["GIT_CONFIG_COUNT"] = str(count)
    environ.update(settings.env)
