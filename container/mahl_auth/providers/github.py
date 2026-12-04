"""GitHub.com and GitHub Enterprise header authentication."""

import re

from ..model import ClientSettings, ProviderSpec, Rule, basic, bearer, git_rewrites, provider_options


GIT_PATH = re.compile(r"/[^/]+/[^/]+/(?:info/refs|git-upload-pack|git-receive-pack)")


class GitHubProvider:
    def describe(self, config):
        web, api, env = provider_options(
            config, web_default="https://github.com", api_default="https://api.github.com",
            token_default="GH_TOKEN",
        )
        # Enterprise uses a shared API/Git host. Never let a Git route claim API paths.
        excludes = (api.prefix,) if api.address == web.address else ()
        dummy_env = "GH_TOKEN" if web.host == "github.com" else "GH_ENTERPRISE_TOKEN"
        return ProviderSpec(
            rules=(Rule("api", api), Rule("git", web, GIT_PATH, excludes)),
            secrets=(("token", env),),
            client=ClientSettings(
                ((dummy_env, "ghu_mahl_placeholder"),
                 ("GH_PROMPT_DISABLED", "1"), ("GIT_TERMINAL_PROMPT", "0")),
                git_rewrites(web),
            ),
        )

    def authenticate(self, rule_id, request, secrets):
        if rule_id == "api":
            return bearer(secrets["token"])
        if rule_id == "git":
            return basic("x-access-token", secrets["token"])
        raise ValueError("Unknown GitHub rule.")
