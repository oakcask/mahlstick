"""GitLab personal/project/group access tokens (not OAuth tokens)."""

import re

from ..model import ClientSettings, HeaderPatch, ProviderSpec, Rule, basic, git_rewrites, provider_options


# GitLab allows nested groups; only smart HTTP endpoints receive credentials.
GIT_PATH = re.compile(r"/(?:[^/]+/){2,}(?:info/refs|git-upload-pack|git-receive-pack)")


class GitLabProvider:
    def describe(self, config):
        web, api, env = provider_options(
            config, web_default="https://gitlab.com", api_default="https://gitlab.com/api/v4",
            token_default="GITLAB_TOKEN",
        )
        excludes = (api.prefix,) if api.address == web.address else ()
        return ProviderSpec(
            rules=(Rule("api", api), Rule("git", web, GIT_PATH, excludes)),
            secrets=(("token", env),),
            client=ClientSettings(
                (("GITLAB_TOKEN", "glpat-mahl_placeholder"), ("GIT_TERMINAL_PROMPT", "0")),
                git_rewrites(web),
            ),
        )

    def authenticate(self, rule_id, request, secrets):
        if rule_id == "api":
            # glab/curl may send a dummy Bearer token: do not forward it alongside
            # the real PRIVATE-TOKEN, where server authentication precedence varies.
            return HeaderPatch((("PRIVATE-TOKEN", secrets["token"]),), remove=("Authorization",))
        if rule_id == "git":
            return basic("oauth2", secrets["token"])
        raise ValueError("Unknown GitLab rule.")
