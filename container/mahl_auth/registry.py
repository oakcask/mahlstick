"""The only registration point; no discovery, imports from config, or downloads."""

from .providers.github import GitHubProvider
from .providers.gitlab import GitLabProvider
from .providers.github_app import GitHubAppProvider


PROVIDERS = {
    "github": GitHubProvider(),
    "gitlab": GitLabProvider(),
    "github-app": GitHubAppProvider(),
}
