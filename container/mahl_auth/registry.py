"""The only registration point; no discovery, imports from config, or downloads."""

from .providers.github import GitHubProvider
from .providers.gitlab import GitLabProvider


PROVIDERS = {
    "github": GitHubProvider(),
    "gitlab": GitLabProvider(),
}
