"""Common request boundary: providers cannot change flows, routing, or TLS."""

from dataclasses import dataclass
import re
from types import MappingProxyType

from .model import AuthError, HeaderPatch


HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
# Routing and hop-by-hop headers are never an authentication patch.
FORBIDDEN_HEADERS = {"host", ":authority", "connection", "proxy-authorization", "proxy-connection",
                     "content-length", "transfer-encoding", "upgrade", "te", "trailer"}


@dataclass(frozen=True)
class Decision:
    authority: str
    patch: HeaderPatch


class AuthEngine:
    def __init__(self, plan, credentials):
        self.plan = plan
        self._secrets = {
            instance.name: MappingProxyType({key: credentials[env] for key, env in instance.spec.secrets})
            for instance in plan.instances
        }
        self._runtimes = {}
        try:
            for instance in plan.instances:
                factory = getattr(instance.provider, "runtime", None)
                if factory is not None:
                    self._runtimes[instance.name] = factory(plan.config["auth"][instance.name])
        except Exception:
            self.close()
            raise

    def start(self):
        for runtime in self._runtimes.values():
            runtime.start()

    def close(self):
        for runtime in self._runtimes.values():
            runtime.close()

    def authenticate(self, request, upstream):
        matches = [(instance, rule) for instance in self.plan.instances
                   for rule in instance.spec.rules if rule.matches(request)]
        if not matches:
            return None
        if len(matches) != 1:
            raise AuthError("Ambiguous authentication rules.")
        instance, rule = matches[0]
        if upstream is None or (upstream[0].lower(), upstream[1]) != rule.origin.address:
            raise AuthError("Upstream authority mismatch.")
        runtime = self._runtimes.get(instance.name)
        secrets = runtime.credentials() if runtime is not None else self._secrets[instance.name]
        patch = instance.provider.authenticate(rule.id, request, secrets)
        if not isinstance(patch, HeaderPatch):
            raise AuthError("Invalid authentication patch.")
        seen = set()
        for key, value in (*((key, "") for key in patch.remove), *patch.headers):
            if (not isinstance(key, str) or not HEADER_NAME.fullmatch(key) or key.lower() in FORBIDDEN_HEADERS or key.lower() in seen
                    or not isinstance(value, str) or any(ord(c) < 32 or ord(c) == 127 for c in value)):
                raise AuthError("Invalid authentication header.")
            seen.add(key.lower())
        return Decision(rule.origin.authority, patch)
