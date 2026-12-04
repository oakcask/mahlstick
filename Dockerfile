FROM docker.io/library/python:3.12-slim-bookworm AS base

# Add project-specific tools here; the agent runs without package-manager privileges.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        bash build-essential ca-certificates curl gh git jq procps ripgrep socat \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd --gid 1000 agent \
    && useradd --uid 1000 --gid 1000 --create-home --shell /bin/bash agent \
    && mkdir -p /work /home/agent/.freehand \
    && chown agent:agent /work /home/agent/.freehand \
    && chmod 700 /home/agent/.freehand

ENV HOME=/home/agent \
    FREEHAND_HOME=/home/agent/.freehand \
    PYTHONDONTWRITEBYTECODE=1
WORKDIR /work

FROM base AS proxy
ARG MITMPROXY_VERSION=12.3.1
RUN pip install --no-cache-dir "mitmproxy==${MITMPROXY_VERSION}"
COPY container /opt/mahl
# Standalone default; mahl overrides this with the invoking UID/GID.
USER 1000:1000
ENTRYPOINT ["python", "/opt/mahl/proxy.py"]

FROM base AS agent
ARG FREEHAND_VERSION=0.1.2
RUN pip install --no-cache-dir "freehand-ai==${FREEHAND_VERSION}"
COPY container/agent.py container/login.py container/supervisor.py /opt/mahl/
COPY container/mahl_auth /opt/mahl/mahl_auth
# Standalone default; mahl overrides this with the invoking UID/GID.
USER 1000:1000
ENTRYPOINT ["python", "/opt/mahl/agent.py"]
CMD ["freehand"]
