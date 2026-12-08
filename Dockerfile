FROM docker.io/library/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS base

# Add project-specific tools here; the agent runs without package-manager privileges.
# Install Git from the git-core PPA for the latest stable release.
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ca-certificates software-properties-common \
    && add-apt-repository --yes --no-update ppa:git-core/ppa \
    && apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        bash build-essential curl gh git jq procps \
        python3 python3-dev python3-venv ripgrep socat \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Keep Python packages separate from Ubuntu's externally managed Python.
RUN python3 -m venv /opt/venv
ENV PATH="/opt/venv/bin:${PATH}"

# Ubuntu reserves UID/GID 1000 for its default user; replace it with agent.
RUN userdel --remove ubuntu \
    && groupadd --gid 1000 agent \
    && useradd --uid 1000 --gid 1000 --create-home --shell /bin/bash agent \
    && mkdir -p /work /home/agent/.freehand \
    && chown agent:agent /work /home/agent/.freehand \
    && chmod 700 /home/agent /home/agent/.freehand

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
