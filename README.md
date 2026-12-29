# mahl (mahlstick)

A rootless Podman wrapper for FreeHand or a custom command. It mounts only the
current project directory at `/work`, persists the agent home and FreeHand state
in per-project volumes, and routes online traffic through a separate authentication
proxy.

## Requirements

- Linux with **local rootless Podman**, configured user namespaces, and
  `newuidmap` / `newgidmap`. Run as your regular user, without `sudo`.
- `crun`, `slirp4netns`, and Podman's init helper (`catatonit`).
- cgroup v2 with delegated `cpu`, `memory`, and `pids` controllers, including
  `memory.swap.max` support. Startup fails if limits cannot be enforced.
- Bash, GNU tar, and coreutils (`sha256sum`, etc.).
- Host Python **3.11+** for online mode; no host Python packages are needed.
- Internet access for image builds. Remote Podman and automatic SELinux bind-mount
  relabeling are not supported.

## Usage

Keep the repository together and add its `bin` directory to `PATH`:

```bash
export PATH="/absolute/path/to/mahl/bin:$PATH"
cd /path/to/project
mahl --offline -- bash                  # Local shell, no runtime networking
mahl --login                            # Save ChatGPT login for this project
```

For online mode, provide `GH_TOKEN` in the host environment, then run `mahl`.
If you use `ghtkn`, authenticate with `ghtkn auth` first:

```bash
ghtkn exec -e GH_TOKEN -- mahl
ghtkn exec -e GH_TOKEN -- mahl -- freehand -p 'Explain this repository'
ghtkn exec -e GH_TOKEN -- mahl -- git ls-remote git@github.com:OWNER/REPO.git
```

`ghtkn` is optional; an existing exported `GH_TOKEN` works too. FreeHand's model
credentials are separate: use `mahl --login` for ChatGPT authentication.

```text
mahl [--build] [--offline | --login] [-- COMMAND [ARG...]]
```

| Option | Purpose |
|---|---|
| `--build` | Force a build, even if images are up to date; build cache still applies. |
| `--offline` | Disable runtime networking and skip the proxy; no service token needed. |
| `--login` | Run ChatGPT login with a host-local callback; no workspace mount or service token needed. |
| `--help`, `-h` | Show help. |
| `-- COMMAND [ARG...]` | Run a custom command instead of `freehand`. |

`--login` cannot be combined with `--offline` or a custom command. Open the printed
login URL in a browser on the same host (or WSL2 with localhost forwarding).
The callback defaults to `127.0.0.1:1455`; remote browsers need port forwarding.

Images build automatically when missing or when `Dockerfile` / `container/`
changes. Use `MAHL_SETUP_SCRIPT` (below) to add tools without editing this repository,
or edit `Dockerfile` to update pinned dependencies. Builds may
use the network **even with `--offline`**. Custom image tags are also rebuilt from
local sources when their fingerprint differs.

## Using Fine-grained PAT for one repository

For code changes, PR creation, and workflow runs in `OWNER/REPO`, create a
[fine-grained personal access token](https://github.com/settings/personal-access-tokens/new?name=mahl&expires_in=3&contents=write&pull_requests=write&actions=write).
This link pre-fills a three-day lifetime and the permissions below; it does not
issue a token or select a repository automatically.

1. Set **Resource owner** to the user or organization that owns `OWNER/REPO`.
2. Confirm **Expiration** is three days from now, or choose another short lifetime.
3. Under **Repository access**, choose **Only select repositories** and select
   only `REPO`.
4. Confirm these **Repository permissions**, then generate the token:

| Permission | Access | Purpose |
|---|---|---|
| Contents | Read and write | Fetch code, push commits and branches. |
| Pull requests | Read and write | Read and create PRs. |
| Actions | Read and write | Read workflow runs and logs, rerun jobs/runs, and dispatch workflows that support `workflow_dispatch`. |
| Metadata | Read-only (included automatically) | Read repository metadata. |

See GitHub's [token setup documentation](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens)
and [workflow run permissions](https://docs.github.com/en/rest/actions/workflow-runs).
**Actions: Read and write** covers both run reading and reruns. The separate
**Workflows: Write** permission is needed only if you also want to push changes
to workflow files under `.github/workflows/`.

From the local checkout of `OWNER/REPO`, run this in **Bash on the host** and paste
the generated token at the hidden prompt:

```bash
(
  read -r -s -p 'Fine-grained PAT: ' GH_TOKEN || exit 1
  printf '\n'
  export GH_TOKEN
  mahl
)
```

The subshell keeps the pasted token out of shell history and the parent shell's
environment. `mahl` passes it only to the authentication proxy. To run a specific
command instead of FreeHand, replace `mahl` above with, for example:

```bash
mahl -- gh run list --repo OWNER/REPO
mahl -- gh run view RUN_ID --repo OWNER/REPO --log-failed
mahl -- gh run rerun RUN_ID --repo OWNER/REPO --failed
```

The token cannot exceed your own repository access; repository rules and
organization policies still apply, and an organization may require token approval.
This example assumes a repository you own or an organization repository where you
are a member; fine-grained PATs have limitations for outside collaborators.
The selected repository limits private access and write permissions, but GitHub
still permits reading public repositories. After expiration, generate a new token
and restart `mahl` with it.

## Custom tools and settings

Both images use Ubuntu 26.04 LTS with its system Python 3.14. Git is installed
from `ppa:git-core/ppa` for the latest stable release available at build time.
FreeHand and mitmproxy are installed in `/opt/venv`, which is on `PATH`
(including `python` and `pip`). Use apt for system packages and pip for
additional Python packages in build-time setup scripts.

Set `MAHL_SETUP_SCRIPT` on the host to explicitly select a shell script. It runs
with `/bin/sh` as **root during the agent image build**, not on the host or at
container startup. For example, create `~/.config/mahl/setup.sh`:

```sh
set -eu
apt-get update
apt-get install -y --no-install-recommends tree unzip
apt-get clean
rm -rf /var/lib/apt/lists/*

# Install system-wide defaults so image updates also apply to existing homes.
cat > /etc/gitconfig <<'EOF'
[init]
    defaultBranch = main
EOF
```

Then select it whenever you run mahl:

```bash
export MAHL_SETUP_SCRIPT="$HOME/.config/mahl/setup.sh"
mahl --offline -- tree --version
# Online use is unchanged:
ghtkn exec -e GH_TOKEN -- mahl
```

- The script need not be executable. Relative paths resolve from the invocation
  directory. A missing, unreadable, or empty path stops startup.
- Script contents are included in the image fingerprint. The first use and any
  content change trigger a build; unchanged inputs reuse the image. Unsetting the
  variable returns to the standard image, rebuilding it if needed. `--build`
  still forces a build using Podman's cache, not a fresh package download.
- Only the selected file is added as `/opt/mahl-setup.sh`; sibling files are not
  build inputs. Use inline configuration (as above) or download public assets in
  the script. The workspace and the host home are not mounted into the build.
- Install into system paths such as `/usr/local` and `/etc`. `/home/agent` and
  `/tmp` are mounted separately at runtime. Home uses a persistent volume; image
  changes to home files are not copied into an existing volume. `.freehand` keeps
  its own persistent volume. Runtime remains unprivileged with a read-only root.
- Customization runs only in the agent target, not the authentication proxy.
  Both images share a source fingerprint, so a script change can also trigger a
  proxy rebuild, but does not run the script there.
- **Only select scripts you trust.** No project setup script is auto-discovered.
  Build instructions can use the network, even with `--offline`. The script and
  its output become image contents: do not put tokens or other secrets in them.
  Runtime service tokens are not supplied to the setup script.

This makes declared system tools and settings available on subsequent runs.
Runtime changes under `/home/agent` also persist; changes under `/tmp` do not.

## Environment variables

Set these on the **host** before starting `mahl`.

| Variable | Default / purpose |
|---|---|
| `MAHL_IMAGE` | Agent image tag: `localhost/mahl:local`. |
| `MAHL_PROXY_IMAGE` | Proxy image tag: `localhost/mahl-proxy:local`. |
| `MAHL_SETUP_SCRIPT` | Optional trusted host shell script for build-time tools and system settings. |
| `MAHL_STATE_VOLUME` | FreeHand volume: `mahl-state-<workspace-path-hash>`. Also determines the default home volume name. |
| `MAHL_HOME_VOLUME` | Agent home volume: `<state-volume>-home`. Must differ from `MAHL_STATE_VOLUME`; both accept Podman volume names, not paths. |
| `MAHL_LOGIN_PORT` | Login callback port: `1455` (range `1024`–`65534`; the next port is used inside the container for the relay). |
| `MAHL_AUTH_CONFIG` | Explicit authentication TOML file; replaces the default GitHub configuration. |
| `GH_TOKEN` | Required for default online GitHub authentication; passed only to the proxy. |
| `TMPDIR` | Temporary control directory parent: `/tmp`. Must exist outside the workspace. |

### Resource limits

| Agent / login variable | Default | Proxy variable | Default |
|---|---:|---|---:|
| `MAHL_MEMORY` | `8g` | `MAHL_PROXY_MEMORY` | `512m` |
| `MAHL_CPUS` | `4` | `MAHL_PROXY_CPUS` | `1` |
| `MAHL_PIDS_LIMIT` | `512` | `MAHL_PROXY_PIDS_LIMIT` | `128` |
| `MAHL_TMP_SIZE` | `2g` | `MAHL_PROXY_TMP_SIZE` | `128m` |
| — (persistent volume) | — | `MAHL_PROXY_HOME_SIZE` | `64m` |

```bash
MAHL_MEMORY=12g MAHL_CPUS=6 MAHL_PROXY_MEMORY=768m \
  ghtkn exec -e GH_TOKEN -- mahl
```

Sizes accept positive integer bytes or binary `k` / `m` / `g` suffixes
(case-insensitive); memory must be at least 6 MiB. CPU values range from `0.01` to
`9999.999`, with up to three decimal places. PID limits are positive integers and
include threads. Empty values, zero, and unlimited settings are rejected.

Limits apply per runtime container, not to builds or disk usage. Swap is disabled;
tmpfs usage counts toward the memory limit. Login uses agent limits. Agent home
is no longer a tmpfs, so `MAHL_HOME_SIZE` is no longer used; home volume disk usage
is not limited by mahl.

## Authentication configuration

Built-in providers are `github` (default token: `GH_TOKEN`), `gitlab`
(`GITLAB_TOKEN`), and `github-app` (see below). To replace the default GitHub-only
setup, create a host-side file:

```toml
[auth.github]
provider = "github"

[auth.gitlab]
provider = "gitlab"
token_env = "GITLAB_TOKEN"
```

```bash
# Export the selected providers' tokens on the host first.
MAHL_AUTH_CONFIG="$HOME/.config/mahl/auth.toml" mahl
```

Use environment variable **names**, not token values, in the file. For token-based
providers on self-hosted services, set both `web_origin` and `api_origin` to HTTPS
URLs. Multiple instances
are allowed, but their host/port pairs must not overlap. An empty `[auth]` table
provides proxy access without authentication injection. Offline and login modes
ignore this file.

Real service tokens stay in the proxy; the agent receives dummy tokens and a
public CA certificate. The proxy injects credentials only into matching API and
Git HTTPS requests, and rewrites supported SSH Git URLs to HTTPS on the agent.
Permissions come from the token: this is **not** a read-only or destination-allowlist
proxy. Use narrowly scoped tokens. For externally supplied tokens, restart `mahl`
after refreshing them.

### GitHub App with automatic token renewal

For longer sessions, `github-app` can issue and renew installation access tokens
inside the proxy. This currently supports **github.com**. Create a dedicated
GitHub App with the repository permissions below and install it on the repositories
you want to use. Download its RSA private key and keep it outside the project.

Save an authentication configuration, for example as `~/.config/mahl/auth.toml`,
with the downloaded key alongside it as `app.pem`:

```toml
[auth.github]
provider = "github-app"
client_id = "Iv1.REPLACE_ME"
installation_id = 123456
private_key_file = "app.pem"
repository_ids = [987654321]
session_seconds = 259200 # Three days from proxy startup; default if omitted.

[auth.github.permissions]
contents = "write"
pull_requests = "write"
actions = "write"
# workflows = "write" # Add if pushing changes to .github/workflows/.
```

Replace the example IDs with the App's **Client ID**, its **installation ID**,
and the target repository's numeric ID. For the repository ID, run
`gh api repos/OWNER/REPO --jq .id` using your existing host authentication.
See GitHub's [installation token documentation](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app)
for installation ID lookup. App permissions must cover the requested permissions.
Both `repository_ids` and `permissions` are required, so token issuance never
defaults to all installed repositories or all App permissions.

```bash
chmod 600 ~/.config/mahl/app.pem
MAHL_AUTH_CONFIG="$HOME/.config/mahl/auth.toml" mahl
```

`GH_TOKEN` is not required for this configuration. Relative key paths resolve from
the TOML file's directory. The launcher snapshots the key into its private
temporary control directory and mounts that snapshot read-only in the proxy only;
neither the key nor real tokens enter the agent or the image build. Keep the App's
installation itself restricted: the signing key can issue tokens for any
installation and permissions granted to that App. Key rotation takes effect on
the next `mahl` start.

The proxy obtains the first token before becoming ready, then renews it in the
background about five minutes before its one-hour expiry. Git and API requests
use the current cached token without restarting the agent. Temporary renewal
failures retry with backoff while the old token remains valid. Once a token expires
or the session limit is reached, new authenticated requests fail with HTTP 502;
requests already sent upstream are not replayed or interrupted. The session limit
accepts 1 to 2592000 seconds (30 days); restart `mahl` to begin a new session.

Supported permission fields are `contents`, `pull_requests`, and `actions`
(`read` or `write`), `workflows` (`write`), and `metadata` (`read`, also implicitly
granted by GitHub). Renewal does not refresh externally supplied PATs. Diagnostic
mode rejects App credentials; use the synthetic-token setup below instead.

## State and isolation

- The project is mounted **read/write**; project secrets are visible to the agent.
  Use a disposable copy when needed. Starting from `/` or your home is rejected.
- The agent's entire HOME (`/home/agent`) persists in a per-project Podman volume,
  including user settings, caches, and tools installed there. Online, offline,
  custom-command, and login runs use the same home. The proxy home remains temporary
  and never mounts these volumes.
- FreeHand settings, login credentials, and sessions remain in the existing,
  separate volume at `/home/agent/.freehand`, so upgrading retains existing state
  without migration. Host FreeHand state is separate; model credentials are readable
  by the agent. Proxy Git URL rewrites apply only to the current process tree, not
  to the persistent `.gitconfig`.
- Moving the project changes both default volume names. Set `MAHL_STATE_VOLUME`
  to a fixed name to reuse both; `MAHL_HOME_VOLUME` can override the home name
  independently. Sharing volumes between projects also shares their saved settings
  and credentials. Home files can affect future runs; use separate volumes for
  projects with different trust levels.
- The host home, SSH agent, and host process tree are not exposed. The container
  root is read-only and `/tmp` is temporary. Containers share the host kernel:
  this is not VM-level isolation.
- Containers are removed on normal exit and handled signals; volumes remain.
  After a crash or `SIGKILL`, inspect `podman ps -a` and remove leftover `mahl.*`
  containers with `podman rm -f NAME`.

## Proxy logs and startup troubleshooting

During an online session, mahl prints a command such as:

```bash
podman logs --follow --timestamps mahl.ABCDEFGH-proxy
```

Run the printed command in another terminal. Each session has its own container
name; find running proxies with `podman ps --filter name=-proxy` if needed.
Normal operation emits JSON connection events to stderr, including client/server
IDs, destination host and port, peer addresses, connection duration, connection
failures, TLS/HTTP errors, and `inactivity_timeout`. These include CONNECT tunnels
used for API traffic outside the authentication providers. Errors use fixed
categories instead of raw exception messages. Request paths, queries, headers,
and bodies are not included in these events. A disconnect event alone does not
identify who closed the connection or prove that it was a reset.

Containers are removed when mahl exits. To retain logs, start the printed command
while mahl is running and redirect its output to a local file.

If the authentication proxy cannot start, mahl reports early container exits,
the exit code, and the last startup stage when available. An out-of-memory exit
also suggests increasing `MAHL_PROXY_MEMORY`. A container that is still running
without becoming ready times out after 30 seconds. Raw proxy logs are not printed,
because they may contain credentials or request details.

To print startup logs under the wrapper's actual runtime settings, use synthetic
credentials with diagnostic mode:

```bash
GH_TOKEN=mahl-diagnostic MAHL_PROXY_DIAGNOSTICS=1 ./bin/mahl
```

This exits after the startup check without launching the agent. Every enabled
provider's token must be the literal `mahl-diagnostic`; real credentials are
rejected before any container starts. Custom authentication configurations need
the same dummy value for each selected token environment variable.

## Tests

```bash
bash -n bin/mahl
bash -n bin/mahl-build-context
python3 -B -m unittest discover -s tests -v
```

Wrapper tests mock Podman. Proxy adapter/TLS tests require mitmproxy (and curl for
TLS tests); otherwise they are skipped. CI builds both images. Real Podman startup
is a separate check.
