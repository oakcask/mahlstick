"""Host-side planner: keep secret snapshots separate from public configuration."""

import argparse
import copy
import json
import os
import stat
from pathlib import Path
import sys

if sys.version_info < (3, 11):
    sys.exit("Online mode requires Python 3.11+ on the host.")

from mahl_auth.config import load_toml, read_secrets
from mahl_auth.model import ConfigError


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config")
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    try:
        plan = load_toml(args.config)
        read_secrets(plan, os.environ)
        config = copy.deepcopy(plan.config)
        files = []
        base = Path(args.config).resolve().parent if args.config else Path.cwd()
        for instance in plan.instances:
            for field in instance.spec.secret_files:
                if os.environ.get("MAHL_PROXY_DIAGNOSTICS") == "1":
                    raise ConfigError("GitHub App credentials cannot be used in diagnostic mode.")
                source = base / config["auth"][instance.name][field]
                try:
                    with os.fdopen(os.open(source, os.O_RDONLY | os.O_NONBLOCK), "rb") as stream:
                        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                            raise OSError()
                        value = stream.read(65537)
                    if not value or len(value) > 65536:
                        raise OSError()
                except OSError:
                    raise ConfigError("Cannot read private_key_file (maximum 64 KiB).") from None
                name = f"auth-key-{len(files)}"
                destination = args.output_dir / name
                with destination.open("xb") as stream:
                    destination.chmod(0o600)
                    stream.write(value)
                files.append(name)
                config["auth"][instance.name][field] = f"/run/mahl-secrets/{name}"
        (args.output_dir / "auth-secret-files").write_text("".join(name + "\n" for name in files))
        (args.output_dir / "auth-plan.json").write_text(json.dumps(config) + "\n")
        (args.output_dir / "auth-secret-env").write_text("".join(name + "\n" for name in plan.secret_envs))
    except ConfigError as error:
        print(str(error), file=sys.stderr)
        return 2
    except OSError:
        print("Cannot prepare authentication plan.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
