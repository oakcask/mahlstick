"""Host-side planner: output contains secret references, never secret values."""

import argparse
import json
import os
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
        (args.output_dir / "auth-plan.json").write_text(json.dumps(plan.config) + "\n")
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
