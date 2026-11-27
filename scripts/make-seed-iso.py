#!/usr/bin/env python3
"""Build a cloud-init NoCloud seed ISO for an unattended Ubuntu Server install.

How this works, because it is the part that surprises people:

  Ubuntu's installer (subiquity) is a cloud-init consumer. On boot it looks for a
  datasource, and the "NoCloud" datasource is just *a filesystem with the volume label
  CIDATA containing two files*: `user-data` and `meta-data`. If it finds one, and
  `user-data` contains an `autoinstall:` block, the install runs with no prompts at all.

  So the entire "unattended install" is: a tiny ISO with two text files on it, attached as
  a second CD-ROM. No kernel command line editing, no PXE, no answer file on a floppy.

  The volume label must be exactly CIDATA (or cidata). The filenames must be lowercase,
  which is why this builds the ISO with Rock Ridge and Joliet extensions — plain ISO9660
  would uppercase them to USER_DATA.;1 and cloud-init would not find them.

Usage:
    py -3.12 scripts/make-seed-iso.py \
        --hostname soc-siem --username soclab \
        --ssh-key ~/.ssh/soclab_lab.pub \
        --out data/vm/seed.iso

Requires pycdlib (build-time only; the project itself has no dependencies):
    py -3.12 -m pip install pycdlib
"""

from __future__ import annotations

import argparse
import secrets
import string
import subprocess
import sys
import tempfile
from pathlib import Path

USER_DATA = """\
#cloud-config
autoinstall:
  version: 1
  locale: en_US.UTF-8
  keyboard:
    layout: us
  identity:
    hostname: {hostname}
    username: {username}
    password: "{password_hash}"
  ssh:
    install-server: true
    allow-pw: true
    authorized-keys:
{authorized_keys}
  storage:
    # Whole disk, no LVM, no encryption: a lab guest that gets snapshotted and thrown away.
    layout:
      name: direct
  packages:
    - open-vm-tools
    - curl
    - jq
    - zstd
    - htop
  late-commands:
    - curtin in-target -- systemctl enable ssh
    - curtin in-target -- bash -c 'echo "{username} ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/90-lab'
  # Power off when done, so the caller can detect completion by the VM stopping, then
  # switch the network to host-only before the first real boot.
  shutdown: poweroff
"""

META_DATA = """\
instance-id: {instance_id}
local-hostname: {hostname}
"""


def hash_password(password: str) -> str:
    """SHA-512 crypt, the format subiquity expects in `identity.password`."""
    result = subprocess.run(
        ["openssl", "passwd", "-6", "-stdin"],
        input=password.encode(),
        capture_output=True,
        check=True,
    )
    return result.stdout.decode().strip()


def random_password(length: int = 20) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


# Subiquity's schema is strict and its error message is a single line on the console:
# "malformed autoinstall in 'updates' section". Catching it here costs a second; catching
# it at boot costs a full reinstall cycle.
ALLOWED_UPDATES = {"security", "all"}
REQUIRED_KEYS = {"version", "identity", "storage"}


def validate_user_data(text: str) -> list[str]:
    """Return a list of problems. Empty means the autoinstall block looks sane."""
    try:
        import yaml
    except ImportError:
        return ["pyyaml not installed — cannot validate (py -3.12 -m pip install pyyaml)"]

    problems: list[str] = []
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        return [f"YAML does not parse: {exc}"]

    if not isinstance(doc, dict):
        return ["user-data is not a mapping"]
    if "autoinstall" not in doc:
        return ["no `autoinstall:` block — this would be a plain cloud-config, not an install"]

    ai = doc["autoinstall"]
    if not isinstance(ai, dict):
        return ["`autoinstall:` is not a mapping"]

    missing = REQUIRED_KEYS - set(ai)
    if missing:
        problems.append(f"missing required key(s): {sorted(missing)}")

    if ai.get("version") != 1:
        problems.append(f"version must be 1, got {ai.get('version')!r}")

    if "updates" in ai and ai["updates"] not in ALLOWED_UPDATES:
        problems.append(
            f"updates must be one of {sorted(ALLOWED_UPDATES)}, got {ai['updates']!r}"
        )

    if "shutdown" in ai and ai["shutdown"] not in {"reboot", "poweroff"}:
        problems.append(f"shutdown must be reboot or poweroff, got {ai['shutdown']!r}")

    identity = ai.get("identity") or {}
    if not identity.get("hostname"):
        problems.append("identity.hostname is required")
    if not identity.get("username"):
        problems.append("identity.username is required")
    if not identity.get("password"):
        problems.append("identity.password is required (hashed, not plaintext)")

    ssh = ai.get("ssh") or {}
    if ssh.get("install-server") and not ssh.get("authorized-keys"):
        problems.append("ssh.install-server is true but no authorized-keys — you would be locked out")

    return problems


def build_iso(files: dict[str, str], out_path: Path, label: str = "CIDATA") -> None:
    try:
        import pycdlib
    except ImportError:
        sys.exit(
            "pycdlib is required to build the seed ISO:\n"
            "    py -3.12 -m pip install pycdlib"
        )

    iso = pycdlib.PyCdlib()
    # Rock Ridge + Joliet so the filenames stay lowercase. Without them ISO9660 mangles
    # them to USER_DATA.;1 and cloud-init silently finds nothing.
    iso.new(interchange_level=3, joliet=3, rock_ridge="1.09", vol_ident=label)

    with tempfile.TemporaryDirectory() as tmp:
        for name, content in files.items():
            local = Path(tmp) / name
            local.write_text(content, encoding="utf-8")
            iso.add_file(
                str(local),
                # ISO9660 name: uppercase, no extension, version 1. The Rock Ridge and
                # Joliet names are what cloud-init actually reads.
                iso_path=f"/{name.upper().replace('-', '_')};1",
                rr_name=name,
                joliet_path=f"/{name}",
            )
        out_path.parent.mkdir(parents=True, exist_ok=True)
        iso.write(str(out_path))
    iso.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hostname", default="soc-siem")
    parser.add_argument("--username", default="soclab")
    parser.add_argument("--ssh-key", required=True, help="path to a .pub file")
    parser.add_argument("--out", default="data/vm/seed.iso")
    parser.add_argument(
        "--password-file",
        default="data/vm/credentials.txt",
        help="where to write the generated console password",
    )
    parser.add_argument("--password", help="use this password instead of generating one")
    args = parser.parse_args()

    key_path = Path(args.ssh_key).expanduser()
    if not key_path.exists():
        sys.exit(f"public key not found: {key_path}")
    key = key_path.read_text(encoding="utf-8").strip()

    password = args.password or random_password()
    password_hash = hash_password(password)

    user_data = USER_DATA.format(
        hostname=args.hostname,
        username=args.username,
        password_hash=password_hash,
        authorized_keys=f"      - {key}",
    )
    meta_data = META_DATA.format(
        instance_id=f"{args.hostname}-{secrets.token_hex(4)}", hostname=args.hostname
    )

    problems = validate_user_data(user_data)
    if problems:
        print("autoinstall validation failed:", file=sys.stderr)
        for problem in problems:
            print(f"  - {problem}", file=sys.stderr)
        return 1

    out = Path(args.out)
    build_iso({"user-data": user_data, "meta-data": meta_data}, out)

    creds = Path(args.password_file)
    creds.parent.mkdir(parents=True, exist_ok=True)
    creds.write_text(
        f"host: {args.hostname}\nuser: {args.username}\npassword: {password}\n"
        f"note: lab VM only. Console login; SSH uses the key.\n",
        encoding="utf-8",
    )

    print(f"seed ISO:  {out}  ({out.stat().st_size:,} bytes)")
    print(f"label:     CIDATA")
    print(f"files:     user-data, meta-data")
    print(f"password:  written to {creds}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
