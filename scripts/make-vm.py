#!/usr/bin/env python3
"""Create a VMware Workstation VM from a text file, with no GUI.

`vmrun` can start, stop, snapshot and screenshot a VM, but it cannot *create* one. It does
not need to: a .vmx is a plain key=value text file, and `vmware-vdiskmanager` makes the
disk. So the whole VM is two files this script writes.

Usage:
    py -3.12 scripts/make-vm.py \
        --name soc-siem --dir ./vms/soc-siem \
        --iso ./vms/iso/ubuntu-24.04.5-live-server-amd64.iso \
        --seed data/vm/seed.iso --disk-gb 100 --ram-mb 8192 --cpus 4

Then:
    vmrun -T ws start ./vms/soc-siem/soc-siem.vmx
    vmrun -T ws captureScreen ./vms/soc-siem/soc-siem.vmx shot.png
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

# Workstation is not always installed in the default directory. Override with VMWARE_HOME.
VMWARE = Path(os.environ.get("VMWARE_HOME", r"C:\Program Files\VMware\VMware Workstation"))
VDISKMANAGER = VMWARE / "vmware-vdiskmanager.exe"

VMX_TEMPLATE = """\
.encoding = "UTF-8"
config.version = "8"
virtualHW.version = "22"
displayName = "{name}"
guestOS = "ubuntu-64"
firmware = "efi"
memsize = "{ram_mb}"
numvcpus = "{cpus}"
cpuid.coresPerSocket = "{cpus}"
vmci0.present = "TRUE"
tools.syncTime = "FALSE"
tools.upgrade.policy = "manual"
disk.EnableUUID = "TRUE"
nvram = "{name}.nvram"
extendedConfigFile = "{name}.vmxf"

# PCIe root ports. A hand-written vmx that omits these has no PCIe slots at all, and the
# first PCIe device fails with "No PCIe slot available for Ethernet0". Every vmx VMware
# generates itself carries this block; a hand-written one has to include it.
pciBridge0.present = "TRUE"
pciBridge4.present = "TRUE"
pciBridge4.virtualDev = "pcieRootPort"
pciBridge4.functions = "8"
pciBridge5.present = "TRUE"
pciBridge5.virtualDev = "pcieRootPort"
pciBridge5.functions = "8"
pciBridge6.present = "TRUE"
pciBridge6.virtualDev = "pcieRootPort"
pciBridge6.functions = "8"
pciBridge7.present = "TRUE"
pciBridge7.virtualDev = "pcieRootPort"
pciBridge7.functions = "8"

# Disk on a SCSI controller; CD-ROMs on IDE. lsilogic is the safe choice for an installer —
# pvscsi works on Ubuntu but adds a driver dependency for no benefit here.
#
# IDE for the CD-ROMs is not nostalgia: a SATA controller claims a PCIe slot, and on this
# virtual hardware that leaves none for the vmxnet3 NIC ("No PCIe slot available for
# Ethernet0"). IDE is legacy PCI and costs nothing.
scsi0.present = "TRUE"
scsi0.virtualDev = "lsilogic"
scsi0:0.present = "TRUE"
scsi0:0.fileName = "{name}.vmdk"
scsi0:0.deviceType = "disk"

# Two CD-ROMs: the installer, and the cloud-init seed. The seed is what makes the install
# unattended — see scripts/make-seed-iso.py.
ide1:0.present = "TRUE"
ide1:0.deviceType = "cdrom-image"
ide1:0.fileName = "{iso}"
ide1:1.present = "TRUE"
ide1:1.deviceType = "cdrom-image"
ide1:1.fileName = "{seed}"

# NAT for the install (needs packages), switched to host-only afterwards.
ethernet0.present = "TRUE"
ethernet0.connectionType = "{network}"
ethernet0.virtualDev = "vmxnet3"
ethernet0.addressType = "generated"
ethernet0.startConnected = "TRUE"

sound.present = "FALSE"
floppy0.present = "FALSE"
bios.bootDelay = "3000"
"""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--name", default="soc-siem")
    parser.add_argument("--dir", default="./vms/soc-siem")
    parser.add_argument("--iso", required=True)
    parser.add_argument("--seed", required=True)
    parser.add_argument("--disk-gb", type=int, default=100)
    parser.add_argument("--ram-mb", type=int, default=8192)
    parser.add_argument("--cpus", type=int, default=4)
    parser.add_argument("--network", default="nat", choices=["nat", "hostonly", "bridged"])
    parser.add_argument("--force", action="store_true", help="overwrite an existing vmx")
    args = parser.parse_args()

    vm_dir = Path(args.dir)
    vm_dir.mkdir(parents=True, exist_ok=True)
    vmx = vm_dir / f"{args.name}.vmx"
    vmdk = vm_dir / f"{args.name}.vmdk"

    if vmx.exists() and not args.force:
        sys.exit(f"{vmx} already exists (use --force to overwrite)")

    iso = Path(args.iso)
    seed = Path(args.seed).resolve()
    for path, what in ((iso, "installer ISO"), (seed, "seed ISO")):
        if not path.exists():
            sys.exit(f"{what} not found: {path}")

    if not vmdk.exists():
        print(f"creating {args.disk_gb} GB disk ...")
        subprocess.run(
            [
                str(VDISKMANAGER),
                "-c",
                "-s", f"{args.disk_gb}GB",
                "-a", "lsilogic",
                "-t", "0",
                str(vmdk),
            ],
            check=True,
            capture_output=True,
        )
    else:
        print(f"disk exists, reusing: {vmdk}")

    vmx.write_text(
        VMX_TEMPLATE.format(
            name=args.name,
            ram_mb=args.ram_mb,
            cpus=args.cpus,
            iso=str(iso).replace("\\", "/"),
            seed=str(seed).replace("\\", "/"),
            network=args.network,
        ),
        encoding="utf-8",
    )

    print(f"vmx:  {vmx}")
    print(f"disk: {vmdk}  ({vmdk.stat().st_size:,} bytes, growable)")
    print()
    print("start it with:")
    print(f'  vmrun -T ws start "{vmx}"')
    return 0


if __name__ == "__main__":
    sys.exit(main())
