---
name: linux-fleet-storage-audit
description: >-
  Audit Linux server fleets over SSH for block device capacity, filesystem
  types, active mount points, /etc/fstab UUID persistence, and OS versions.
  Use whenever verifying storage layouts across multiple servers, catching
  swapped data disks, or validating pre-production storage readiness.
---

# Linux Fleet Storage Audit Skill

This skill defines a safe, read-only-first workflow for auditing storage
configuration across Linux server fleets using `scripts/fleet_storage_audit.py`.

## 1. Security & Safety Rules

- Prefer SSH key-based authentication (`BatchMode=yes`). Never hardcode or
  commit SSH passwords or private host inventories.
- Never run destructive storage commands (`mkfs`, `wipefs`, `fdisk`, `parted`,
  `umount -l`) without first presenting the exact `lsblk -f` output and
  receiving explicit user confirmation.

## 2. Standard Audit Checks

Run `scripts/fleet_storage_audit.py` to collect per-host:
1. OS release (`PRETTY_NAME` from `/etc/os-release`) and kernel version.
2. Block devices (`lsblk -J -b -o NAME,SIZE,FSTYPE,UUID,MOUNTPOINT,MODEL`).
3. Expected mount points (e.g., `/data1`, `/data2`) — verify:
   - Mount point is currently mounted with expected filesystem (`ext4`, `xfs`).
   - Underlying disk capacity matches the expected tier (catches swapped SSD/HDD mounts).
   - Persistent `UUID=...` entry exists in `/etc/fstab` (avoid unstable `/dev/sdX` paths).
4. Disk utilization warnings (`>= 85%` warning, `>= 95%` critical).

## 3. Safe `/etc/fstab` Remediation Checklist

If a mount or `fstab` fix is approved:
1. Back up `/etc/fstab` (`sudo cp /etc/fstab /etc/fstab.bak.$(date +%Y%m%d%H%M%S)`).
2. Always reference devices by `UUID=` from `blkid`, and consider `nofail` for
   secondary data volumes so a failed data disk never stalls boot.
3. Validate with `sudo findmnt --verify` and `sudo mount -a` before considering
   the host ready.
