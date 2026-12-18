# Automatic package and kernel upgrades

The Debian 13 installer enables daily upgrades for installed packages from the Debian trixie, trixie-updates and trixie-security archives. APT refreshes indexes at 02:30 and starts unattended installation at 03:00, in server local time. If the machine is off at that hour, the timers wait for the next window. Package installation can continue past the start window and individual packages may restart their services.

On an existing AdiosPanel host, check the proposed dependencies with `bash deploy/configure-upgrades.sh --check`. Apply the policy with `sudo bash deploy/configure-upgrades.sh`. The setup can be rerun and does not require rerunning the panel installer.

The setup tracks the running Debian kernel flavor, such as `linux-image-cloud-amd64`, across ABI changes. For an unrecognized kernel, set `ADIOS_KERNEL_METAPACKAGE` explicitly to the Debian tracking package you intend to use. Containers receive package updates and inherit their host's kernel. APT package holds still apply. Third-party repositories and source-built AdiosPanel binaries are outside this update policy.

## Kernel activation

By default the new kernel starts at the next operator reboot. To enable automatic reboots, pass `--scheduled-reboots` to the installer or to the standalone setup. At 04:00 server local time, the reboot timer checks Debian's `/run/reboot-required` marker. It requires a successful unattended-upgrade run that day, an inactive APT upgrade service and a healthy local management endpoint. An active or failed upgrade, an unavailable panel, or a missed window defers the reboot. A scheduled reboot interrupts customer services.

Create `/run/adios-defer-reboot` to defer scheduled reboots until the file is removed or the host restarts. Rerun setup with `--manual-reboots` to disable the reboot timer. The upgrade policy disables unattended kernel pruning. Monitor free space in `/boot`. If a newly activated kernel fails to boot, select a previously installed kernel through the host's boot console. Package and boot rollback are manual.

## Candidate platforms

The same script sets up the candidate platforms in [PLATFORMS.md](../PLATFORMS.md). None of this has run on a real host yet.

- **Ubuntu 22.04, 24.04 and 26.04** use the Debian schedule and reboot timer. [90adios-ubuntu](90adios-ubuntu) keeps the origins of Ubuntu's own `50unattended-upgrades` (the security pocket, and ESM with Ubuntu Pro) and adds the release and `-updates` pockets, as Debian's policy does. The kernel tracking package is the installed `linux-image-*` package that depends on the running kernel, such as `linux-image-generic` or `linux-image-generic-hwe-22.04`. If there is none, or more than one, set `ADIOS_KERNEL_METAPACKAGE`. `update-notifier-common` writes `/run/reboot-required`.
- **AlmaLinux and Rocky Linux 10** use `dnf-automatic`. Its `dnf-automatic-install.timer` runs at 03:00 with [AdiosPanel's settings](dnf-automatic.conf) (all updates, no reboot by dnf). After a successful run and a healthy management endpoint, the service writes `/run/adios-dnf-upgrade-success`. At 04:00 the reboot timer checks [its EL conditions](reboot-el10.conf): a successful run that day, an inactive upgrade service, a default boot kernel from `grubby --default-kernel` that exists, and `dnf needs-restarting -r` reporting that updated core packages (kernel, glibc, systemd and the like) need a reboot. DNF keeps three kernels (`installonly_limit=3`) and never removes the running one. `journalctl -u dnf-automatic-install.service` shows each run.

## Verification

From a repository checkout on a disposable Debian 13 systemd guest, run `sudo python3 lab/upgrade_policy_live.py`. It exercises the shipped timer schedules and the reboot conditions, with a private HTTP health endpoint, and records reboot eligibility in a temporary file instead of rebooting. It covers the APT conditions only; the EL conditions have no live test yet.

```sh
systemctl list-timers --all apt-daily.timer apt-daily-upgrade.timer adios-maintenance-reboot.timer
sudo unattended-upgrade --dry-run --debug
journalctl -u apt-daily-upgrade.service -u adios-maintenance-reboot.service
uname -r
```

APT writes its package transaction logs under `/var/log/unattended-upgrades/`. The APT service also probes the local management endpoint after its upgrade run. A failed probe marks the service failed and appears in its journal. [Debian periodic update documentation](https://wiki.debian.org/PeriodicUpdates)
