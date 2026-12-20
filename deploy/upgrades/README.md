# Automatic package and kernel upgrades

The Debian 13 installer enables daily upgrades for installed packages from the Debian trixie, trixie-updates and trixie-security archives. APT refreshes indexes at 02:30 and starts unattended installation at 03:00, in server local time. If the machine is off at that hour, the timers wait for the next window. Package installation can continue past the start window and individual packages may restart their services.

On an existing AdiosPanel host, check the proposed dependencies with `bash deploy/configure-upgrades.sh --check`. Apply the policy with `sudo bash deploy/configure-upgrades.sh`. The setup can be rerun and does not require rerunning the panel installer.

The setup tracks the running Debian kernel flavor, such as `linux-image-cloud-amd64`, across ABI changes. For an unrecognized kernel, set `ADIOS_KERNEL_METAPACKAGE` explicitly to the Debian tracking package you intend to use. Containers receive package updates and inherit their host's kernel. APT package holds still apply. Third-party repositories and source-built AdiosPanel binaries are outside this update policy.

## Kernel activation

By default the new kernel starts at the next operator reboot. To enable automatic reboots, pass `--scheduled-reboots` (or `--fast-reboots`, below) to the installer or to the standalone setup. At 04:00 server local time, the reboot timer checks Debian's `/run/reboot-required` marker. It requires a successful unattended-upgrade run that day, an inactive APT upgrade service and a healthy local management endpoint. An active or failed upgrade, an unavailable panel, or a missed window defers the reboot. A scheduled reboot interrupts customer services.

Create `/run/adios-defer-reboot` to defer scheduled reboots until the file is removed or the host restarts. Rerun setup with `--manual-reboots` to disable the reboot timer, and with the option you want to change between usual and fast reboots. The upgrade policy disables unattended kernel pruning. Monitor free space in `/boot`. If a newly activated kernel fails to boot, select a previously installed kernel through the host's boot console. Package and boot rollback are manual.

### Fast reboots

`--fast-reboots` does the same at the same hour, but starts the new kernel directly from the running one (kexec), without the firmware and the boot menu. Services stop and start as at every reboot, so sites are still away for that time; what goes is the start of the hardware, which takes minutes on many physical servers and a few seconds on most virtual ones. By hand, at any time and with any reboot policy:

```sh
sudo adios-fast-reboot --check   # what it would do; changes nothing
sudo adios-fast-reboot           # restart now
```

It starts the newest installed kernel of the same flavor, with the options the running one has. It reboots the usual way instead, and says why, when the kernel cannot be prepared, the boot menu is set to another entry (`GRUB_DEFAULT`, `grub-reboot`), or the running kernel is not Debian's. A changed kernel command line in GRUB takes effect at the next usual reboot, and so does new firmware or CPU microcode of the BIOS.

Some hardware does not work after a start without its firmware. The new kernel therefore gets `panic=30`: when it stops, or does not find its disk, the server starts the usual way by itself after about a minute. A kernel that hangs silently still needs the console, as after any reboot, so try `adios-fast-reboot` once by hand on a physical server before you leave it to the night.

### Live patching

Debian publishes no live patches for its kernels. The service that offers them for Debian 13, KernelCare, is commercial and closed source, and AdiosPanel does not install it (owner's decision, 2026-12-20). An operator who adds it should use `--manual-reboots`; otherwise the nightly reboot still happens.

## Verification

```sh
systemctl list-timers --all apt-daily.timer apt-daily-upgrade.timer adios-maintenance-reboot.timer
sudo unattended-upgrade --dry-run --debug
journalctl -u apt-daily-upgrade.service -u adios-maintenance-reboot.service
uname -r
```

APT writes its package transaction logs under `/var/log/unattended-upgrades/`. The APT service also probes the local management endpoint after its upgrade run. A failed probe marks the service failed and appears in its journal. [Debian periodic update documentation](https://wiki.debian.org/PeriodicUpdates)
