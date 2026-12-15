# Linux Privilege Hardening & Audit Guide

## Local System Enumeration
During authorized host security reviews, baseline the operating system version, kernel patch level, mounted filesystems, running services, and user group memberships.

- Review `id`, `/etc/passwd`, `/etc/group`, and active `systemd` services to identify non-standard privileges.
- Check kernel version (`uname -a`) against vendor security advisories and verify whether unattended security updates are enabled.

## Sudo Policy & SUID/SGID Audits
Misconfigured `sudoers` rules and unnecessary SUID/SGID binaries are frequent local privilege escalation risks.

- **Sudo Rules:** Inspect `sudo -l` (or `/etc/sudoers.d/*`) for wildcard arguments, `NOPASSWD` entries on interpreters/editors, or `SETENV` permissions that allow `LD_PRELOAD` injection.
- **SUID / SGID Binaries:** Audit binaries with the setuid bit (`find / -perm -4000 2>/dev/null`) against the distribution baseline and remove unnecessary setuid bits.
- **Remediation:** Apply least-privilege `sudoers` rules with absolute paths, `NOEXEC` where supported, and explicit argument restrictions.

## Linux Capabilities & File Permissions
POSIX file capabilities grant fine-grained kernel privileges without full SUID root, but overly broad capabilities can still permit elevation.

- Audit assigned capabilities (`getcap -r / 2>/dev/null`), paying close attention to `cap_setuid`, `cap_dac_override`, `cap_sys_admin`, and `cap_net_raw`.
- Verify `/etc/shadow`, `/etc/sudoers`, SSH private keys, and systemd unit files (`/etc/systemd/system/*.service`) are owned by `root` and not world- or group-writable.

## Scheduled Tasks & Service Configuration
- Review `/etc/crontab`, `/etc/cron.*`, and `systemctl list-timers` for scripts executed as `root` whose targets or parent directories are writable by non-root users.
- Verify `PATH` declarations in cron and systemd service files use absolute trusted directories (`/usr/sbin:/usr/bin:/sbin:/bin`).

## Container Isolation Verification
- Confirm containers run without `--privileged`, without host `docker.sock` mounts, with dropped Linux capabilities (`--cap-drop=ALL`), and with read-only root filesystems where feasible.
- Note that AITS Studio's hard safety floor blocks host-escape patterns unconditionally to preserve container isolation.
