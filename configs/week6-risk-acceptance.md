# Week 6 — Risk Acceptance and Deferral Record (`ops-01`)

Source audit: `configs/week3-lynis-after.txt` (Lynis 3.0.7, Hardening index: 72, 251 tests performed, 1 Warning, 33 Suggestions).

Every warning and key outstanding suggestion remaining after Week 3 hardening is documented below with one entry per unique Lynis ID.

| # | Lynis ID | Severity | Finding on `ops-01` | Decision | Rationale |
| :-: | :--- | :--- | :--- | :--- | :--- |
| 1 | `PKGS-7392` | Warning | One or more installed packages have available updates (42 packages not upgraded). | Deferred | Deferred during mid-term hardening to avoid unintended kernel/service ABI changes breaking lab configs; scheduled for maintenance window after verifying lab snapshots. |
| 2 | `FILE-6310` | Suggestion | `/home`, `/tmp`, and `/var` are not mounted on separate disk partitions. | Accepted | `ops-01` uses the pre-built single-partition OVA layout; repartitioning a live virtual disk risks breaking boot/lab state, and disk exhaustion risk is low in this isolated lab. |
| 3 | `BOOT-5122` | Suggestion | GRUB boot loader does not have a password configured. | Accepted | Physical/console access is restricted to the host hypervisor; leaving GRUB unlocked preserves recovery-mode access for VM troubleshooting. |
| 4 | `HRDN-7230` | Suggestion | No host malware scanner (e.g., rkhunter, chkrootkit, OSSEC) is installed. | Accepted | `ops-01` runs a minimal, controlled package baseline inside an isolated VirtualBox network with no untrusted user uploads; scanner overhead is unnecessary here. |
| 5 | `LOGG-2154` | Suggestion | External remote syslog server is not configured. | Deferred | No dedicated SIEM/syslog collector exists in the `intnet` lab topology; local `journald`, `/var/log/auth.log`, and `auditd` logs are retained on `ops-01` and reviewed manually. |
| 6 | `FINT-4350` | Suggestion | No file integrity monitoring tool (e.g., AIDE) is installed. | Deferred | File permissions on sensitive assets (such as `/opt/legacy-report-tool/config.yml` set to `0640 root:backup-svc`) are verified directly; FIM deployment is planned for production parity. |
| 7 | `ACCT-9630` | Suggestion | `auditd` is enabled with an empty custom audit ruleset. | Deferred | `auditd` service was enabled in Week 3; custom syscall rules (e.g., watching `/etc/sudoers` and `/etc/passwd`) will be added once baseline firewalling and VPN services settle. |
| 8 | `SSH-7408` | Suggestion | SSH remains listening on default TCP port `22`. | Accepted | Port `22` is required for consistent host management and automated assessment checks; brute-force exposure is mitigated via `PasswordAuthentication no`, TOTP 2FA (`pam_google_authenticator`), `MaxAuthTries 3`, `AllowUsers newadmin`, and upcoming Week 7 firewall rules. |
