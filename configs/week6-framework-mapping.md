# Week 6 — Security Framework Mapping (`ops-01`)

This document maps technical security controls implemented on `ops-01` across **CIS Controls v8**, **NIST Cybersecurity Framework (CSF) 2.0**, and **ISO/IEC 27001:2022 Annex A**, followed by NIST CSF 2.0 function coverage and CIS Controls IG1 status.

---

## 1. Framework Mapping Table

| # | Decision Made (`ops-01`) | Week | CIS Controls v8 | NIST CSF 2.0 | ISO/IEC 27001:2022 |
| :-: | :--- | :---: | :--- | :--- | :--- |
| 1 | Conducted baseline audit of users, sudo rules, listening ports (`ss -tulpn`), and local credential exposure (`/status`) | 1 | CIS 4.1, 5.1 | ID.AM-02, ID.RA-01 | A.8.9 |
| 2 | Removed non-admin service account `backup-svc` from the `sudo` group (`gpasswd -d backup-svc sudo`) | 2 | CIS 5.4, 6.2 | PR.AA-05 | A.5.18, A.8.2 |
| 3 | Eliminated `NOPASSWD:ALL` and scoped `newadmin` sudo privileges via explicit `Cmnd_Alias` groups in `/etc/sudoers.d/90-newadmin` | 2 | CIS 5.4 | PR.AA-05 | A.8.2 |
| 4 | Enforced password complexity (`pam_pwquality.so retry=3 minlen=12 ucredit=-1 lcredit=-1 dcredit=-1 ocredit=-1`) in `/etc/pam.d/common-password` | 2 | CIS 5.2 | PR.AA-01, PR.AA-03 | A.5.17 |
| 5 | Configured account lockout (`pam_faillock.so deny=5 unlock_time=300`) in `/etc/pam.d/common-auth` and `common-account` | 2 | CIS 6.1, 5.2 | PR.AA-03 | A.8.5 |
| 6 | Enabled TOTP 2FA (`pam_google_authenticator.so`), disabled `PermitRootLogin` and password-only SSH auth, set `MaxAuthTries 3` and `AllowUsers newadmin` | 2 | CIS 6.5 | PR.AA-03 | A.8.5 |
| 7 | Purged cleartext Telnet daemon (`inetutils-telnetd`, `openbsd-inetd`), eliminating TCP port `23` | 3 | CIS 4.8 | PR.PS-01 | A.8.9 |
| 8 | Restricted `/opt/legacy-report-tool/config.yml` from `0666` (`root:root`) to `0640` (`root:backup-svc`) | 3 | CIS 3.3, 6.1 | PR.AA-05, PR.DS-01 | A.5.15, A.8.3 |
| 9 | Hardened SSH daemon (`AllowTcpForwarding no`, `AllowAgentForwarding no`, `Compression no`, `LogLevel VERBOSE`, `MaxSessions 2`), disabled unused protocols (`dccp/sctp/rds/tipc`, `usb-storage`), disabled core dumps, added legal banners, and installed `auditd`/`debsums`/`libpam-tmpdir` | 3 | CIS 4.1 | PR.PS-01 | A.8.9 |
| 10 | Segregated internal service network on `enp0s9` (`192.168.100.10/24` on `intnet`) separate from host-only management (`enp0s8`) | 4 | CIS 12.2 | PR.PS-01, PR.IR-01 | A.8.20 |

*(Note: Decisions from Week 4 network exposure analysis, Week 5 TLS/SSH keys, Week 7 `nftables` firewall, Week 8 attack/defence, and Week 9 WireGuard VPN will be appended as those stages complete.)*

---

## 2. NIST CSF 2.0 Function Coverage Table

| Function | Code | Coverage Status on `ops-01` | Evidence / Controls Applied | Remaining Gaps |
| :--- | :---: | :--- | :--- | :--- |
| **Govern** | `GV` | Partial | Legal login banners (`/etc/issue`, `/etc/issue.net`), risk acceptance register (`week6-risk-acceptance.md`), progressive GitHub change log. | Formal enterprise policy hierarchy and third-party risk program out of lab scope. |
| **Identify** | `ID` | Covered | Week 1 baseline inventory (`users-before`, `services-before`), Week 3 Lynis audits (`lynis-before`, `lynis-after`), Week 4 network exposure mapping. | Automated continuous vulnerability scanning (`PKGS-7392` deferred). |
| **Protect** | `PR` | Covered (Core) | Scoped `sudo`, `pam_pwquality`, `pam_faillock`, SSH TOTP 2FA (`PR.AA`); Telnet removal, kernel module/SSH hardening, `0640` file permissions (`PR.PS`, `PR.DS`); TLS/firewall/VPN scheduled in Weeks 5, 7, 9. | Data-in-transit TLS (`PR.DS-02`) and host firewall (`nftables`) pending Weeks 5 and 7. |
| **Detect** | `DE` | Partial | Verbose SSH logging (`LogLevel VERBOSE`), `auditd` enabled, `pam_faillock` audit logging, Nginx access logs (`Week 4`). | Central SIEM forwarding (`LOGG-2154`) and custom `auditd` rules (`ACCT-9630`) deferred. |
| **Respond** | `RS` | Partial | Automatic `pam_faillock` lockout after 5 failures; firewall drop logging and active defence planned for Weeks 7–8. | Automated host-level IP blocking (`fail2ban` / `DEB-0880`) not yet deployed. |
| **Recover** | `RC` | Partial | VirtualBox VM snapshots and version-controlled configuration backups in GitHub. | Formal off-host automated backup restoration testing not configured. |

---

## 3. CIS Controls v8 — IG1 Status Table (Controls 4, 5, 6, and 12)

| Control | Safeguard | Title | IG1 | Status on `ops-01` | Notes / Evidence |
| :---: | :---: | :--- | :---: | :--- | :--- |
| 4 | `4.1` | Establish and Maintain a Secure Configuration Process | Yes | **Implemented** | Lynis baseline/after audits (`65 -> 72`), SSH/kernel/PAM hardening tracked in GitHub. |
| 4 | `4.4` | Implement and Manage a Firewall on Servers | Yes | **Planned (Week 7)** | Host-based `nftables` default-deny firewall policy scheduled in Week 7. |
| 4 | `4.7` | Manage Default Accounts on Enterprise Assets and Software | Yes | **Implemented** | Audited accounts in Week 1; removed `backup-svc` from `sudo` group and locked root SSH login. |
| 5 | `5.2` | Use Unique Passwords | Yes | **Implemented (Policy)** | `pam_pwquality` (`minlen=12`, all character classes) enforced in `/etc/pam.d/common-password`. |
| 5 | `5.4` | Restrict Administrator Privileges to Dedicated Administrator Accounts | Yes | **Implemented** | Removed `NOPASSWD:ALL`; scoped `newadmin` sudo to `Cmnd_Alias` groups; removed `backup-svc` from `sudo`. |
| 6 | `6.1` | Establish an Access Granting Process | Yes | **Implemented** | Access restricted via `AllowUsers newadmin` and `0640 root:backup-svc` on `config.yml`. |
| 6 | `6.2` | Establish an Access Revoking Process | Yes | **Implemented** | Revoked `backup-svc` sudo privileges (`gpasswd -d backup-svc sudo`). |
| 6 | `6.5` | Require MFA for Administrative Access | Yes | **Implemented** | `pam_google_authenticator.so` TOTP enforced on SSH login for `newadmin`. |
| 12 | `12.1` | Ensure Network Infrastructure is Up-to-Date | Yes | **Deferred** | 42 package updates flagged by `PKGS-7392` documented in `week6-risk-acceptance.md`. |
| 12 | `12.2` | Establish and Maintain a Secure Network Architecture | Yes | **In Progress** | Segregated `enp0s8` management and `enp0s9` `intnet`; TLS (Week 5), firewall (Week 7), and WireGuard VPN (Week 9) follow. |
