# p1-hardened-baseline

A Linux hardening baseline for Ubuntu 24.04 on AWS EC2: built by hand, measured with Lynis, then automated into one idempotent script, plus a hardened container base image.

**Result:** Lynis hardening index 64 → 75, reproduced on a fresh instance using the script alone.

## Results

| Stage | Lynis hardening index |
|---|---|
| Baseline (fresh Ubuntu 24.04 EC2) | 64 |
| After accounts and permissions | 66 |
| After SSH hardening | 70 |
| After firewall and kernel settings | 73 |
| After auditd and AIDE | 75 |
| Fresh instance, `harden.sh` only | 75 |

Baseline had 1 warning and 45 suggestions. After the firewall and kernel phase, warnings were 0. Raw reports are in `evidence/lynis-summary.txt`.

## What it hardens, and why

| Area | What the script does | Why |
|---|---|---|
| Accounts | Password aging and complexity for new accounts, `umask 027`, sudo with `use_pty`, command logging and a 5 minute timeout | Limits credential reuse, weak passwords and sudo abuse |
| SSH | Key only login, no root login, 3 auth tries, `AllowUsers`, verbose logging, idle timeouts | Removes password brute forcing and logs which key logged in |
| Firewall | UFW default deny incoming, SSH allowed | Second layer behind the AWS security group |
| Kernel | 19 sysctl settings (anti spoofing, no ICMP redirects, SYN cookies, full ASLR, hidden kernel pointers) | Reduces network and memory attack surface |
| Auditing | 7 auditd rules watching account, sudo and SSH config files | Records who changed what, and when |
| Integrity | AIDE baseline of file hashes | Detects changes to system files |

I also reviewed the 13 setuid binaries and the accounts with login shells on the baseline system.

## Repository layout

```
harden.sh        the full hardening script (self contained, configs embedded)
configs/         reference copies of each config the script writes
evidence/        proof: scans, break it demos, logs
container/       hardened container base image and comparison
```

## How to run

> Test on a throwaway instance first. Hardening SSH on a server you cannot recover is risky.

1. Launch an Ubuntu 24.04 EC2 instance and confirm you can log in with your key.
2. Copy the script over: `scp -i <your-key>.pem harden.sh ubuntu@<ip>:~`
3. Run it: `sudo bash harden.sh`
4. Open a second SSH session to confirm you can still log in, before closing the first.

The script logs every step to `/var/log/harden.log`.

## Safety features

- **Idempotent:** running it twice changes nothing and creates no duplicate lines or rules (checked: still 7 audit rules after repeated runs).
- **SSH rollback:** the old config is backed up, the new one is validated with `sshd -t`, and if validation fails the old config is restored and the script stops.
- **Sudoers validation:** the sudo drop-in is checked with `visudo -cf` and removed if invalid.
- **AIDE baseline built once:** an existing baseline is never overwritten, so tampering cannot be hidden by a re-run.

## Break it demos

| Demo | Evidence |
|---|---|
| Root login and password login refused | `evidence/ssh-break-it.txt` |
| Bad SSH config rejected, old config restored, session alive | `evidence/ssh-rollback-proof.txt` |
| auditd records a change to the SSH config directory | `evidence/audit-detect.txt` |
| AIDE flags a modified `/etc/hosts` | `evidence/aide-detect.txt` |
| Fresh instance verification | `evidence/lynis-fresh-instance.txt`, `evidence/harden-fresh-run.log` |

## Hardened container base image

Three images built from the same tiny Python app and compared with Trivy (scan date: **2026-12-15**, Trivy **2**).

| | Naive (Ubuntu 26.04) | Hardened v1 (Debian 12 slim) | Hardened v2 (Debian 13 slim) |
|---|---|---|---|
| Size | 191 MB | 150 MB | 149 MB |
| HIGH/CRITICAL findings | 3 | 71 | 47 |
| Fixable HIGH/CRITICAL only | 3 | 0 | 0 |
| Setuid binaries | 7 | 0 | unmeasured |
| Runs as | root | uid 10001 | uid 10001 |

The raw count favored the naive image, which surprised me. Hiding unfixed findings (`--ignore-unfixed`) showed why: every finding left in the hardened images has no patch yet, while the naive image carried 3 fixable ones. Hardened v2 removes pip, setuptools and wheel and moves to a newer base, cutting 71 findings to 47. It runs read only, as a non root user, with all capabilities dropped.

## Decisions and trade offs

- **SSH TCP forwarding left on:** VS Code Remote SSH needs it.
- **`ip_forward` untouched:** Docker and Kubernetes need it later.
- **`ufw allow` instead of `ufw limit`:** VS Code opens several connections quickly and the rate limit can block them.
- **Single self contained script:** it will be passed as EC2 user data later, which has a 16 KB limit and no access to this repo.
- **Docker kept off the hardened server:** Docker publishes ports around UFW, so the container work was done on a separate machine.

## Bugs I hit

- **"Unexpected end of file" on the last line of the script.** The real bug was a closing brace written at the end of a command line, so bash treated it as an argument and the function never closed.
- **A lockout risk:** setting a maximum password age on the key only `ubuntu` account would eventually expire it and block login. The script sets aging rules for new accounts only.
- **AIDE "missing configuration":** this version needs `--config /etc/aide/aide.conf` passed explicitly.
- **Container "connection reset by peer":** caused by starting the check before the app was ready or binding to the wrong address. Servers inside containers must listen on `0.0.0.0`.

## Limitations

- Written and tested for Ubuntu 24.04 only.
- `AllowUsers ubuntu` is hardcoded.
- Docker bypasses UFW for published ports.
- A Lynis score is a useful measure, not proof of security.

## How this fits the larger plan

This is project 1 of 5. Project 2 launches EC2 instances with this script as user data. Project 3 builds application images on the hardened base image.
