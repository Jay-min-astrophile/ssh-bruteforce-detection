# SSH Brute-Force Detection

A small Python tool that finds SSH brute-force attempts in Linux auth logs, plus a fail2ban setup that blocks the attacker automatically. Built and tested in a two-VM lab.

**MITRE ATT&CK:** T1110 Brute Force (T1110.001 Password Guessing). The lab simulates repeated SSH password guessing and shows both detection and automatic blocking.

## Lab setup

| Role | OS | IP |
|---|---|---|
| Attacker | Kali Linux | 192.168.242.6 |
| Target | Red Hat Enterprise Linux 9 | 192.168.242.9 |

Both machines are on a VirtualBox host-only network. Log file on the target: `/var/log/secure`.

## What the script does

`ssh_detector.py` reads an SSH auth log and, for each source IP:

- counts failed password attempts
- finds the highest number of failures inside a sliding time window (default: 5 failures in 10 minutes)
- lists the usernames tried
- shows the first and last timestamp

IPs that cross the threshold are flagged. It supports classic syslog timestamps and ISO timestamps, and it also matches `sshd-session`, the process name newer OpenSSH versions write on RHEL 9.

## Usage

```bash
sudo python3 ssh_detector.py /var/log/secure            # defaults: 5 failures / 10 min
sudo python3 ssh_detector.py /var/log/secure -t 3 -w 5  # custom threshold and window
python3 ssh_detector.py samples/sample.log --year 2026  # sanitized sample log
```

## Sample output

```
Threshold: 5 failures in 10 min

[!] 192.168.242.6
    total failures : 11
    peak in window : 8
    usernames      : admin, fakeuser, guest, jay, oracle, root, test
    first seen     : 2026-12-01 00:05:04
    last seen      : 2026-12-01 00:19:05
```

`total failures` counts everything in the log. `peak in window` is the largest burst inside one 10-minute window, which is what triggers the flag.

![Failed logins](screenshots/01-failed-logins.png)
![Detector output](screenshots/02-detector-output.png)

## Automatic blocking with fail2ban

`/etc/fail2ban/jail.local`:

```ini
[DEFAULT]
bantime  = 10m
findtime = 10m
maxretry = 5
ignoreip = 127.0.0.1/8 ::1

[sshd]
enabled = true
port    = ssh
logpath = /var/log/secure
backend = auto
```

fail2ban was installed from EPEL. On RHEL it blocks through firewalld, so the proof of the ban is a firewall rule rather than an iptables entry.

I then ran the attack again from Kali. After about five failures the connections from Kali were refused:

![Attacker side](screenshots/06-attacker-kali.png)
![fail2ban status](screenshots/03-fail2ban-status.png)
![Firewall rule](screenshots/04-firewall-rule.png)
![fail2ban log](screenshots/05-fail2ban-log.png)

## Comparing the script with fail2ban

Both tools flagged the same attacker, 192.168.242.6.

| | Script | fail2ban |
|---|---|---|
| Source of truth | Whole log file | New log lines since it started |
| Counts | `Failed password` only | `Invalid user` and `Failed password` |
| Usernames and first/last time | Yes | No |
| Blocks the attacker | No | Yes |

During the ban test, fail2ban logged 6 hits while the script counted 4 new failures. The raw log explains it: for usernames that don't exist (`admin`, `test`), sshd writes both an `Invalid user` line and a `Failed password` line, and fail2ban counts both. As a result, it banned the attacker after only three real password attempts.

![Detector vs fail2ban](screenshots/07-detector-vs-fail2ban.png)
![Raw log lines](screenshots/08-raw-log-lines.png)

## What I learned

- RHEL 9.8 logs SSH events as `sshd-session[...]`, not `sshd[...]`. My first regex missed these lines until I tested against real log output.
- A detector and a blocker answer different questions: the script reports what happened, fail2ban stops it.
- Counting rules matter. Two tools reading the same log can disagree on the numbers.

## What I would improve

- Count `Invalid user` events as their own signal (user enumeration)
- Flag a successful login that follows many failures (possible compromise)
- Treat `Connection closed ... [preauth]` as scanning evidence
- Export JSON or CSV and send alerts by email or webhook
- Add GeoIP lookups and unit tests
- Forward events to a SIEM such as Wazuh

## Files

- `ssh_detector.py`: the detector
- `samples/sample.log`: sanitized SSH log lines from the lab
- `screenshots/`: evidence from the lab run
