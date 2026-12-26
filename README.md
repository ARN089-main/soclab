# Home SOC Lab: Splunk detection engineering and incident response

A self-contained Security Operations Center lab in Docker. A Linux server ships its logs to Splunk through a
Universal Forwarder, an admin workstation produces normal background activity, and an attacker box runs a
scripted intrusion. I wrote 10 detections mapped to MITRE ATT&CK (5 Linux, 5 Windows), ran a full attack chain,
investigated it in Splunk and wrote it up as an incident report. Then I added an 11th rule to close a gap the
investigation found, and connected a live Windows 11 VM that streams its own Sysmon logs into Splunk.

**Results**

- All 5 Linux alerts fired **96 seconds** after the attacker's first successful login.
- The attack chain (password spray, brute force, sudo abuse, `/etc/shadow` theft, backdoor admin account, cron
  persistence, history clearing) took 36 seconds. Every hands-on step was detected. The first run missed the network scan
  and cron running the payload; I added rule L6 for the cron gap, and on a re-run it caught the payload's first
  execution.
- Re-run on 2026-12-21 with all 6 Linux rules: L1–L5 fired 78 seconds after the break-in, and L6 fired at the next
  scheduled run after cron first executed the payload.
- The attacker cleared the shell history, but every command had already been forwarded to the SIEM.
- The Windows rules found Mimikatz reading LSASS memory, an LSASS dump through `comsvcs.dll`, LOLBin downloads and
  execution (`bitsadmin`, `mshta`), and a backdoor user created over WMI, in 20,465 real Sysmon and Security events.
- The investigation found 8 detection gaps, each documented with a fix. One is now closed by rule L6.
- Two more runs on 2026-12-22 and 2026-12-26: L1–L5 fired at the first scheduled run after each break-in. After
  the first run the backdoor stayed in place for 3.4 days: cron ran the payload 125 times, and 30-minute suppression
  turned L6's 244 matching runs into 42 alerts ([lab activity log](docs/lab-activity-log.md)).
- A live Windows 11 VM (KVM) sends Sysmon, Security and PowerShell logs to Splunk through its own Universal
  Forwarder, set up by one script. First live test (2026-12-26): a local admin account created in the VM fired W5,
  while W1–W4 stayed quiet through days of normal use. Atomic Red Team tests come next
  ([docs/windows-vm.md](docs/windows-vm.md)).

**Incident report:** [INC-2026-001: SSH brute force leading to root-level compromise and a backdoor account](docs/incident-reports/INC-2026-001-ssh-bruteforce-backdoor.md)

## Screenshots

**SOC Overview dashboard** after the attack: failed-login spike, attacker IP, the L2 correlation and the backdoor account.

![SOC Overview dashboard](screenshots/01-soc-overview-dashboard.jpg)

**Triggered alerts** (re-run on 2026-12-21): L1–L5 fired at the same scheduled run, and L6 at the next one, after
cron executed the payload.

![Triggered alerts](screenshots/02-triggered-alerts.png)

**L2, successful login after brute force:** 29 failures and then success from one IP, compromising `bob` and the
backdoor account `sysupdate`.

![L2 alert results](screenshots/03-l2-alert-compromised-users.png)

**The attacker's session, command by command,** ending with `history -c` and `rm -f ~/.bash_history`.

![Attacker commands](screenshots/04-attacker-commands-history-cleared.png)

## Architecture

```mermaid
flowchart LR
    attacker["attacker · 172.28.0.66<br/>nmap, hydra, ssh"] -- "SSH attack" --> web
    admin["admin-ws · 172.28.0.30<br/>benign admin logins"] -- "SSH" --> web
    web["web-srv-01 · 172.28.0.20<br/>sshd, sudo, cron, bash audit<br/>→ rsyslog"] -- "shared log volume" --> uf
    uf["uf-web-srv-01 · 172.28.0.21<br/>Splunk Universal Forwarder"] -- "TCP 9997" --> splunk
    otrf["OTRF Windows datasets<br/>Sysmon, Security, PowerShell"] -- "file monitor" --> splunk
    win["WIN11-SOC · KVM VM<br/>Sysmon, Security, PowerShell<br/>→ Universal Forwarder"] -- "TCP 9997 (VM bridge only)" --> splunk
    splunk["splunk · 172.28.0.10<br/>Splunk Enterprise<br/>indexes, alerts, dashboard"] -- "localhost:8000" --> analyst["Analyst"]
```

| Container | Role |
|---|---|
| `splunk` | Splunk Enterprise (indexer and search head). Indexes `linux` and `windows`, runs the alerts, hosts the dashboard. |
| `web-srv-01` | Ubuntu 24.04 victim with OpenSSH. Password login and a weak password for `bob` are the deliberate vulnerability. rsyslog writes `auth.log`, `cron.log` and `bash_audit.log`. |
| `uf-web-srv-01` | Splunk Universal Forwarder. Reads the victim's logs from a shared read-only volume and forwards them on TCP 9997. |
| `admin-ws` | Benign baseline: the admin `alice` logs in every 4 to 8 minutes, sometimes mistypes her password, and runs routine commands. This is what the detections must *not* alert on. |
| `attacker` | Runs the attack scenarios in `attacker/scenarios/`. |

**Command logging:** `endpoint/bash_audit.sh` installs a bash `DEBUG` trap for SSH sessions that sends every
command to syslog (`user`, `src_ip`, `pwd`, `cmd`). It stands in for `auditd` or an EDR agent, which can't run in a
container. It can be bypassed (for example with `/bin/sh`); see [Limitations](#limitations).

**Windows telemetry:** five recorded attacks from the [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets)
project are indexed directly from `data/windows/`. A live Windows 11 VM (`WIN11-SOC`) adds its own Sysmon, Security
and PowerShell events; how it's built, and the problems found along the way, are in [docs/windows-vm.md](docs/windows-vm.md).

## Detections

Each rule is one file in [`detections/`](detections/). [`scripts/gen_savedsearches.py`](scripts/gen_savedsearches.py)
turns them into `savedsearches.conf` (detection as code). All rules run every 5 minutes over the last 15 minutes,
with alert suppression for 30 minutes. To hunt the historical OTRF data, open a W rule and set the time range to
All time.

| ID | Detection | MITRE ATT&CK | Severity | Result in this lab |
|---|---|---|---|---|
| L1 | SSH brute force: 5+ failed passwords from one IP in 5 minutes | T1110.001 | Medium | Fired: 29 failures from the attacker |
| L2 | Successful login after brute force (correlation: failures, then success, same IP) | T1110 → T1078 | High | Fired: `bob` and `sysupdate` compromised |
| L3 | Username enumeration / password spraying: 3+ non-existent usernames from one IP | T1110.003, T1087 | Medium | Fired: 8 invalid usernames |
| L4 | Local account created or added to the sudo group | T1136.001, T1098 | High | Fired: backdoor account `sysupdate` |
| L5 | Suspicious commands in SSH sessions (download, `/etc/shadow`, crontab, history clearing, reverse shells, discovery) | T1105, T1003.008, T1053.003, T1070.003, T1033 | Medium–High | Fired: each command tagged with its technique |
| L6 | Suspicious cron job execution: a job running from `/tmp`, `/var/tmp` or `/dev/shm`, a hidden file, a download or a reverse shell. Added after INC-2026-001 | T1053.003, T1059.004 | High | Re-run: caught the payload's first cron execution; the system's own cron jobs don't match |
| W1 | Process accessing LSASS memory (Sysmon EID 10) | T1003.001 | Critical | Found Empire/Mimikatz in PowerShell (`GrantedAccess 0x1010`) and `rundll32` |
| W2 | LSASS dump with `comsvcs.dll` MiniDump | T1003.001 | Critical | Found `rundll32 comsvcs.dll MiniDump` |
| W3 | Suspicious PowerShell: encoded commands, download cradles | T1059.001, T1027 | High | No results: the datasets contain no PowerShell process starts (a data gap, documented) |
| W4 | LOLBin abuse: `bitsadmin`, `mshta`, `regsvr32`, `certutil`, `rundll32` | T1197, T1218 | High | Found a BITS download and `mshta` running an HTA from the Startup folder. Alerts only on suspicious command lines: on the live VM, normal installs run `rundll32` constantly |
| W5 | Windows account creation / admin group change (4720, 4724, 4728, 4732) | T1136.001, T1098 | High | Found `wmic /node:` remotely creating a user `backdoor` (T1047). Live VM: fired on a test admin account (2026-12-26) |

`SOC - INVESTIGATION_timeline` is an extra saved search that puts auth, sudo, account and command events for one IP
into a single timeline.

`SOC - H1` is a health check, not an ATT&CK detection. Every 5 minutes it looks at the events that **arrived** in the
last 15 minutes and alerts when a machine's clock runs more than 10 minutes ahead, or the newest of those events is
over 30 minutes older than its arrival (clock behind, or a forwarder still sending a backlog). A clock that runs ahead
stores events in the future, where every other rule's 15-minute window never looks. Replayed over the lab's history,
H1 flags exactly the two VM clock incidents (4,198 events 13.5 hours ahead, and 409 events 12.8 hours ahead at the
VM's first boot) and nothing else. Because it only looks at events that arrived, H1 can't see a forwarder that has
stopped sending altogether; that needs a separate check of each host's last arrival time.

## The attack and what caught it

| Step | Attacker action | ATT&CK | Detected by |
|---|---|---|---|
| Recon | `nmap` ping sweep and service scan | T1046 | Not detected: no network sensor (gap) |
| Password spray | `hydra`, 10 usernames × 1 password | T1110.003 | L3, L1 |
| Brute force | `hydra` against `bob`; password found in 13 s | T1110.001 | L1 |
| Initial access | `Accepted password for bob` | T1078.003 | L2 |
| Discovery | `whoami`, `id`, `uname -a`, `cat /etc/passwd` | T1033, T1082, T1087.001 | L5 (except `cat /etc/passwd`: gap) |
| Credential theft | `sudo cat /etc/shadow` | T1003.008 | L5 |
| Tool transfer | `curl` a payload to `/tmp/.update.sh` | T1105 | L5 |
| Backdoor account | `useradd sysupdate`, `chpasswd`, `usermod -aG sudo` | T1136.001, T1098 | L4 |
| Persistence | crontab entry running the payload every 10 minutes | T1053.003 | L5 |
| Anti-forensics | `history -c`, `rm ~/.bash_history` | T1070.003 | L5 |
| Payload runs | cron executes `/tmp/.update.sh` | T1053.003 | L6 (added after INC-2026-001, where this was a gap) |

The raw logs from the attack window are in [`sample-logs/`](sample-logs/).

## Problems I solved along the way

- **Wrong timestamps:** one Windows dataset uses a 12-hour clock with no AM/PM, so Splunk fell back to the file's
  modification date. Fixed with a source-specific `TIME_FORMAT` and time zone offset, then re-indexed and confirmed
  the event count (20,465) matched the files.
- **Events with the wrong host:** Splunk's index-time transforms only read the first 4,096 characters by default,
  and the hostname in long PowerShell events sat up to 25 KB in. Fixed with `LOOKAHEAD`.
- **Duplicate host values:** the dataset JSON has its own `host` key, which merged into Splunk's `host` field.
  Renamed it at index time with `SEDCMD`.
- **A noisy benign baseline:** the admin's `sudo` failed on every login because the remote shell expanded `$` in
  her password. A baseline that looks like an attack trains analysts to ignore alerts.
- **Recorded data deleted on arrival:** Splunk's default retention (about 6 years) deleted the 2020 OTRF
  recordings as soon as they were indexed. Raised the `windows` index retention and re-indexed all 20,465 events.
- **A VM that couldn't reach the SIEM:** Docker's firewall policy broke libvirt's NAT, and then UFW blocked the VM.
  The kernel log's `[UFW BLOCK]` lines pointed to a narrow allow rule. Details in [docs/windows-vm.md](docs/windows-vm.md).
- **A rule that never fired (W3):** checking the data showed the activity was there, but only in PowerShell module
  logs, not in process-creation events. Detection coverage depends on data coverage.
- **Events from the future:** after a restart, every VM event was stamped 13.5 hours ahead. libvirt starts Windows'
  clock at the host's local time (India), and Windows read it as US Pacific time. Data kept arriving, so the lab
  looked healthy while the W rules were blind. Fixed the time zone, and added health check H1 so it can't go
  unnoticed again; replaying H1 showed the same problem had already happened at the VM's first boot.

## Run it yourself

**Requirements:** Docker with Compose v2, `make`, about 4 GB of free RAM and 15 GB of disk
(the Splunk image alone is about 8 GB).
`curl` and `unzip` for the Windows datasets, `python3` to regenerate alerts.

```bash
cp .env.example .env     # set SPLUNK_PASSWORD (at least 8 characters)
make windows-data        # optional: download the 5 OTRF Windows datasets (~75 MB) into data/windows/
make up                  # start the lab; Splunk takes 2-3 minutes to become healthy
make attack              # run the full attack chain (~40 seconds)
```

Optional: a live Windows 11 VM needs KVM, about 8 GB of RAM and 30 GB of disk. See [docs/windows-vm.md](docs/windows-vm.md).

Then open http://localhost:8000 (user `admin`, password from `.env`):

- **Apps → SOC Lab → SOC Overview** for the dashboard.
- **Activity → Triggered Alerts**: the alerts appear within 5 minutes of the attack.
- Search `index=linux sourcetype=linux:bash_audit src_ip="172.28.0.66" | table _time user command` to replay
  the attacker's session.

Other commands: `make recon`, `make bruteforce`, `make postex` (one stage at a time), `make alerts` (regenerate alerts
after editing `detections/`), `make status`, `make down`, `make reset` (deletes all indexed data).
To run the attack again on a clean victim: `docker compose up -d --force-recreate web-srv-01`.

**Splunk licensing:** starting the lab accepts the Splunk Software License Agreement and Splunk General Terms on
your behalf (`SPLUNK_START_ARGS` and `SPLUNK_GENERAL_TERMS` in `docker-compose.yml`), so read them first. Splunk
Enterprise starts on a 60-day trial. After that it falls back to the Free license, which keeps search and
dashboards but disables alerting.

## Repository layout

| Path | Contents |
|---|---|
| `docker-compose.yml`, `Makefile` | The lab: 5 services on `172.28.0.0/24`, and shortcuts to run it |
| `endpoint/` | Victim image: users, sshd and rsyslog config, bash command audit |
| `attacker/` | Attacker image, attack scenarios (`00` benign, `01` recon, `02` brute force, `03` post-exploitation), wordlists |
| `forwarder/apps/soclab_fwd/` | Universal Forwarder inputs and outputs |
| `splunk/apps/soclab/` | Splunk app: indexes, inputs, parsing (`props.conf`, `transforms.conf`), alerts, dashboard |
| `detections/` | The 11 detections, the H1 health check and the investigation timeline, one SPL file each |
| `scripts/gen_savedsearches.py` | Builds `savedsearches.conf` from `detections/` |
| `windows-data/fetch_datasets.sh` | Downloads the OTRF Windows datasets |
| `windows-endpoint/`, `compose.windows-vm.yml` | Live Windows VM: setup script, forwarder inputs, and the port 9997 publish for the VM bridge |
| `docs/incident-reports/` | INC-2026-001 and a blank report template |
| `docs/lab-activity-log.md` | Dated log of attack runs and tests in the lab, and what Splunk caught |
| `sample-logs/` | Raw logs from the attack window |
| `screenshots/` | The images above |

## Limitations

- It's a simulation: one scripted attacker, one Linux host, private IPs.
- No network sensor (Zeek or Suricata), so scans and outbound traffic are mostly invisible.
- Command auditing through a bash trap isn't tamper-proof. Production would use `auditd` `execve` rules or an EDR.
- On the live Windows VM only W5 has been tested so far, with an admin account created by hand. The W1–W4 results
  above come from the OTRF recordings.
- Alerts are only recorded in Splunk. There's no email, ticketing or SOAR action.
- The command log captured a password typed on the command line, a real privacy risk of command logging. Sysmon
  does the same on Windows: the W5 test account's password is in its process-creation event.

**Next steps:** close the remaining detection gaps from the incident report (account discovery, low-and-slow brute
force), add Zeek for network visibility, extend W3 to PowerShell 4103/4104 logs, and run Atomic Red Team
tests on the live Windows VM.

## Safety

The victim server is deliberately vulnerable and the passwords in this repository are deliberately weak. They exist
only inside throwaway containers on an isolated Docker network. The SSH server is not published to the host; only the
Splunk web UI on port 8000 is (on `127.0.0.1` only), plus port 9997 on the VM bridge (`192.168.122.1`) when the Windows VM option is on. Don't reuse these passwords or expose the lab to the internet.

## Credits

- Windows attack telemetry: [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) (Open Threat Research Forge).
- [Splunk Enterprise and Universal Forwarder](https://hub.docker.com/r/splunk/splunk) container images.
- Technique IDs from [MITRE ATT&CK](https://attack.mitre.org/).

## License

[MIT](LICENSE)
