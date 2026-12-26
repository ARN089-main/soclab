# Lab activity log

What ran in the lab and what Splunk saw, taken from the indexed events and the scheduler's own log
(`index=_internal sourcetype=scheduler`). Times are UTC.

## 2026-12-22 to 2026-12-26

The lab (Splunk, the Linux victim, the admin workstation and the attacker) and the Windows 11 VM ran together from
2026-12-22 17:42 to 2026-12-26, with the host asleep at night. Every scheduled search succeeded: 271 runs of each
rule, with no failures.

### Linux attack, run 1 (2026-12-22)

I ran the attack stage by stage from the attacker container (`make recon`, `make bruteforce`, `make postex`), with the
victim's logs open in a terminal.

| Time | What happened |
|---|---|
| 18:05:28 | First login attempt from the attacker (172.28.0.66) |
| 18:05:48 | `bob`'s password guessed |
| 18:06:22 | Post-exploitation as `bob`: discovery, `/etc/shadow`, payload download, backdoor user `sysupdate` added to sudo, cron job, history cleared |
| 18:10:00 | L1, L2, L3, L4 and L5 alert at the first scheduled run after the break-in (4 min 12 s later) |
| 18:10:01 | cron runs the payload `/tmp/.update.sh` for the first time |
| 18:15:00 | L6 alerts |

58 failed passwords and 8 non-existent usernames came from the attacker IP. The commands were still in Splunk after
`history -c`, as in every earlier run.

**The backdoor was left in place for 3.4 days.** Cron ran the payload 125 times, the last at 2026-12-26 04:20.
L6 found it at 244 scheduled runs. The 30-minute alert suppression turned that into 42 alerts, so a persistence
mechanism that nobody removes keeps alerting, at a rate an analyst can handle.

### Linux attack, run 2 (2026-12-26)

| Time | What happened |
|---|---|
| 04:20:40 | First login attempt |
| 04:21:06 | `bob`'s password guessed (29 failures, 8 invalid usernames) |
| 04:21:36 | Same post-exploitation commands; backdoor login as `sysupdate` at 04:21:37 |
| 04:24:05 | Victim reset (container recreated): `sysupdate`, the cron job and the payload are gone |
| 04:25:00 | L1–L5 alert, 3 min 54 s after the break-in |

The victim was reset rather than contained by hand, so INC-2026-001 still lists containment as recommended, not
verified.

### Windows VM: first live detection (2026-12-26)

The first test on the live VM, by hand in PowerShell as administrator: create a local account, make it an
administrator, delete it. Sysmon and the Security log recorded every step.

| Time | Command | Events in Splunk |
|---|---|---|
| 04:24:58 | `net user labtest <password> /add` | Sysmon 1 (`net.exe`, `net1.exe`), 4720 created, 4722 enabled, 4724 password set, 4728 and 4732 added to the default groups |
| 04:25:30 | `net localgroup administratores labtest /add` (typo) | Sysmon 1 only. The command failed, so there was no 4732 |
| 04:26:27 | `net localgroup administrators labtest /add` | Sysmon 1, 4732 added to Administrators |
| 04:29:37 | `net user labtest /delete` | Sysmon 1, 4733 removed from both groups, 4726 deleted |
| 04:30:00 | **W5 alerts** with 10 matching events | |

Observations:

- W5 works on live data, not only on the OTRF recordings.
- Sysmon logged the full command line, so the test account's password is in the Windows events in plain text. This
  is the same privacy risk the Linux command log has.
- W5 also matched the new account being added to the ordinary `Users` group, because it accepts 4732 for any group.
  Limiting 4732 to privileged groups is an open item.
- W5 doesn't cover the cleanup (4726 user deleted, 4733 removed from a group). Deleting an account right after using
  it is worth a rule of its own.

### Quiet rules

W1–W4 and health check H1 raised nothing in 271 runs each, while the VM was in normal use on and off, PowerShell
sessions included. On these days W3 did not have the false positives I had worried about. The PowerShell channels
(4103/4104 and 800) send events whenever PowerShell is used, on 2026-12-22, 12-23 and 12-26.
