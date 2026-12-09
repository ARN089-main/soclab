# Sample logs from INC-2026-001

These are the raw logs collected on the victim server `web-srv-01` during the attack in
[INC-2026-001](../docs/incident-reports/INC-2026-001-ssh-bruteforce-backdoor.md), from
2026-12-08 14:52:50 to 15:06:00 UTC. They are unedited extracts of what the Universal Forwarder sent to Splunk,
so you can see the evidence without running the lab.

| File | Splunk sourcetype | What's in it |
|---|---|---|
| `auth.log` | `linux_secure` | sshd and sudo: the password spray, the brute force against `bob`, the successful logins, `useradd` / `usermod` for the backdoor account |
| `bash_audit.log` | `linux:bash_audit` | Every command typed in an SSH session, with user, source IP and working directory |
| `cron.log` | `linux:cron` | The attacker installing the crontab (14:53:30) and cron running the payload (15:00:01) |

**What to look for**

- Attacker: `172.28.0.66`. Benign admin: `alice` from `172.28.0.30` (the background noise every SOC has to rule out).
- `Accepted password for bob from 172.28.0.66` at 14:53:23, after 19 failed attempts on `bob`.
- In `bash_audit.log`, the attacker's session ends with `history -c` and `rm -f ~/.bash_history`. The commands
  were already shipped to Splunk, so clearing the history hid nothing.
- The last line of `cron.log`, `(root) LIST (bob)` at 15:05:36, is the investigation checking bob's crontab, not the attacker.

All passwords that appear here are deliberately weak lab passwords for throwaway containers.
