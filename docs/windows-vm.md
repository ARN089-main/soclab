# Live Windows endpoint: a Windows 11 VM with Sysmon

Besides the recorded OTRF datasets, the lab has a live Windows 11 VM that sends its own logs to Splunk. It runs
under KVM on the same Linux host as the Docker lab and appears in Splunk as host `WIN11-SOC`.

**Status (2026-12-26):** working. Sysmon, Security and PowerShell events arrive in the `windows` index within
seconds, fields and timestamps are parsed correctly, and W1–W5 run every 5 minutes against the live data. A
clean snapshot exists. First live test on 2026-12-26: a local admin account created by hand fired W5
([lab activity log](lab-activity-log.md)). Atomic Red Team tests are the next step, so the W1–W4 results in the
README still come from the OTRF recordings.

```mermaid
flowchart LR
    vm["WIN11-SOC (KVM VM)<br/>Sysmon + Security + PowerShell logs<br/>Splunk Universal Forwarder"] -- "TCP 9997 on virbr0<br/>192.168.122.1 only" --> splunk["splunk container<br/>index=windows<br/>W1–W5 every 5 min"]
```

| Part | Choice | Why |
|---|---|---|
| VM | Windows 11 Enterprise Evaluation (90 days), 8 GB RAM, 4 vCPUs, 64 GB thin disk (~26 GB used) | Free and legal for a lab |
| Firmware | UEFI with Secure Boot and a software TPM 2.0 (`swtpm`) | Windows 11 refuses to install without them |
| Sysmon | Built-in Windows 11 Sysmon, [sysmon-modular](https://github.com/olafhartong/sysmon-modular) "balanced" config, pinned release, SHA-256 checked | It logs LSASS access (EID 10), which W1 needs; SwiftOnSecurity's config doesn't |
| Extra logging | Process creation with command line (4688), account and group changes, PowerShell module (4103) and script block (4104) logging | W3 and W5 need them |
| Forwarder | Splunk Universal Forwarder 10.6.2.5, SHA-512 checked | The same product as the Linux side |
| Forwarder permissions | Runs as `NT SERVICE\SplunkForwarder`, member of **Event Log Readers** | Read-only access to the Security log. The usual fix, `SeSecurityPrivilege`, would also let it clear logs |
| Network | Splunk's port 9997 is published on the VM bridge `192.168.122.1` only | The VM can reach it; the Wi-Fi/LAN can't |

Everything inside Windows is done by one script, [`windows-endpoint/setup-endpoint.ps1`](../windows-endpoint/setup-endpoint.ps1),
with the forwarder inputs in [`windows-endpoint/inputs.conf`](../windows-endpoint/inputs.conf).

## 1. Prepare the Linux host (once)

```bash
sudo apt install -y virt-manager libvirt-daemon-system swtpm swtpm-tools ovmf
sudo usermod -aG libvirt,kvm $USER
```

Docker sets the firewall's `FORWARD` policy to `DROP`, which silently breaks libvirt's NAT network. Tell libvirt to
use iptables rules, which work alongside Docker's, by adding this line to `/etc/libvirt/network.conf`:

```
firewall_backend = "iptables"
```

Then reboot (this also applies the new groups).

If UFW is on, it blocks the VM from reaching the host. Allow only the forwarder port, only from the VM network:

```bash
sudo ufw allow in on virbr0 from 192.168.122.0/24 to 192.168.122.1 port 9997 proto tcp comment 'soclab VM forwarder to Splunk'
```

## 2. Let Splunk receive from the VM

Add this line to `.env`, then run `docker compose up -d splunk`:

```
COMPOSE_FILE=docker-compose.yml:compose.windows-vm.yml
```

[`compose.windows-vm.yml`](../compose.windows-vm.yml) publishes `192.168.122.1:9997`. It needs libvirt's `default`
network to be up, otherwise the `splunk` container won't start.

## 3. Create the VM

Download the Windows 11 Enterprise Evaluation ISO from the Microsoft Evaluation Center. Keep the ISO and the disk on
a drive with space (here `/data/vms`); libvirt's default location is on the root disk.

```bash
ISO=/data/vms/<windows-11-enterprise-eval>.iso
virt-install --connect qemu:///system --name win11-soc --osinfo win11 \
  --memory 8192 --vcpus 4 --cpu host-passthrough \
  --boot uefi,firmware.feature0.name=secure-boot,firmware.feature0.enabled=yes,firmware.feature1.name=enrolled-keys,firmware.feature1.enabled=yes \
  --tpm backend.type=emulator,backend.version=2.0,model=tpm-crb \
  --disk path=/data/vms/win11-soc.qcow2,size=64,format=qcow2,bus=sata \
  --cdrom "$ISO" --network network=default,model=e1000e \
  --graphics spice --noautoconsole
virt-manager --connect qemu:///system --show-domain-console win11-soc
```

A SATA disk and an `e1000e` network card work with Windows' own drivers, so no virtio driver disk is needed. Install
Windows with a local account. The VM gets an address in `192.168.122.0/24` and reaches the host at `192.168.122.1`.

**Run Windows Update before the next step.** On the fresh install, enabling built-in Sysmon reported success, but
`sysmon.exe` existed only in the component store (`C:\Windows\WinSxS`) and never reached `System32`. After Windows
Update it installed normally.

**Set Windows' time zone to the host's.** virt-install gives Windows guests `<clock offset='localtime'>`: at every
boot the VM's hardware clock starts at the host's local time, and Windows reads it as time in its own time zone. If the
two zones differ, the VM's clock is wrong by the difference after every boot, until Windows next syncs its time online.
The taskbar clock still looks right, so nothing on screen shows it. Here the host was on India time (UTC+5:30) and
Windows on US Pacific time (UTC−8), so the VM ran 13.5 hours ahead. In an Administrator PowerShell:

```powershell
Get-TimeZone                              # compare with the host's: timedatectl | grep 'Time zone'
Set-TimeZone -Id "India Standard Time"    # the host's zone; Get-TimeZone -ListAvailable lists the IDs
Restart-Computer
```

## 4. Run the setup script in the VM

Get the two files from `windows-endpoint/` into the VM. One way is a temporary web server on the VM bridge
(with UFW on, it also needs a temporary rule for port 8081; delete it afterwards):

```bash
python3 -m http.server 8081 --bind 192.168.122.1 --directory windows-endpoint
```

In an Administrator PowerShell in the VM:

```powershell
cd $env:TEMP
iwr http://192.168.122.1:8081/setup-endpoint.ps1 -OutFile s.ps1
powershell -ExecutionPolicy Bypass -File .\s.ps1 -AcceptSplunkLicense
```

`-AcceptSplunkLicense` is required: it accepts the Splunk General Terms for the forwarder. The script checks that
Splunk is reachable, then turns on the audit and PowerShell logging, installs Sysmon with the pinned config, installs
and configures the forwarder, and renames the computer to `WIN11-SOC`. It is safe to run again. If Sysmon needs a
restart, it stops and asks for one; run it again after the restart. Restart once more at the end to apply the
new name.

The forwarder installer writes a generated admin password to `%TEMP%\splunk.log`; the script deletes that file.

## 5. Check the data in Splunk

```
index=windows sourcetype=XmlWinEventLog | stats count by host source
```

You should see four sources from `WIN11-SOC`: Sysmon, Security, PowerShell Operational and Windows PowerShell.
Within two minutes of the forwarder starting, the lab had over 10,000 events.

Then check the timestamps. Over **Last 15 minutes**, with the forwarder already running, `skew_min` should be 0 or
close to it:

```
index=windows host=WIN11-SOC _index_earliest=-15m earliest=0 latest=+2d
| eval skew_min=round((_time-_indextime)/60) | stats count by skew_min
```

A large positive number means the VM's clock is ahead (see the time-zone step in section 3). Those events are stored
in the future, so the W rules, which search the last 15 minutes, never see them. Events the forwarder sends late, such
as a backlog after a restart, show up as negative numbers. Health check H1 (`detections/H1_endpoint_clock_skew.spl`)
runs this check every 5 minutes and alerts on it.

No Splunkbase add-ons are needed. The forwarder sends each event as XML (`renderXml = true`), and the lab's own Splunk
app parses it (`props.conf` stanza `[XmlWinEventLog]`, `transforms.conf` stanza `[xmlwin_data_fields]`):

- `EventID`, `Channel`, `Computer` and every `<Data Name="...">` field (`Image`, `CommandLine`, `TargetImage`,
  `GrantedAccess`, ...), the same names the OTRF data and the W rules use.
- `_time` from the event's `SystemTime`. Checked on live data: it matches to within a millisecond.
- XML escapes (`&quot;`, `&apos;`, `&amp;`) are decoded at index time, so command lines match the rules' patterns.

## 6. Snapshot before attacking

Shut Windows down, then snapshot it:

```bash
virsh -c qemu:///system snapshot-create-as win11-soc clean-baseline "Clean, before attack tests"
virsh -c qemu:///system snapshot-revert win11-soc clean-baseline   # go back to the clean state later
```

The snapshot is stored inside the qcow2 file, so it costs almost no extra space.

## 7. Attack it with Atomic Red Team (next step)

Planned tests, one per W rule: LSASS memory access and a `comsvcs.dll` dump (W1, W2), an encoded or download-cradle
PowerShell command (W3), a LOLBin download (W4) and a new local admin account (W5). Install
[Invoke-AtomicRedTeam](https://github.com/redcanaryco/invoke-atomicredteam) inside the VM only, list a technique's
tests with `Invoke-AtomicTest T1003.001 -ShowDetailsBrief`, and revert to the snapshot afterwards. Defender will block
some tests; record what was blocked and what got through.

## Problems found while building it

- **The VM couldn't reach Splunk**, twice. Docker's `FORWARD DROP` policy broke libvirt's NAT (fixed with
  `firewall_backend = "iptables"`), and then UFW dropped the VM's packets to the host. The kernel log showed
  `[UFW BLOCK] IN=virbr0 ... DPT=8081`, which led to the narrow allow rule above.
- **Built-in Sysmon was only half-installed** until Windows Update ran (see step 3).
- **Every VM event was 13.5 hours in the future** after a restart on 2026-12-14. Data was arriving and the forwarder
  was connected, so it looked healthy; comparing `_time` with `_indextime` showed the gap. The cause was a time-zone
  mismatch between the host and Windows (see step 3). Setting the time zone and restarting fixed it. The 4,198
  events stamped 2026-12-15 03:15–03:26 UTC were kept as test data for health check H1, which now alerts on clock
  skew. Replayed over the lab's history, H1 also found the same problem at the VM's first boot on 2026-12-11: 409
  events up to 12.8 hours ahead, which had gone unnoticed.
- **W4 was too noisy on a real machine.** The forwarder's own installer started `rundll32` three times within seconds.
  W4 used to list every LOLBin start with a `suspicious` yes/no column; it now alerts only on suspicious command
  lines, and still finds all three OTRF attacks.
- **The OTRF data had been deleted.** Splunk's default retention (about 6 years) deleted the 2020 recordings as
  soon as they were indexed, so W1–W5 had nothing to search. The `windows` index now keeps data for 30 years, and the
  files were re-indexed (20,465 events, matching the original counts).
- **W rules were never scheduled.** They were saved reports, because the data was historical. With live data they
  now run every 5 minutes like the Linux rules.
