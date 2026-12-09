# Phase 2: Live Windows endpoint with Sysmon (optional)

The lab starts with recorded Windows telemetry from the OTRF Security-Datasets project. When you have
**~40 GB free disk and ~4 GB spare RAM**, add a real Windows VM so you can produce your own Sysmon logs.

## 1. Create the VM (Ubuntu, KVM)
```bash
sudo apt install -y virt-manager qemu-system-x86 libvirt-daemon-system
sudo usermod -aG libvirt,kvm $USER   # log out and back in
```
- Download the free **Windows 10/11 Enterprise Evaluation** ISO (90 days) from the Microsoft Evaluation Center.
- In virt-manager: New VM, choose the ISO, 4 GB RAM, 2 CPUs, 40 GB disk, network "default" (NAT).
- The VM reaches your host at `192.168.122.1`.

## 2. Install Sysmon with a community config
In an Administrator PowerShell inside the VM:
```powershell
Invoke-WebRequest https://download.sysinternals.com/files/Sysmon.zip -OutFile Sysmon.zip
Expand-Archive Sysmon.zip
Invoke-WebRequest https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml -OutFile sysmonconfig.xml
.\Sysmon\Sysmon64.exe -accepteula -i sysmonconfig.xml
```
Turn on PowerShell Script Block Logging (gpedit: Administrative Templates > Windows Components >
Windows PowerShell > Turn on PowerShell Script Block Logging).

## 3. Expose Splunk's receiving port to the VM
Add to the `splunk` service in `docker-compose.yml`, then run `docker compose up -d splunk`:
```yaml
    ports:
      - "8000:8000"
      - "9997:9997"
```

## 4. Install the Splunk Universal Forwarder on Windows
Install the Windows UF MSI (free download from splunk.com), using `192.168.122.1:9997` as the receiving indexer.
Then create `C:\Program Files\SplunkUniversalForwarder\etc\system\local\inputs.conf`:
```ini
[WinEventLog://Microsoft-Windows-Sysmon/Operational]
index = windows
renderXml = true

[WinEventLog://Security]
index = windows

[WinEventLog://Microsoft-Windows-PowerShell/Operational]
index = windows
```
Restart the "SplunkForwarder" service.

## 5. Parse the live data
Install the **Splunk Add-on for Sysmon** and the **Splunk Add-on for Microsoft Windows** from Splunkbase
(Apps > Find more apps). Live events use the XmlWinEventLog sourcetypes; field names such as `Image`,
`CommandLine`, `TargetImage` and `EventCode` match the W* detections (use `EventCode` where the
detections use `EventID`).

## 6. Generate attacks safely with Atomic Red Team
Take a VM snapshot first. Then, in Administrator PowerShell:
```powershell
IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing); Install-AtomicRedTeam -getAtomics
Invoke-AtomicTest T1059.001 -TestNumbers 1   # PowerShell download cradle
Invoke-AtomicTest T1003.001 -TestNumbers 2   # LSASS dump via comsvcs.dll
Invoke-AtomicTest T1136.001 -TestNumbers 3   # create local account
Invoke-AtomicTest T1197    -TestNumbers 1    # bitsadmin download
```
Defender will block some of these tests. That's useful too: document what was blocked and what got through.
