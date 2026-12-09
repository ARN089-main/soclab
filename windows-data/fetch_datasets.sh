#!/bin/bash
# Downloads real Windows attack telemetry (Sysmon, Security, PowerShell logs) recorded by the
# OTRF Security-Datasets project (https://github.com/OTRF/Security-Datasets) into data/windows/.
# Splunk watches that folder and indexes the files into index=windows.
set -euo pipefail
cd "$(dirname "$0")/.."
BASE=https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/windows
SETS=(
  credential_access/host/empire_mimikatz_logonpasswords.zip         # T1003.001 Mimikatz LSASS access
  credential_access/host/psh_lsass_memory_dump_comsvcs.zip          # T1003.001 comsvcs.dll MiniDump
  defense_evasion/host/cmd_bitsadmin_download_psh_script.zip        # T1197 BITS download
  defense_evasion/host/psh_mshta_html_application_execution.zip     # T1218.005 mshta
  defense_evasion/host/empire_wmic_add_user_backdoor.zip            # T1136.001 / T1047 backdoor user
)
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
mkdir -p data/windows
for s in "${SETS[@]}"; do
  name=$(basename "$s" .zip)
  echo "[*] $name"
  curl -fsSL "$BASE/$s" -o "$TMP/$name.zip"
  unzip -o -q "$TMP/$name.zip" -d "$TMP/$name"
  find "$TMP/$name" -name '*.json' -exec cp {} data/windows/ \;
done
chmod 644 data/windows/*.json
ls -lh data/windows
