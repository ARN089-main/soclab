#!/bin/bash
# Full attack chain: recon -> brute force -> compromise -> persistence
set -e
/scenarios/01_recon.sh; sleep 5
/scenarios/02_bruteforce.sh; sleep 5
/scenarios/03_post_exploitation.sh
echo; echo "[+] Attack chain finished at $(date -u +%FT%TZ). Go hunt for it in Splunk."
