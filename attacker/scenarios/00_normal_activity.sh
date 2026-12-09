#!/bin/bash
# Benign baseline: the real admin "alice" logs in, sometimes mistypes her password first.
# This is the noise a SOC analyst must separate from real attacks (false-positive candidates).
T=172.28.0.20; OPTS="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5"
once() {
  if [ $((RANDOM % 3)) -eq 0 ]; then sshpass -p 'Xr7!vQ2#mLp9$Tz-typo' ssh $OPTS alice@$T true 2>/dev/null; fi
  sshpass -p 'Xr7!vQ2#mLp9$Tz' ssh $OPTS alice@$T 'uptime; df -h / ; echo "Xr7!vQ2#mLp9\$Tz" | sudo -S systemctl status cron 2>/dev/null | head -3; tail -n 3 /var/log/endpoint/cron.log' >/dev/null 2>&1
}
if [ "$1" = "loop" ]; then
  sleep 30
  while true; do once; sleep $((240 + RANDOM % 240)); done
else
  once; echo "[+] normal admin activity generated"
fi
