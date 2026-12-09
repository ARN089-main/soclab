# --- soclab: command auditing (stand-in for auditd/EDR, which cannot run in a container) ---
if [ -n "$SSH_CONNECTION" ] && [ -z "$SOCLAB_AUDIT" ]; then
  export SOCLAB_AUDIT=1
  __soclab_audit() {
    case "$BASH_COMMAND" in __soclab_audit*|logger*) return ;; esac
    case "${BASH_SOURCE[1]}" in /etc/*|*/.bashrc|*/.profile|*/.bash_profile|*/.bash_logout) return ;; esac
    logger -p local6.info -t bash_audit "user=$(id -un) uid=$(id -u) src_ip=${SSH_CONNECTION%% *} pwd=$PWD cmd=$BASH_COMMAND"
  }
  trap '__soclab_audit' DEBUG
fi
# --- end soclab ---
