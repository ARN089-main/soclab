#!/bin/bash
set -e
mkdir -p /var/log/endpoint /run/sshd
chown syslog:adm /var/log/endpoint && chmod 755 /var/log/endpoint
rm -f /run/rsyslogd.pid
rsyslogd
service cron start >/dev/null 2>&1 || true
exec /usr/sbin/sshd -D
