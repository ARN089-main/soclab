# Victim Linux server: OpenSSH + rsyslog writing auth/command logs for the SIEM
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        openssh-server rsyslog sudo curl ca-certificates cron passwd \
    && rm -rf /var/lib/apt/lists/*
# Users: alice = admin with a strong password, bob = dev with a weak password (the lab's vulnerability)
RUN useradd -m -s /bin/bash alice && echo 'alice:Xr7!vQ2#mLp9$Tz' | chpasswd && usermod -aG sudo alice \
 && useradd -m -s /bin/bash bob   && echo 'bob:sunshine1'        | chpasswd && usermod -aG sudo bob \
 && useradd -m -s /bin/bash www-deploy && passwd -l www-deploy
COPY sshd_soclab.conf /etc/ssh/sshd_config.d/soclab.conf
COPY rsyslog_soclab.conf /etc/rsyslog.d/10-soclab.conf
COPY bash_audit.sh /etc/soclab_bash_audit.sh
# Disable kernel log module (not available in containers); log every bash command run over SSH
RUN sed -i 's/^module(load="imklog"/#&/' /etc/rsyslog.conf \
 && { cat /etc/soclab_bash_audit.sh; cat /etc/bash.bashrc; } > /tmp/b && mv /tmp/b /etc/bash.bashrc \
 && mkdir -p /run/sshd
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
EXPOSE 22
ENTRYPOINT ["/entrypoint.sh"]
