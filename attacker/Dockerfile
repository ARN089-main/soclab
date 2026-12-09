# Attacker / workstation box with common offensive tooling
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        hydra nmap sshpass openssh-client python3 curl netcat-openbsd iputils-ping \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /root
