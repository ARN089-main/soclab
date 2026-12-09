#!/bin/bash
# MITRE T1046 Network Service Discovery
echo "[*] Ping sweep + service scan of 172.28.0.0/24"
nmap -sn 172.28.0.0/24 -oG - | grep Up
nmap -sV -p 21,22,80,443,3306,8080 172.28.0.20
