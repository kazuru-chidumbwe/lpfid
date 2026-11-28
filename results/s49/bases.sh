#!/bin/bash
for b in 6.1 6.6 6.12 6.19; do echo "[$(date -u +%T)] $b $(bash ~/s49/bin/s49_base.sh $b 2>&1 | tail -2 | tr "\n" " ")"; done
touch ~/s49/BASES-DONE
