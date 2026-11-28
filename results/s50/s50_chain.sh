#!/bin/bash
# S50 chain on Testbed B: after PANEL-DONE and REPLAY-DONE, classify the replay and run tier 2. nice 19, ionice idle.
# Detached: setsid nohup bash ~/s50/bin/s50_chain.sh > ~/s50/chain.out 2>&1 < /dev/null &
PY=/opt/atlas/venvs/lpfid-oracle-v11/bin/python
until [ -f ~/s50/panel/PANEL-DONE ] && [ -f ~/s50/replay/REPLAY-DONE ]; do sleep 300; done
nice -n 19 ionice -c3 $PY ~/s50/bin/s50_replay_score.py > ~/s50/replay/summary.txt 2>&1
nice -n 19 ionice -c3 $PY ~/s50/bin/s50_tier2.py > ~/s50/tier2/run.out 2>&1
touch ~/s50/CHAIN-DONE
