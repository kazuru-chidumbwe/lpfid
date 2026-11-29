#!/bin/sh
# Run shipped_calls.py on every kernel in shipped_spec.json (read-only on SUSE data; packages in ~/s54/pkg, sha256 from
# the repository metadata checked at fetch). Output ~/s54/shipped/shipped-calls.jsonl, flag ~/s54/shipped/DONE.
W=${SHIPW:-$HOME/s54/shipped}; export SHIPW=$W; mkdir -p $W; cd $W; rm -f DONE shipped-calls.jsonl 6.4.0-*.jsonl 6.4.0-*.pkg
cp ~/s54/shipped_calls.py ~/s54/shipped_one.sh $W/; cp ~/s54/${SPEC:-shipped_spec.json} $W/shipped_spec.json
python3 -c "import json; print('\n'.join(sorted(json.load(open('$W/shipped_spec.json')))))" | xargs -P 8 -n 1 sh $W/shipped_one.sh
cat $W/6.4.0-*.jsonl > $W/shipped-calls.jsonl; cat $W/6.4.0-*.pkg > $W/packages.txt; touch $W/DONE
