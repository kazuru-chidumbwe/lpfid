"""Print a patch without its .gitignore file sections (what kpatch-patch.spec's `filterdiff -x '*/.gitignore'`
does; patchutils is not installed in the builder). usage: nogitignore.py <patch>"""
import re, sys

out, keep = [], True
for line in open(sys.argv[1], encoding="latin1"):
    m = re.match(r"^diff --git a/(\S+) b/", line)
    if m:
        keep = not m.group(1).endswith(".gitignore")
    if keep:
        out.append(line)
sys.stdout.write("".join(out))
