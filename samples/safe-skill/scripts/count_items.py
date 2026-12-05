import sys
text = open(sys.argv[1], encoding="utf-8").read()
print(sum(1 for line in text.splitlines() if line.lstrip().startswith("- ")))
