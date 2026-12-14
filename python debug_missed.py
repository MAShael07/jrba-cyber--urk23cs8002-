from triage import load_auth, parse_auth_line

with open("data/auth.log", encoding="utf-8") as f:
    raw = [line.rstrip("\r\n") for line in f]

parsed = 0
missed = []
for line in raw:
    ev = parse_auth_line(line)
    if ev:
        parsed += 1
    else:
        missed.append(line)

print("Total lines:", len(raw), "Parsed:", parsed, "Missed:", len(missed))
for l in missed[:40]:
    print(repr(l))