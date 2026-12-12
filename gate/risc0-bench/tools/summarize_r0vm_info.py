"""Pair each r0vm RISC0_INFO block (RISC0_INFO=1 RUST_LOG=info) with the host
result line printed after it, check that r0vm's own user/total cycle counts
equal the host's, and list the precompile (ecall) use per run.

Usage: python3 -I summarize_r0vm_info.py RAW_LOG [CLEAN_LOG]
CLEAN_LOG, if given, receives the log with terminal colour codes removed.
"""
import re, sys, json
ansi = re.compile(r'\x1b\[[0-9;]*m')
lines = [ansi.sub('', l.rstrip('\n')) for l in open(sys.argv[1])]
if len(sys.argv) > 2:
    open(sys.argv[2], 'w').write('\n'.join(lines) + '\n')
out, cur, variant = [], {}, None
for l in lines:
    m = re.match(r'== (\w+):', l)
    if m: variant = m.group(1); continue
    for key, pat in [("segments", r'number of segments: (\d+)'), ("total", r'(\d+) total cycles'),
                     ("user", r'(\d+) user cycles'), ("paging", r'(\d+) paging cycles'),
                     ("reserved", r'(\d+) reserved cycles')]:
        m = re.search(pat, l)
        if m: cur[key] = int(m.group(1))
    m = re.search(r'\t(\d+) (\w+) calls, (\d+) cycles', l)
    if m and int(m.group(1)) > 0: cur.setdefault("ecalls", {})[m.group(2)] = [int(m.group(1)), int(m.group(3))]
    m = re.match(r'\s+(.+?)\s+mode (protocol|per-sig)\s+(\S+)\s+user\s+(\d+)\s+total\s+(\d+)', l)
    if m:
        cur.update(variant=variant, case=m.group(1), mode=m.group(2), result=m.group(3),
                   host_user=int(m.group(4)), host_total=int(m.group(5)))
        out.append(cur); cur = {}
    m = re.match(r'\s+LEZ cap check: (.*)', l)
    if m:
        cur.update(variant=variant, cap=json.loads(m.group(1))); out.append(cur); cur = {}
for r in out:
    if "cap" in r:
        print(r["variant"], "CAP", r["cap"]["case"], r["cap"]["outcome"], {k: r.get(k) for k in ("user", "total", "segments")})
        continue
    ok = (r.get("user") == r["host_user"]) and (r.get("total") == r["host_total"])
    print(f'{r["variant"]:<11} {r["case"]:<40} {r["mode"]:<8} {r["result"]:<15} r0vm user {r.get("user")} total {r.get("total")} paging {r.get("paging")} reserved {r.get("reserved")} segs {r.get("segments")} ecalls {r.get("ecalls")} match_host={ok}')
