"""Per-version numbers from a HookChainCompat.log (the log appends across launches).

Usage: python tools/log_stats.py docs/field-log.txt
"""
import re
import statistics
import sys
from collections import defaultdict

ACTIVE = re.compile(r"HookChainCompat (\d+\.\d+\.\d+) active")
TIMING = re.compile(
    r"timing: relinking check avg ([\d.]+) ms \(max (\d+)\) over (\d+) checks(?:, (\d+) with all large regions copied)?;"
    r" double-hook check avg ([\d.]+) ms"
)
EVENTS = {
    "links": "linked it back in",
    "double-hook repairs": "now passes straight through",
    "sl.pcl patches": "a second start-up now keeps",
}


def main(path):
    launches = []  # [version, {event: count}, timing or None, overlay refused]
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            if m := ACTIVE.search(line):
                launches.append([m.group(1), defaultdict(int), None, False])
                continue
            if not launches:
                continue
            cur = launches[-1]
            for name, text in EVENTS.items():
                if text in line:
                    cur[1][name] += 1
            if "kept Steam's overlay DLL out" in line:
                cur[3] = True
            if m := TIMING.search(line):
                cur[2] = (float(m.group(1)), int(m.group(4)) if m.group(4) else None, float(m.group(5)))

    print(f"{len(launches)} launches")
    for name in EVENTS:
        print(f"{name}: {sum(l[1][name] for l in launches)}")
    print(f"launches where Steam's overlay DLL was refused: {sum(l[3] for l in launches)}")
    print()
    print("version  launches  links  timed  relink check ms (median of launch avgs)  double-hook check ms")
    by_version = defaultdict(list)
    for l in launches:
        by_version[l[0]].append(l)
    for v in sorted(by_version, key=lambda s: tuple(map(int, s.split(".")))):
        ls = by_version[v]
        timed = [l[2] for l in ls if l[2]]
        relink = f"{statistics.median(t[0] for t in timed):.1f}" if timed else "-"
        double = f"{statistics.median(t[2] for t in timed):.1f}" if timed else "-"
        print(f"{v:7}  {len(ls):8}  {sum(l[1]['links'] for l in ls):5}  {len(timed):5}  {relink:>40}  {double:>20}")

    # 1.3.3 stopped copying every private region over 64 KB on each check; compare launches before and after it.
    def med(cond):
        xs = [l[2][0] for l in launches if l[2] and cond(tuple(map(int, l[0].split("."))))]
        return statistics.median(xs), len(xs)

    before, nb = med(lambda v: v < (1, 3, 3))
    after, na = med(lambda v: v >= (1, 3, 3))
    print()
    print(f"relinking check, median of launch averages: before 1.3.3 {before:.1f} ms ({nb} launches), "
          f"1.3.3 and later {after:.1f} ms ({na} launches)")


if __name__ == "__main__":
    main(sys.argv[1])
