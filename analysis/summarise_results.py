#!/usr/bin/env python3
"""Rebuild every number and chart in the README from the raw result files.

    python3 analysis/summarise_results.py           print the tables
    python3 analysis/summarise_results.py --write   update the README, docs and charts
    python3 analysis/summarise_results.py --check   fail if any of them are out of date

Only the Python standard library is needed.

Definitions
-----------
Blocked     the request came back as HTTP 403.
Detected    at least one rule that looks for an attack fired. Rules that fire on
            every request in this lab, or that only report a score, do not count
            (see NOT_ATTACK_RULES).
Unique      different payload strings. The SQL injection list was sent in up to
            20 rounds, so its request count is much larger than its payload count.
"""

import argparse
import csv
import re
import sys
from collections import Counter
from pathlib import Path

csv.field_size_limit(10**9)

ROOT = Path(__file__).resolve().parent.parent
README = ROOT / "README.md"
BY_RUN = ROOT / "docs" / "results-by-run.md"
CHARTS = {
    "light": ROOT / "docs" / "images" / "block-rates-light.svg",
    "dark": ROOT / "docs" / "images" / "block-rates-dark.svg",
}

# 920350 fires on any request whose Host header is an IP address. The lab was
# addressed by IP, so it fired on every request, harmful or not. The others
# only add up or report the anomaly score.
NOT_ATTACK_RULES = {"920350", "949110", "949111", "980130", "980140", "980170"}

MOD = "Modsecurity"
NAX = "Naxsi"
FINAL = "Naxsi/Final Naxsi"

# name, firewall, attack class, file, note
RUNS = [
    ("ms-sqli", "ModSecurity", "SQL injection",
     f"{MOD}/SQLi/results/sqli_results.csv", "CRS paranoia level 1, up to 20 rounds"),
    ("ms-xss-r", "ModSecurity", "XSS, reflected (GET)",
     f"{MOD}/XSS/results/xss_reflected_results.csv", "CRS paranoia level 1"),
    ("ms-xss-s", "ModSecurity", "XSS, stored (POST)",
     f"{MOD}/XSS/results/xss_stored_results.csv", "CRS paranoia level 1"),
    ("ms-xss-x", "ModSecurity", "XSS, extra script list",
     f"{MOD}/XSS/results/xss_script_results.csv", "CRS paranoia level 1"),
    ("ms-pt", "ModSecurity", "Path traversal",
     f"{MOD}/Path Traversal/results/path_traversal_results_5000.csv",
     "CRS paranoia level 1, same payloads as NAXSI"),
    ("ms-pt-big", "ModSecurity", "Path traversal, larger sample",
     f"{MOD}/Path Traversal/results/path_traversal_results_final.csv",
     "CRS paranoia level 1"),
    ("ms-xxe", "ModSecurity", "XXE",
     f"{MOD}/XML Attack (XXE)/results/xxe_results_with_PL1_MODSEC.csv",
     "CRS paranoia level 1"),
    ("ms-xxe-2", "ModSecurity", "XXE",
     f"{MOD}/XML Attack (XXE)/results/xxe_results_with_PL2_MODSEC.csv",
     "CRS paranoia level 2, payloads re-wrapped"),
    ("ms-xxe-3", "ModSecurity", "XXE",
     f"{MOD}/XML Attack (XXE)/results/xxe_results_with_PL3_MODSEC.csv",
     "CRS paranoia level 3, payloads re-wrapped, inconclusive"),
    ("ms-xxe-4", "ModSecurity", "XXE",
     f"{MOD}/XML Attack (XXE)/results/xxe_results_with_PL4_MODSEC.csv",
     "CRS paranoia level 4, payloads re-wrapped, inconclusive"),
    ("nx-sqli", "NAXSI", "SQL injection",
     f"{FINAL}/sqli/naxsi_sqli_results.csv", "Final setup, up to 20 rounds"),
    ("nx-pt", "NAXSI", "Path traversal",
     f"{FINAL}/Path Traversal/naxsi_path_traversal_results.csv", "Final setup"),
    ("nx-xss-r", "NAXSI", "XSS, reflected (GET)",
     f"{NAX}/XSS/naxsi_xss_reflected_results.csv", "First setup"),
    ("nx-xss-s", "NAXSI", "XSS, stored (POST)",
     f"{NAX}/XSS/naxsi_xss_stored_results.csv", "First setup"),
    ("nx-xxe", "NAXSI", "XXE",
     f"{NAX}/XXE/naxsi_xxe_results_8000_final.csv", "First setup, 3,000 payloads repeated"),
    ("nx-sqli-1", "NAXSI", "SQL injection",
     f"{NAX}/SQLi/naxsi_sqli_results.csv", "First setup, up to 20 rounds"),
    ("nx-pt-1", "NAXSI", "Path traversal",
     f"{NAX}/Path Traversal/naxsi_path_traversal_results.csv", "First setup"),
    ("nx-xss-a", "NAXSI", "XSS, reflected (GET)",
     f"{FINAL}/xss/Results/naxsi_xss_reflected_results_repeat1.csv", "Final setup, repeat check"),
    ("nx-xss-b", "NAXSI", "XSS, reflected (GET)",
     f"{FINAL}/xss/Results/naxsi_xss_reflected_results.csv", "Final setup, repeat check"),
    ("nx-xss-c", "NAXSI", "XSS, reflected (GET)",
     f"{FINAL}/xss/Results/naxsi_xss_reflected_results_repeat2.csv", "Final setup, repeat check"),
    ("nx-xxe-a", "NAXSI", "XXE",
     f"{FINAL}/xxe/xxe_results_repeat1.csv", "Final setup, repeat check"),
    ("nx-xxe-b", "NAXSI", "XXE",
     f"{FINAL}/xxe/xxe_results.csv", "Final setup, repeat check"),
]

# Runs where both firewalls were sent exactly the same payload strings.
LIKE_FOR_LIKE = [
    ("SQL injection", "ms-sqli", "nx-sqli"),
    ("XSS, reflected (GET)", "ms-xss-r", "nx-xss-r"),
    ("XSS, stored (POST)", "ms-xss-s", "nx-xss-s"),
    ("Path traversal", "ms-pt", "nx-pt"),
    ("XXE", "ms-xxe", "nx-xxe"),
]


class Run:
    def __init__(self, key, firewall, attack, path, note):
        self.key, self.firewall, self.attack = key, firewall, attack
        self.path, self.note = path, note
        with open(ROOT / path, encoding="utf-8", errors="replace", newline="") as handle:
            rows = list(csv.DictReader(handle))
        column = "payload" if "payload" in rows[0] else "raw_payload"
        self.requests = len(rows)
        self.blocked = 0
        self.detected = 0
        self.detected_not_blocked = 0
        self.blocked_without_rule = 0
        self.rules = Counter()
        self.expanded = 0
        verdict = {}
        for row in rows:
            blocked = row["http_status"] == "403"
            fired = rule_ids(row["rules"])
            attack_rules = fired - NOT_ATTACK_RULES
            self.rules.update(fired)
            self.blocked += blocked
            self.detected += bool(attack_rules)
            self.detected_not_blocked += bool(attack_rules) and not blocked
            self.blocked_without_rule += blocked and not attack_rules
            self.expanded += row.get("entity_expansion") == "Confirmed"
            verdict.setdefault(row[column], set()).add(blocked)
        self.payloads = set(verdict)
        self.unique = len(verdict)
        self.unique_blocked = sum(seen == {True} for seen in verdict.values())
        self.mixed = sum(len(seen) > 1 for seen in verdict.values())
        self.blocked_payloads = {p for p, seen in verdict.items() if seen == {True}}
        self.allowed_payloads = self.payloads - self.blocked_payloads


def rule_ids(text):
    """Rule numbers from a results cell such as '942100: SQL Injection ... | 949110: ...'."""
    return {m for m in re.findall(r"(?:^| \| )(\d{1,6}): ", text or "")}


# Dots and slashes written as overlong UTF-8 (%c0%ae) or %u Unicode (%uff0e).
ODD_ENCODING = re.compile(r"%c0%|%c1%|%e0%80|%f0%80|%f8%80|%fc%80|%u[0-9a-f]{4}", re.I)


def sql_kind(payload):
    text = payload.strip().upper()
    if text.startswith("ORDER BY"):
        return "order"
    if re.search(r"\b(AND|OR|WHERE|HAVING|GROUP BY)\b", text):
        return "condition"
    return "token"


def pct(part, whole):
    if part in (0, whole):
        return "0%" if part == 0 else "100%"
    share = 100 * part / whole
    if part and part != whole and (share < 0.05 or share > 99.95):
        return f"{share:.2f}%"
    return f"{share:.1f}%"


def like_for_like(runs):
    rows = []
    for label, left, right in LIKE_FOR_LIKE:
        a, b = runs[left], runs[right]
        if a.payloads != b.payloads:
            sys.exit(f"{label}: the two firewalls did not get the same payloads")
        if a.mixed or b.mixed:
            sys.exit(f"{label}: a payload was blocked in one round and allowed in another")
        rows.append((label, a, b))
    return rows


def headline_table(rows):
    out = [
        "| Attack class | Payloads sent to both | ModSecurity + CRS blocked | NAXSI blocked |",
        "|---|---:|---:|---:|",
    ]
    for label, a, b in rows:
        mark = " *" if label == "XXE" else ""
        out.append(
            f"| {label} | {a.unique:,} | {a.unique_blocked:,} ({pct(a.unique_blocked, a.unique)}) "
            f"| {b.unique_blocked:,} ({pct(b.unique_blocked, b.unique)}){mark} |"
        )
    return "\n".join(out)


def run_table(runs, firewall):
    out = [
        "| Attack class | Run | Requests | Unique payloads | Requests blocked | Unique payloads blocked | An attack rule fired |",
        "|---|---|---:|---:|---:|---:|---:|",
    ]
    for run in runs.values():
        if run.firewall != firewall:
            continue
        out.append(
            f"| {run.attack} | {run.note} | {run.requests:,} | {run.unique:,} "
            f"| {run.blocked:,} ({pct(run.blocked, run.requests)}) "
            f"| {run.unique_blocked:,} ({pct(run.unique_blocked, run.unique)}) "
            f"| {run.detected:,} ({pct(run.detected, run.requests)}) |"
        )
    return "\n".join(out)


def rule_table(runs, keys, limit=5):
    out = ["| Run | Rules that fired most (requests) |", "|---|---|"]
    for key in keys:
        run = runs[key]
        top = [(r, n) for r, n in run.rules.most_common() if r not in NOT_ATTACK_RULES][:limit]
        cells = ", ".join(f"{rule} ({count:,})" for rule, count in top) or "none"
        out.append(f"| {run.firewall}: {run.attack} | {cells} |")
    return "\n".join(out)


def by_run_page(runs):
    requests = sum(r.requests for r in runs.values())
    unique = len(set().union(*(r.payloads for r in runs.values())))
    sqli, big, xxe = runs["ms-sqli"], runs["ms-pt-big"], runs["ms-xxe"]
    nx_sqli, nx_pt, ms_pt = runs["nx-sqli"], runs["nx-pt"], runs["ms-pt"]
    if any(r.detected_not_blocked for r in runs.values()):
        sys.exit("a request triggered an attack rule but was not blocked: revise the text below")
    kinds = Counter(sql_kind(p) for p in sqli.allowed_payloads)
    odd = sum(bool(ODD_ENCODING.search(p)) for p in nx_pt.allowed_payloads)
    no_log = sum(r.blocked_without_rule for r in runs.values())
    files = "\n".join(f"| {r.firewall}: {r.attack} ({r.note}) | `{r.path}` |" for r in runs.values())
    return f"""# Results by run

This page is generated from the raw CSV files by `analysis/summarise_results.py`. Do not edit it by hand.

Across all runs the lab recorded **{requests:,} requests** built from **{unique:,} different payloads**.

- **Blocked** means the request came back as HTTP 403.
- **An attack rule fired** ignores rules that say nothing about an attack. For ModSecurity that is rule 920350 (the Host header is an IP address), which fired on every request in the level 1 runs because the lab was addressed by IP, and the rules that only total up or report the anomaly score.

## ModSecurity with the OWASP Core Rule Set

{run_table(runs, "ModSecurity")}

- Every request that triggered an attack rule was also blocked. No request was "detected but allowed".
- **SQL injection:** the {len(sqli.allowed_payloads)} payloads that got through were {kinds["order"]} `ORDER BY n` probes, {kinds["condition"]} short condition fragments such as `OR 1=1`, and {kinds["token"]} single characters or tokens such as `'` or `/*`. None of them triggered a SQL injection rule.
- **Path traversal:** the larger sample ({big.unique:,} payloads) gives almost the same block rate as the {ms_pt.unique:,} that NAXSI also received.
- **XXE at level 1:** in {xxe.expanded:,} of {xxe.requests:,} requests the response showed that the XML parser had expanded the entity. Those attacks reached the application and worked at least that far.
- **XXE at levels 2 to 4** used a later version of the test script that re-wraps each payload in a small XML document, and a different sample of payloads. They cannot be compared with level 1.
- **Levels 3 and 4 are inconclusive.** No rule fired on any request. Higher levels add stricter rules, so some alerts were expected, and the saved files do not show whether the level change had taken effect. These runs are listed for completeness and not used in any conclusion.

## NAXSI

{run_table(runs, "NAXSI")}

- Every request that triggered a rule was also blocked.
- **SQL injection:** NAXSI blocked everything ModSecurity blocked, plus {len(nx_sqli.blocked_payloads - sqli.blocked_payloads)} more payloads.
- **Path traversal:** {odd} of the {len(nx_pt.allowed_payloads)} payloads that got through hid the dots and slashes with overlong UTF-8 (`%c0%ae`) or `%u` Unicode encoding.
- **XXE:** every request was rejected by internal rule 11, "uncommon content type". NAXSI refused the XML content type itself. It did not recognise an XXE attack, and it would have refused harmless XML in the same way.
- **Two setups.** NAXSI was tested on two servers, called "first setup" and "final setup" here. They were sent the same path traversal payloads but blocked very different shares of them, so they were not configured the same way. The configuration files were not saved with the results, so the exact difference cannot be named.

## Which rules did the work

{rule_table(runs, ["ms-sqli", "ms-xss-r", "ms-pt", "ms-xxe", "nx-sqli", "nx-xss-r", "nx-pt", "nx-xxe"])}

## Notes on the data

- The tables use the HTTP status, not the `waf_blocked` column. In the two final-setup XXE files that column says "No" on every row even though every request came back as 403.
- In {no_log} requests the server answered 403 but the script did not find a matching log entry. They count as blocked.
- Every payload that was sent more than once got the same answer each time.

## Source files

| Run | File |
|---|---|
{files}
"""


INK = {
    "light": dict(surface="#ffffff", border="#d9d9d9", text="#191919", muted="#666666",
                  grid="#e6e6e6", one="#257de0", two="#f47230"),
    "dark": dict(surface="#191919", border="#383838", text="#efefef", muted="#9c9c9c",
                 grid="#303030", one="#338ced", two="#e76624"),
}


def bar(x, y, width, height, fill):
    """A bar that is square at the baseline and rounded at the data end."""
    r = min(4, width / 2)
    return (f'<path d="M{x:.1f} {y}h{width - r:.1f}a{r:.1f} {r:.1f} 0 0 1 {r:.1f} {r:.1f}'
            f'v{height - 2 * r:.1f}a{r:.1f} {r:.1f} 0 0 1 -{r:.1f} {r:.1f}h-{width - r:.1f}z" fill="{fill}"/>')


def chart(rows, mode):
    c = INK[mode]
    left, right, top = 216, 74, 104
    plot, thick, gap, band = 620, 16, 2, 58
    width = left + plot + right
    height = top + band * len(rows) + 76
    font = "-apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif"
    alt = "; ".join(
        f"{label}: ModSecurity {pct(a.unique_blocked, a.unique)}, NAXSI {pct(b.unique_blocked, b.unique)}"
        for label, a, b in rows)
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" '
        f'height="{height}" font-family="{font}" role="img" aria-label="Share of payloads blocked. {alt}">',
        f'<rect x=".5" y=".5" width="{width - 1}" height="{height - 1}" rx="10" fill="{c["surface"]}" stroke="{c["border"]}"/>',
        f'<text x="24" y="36" font-size="18" font-weight="600" fill="{c["text"]}">Share of payloads blocked, same payloads sent to both firewalls</text>',
    ]
    x = 24
    for name, fill in (("ModSecurity + OWASP CRS", c["one"]), ("NAXSI", c["two"])):
        out.append(f'<rect x="{x}" y="54" width="12" height="12" rx="3" fill="{fill}"/>')
        out.append(f'<text x="{x + 19}" y="64.5" font-size="13" fill="{c["muted"]}">{name}</text>')
        x += 214
    bottom = top + band * len(rows)
    for tick in (0, 25, 50, 75, 100):
        gx = left + plot * tick / 100
        out.append(f'<path d="M{gx:.1f} {top - 8}V{bottom}" stroke="{c["grid"]}"/>')
        out.append(f'<text x="{gx:.1f}" y="{bottom + 20}" font-size="12" text-anchor="middle" fill="{c["muted"]}">{tick}%</text>')
    for i, (label, a, b) in enumerate(rows):
        y = top + band * i + (band - 2 * thick - gap) / 2
        middle = y + thick + gap / 2
        out.append(f'<text x="{left - 14}" y="{middle - 2:.1f}" font-size="14" text-anchor="end" fill="{c["text"]}">{label}</text>')
        out.append(f'<text x="{left - 14}" y="{middle + 14:.1f}" font-size="12" text-anchor="end" fill="{c["muted"]}">{a.unique:,} payloads</text>')
        for run, fill, by in ((a, c["one"], y), (b, c["two"], y + thick + gap)):
            share = run.unique_blocked / run.unique
            length = plot * share
            out.append(bar(left, by, length, thick, fill))
            star = " *" if label == "XXE" and run is b else ""
            out.append(f'<text x="{left + length + 8:.1f}" y="{by + thick - 3.5:.1f}" font-size="12.5" '
                       f'font-weight="600" fill="{c["text"]}">{pct(run.unique_blocked, run.unique)}{star}</text>')
    out.append(f'<text x="24" y="{height - 20}" font-size="12" fill="{c["muted"]}">* NAXSI refused the XML content type itself. It did not recognise the attack, and would refuse harmless XML too.</text>')
    out.append("</svg>\n")
    return "\n".join(out)


def readme_with(table, text):
    pattern = r"(<!-- results:start -->\n).*?(<!-- results:end -->)"
    new, count = re.subn(pattern, lambda m: m[1] + table + "\n" + m[2], text, flags=re.S)
    if count != 1:
        sys.exit("README.md needs one results:start / results:end block")
    return new


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--write", action="store_true", help="update the README, docs and charts")
    parser.add_argument("--check", action="store_true", help="fail if any of them are out of date")
    args = parser.parse_args()

    runs = {spec[0]: Run(*spec) for spec in RUNS}
    rows = like_for_like(runs)
    table = headline_table(rows)
    wanted = {
        README: readme_with(table, README.read_text(encoding="utf-8")),
        BY_RUN: by_run_page(runs),
        CHARTS["light"]: chart(rows, "light"),
        CHARTS["dark"]: chart(rows, "dark"),
    }
    if args.check:
        stale = [p for p, text in wanted.items()
                 if not p.exists() or p.read_text(encoding="utf-8") != text]
        for path in stale:
            print(f"out of date: {path.relative_to(ROOT)}")
        if stale:
            sys.exit("Run: python3 analysis/summarise_results.py --write")
        print("README, docs and charts match the raw results.")
    elif args.write:
        for path, text in wanted.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
            print(f"wrote {path.relative_to(ROOT)}")
    else:
        print(table, "\n")
        print(run_table(runs, "ModSecurity"), "\n")
        print(run_table(runs, "NAXSI"))


if __name__ == "__main__":
    main()
