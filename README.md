# Open-source web application firewalls, tested with 26,000 attack payloads

[![Results check](https://github.com/AzwadBhuiyan/open-source-firewall-evaluation/actions/workflows/check-results.yml/badge.svg)](https://github.com/AzwadBhuiyan/open-source-firewall-evaluation/actions/workflows/check-results.yml)

How much do free web application firewalls (WAFs) really stop? We sent the same attack payloads to **ModSecurity** (with the OWASP Core Rule Set) and **NAXSI** in an isolated lab. For every request we recorded whether it was blocked and which rule made the decision.

Curtin University | COMP6016 Capstone Project | Group 6

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/block-rates-dark.svg">
  <img src="docs/images/block-rates-light.svg" alt="Bar chart comparing the share of payloads blocked by ModSecurity and NAXSI for five attack types. The same numbers are in the table below." width="100%">
</picture>

<!-- results:start -->
| Attack class | Payloads sent to both | ModSecurity + CRS blocked | NAXSI blocked |
|---|---:|---:|---:|
| SQL injection | 541 | 360 (66.5%) | 398 (73.6%) |
| XSS, reflected (GET) | 5,000 | 5,000 (100%) | 5,000 (100%) |
| XSS, stored (POST) | 5,000 | 5,000 (100%) | 5,000 (100%) |
| Path traversal | 5,000 | 4,955 (99.1%) | 4,436 (88.7%) |
| XXE | 5,000 | 192 (3.8%) | 5,000 (100%) * |
<!-- results:end -->

\* NAXSI refused the XML content type itself, so this is not XXE detection. See finding 4.

Every run, with request counts and the rules that fired: **[Results by run](docs/results-by-run.md)**.

## Key findings

1. **Neither firewall won everything.** ModSecurity was stronger on path traversal (99.1% against 88.7%). NAXSI was stronger on SQL injection (73.6% against 66.5%) and blocked everything ModSecurity did, plus 38 more payloads. Both blocked every XSS payload in the list.
2. **A 100% detection rate can be an illusion.** Our first reading said ModSecurity detected every SQL injection request and let half of them through. It did not. The alert on every request was rule 920350, "Host header is a numeric IP address". It fired because the lab was addressed by IP, and it would have fired on a harmless request too. Once that rule is set aside, ModSecurity blocked every request it recognised as an attack, and the rest were simply missed.
3. **What gets through is the quiet, early stage of an attack.** The 181 SQL injection payloads that passed ModSecurity were mostly column counting (`ORDER BY 10`) and short conditions (`OR 1=1`). All 189 time-based payloads (`SLEEP()`, `WAITFOR DELAY` and similar) were blocked.
4. **XXE is the real gap.** ModSecurity blocked 3.8% of the XXE payloads, and in 323 cases the response showed that the XML parser had expanded the entity. NAXSI blocked all of them, but only because it refuses XML as a content type. An application that needs XML would have to switch that rule off.
5. **Encoding tricks beat NAXSI's path traversal rules.** 441 of the 564 payloads it missed hid the dots and slashes with overlong UTF-8 (`%c0%ae`) or `%u` Unicode encoding.

### What this means in practice

- A WAF buys time. It does not replace parameterised queries, output encoding and an XML parser with external entities switched off.
- Judge a WAF by **which rule fired**, not by whether anything fired.
- Address the test target by host name, so rules about the test setup do not drown out rules about the attack.
- Save the firewall's configuration next to every set of results. We did not do this for NAXSI, and it limits what we can say (see [Limitations](#limitations)).

> **Correction, December 2026.** An earlier version of this README reported "100% detection, 49.92% blocked" for SQL injection. Finding 2 explains why the first number was wrong. The 49.92% counted requests, and most payloads were sent 20 times while the heavy ones were sent once. The table above counts each payload once.

<details>
<summary><strong>New to WAFs? A short primer on the terms used here</strong></summary>

**Payload.** The malicious input sent in a request, for example database commands typed into a login field.

**Web application firewall (WAF).** A traditional network firewall decides by IP address and port. A WAF reads the content of web requests (form fields, URL parameters, headers) and drops the ones that look like attacks before the application processes them.

**OWASP Core Rule Set (CRS).** ModSecurity is an inspection engine and needs rules to work. The CRS is a free rule set for it, published by the Open Worldwide Application Security Project (OWASP), that targets common web attacks such as injection.

**How a request is scored.** With the CRS, each matching rule adds penalty points: Critical 5, Error 4, Warning 3, Notice 2. A request is blocked when its total reaches the blocking threshold, which defaults to 5. Rule 920350 is a Warning, so on its own it adds 3 points and the request still goes through.

**Paranoia level.** The CRS has four levels. Level 1 is the default. Higher levels add stricter rules and more false alarms.

**Blocked.** The firewall rejected the request (HTTP 403 Forbidden). It never reached the application.

**False negative.** An attack request that reached the application.

**False positive.** A legitimate request that was wrongly blocked.

</details>

## How the testing was done

### Why custom scripts instead of vulnerability scanners

In an earlier unit (COMP6015) we generated attack traffic with OWASP ZAP, Nikto and sqlmap. Those logs are kept in `ZAP_Attack_Logs/`. Scanners are good for broad coverage but poor for benchmarking:

- They send bursts of simultaneous requests, so a log entry cannot be tied to the payload that caused it.
- They can saturate the virtual machine's network interface, and a dropped connection then looks like a firewall block.
- They do not let you test individual payloads or hand-made evasion variants.

For the capstone we replaced them with Python scripts that send one payload at a time. That makes every result traceable and repeatable.

### Test pipeline

```mermaid
flowchart TD
    A["Payload list (.txt)"] --> B["Python runner: one request at a time"]
    B --> C{"WAF under test"}
    C -->|"HTTP 403"| D["Blocked at the firewall"]
    C -->|"HTTP 200"| E["Allowed, reaches DVWA"]
    C -.->|"writes"| F["WAF log: rule IDs, scores"]
    D --> G["Runner records status code and latency"]
    E --> G
    F --> H["Runner matches the new log entries to the payload"]
    G --> I[("CSV results file")]
    H --> I
    I --> J["analysis/summarise_results.py: tables and chart"]
```

### Attack classes tested

| Attack class | What it targets | DVWA page | OWASP Top 10 (2021) |
|---|---|---|---|
| SQL injection | Database queries built from user input. UNION-based, boolean-based, time-based (`SLEEP()`, `BENCHMARK()`) and login bypass strings | `sqli` | A03 Injection |
| Cross-site scripting (XSS) | Scripts injected into pages other users view. Reflected through a URL parameter (GET) and stored through a message form (POST) | `xss_r`, `xss_s` | A03 Injection |
| Path traversal | Files outside the web root. `../` sequences, URL, double and Unicode encodings | `fi` | A01 Broken Access Control |
| XML external entity (XXE) | XML parsers that resolve external entities, to read local files or trigger server-side requests | An XML page added for this project. DVWA does not ship one | A05 Security Misconfiguration |

### Payload sources

- PortSwigger Web Security Academy (cheat sheets and manual testing techniques)
- SecLists
- PayloadsAllTheThings and payload-box (GitHub)
- DirBuster (`directory-list-2.3-big.txt`)
- Assetnote wordlists and Xfeed

## Lab and configuration

All machines sit on an isolated host-only network, so no test traffic left the lab. The attacker is a Kali Linux VM that every team member used, so tests ran under the same conditions. The targets are Ubuntu servers running DVWA (Damn Vulnerable Web Application), a practice site that is vulnerable on purpose. Every test script sets DVWA to its **Low** security level, so the firewall has to stop the attack, not the application.

| Firewall | What it is | Configuration tested |
|---|---|---|
| ModSecurity + OWASP CRS | Open-source WAF engine paired with a large public rule set | Apache, paranoia level 1, blocking threshold 5. Both values appear in the logged scores. The saved [`crs-setup` file](Modsecurity/XML%20Attack%20%28XXE%29/results/crs-setup.conf) is from CRS 4.28.0 |
| NAXSI | WAF module for Nginx with a small core rule set. It scores suspicious characters and patterns, and is usually tuned per application | Nginx, blocking mode, on two servers with different settings. Version, thresholds and whitelist rules were not saved |

## Repository layout

```text
open-source-firewall-evaluation/
├── analysis/
│   └── summarise_results.py   # rebuilds every table and chart from the raw CSV files
├── docs/
│   ├── results-by-run.md      # every run in detail (generated)
│   └── images/                # charts (generated)
├── Modsecurity/               # ModSecurity + OWASP CRS: SQLi, XSS, path traversal, XXE
├── Naxsi/                     # NAXSI: the same four attack classes, first setup
│   └── Final Naxsi/           # NAXSI: final setup
├── ZAP_Attack_Logs/           # earlier scanner-based logs (ZAP, Nikto, sqlmap)
├── OVA_Files/                 # setup guide for the lab virtual machine
└── requirements.txt           # packages for the test scripts
```

Each attack folder holds the payload list, the Python test script, the CSV results (one row per request) and short notes.

## Check the numbers yourself

No lab is needed for this. The script uses only the Python standard library.

```bash
git clone https://github.com/AzwadBhuiyan/open-source-firewall-evaluation.git
cd open-source-firewall-evaluation
python3 analysis/summarise_results.py          # print the tables
python3 analysis/summarise_results.py --check  # confirm the README matches the raw data
```

GitHub runs the same check on every push.

## Run the tests yourself

You need Python 3.10 or later, a DVWA target behind one of the firewalls, and SSH access to that server so the script can read the firewall log. [OVA_Files](OVA_Files/README.md) has the attacker VM.

```bash
pip install -r requirements.txt
cd Modsecurity/SQLi
cp payloads/sqli_payloads.txt .    # the script looks for the list beside itself
python3 sqli_tester.py
```

Set `REMOTE_HOST` and `REMOTE_USER` at the top of the script first. It asks for the passwords when it starts and does not store them.

| Column | Meaning | Example |
|---|---|---|
| `request_id` | Sequential ID for each request | `REQ-000004` |
| `payload` | Exact attack string sent | `445 UNION ALL SELECT NULL, NULL...` |
| `http_status` | Response code from the server | `403` (blocked) or `200` (allowed) |
| `waf_detected` / `waf_rule_alert` | Whether any rule at all fired, including rules that are not about attacks | `Yes` |
| `waf_blocked` | Whether the request was dropped | `Yes` |
| `time_ms` | Round-trip time in milliseconds | `9.62` |
| `rules` | Rule IDs and descriptions that fired | `942100: SQL Injection Attack Detected...` |

## Limitations

- **Blocked or allowed is a request-level result.** HTTP 200 shows that a payload got past the firewall. It does not show that the attack worked. In the path traversal runs, no response contained the target file. Public payload lists also include strings written for other databases and systems.
- **Known payloads only.** Every payload comes from a public collection that rule authors also read. A 100% block rate means strong coverage of known strings, not protection against new techniques.
- **Results depend on configuration.** The two NAXSI servers blocked 41.5% and 88.7% of the same path traversal payloads. Their settings were not saved, so we cannot say which one made the difference.
- **No false-positive testing.** This work does not measure how often legitimate traffic is wrongly blocked, which is the other half of judging a WAF.
- **Small, deliberately vulnerable target.** Real applications produce more varied traffic, and one request at a time does not test behaviour under load.

## About this project

- **Unit:** COMP6016 Capstone Project, Curtin University
- **Supervisor:** Mihai Lazarescu
- **Team:** Group 6. This repository is maintained by [Azwad Bhuiyan](https://www.linkedin.com/in/azwad-bhuiyan/)
- **Workflow:** GitHub for version control, scripts and datasets. Jira for sprint backlogs, user stories and task tracking

### Responsible use

The scripts and payload sets in this repository are for authorised testing in controlled environments. All testing here ran on an isolated host-only network against deliberately vulnerable software. Do not run them against systems you do not own or have written permission to test.

Created for academic research and education within the COMP6016 Capstone Project at Curtin University. All rights reserved.
