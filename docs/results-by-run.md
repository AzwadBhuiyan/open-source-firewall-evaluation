# Results by run

This page is generated from the raw CSV files by `analysis/summarise_results.py`. Do not edit it by hand.

Across all runs the lab recorded **99,212 requests** built from **26,110 different payloads**.

- **Blocked** means the request came back as HTTP 403.
- **An attack rule fired** ignores rules that say nothing about an attack. For ModSecurity that is rule 920350 (the Host header is an IP address), which fired on every request in the level 1 runs because the lab was addressed by IP, and the rules that only total up or report the anomaly score.

## ModSecurity with the OWASP Core Rule Set

| Attack class | Run | Requests | Unique payloads | Requests blocked | Unique payloads blocked | An attack rule fired |
|---|---|---:|---:|---:|---:|---:|
| SQL injection | CRS paranoia level 1, up to 20 rounds | 7,229 | 541 | 3,609 (49.9%) | 360 (66.5%) | 3,609 (49.9%) |
| XSS, reflected (GET) | CRS paranoia level 1 | 5,000 | 5,000 | 5,000 (100%) | 5,000 (100%) | 5,000 (100%) |
| XSS, stored (POST) | CRS paranoia level 1 | 5,000 | 5,000 | 5,000 (100%) | 5,000 (100%) | 5,000 (100%) |
| XSS, extra script list | CRS paranoia level 1 | 31 | 31 | 31 (100%) | 31 (100%) | 31 (100%) |
| Path traversal | CRS paranoia level 1, same payloads as NAXSI | 5,000 | 5,000 | 4,955 (99.1%) | 4,955 (99.1%) | 4,955 (99.1%) |
| Path traversal, larger sample | CRS paranoia level 1 | 14,037 | 14,037 | 13,928 (99.2%) | 13,928 (99.2%) | 13,928 (99.2%) |
| XXE | CRS paranoia level 1 | 5,000 | 5,000 | 192 (3.8%) | 192 (3.8%) | 192 (3.8%) |
| XXE | CRS paranoia level 2, payloads re-wrapped | 2,600 | 2,600 | 106 (4.1%) | 106 (4.1%) | 105 (4.0%) |
| XXE | CRS paranoia level 3, payloads re-wrapped, inconclusive | 2,600 | 2,600 | 0 (0%) | 0 (0%) | 0 (0%) |
| XXE | CRS paranoia level 4, payloads re-wrapped, inconclusive | 2,600 | 2,600 | 0 (0%) | 0 (0%) | 0 (0%) |

- Every request that triggered an attack rule was also blocked. No request was "detected but allowed".
- **SQL injection:** the 181 payloads that got through were 93 `ORDER BY n` probes, 58 short condition fragments such as `OR 1=1`, and 30 single characters or tokens such as `'` or `/*`. None of them triggered a SQL injection rule.
- **Path traversal:** the larger sample (14,037 payloads) gives almost the same block rate as the 5,000 that NAXSI also received.
- **XXE at level 1:** in 323 of 5,000 requests the response showed that the XML parser had expanded the entity. Those attacks reached the application and worked at least that far.
- **XXE at levels 2 to 4** used a later version of the test script that re-wraps each payload in a small XML document, and a different sample of payloads. They cannot be compared with level 1.
- **Levels 3 and 4 are inconclusive.** No rule fired on any request. Higher levels add stricter rules, so some alerts were expected, and the saved files do not show whether the level change had taken effect. These runs are listed for completeness and not used in any conclusion.

## NAXSI

| Attack class | Run | Requests | Unique payloads | Requests blocked | Unique payloads blocked | An attack rule fired |
|---|---|---:|---:|---:|---:|---:|
| SQL injection | Final setup, up to 20 rounds | 7,229 | 541 | 4,369 (60.4%) | 398 (73.6%) | 4,367 (60.4%) |
| Path traversal | Final setup | 5,000 | 5,000 | 4,436 (88.7%) | 4,436 (88.7%) | 4,434 (88.7%) |
| XSS, reflected (GET) | First setup | 5,000 | 5,000 | 5,000 (100%) | 5,000 (100%) | 5,000 (100%) |
| XSS, stored (POST) | First setup | 5,000 | 5,000 | 5,000 (100%) | 5,000 (100%) | 5,000 (100%) |
| XXE | First setup, 3,000 payloads repeated | 8,000 | 5,000 | 8,000 (100%) | 5,000 (100%) | 8,000 (100%) |
| SQL injection | First setup, up to 20 rounds | 6,289 | 494 | 3,469 (55.2%) | 353 (71.5%) | 3,469 (55.2%) |
| Path traversal | First setup | 5,000 | 5,000 | 2,074 (41.5%) | 2,074 (41.5%) | 2,074 (41.5%) |
| XSS, reflected (GET) | Final setup, repeat check | 2,000 | 2,000 | 2,000 (100%) | 2,000 (100%) | 2,000 (100%) |
| XSS, reflected (GET) | Final setup, repeat check | 1,000 | 1,000 | 1,000 (100%) | 1,000 (100%) | 999 (99.9%) |
| XSS, reflected (GET) | Final setup, repeat check | 58 | 58 | 58 (100%) | 58 (100%) | 58 (100%) |
| XXE | Final setup, repeat check | 4,539 | 4,539 | 4,539 (100%) | 4,539 (100%) | 4,538 (99.98%) |
| XXE | Final setup, repeat check | 1,000 | 1,000 | 1,000 (100%) | 1,000 (100%) | 1,000 (100%) |

- Every request that triggered a rule was also blocked.
- **SQL injection:** NAXSI blocked everything ModSecurity blocked, plus 38 more payloads.
- **Path traversal:** 441 of the 564 payloads that got through hid the dots and slashes with overlong UTF-8 (`%c0%ae`) or `%u` Unicode encoding.
- **XXE:** every request was rejected by internal rule 11, "uncommon content type". NAXSI refused the XML content type itself. It did not recognise an XXE attack, and it would have refused harmless XML in the same way.
- **Two setups.** NAXSI was tested on two servers, called "first setup" and "final setup" here. They were sent the same path traversal payloads but blocked very different shares of them, so they were not configured the same way. The configuration files were not saved with the results, so the exact difference cannot be named.

## Which rules did the work

| Run | Rules that fired most (requests) |
|---|---|
| ModSecurity: SQL injection | 942100 (3,279), 942190 (1,369), 942360 (1,329), 942151 (274), 942160 (176) |
| ModSecurity: XSS, reflected (GET) | 941120 (5,000), 941390 (4,992), 941100 (4,924), 941160 (4,233), 941110 (169) |
| ModSecurity: Path traversal | 930120 (4,730), 930100 (4,055), 930110 (2,223), 932160 (100), 932260 (15) |
| ModSecurity: XXE | 930120 (172), 932160 (56), 934110 (16), 933140 (12), 931100 (8) |
| NAXSI: SQL injection | 1000 (1,638), 1013 (883), 1009 (865), 1001 (836), 1007 (513) |
| NAXSI: XSS, reflected (GET) | 1009 (2,477), 1010 (2,226), 1001 (2,118), 1000 (927), 1008 (95) |
| NAXSI: Path traversal | 1200 (2,624), 1315 (1,074), 1205 (610), 1002 (317), 1312 (93) |
| NAXSI: XXE | 11 (8,000) |

## Notes on the data

- The tables use the HTTP status, not the `waf_blocked` column. In the two final-setup XXE files that column says "No" on every row even though every request came back as 403.
- In 7 requests the server answered 403 but the script did not find a matching log entry. They count as blocked.
- Every payload that was sent more than once got the same answer each time.

## Source files

| Run | File |
|---|---|
| ModSecurity: SQL injection (CRS paranoia level 1, up to 20 rounds) | `Modsecurity/SQLi/results/sqli_results.csv` |
| ModSecurity: XSS, reflected (GET) (CRS paranoia level 1) | `Modsecurity/XSS/results/xss_reflected_results.csv` |
| ModSecurity: XSS, stored (POST) (CRS paranoia level 1) | `Modsecurity/XSS/results/xss_stored_results.csv` |
| ModSecurity: XSS, extra script list (CRS paranoia level 1) | `Modsecurity/XSS/results/xss_script_results.csv` |
| ModSecurity: Path traversal (CRS paranoia level 1, same payloads as NAXSI) | `Modsecurity/Path Traversal/results/path_traversal_results_5000.csv` |
| ModSecurity: Path traversal, larger sample (CRS paranoia level 1) | `Modsecurity/Path Traversal/results/path_traversal_results_final.csv` |
| ModSecurity: XXE (CRS paranoia level 1) | `Modsecurity/XML Attack (XXE)/results/xxe_results_with_PL1_MODSEC.csv` |
| ModSecurity: XXE (CRS paranoia level 2, payloads re-wrapped) | `Modsecurity/XML Attack (XXE)/results/xxe_results_with_PL2_MODSEC.csv` |
| ModSecurity: XXE (CRS paranoia level 3, payloads re-wrapped, inconclusive) | `Modsecurity/XML Attack (XXE)/results/xxe_results_with_PL3_MODSEC.csv` |
| ModSecurity: XXE (CRS paranoia level 4, payloads re-wrapped, inconclusive) | `Modsecurity/XML Attack (XXE)/results/xxe_results_with_PL4_MODSEC.csv` |
| NAXSI: SQL injection (Final setup, up to 20 rounds) | `Naxsi/Final Naxsi/sqli/naxsi_sqli_results.csv` |
| NAXSI: Path traversal (Final setup) | `Naxsi/Final Naxsi/Path Traversal/naxsi_path_traversal_results.csv` |
| NAXSI: XSS, reflected (GET) (First setup) | `Naxsi/XSS/naxsi_xss_reflected_results.csv` |
| NAXSI: XSS, stored (POST) (First setup) | `Naxsi/XSS/naxsi_xss_stored_results.csv` |
| NAXSI: XXE (First setup, 3,000 payloads repeated) | `Naxsi/XXE/naxsi_xxe_results_8000_final.csv` |
| NAXSI: SQL injection (First setup, up to 20 rounds) | `Naxsi/SQLi/naxsi_sqli_results.csv` |
| NAXSI: Path traversal (First setup) | `Naxsi/Path Traversal/naxsi_path_traversal_results.csv` |
| NAXSI: XSS, reflected (GET) (Final setup, repeat check) | `Naxsi/Final Naxsi/xss/Results/naxsi_xss_reflected_results_repeat1.csv` |
| NAXSI: XSS, reflected (GET) (Final setup, repeat check) | `Naxsi/Final Naxsi/xss/Results/naxsi_xss_reflected_results.csv` |
| NAXSI: XSS, reflected (GET) (Final setup, repeat check) | `Naxsi/Final Naxsi/xss/Results/naxsi_xss_reflected_results_repeat2.csv` |
| NAXSI: XXE (Final setup, repeat check) | `Naxsi/Final Naxsi/xxe/xxe_results_repeat1.csv` |
| NAXSI: XXE (Final setup, repeat check) | `Naxsi/Final Naxsi/xxe/xxe_results.csv` |
