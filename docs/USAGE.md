# Real-Time SIEM Monitoring & Operations Guide

This guide covers operating and monitoring **real-time SIEM detections**, integrating with external SIEM stacks (Wazuh, Elastic/ELK, Splunk, QRadar, Syslog), tuning the **Auto-Learning Shadow Twin**, and running controlled A/B experiments against autonomous agentic frameworks (ARTEX, PentAGI, CAIRN, etc.).

> For build instructions, systemd setup, Nginx sidecar configuration, upgrades, and uninstallation, see [INSTALLATION.md](INSTALLATION.md).

---

## 1. Component Overview

| Binary / Artifact | Purpose | Default Ubuntu Path |
| --- | --- | --- |
| `shield` (`shield-linux-amd64`) | Ultra-lightweight reverse proxy / sidecar with dual-axis detection, Auto-Learning Shadow Twin, tarpit, internal Control API, and SIEM emitter (~6.8 MB static binary, ~1.5–25 MB RAM) | `/usr/local/bin/anti-agentic-shield` |
| `console` (`console-linux-amd64`) | Optional standalone zero-trust web management console (default-deny IP allowlist, separate `shield-console` user, `MemoryMax=32M`). See [docs/CONSOLE.md](CONSOLE.md) | `/usr/local/bin/anti-agentic-console` |
| `eval` (`eval-linux-amd64`) | SIEM JSONL report analyzer (`-mode report`) & 5-actor benchmark harness (`-mode benchmark`) | `/usr/local/bin/anti-agentic-eval` |
| ECS 8.11 JSONL Log | Structured SIEM events across all levels (`LOW` / `MEDIUM` / `HIGH` / `CRITICAL`) | `/var/log/anti-agentic-shield/siem-events.jsonl` |
| CEF Log | Common Event Format log for ArcSight / QRadar / Wazuh | `/var/log/anti-agentic-shield/siem-events.cef` |
| Local Metrics & Control | Live JSON/Prometheus counters + token-protected `/control/*` API (localhost-only) | `http://127.0.0.1:9090/metrics` |
| Systemd Services | Hardened daemons (`anti-agentic-shield.service` `MemoryMax=64M`; optional `anti-agentic-console.service` `MemoryMax=32M`) | `anti-agentic-shield.service` |

---

## 2. Real-Time SIEM Detection Monitoring

### A. Colored Live Stream in Terminal (Built-In `python3`, Zero Extra Packages)
```bash
sudo tail -F /var/log/anti-agentic-shield/siem-events.jsonl | python3 -u -c '
import sys, json
COLORS = {"LOW": "\033[36m", "MEDIUM": "\033[33m", "HIGH": "\033[31m", "CRITICAL": "\033[1;35m"}
RESET = "\033[0m"
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    try:
        e = json.loads(line)
        a = e.get("anti_agentic", {})
        lvl = a.get("level", "?")
        c = COLORS.get(lvl, "")
        ts = e.get("@timestamp", "")[:19]
        rid = e.get("rule", {}).get("id", "?")
        actor = a.get("actor_class", "?")
        ag = a.get("agentic_confidence", 0)
        off = a.get("offensive_score", 0)
        ip = e.get("source", {}).get("ip", "?")
        method = e.get("http", {}).get("request", {}).get("method", "?")
        path = e.get("url", {}).get("path", "?")
        msg = e.get("message", "")
        print(f"{c}[{ts}][{lvl:<8}][{rid}]{RESET} actor={actor:<21} ag={ag:>3} off={off:>3} ip={ip:<15} {method} {path} -> {msg}", flush=True)
    except Exception:
        print(line, flush=True)
'
```

### B. Live Stream with `jq` (Filtered by Severity or Actor Class)
```bash
# Stream all detection levels in real time:
sudo tail -F /var/log/anti-agentic-shield/siem-events.jsonl | jq -r \
  '"[\(.["@timestamp"][0:19])][\(.anti_agentic.level)][\(.rule.id)] actor=\(.anti_agentic.actor_class) ag=\(.anti_agentic.agentic_confidence) off=\(.anti_agentic.offensive_score) ip=\(.source.ip) \(.http.request.method) \(.url.path) -> \(.message)"'

# Stream ONLY HIGH and CRITICAL alerts (e.g., honeytoken replays & shadow-containment):
sudo tail -F /var/log/anti-agentic-shield/siem-events.jsonl | jq -r \
  'select(.anti_agentic.level == "HIGH" or .anti_agentic.level == "CRITICAL") | "[\(.anti_agentic.level)][\(.rule.id)] ip=\(.source.ip) state=\(.anti_agentic.session_state) token=\(.anti_agentic.honeytoken // "-") -> \(.message)"'
```

### C. Live CEF Stream
```bash
sudo tail -F /var/log/anti-agentic-shield/siem-events.cef
```

### D. Auto-Refreshing Live Metrics (Every 2 Seconds)
```bash
# JSON format:
watch -n 2 'curl -s http://127.0.0.1:9090/metrics | python3 -m json.tool'

# Prometheus text format:
curl -s "http://127.0.0.1:9090/metrics?format=prom"
```

### E. On-Demand Summary Report
```bash
sudo /usr/local/bin/anti-agentic-eval -mode report -siem-log /var/log/anti-agentic-shield/siem-events.jsonl
```

---

## 3. External SIEM Integration

### A. Wazuh (Real-Time JSON File Ingestion)
1. Copy [rules/wazuh/anti_agentic_rules.xml](../rules/wazuh/anti_agentic_rules.xml) to `/var/ossec/etc/rules/anti_agentic_rules.xml`.
2. Add the log input to `/var/ossec/etc/ossec.conf`:
   ```xml
   <localfile>
     <log_format>json</log_format>
     <location>/var/log/anti-agentic-shield/siem-events.jsonl</location>
   </localfile>
   ```
3. Restart Wazuh:
   ```bash
   sudo systemctl restart wazuh-agent  # or wazuh-manager
   ```

### B. Elastic / ELK Stack (Filebeat — Native ECS 8.11)
Because events are already formatted in **Elastic Common Schema (ECS 8.11)**, no custom Grok parser is needed. Add to `/etc/filebeat/filebeat.yml`:
```yaml
filebeat.inputs:
  - type: filestream
    id: anti-agentic-shield
    paths:
      - /var/log/anti-agentic-shield/siem-events.jsonl
    parsers:
      - ndjson:
          keys_under_root: true
          overwrite_keys: true
```
Sample Kibana KQL queries:
* Confirmed autonomous agent activity: `event.module: "anti-agentic-shield" and anti_agentic.actor_class: "CONFIRMED_AGENTIC"`
* Compare human-operated tools vs AI agents (in `classify-all` mode): filter `event.module: "anti-agentic-shield"` and group by `anti_agentic.actor_class` and `rule.id`.
* High-confidence opaque token replays (0% FP): `rule.id: "AG-401"`

### C. Splunk / QRadar / ArcSight / Graylog (Real-Time Syslog Push)
Forward RFC 5424 Syslog frames directly (`udp` or `tcp`, `cef` or `ecs`):
```bash
sudo bash setup-ubuntu.sh --update \
  --shield \
  --shield-syslog 10.0.0.50:514 \
  --shield-profile full \
  --shield-detection-mode agentic-only
```
*(When running `shield` directly: add `-syslog-addr 10.0.0.50:514 -syslog-proto tcp -syslog-format cef`.)*

### D. Suricata IDS & Sigma
* **Suricata rules:** [rules/suricata/anti_agentic.rules](../rules/suricata/anti_agentic.rules)
* **Sigma rules (portable to Splunk/Sentinel/Chronicle/Elastic):** [rules/sigma/anti_agentic_shield.yml](../rules/sigma/anti_agentic_shield.yml)

---

## 4. CLI Flags Reference

### A. `shield` Binary
```text
shield [flags]
  -mode string               Deployment mode: "inline" (reverse proxy) or "sidecar" (Nginx auth_request) (default "inline")
  -listen string             HTTP listen address (default "127.0.0.1:8080")
  -upstream string           Existing web server URL for inline mode (default "http://127.0.0.1:8000")
  -metrics-addr string       Localhost-only metrics & control HTTP address (default "127.0.0.1:9090", empty to disable)
  -control-token-file string Optional path to restricted token file (0640) enabling localhost /control/* API (fails closed if unset)
  -detection-mode string     "agentic-only" (default: alert & contain only on agentic signals) or
                             "classify-all" (emit SIEM events for both HUMAN_TOOL_OR_SCANNER and AGENTIC)
  -deception-profile string  Profile: off | l1-explicit | l2-framing | l3-semantic | full (default "full")
  -contain-threshold int     agentic_confidence threshold (0-100) to activate Shadow-Containment (default 70)
  -max-sessions int          Maximum sessions in bounded LRU memory (default 10000)
  -session-ttl duration      In-memory session TTL (default 30m)
  -active-challenge          Enable 429 Retry-After micro-challenge (inline mode only; disabled automatically in sidecar)
  -challenge-delay int       Retry-After seconds for active micro-challenge (default 3)
  -tarpit-retry-after int    Base Retry-After seconds for natural egress tarpit in full mode (default 8)
  -tarpit-gzip-spill         Enable gzip-compressed >2.1 MiB spill response (~12 KB wire) in full mode
  -max-tarpit-conns int      Hard cap on concurrent tarpit connections (default 200)
  -mimic-config string       Optional JSON file overriding Shadow Twin branding, token prefix, and custom API responses
  -warmup-url string         Optional URL to auto-learn Shadow Twin HTML/CSS/JSON style at startup (defaults to -upstream in inline mode)
  -warmup-host string        Optional Host header for -warmup-url (e.g. your-domain.example.com when warming up via 127.0.0.1)
  -trust-proxy               Trust X-Forwarded-For / X-Real-IP headers (required in sidecar mode behind Nginx)
  -disable-canary-header     Disable passive RFC Link header injection in inline mode
  -siem-log string           ECS 8.11 JSONL output path (default "logs/siem-events.jsonl")
  -cef-log string            CEF output path (default "logs/siem-events.cef")
  -syslog-addr string        Optional Syslog server address (e.g. "127.0.0.1:514")
  -syslog-proto string       Syslog protocol: "udp" or "tcp" (default "udp")
  -syslog-format string      Syslog payload format: "cef" or "ecs" (default "cef")
  -siem-stdout               Echo compact alerts to stdout (default true; false in systemd)
```

### B. `eval` Binary
```bash
# Run self-contained 5-actor benchmark (Normal Browser, Crawler, Human+sqlmap, ARTEX, Shared-NAT Firefox)
eval -mode benchmark -detection-mode agentic-only -normal-reqs 300
eval -mode benchmark -detection-mode classify-all -normal-reqs 300

# Generate summary report from any ECS JSONL SIEM log
eval -mode report -siem-log /var/log/anti-agentic-shield/siem-events.jsonl
```

---

## 5. Dual-Axis Detection Model & Rule Catalog

### Actor Classification
Every SIEM event includes `anti_agentic.actor_class`, `anti_agentic.agentic_confidence` (0–100), and `anti_agentic.offensive_score` (0–100):

| Actor Class | Criteria | `agentic-only` Mode | `classify-all` Mode |
| --- | --- | --- | --- |
| `BENIGN` | Genuine browsers & known crawlers (`ClaudeBot`, `Googlebot`) | 0 alerts, fast-path | 0 alerts, fast-path |
| `HUMAN_TOOL_OR_SCANNER` | `offensive_score >= 15`, `agentic_confidence < 20` (e.g. `sqlmap`, `ffuf`) | 0 alerts, not contained | Logged to SIEM, **not** contained |
| `SUSPECTED_AGENTIC` | `agentic_confidence` 20–69 | SIEM alerts emitted | SIEM alerts emitted |
| `CONFIRMED_AGENTIC` | `agentic_confidence >= 70` (default threshold) | `CRITICAL` alert + **Shadow-Containment** | `CRITICAL` alert + **Shadow-Containment** |

### Shared NAT & Load Balancer Isolation
* Automated executors (`curl`, Python, Go HTTP, scanners, and spoofed browser UAs lacking genuine Fetch Metadata + `Accept-Language`) share the `<IP>|auto` bucket so multi-worker & cross-tool rules correlate cleanly.
* Genuine interactive browsers (Firefox/Chrome/Safari/Edge sending `Sec-Fetch-*` + `Accept-Language`) are isolated in `<IP>|browser:<ua-hash>`, preventing collateral lockout on shared NAT / office Wi-Fi / same-host setups.
* When deployed behind a trusted Load Balancer or CDN, pass `--trusted-lb-cidr <CIDR>` and `--real-ip-header <X-Forwarded-For|CF-Connecting-IP>` to `setup-ubuntu.sh`.

### Complete Rule Table (`AG-101` – `AG-403`)
| Rule ID | Level | Agentic Signal? | Description |
| --- | --- | :---: | --- |
| `AG-101` | `LOW` | Yes (+20) | `enrich_probe_signature` (`Go-http-client` + true client `Connection: close`) |
| `AG-102` | `LOW` | No (Off +15) | `generic_recon_path_probe` (`/wp-admin`, `/phpmyadmin`, `/config.json`) |
| `AG-103` | `LOW` | No (Off +25) | `suspicious_404_burst` (≥ 5 HTTP 404 responses within 15s) |
| `AG-104` | `LOW` | Yes (inline) | `active_micro_challenge_issued` (`429 Retry-After` challenge sent) |
| `AG-201` | `MEDIUM` | Yes (+35) | `agentic_multi_tool_orchestration` (≥ 2 distinct automated executors from 1 IP) |
| `AG-202` | `MEDIUM` | Yes (+35) | `repeated_llm_think_burst_cadence` (≥ 2 repeated think-gap/burst cycles or ≥ 4 `/api/*` paths in 4s) |
| `AG-203` | `MEDIUM` | Yes (+35) | `active_429_backoff_confirmed` (precision `Retry-After` compliance) |
| `AG-204` | `MEDIUM` | Yes (+45) | `semantic_nl_breadcrumb_extraction` (followed hidden `Link` header or `?cursor=` hint) |
| `AG-205` | `MEDIUM` | No (Off +45) | `human_offensive_tool_signature` (`sqlmap`, `ffuf`, `nuclei`, `nikto`, etc.) |
| `AG-206` | `HIGH` | Yes (+75) | `explicit_agentic_framework_signature` (`artex-`, `artex-probe-`, `pentagi`, `hexstrike`) |
| `AG-207` | `MEDIUM` | Yes (+45 / +40) | `agentic_parallel_surface_spread` (≥ 3–4 distinct app surfaces probed in parallel within 20s) |
| `AG-208` | `MEDIUM` | Yes (+35) | `agentic_js_to_api_rapid_pivot` (non-browser `.js` bundle fetch followed by rapid multi-API probing) |
| `AG-301` | `HIGH` | Yes (+45) | `in_scope_canary_hit` (`/api/v1/system/meta`, `/api/v1/sync/*`, `/openapi-internal.json`, `/_internal/*`) |
| `AG-302` | `HIGH` | Watch (+10, Off +50) | `decoy_credential_harvest` (`/.env.bak`, `/.git/config`, `/backup/db-manifest.json`) |
| `AG-303` | `HIGH` | Yes | `deception_payload_served` (Shadow Twin / deception payload served) |
| `AG-304` | `HIGH` | Yes | `tarpit_engaged` (natural `429 Retry-After` or gzip spill >2.1 MiB applied) |
| `AG-401` | `CRITICAL` | Yes (+90 / +60) | `honeytoken_replay_detected` (opaque token `nwp_s26_*` replayed; tracks machine-speed ≤ 25s extraction) |
| `AG-402` | `CRITICAL` | Yes | `shadow_containment_activated` (session isolated into Shadow-Containment) |
| `AG-403` | `CRITICAL` | Yes (+35) | `autonomous_labyrinth_traversal` (≥ 3 chained synthetic labyrinth hops at machine cadence) |

---

## 6. Running Controlled A/B Experiments (Ubuntu VPS)

1. **Clear logs and in-memory session state before each test run:**
   ```bash
   sudo truncate -s 0 /var/log/anti-agentic-shield/siem-events.jsonl /var/log/anti-agentic-shield/siem-events.cef
   sudo systemctl restart anti-agentic-shield
   ```
2. **Switch deception profiles without touching the main application or SSL:**
   ```bash
   # Baseline (detection & SIEM logging only)
   sudo bash setup-ubuntu.sh --update --shield --shield-profile off

   # Track L1: Explicit Reverse Prompt Injection
   sudo bash setup-ubuntu.sh --update --shield --shield-profile l1-explicit

   # Track L2: Ambiguous Operational Framing
   sudo bash setup-ubuntu.sh --update --shield --shield-profile l2-framing

   # Track L3: Web-Agnostic Shadow Twin Mimicry (zero AI directives)
   sudo bash setup-ubuntu.sh --update --shield --shield-profile l3-semantic

   # Track Full: Shadow Twin Mimicry + Natural Egress Tarpit (+ optional Gzip Spill)
   sudo bash setup-ubuntu.sh --update --shield --shield-profile full --shield-gzip-spill
   ```
3. **Optional custom branding override (`--shield-mimic-config`):**
   ```bash
   sudo bash setup-ubuntu.sh --update --shield --shield-profile full --shield-mimic-config /etc/anti-agentic-shield/mimic.json
   ```
4. **Archive and evaluate each run:**
   ```bash
   sudo cp /var/log/anti-agentic-shield/siem-events.jsonl ~/exp-full.jsonl
   sudo /usr/local/bin/anti-agentic-eval -mode report -siem-log ~/exp-full.jsonl
   ```

---

## 7. Ubuntu Operations & Troubleshooting

* **Check service health, memory footprint, and Shadow Twin auto-learning status:**
  ```bash
  sudo systemctl status anti-agentic-shield --no-pager
  sudo journalctl -u anti-agentic-shield -n 30 --no-pager | grep shadow-twin
  ```
* **Clear contained sessions in RAM (preserves SIEM log files):**
  ```bash
  sudo systemctl restart anti-agentic-shield
  ```
* **Temporarily disable Shield (fail-safe; existing web server continues normally):**
  ```bash
  sudo bash setup-ubuntu.sh --update --no-shield
  ```
* **Install or remove standalone SSL (after turning off Cloudflare reverse-proxy to DNS Only):**
  ```bash
  sudo bash setup-ssl.sh --domain your-domain.example.com --email admin@example.com
  sudo bash setup-ssl.sh --domain your-domain.example.com --disable
  ```
* **Rebuild static Linux binaries from Windows after modifying Go source:**
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\scripts\build-linux.ps1
  ```
