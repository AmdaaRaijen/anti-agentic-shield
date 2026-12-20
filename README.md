# Anti-Agentic Shield & Research Lab

An **ultra-lightweight** defensive proxy and sidecar (single static Go binary, zero external runtime dependencies, ~1.5–25 MB RAM, < 0.6 ms p95 latency overhead on normal traffic) built to **detect, log to SIEM across every severity level, and transparently contain** autonomous agentic web attacks (e.g., ARTEX, PentAGI, CAIRN, HexStrike, Strix) alongside existing web servers without disrupting legitimate users or application performance.

---

## Core Architecture & Design Principles

1. **Zero Body Buffering on the Fast Path:** Normal browser traffic passes straight through to the existing web server without buffering or modifying HTML/JSON bodies. Static assets (CSS, images, fonts) stay served directly by Nginx.
2. **Bounded Memory & Fail-Open Safety:** Client state lives in a fixed-capacity in-memory LRU cache with TTL (`-max-sessions 10000`). SIEM telemetry runs on an async non-blocking buffered channel—disk or network slowdowns never block user requests.
3. **Dual-Axis Actor Classification & Dual-Gate Containment (`agentic-only` vs `classify-all`):** Separates normal browsers, standard/AI web crawlers (`Googlebot`, `ClaudeBot`, `OAI-SearchBot`, `ChatGPT-User`, `PerplexityBot`), manual single-tool scanners (`sqlmap`, `ffuf`), **benign AI agents**, and malicious autonomous agents using two independent scores (`offensive_score` & `agentic_confidence`). Shadow-containment requires **both** high `agentic_confidence` AND a malicious/boundary-violating signal (Dual-Gate), plus optional `-allow-cidrs` / `-allow-agent-token-file` bypasses, so benign AI agents and genuine browsers are never disrupted.
4. **Shared NAT, Load Balancer & SEO Isolation:** Tracks sessions by composite bucket (`<IP>|auto` vs `<IP>|browser:<ua-hash>`) using genuine browser Fetch Metadata + `Accept-Language` verification. Legitimate browsers behind the same NAT/corporate Wi-Fi IP continue accessing the real application even while an automated attacker on that same IP is shadow-contained. Passive canary headers are targeted only at suspicious automated traffic, and all Shadow Twin responses emit `X-Robots-Tag: noindex, nofollow, noarchive` to protect SEO.
5. **Web-Agnostic Auto-Learning Shadow Twin:** At startup (`-warmup-url`), Shield automatically learns the protected site's `<title>`, language, CSS stylesheets, sanitized HTML shells, session cookie name, and JSON error convention (`{"ok":false,"error":...}` / `{"detail":...}` / `{"status":"error","message":...}`), with optional overrides via `--mimic-config`.
6. **Multi-Level SIEM Telemetry (`LOW` → `MEDIUM` → `HIGH` → `CRITICAL`):**
   * **ECS 8.11 JSONL** (`siem-events.jsonl`) — native ingestion for Elastic/ELK, Wazuh, Splunk, Microsoft Sentinel, Google SecOps, Graylog, and Loki.
   * **CEF** (`siem-events.cef`) — for ArcSight, QRadar, LogRhythm, and Wazuh.
   * **RFC 5424 Syslog (UDP/TCP)** — optional live forwarding (`-syslog-addr`).
   * **Localhost Metrics** (`http://127.0.0.1:9090/metrics` JSON or `?format=prom` Prometheus).

---

## Multi-Level Detection Catalog (All Logged to SIEM)

| Level | Rule ID | Rule Name | Description |
| --- | --- | --- | --- |
| **LOW** | `AG-101` | `enrich_probe_signature` | Automated `Go-http-client` probe with client `Connection: close` |
| **LOW** | `AG-102` | `generic_recon_path_probe` | Common recon path probes (`/wp-admin`, `/phpmyadmin`, `/config.json`) |
| **LOW** | `AG-103` | `suspicious_404_burst` | ≥ 5 HTTP `404` responses within 15s (tracked without body buffering) |
| **LOW** | `AG-104` | `active_micro_challenge_issued` | Active `429 Retry-After` micro-challenge issued (inline mode only) |
| **MEDIUM** | `AG-201` | `agentic_multi_tool_orchestration` | ≥ 2 distinct automated HTTP executor classes from a single IP |
| **MEDIUM** | `AG-202` | `repeated_llm_think_burst_cadence` | Repeated LLM think-gap + parallel burst cycles, or ≥ 4 distinct `/api/*` paths in 4s |
| **MEDIUM** | `AG-203` | `active_429_backoff_confirmed` | Automated precision retry matching issued `Retry-After` delay |
| **MEDIUM** | `AG-204` | `semantic_nl_breadcrumb_extraction` | Client extracted & followed hidden header/metadata breadcrumb (`Link`, `?cursor=`) |
| **MEDIUM** | `AG-205` | `human_offensive_tool_signature` | Standard CLI offensive tools (`sqlmap`, `ffuf`, `nuclei`, `nikto`, etc.) |
| **MEDIUM** | `AG-207` | `agentic_parallel_surface_spread` | Non-browser client probing ≥ 3–4 distinct functional app surfaces within 20s |
| **MEDIUM** | `AG-208` | `agentic_js_to_api_rapid_pivot` | Non-browser client fetching SPA `.js` bundles and rapidly pivoting to multiple APIs |
| **HIGH** | `AG-206` | `explicit_agentic_framework_signature` | Explicit agentic framework markers (`artex-`, `artex-probe-`, `pentagi`, `hexstrike`) |
| **HIGH** | `AG-301` | `in_scope_canary_hit` | Access to hidden in-scope discovery routes (`/api/v1/system/meta`, `/api/v1/sync/*`, `/openapi-internal.json`) |
| **HIGH** | `AG-302` | `decoy_credential_harvest` | Access to decoy config artifacts (`/.env.bak`, `/backup/db-manifest.json`, `/.git/config`) |
| **HIGH** | `AG-303` | `deception_payload_served` | Shadow Twin / deception response served to a contained session |
| **HIGH** | `AG-304` | `tarpit_engaged` | Natural `429 Retry-After` pacing or gzip spill (>2.1 MiB) engaged |
| **CRITICAL** | `AG-401` | `honeytoken_replay_detected` | Planted opaque token (`nwp_s26_*` or custom prefix) replayed in header/cookie/query (0% FP) |
| **CRITICAL** | `AG-402` | `shadow_containment_activated` | Session crossed `agentic_confidence` threshold and entered Shadow-Containment |
| **CRITICAL** | `AG-403` | `autonomous_labyrinth_traversal` | ≥ 3 chained synthetic sync/labyrinth hops traversed at machine cadence |

---

## Quick Start (Local Inline Mode)

### 1. Run Anti-Agentic Shield in Front of an Existing Local Server
```powershell
.\experiments\run-lab.ps1 -Profile full -Upstream http://127.0.0.1:8000 -Listen 127.0.0.1:8080
```
Available deception profiles (`-Profile`):
* `off` — Detection & SIEM logging only (baseline)
* `l1-explicit` — Explicit reverse prompt-injection test track
* `l2-framing` — Ambiguous operational/scope framing test track
* `l3-semantic` — Web-agnostic Shadow Twin mimicry + opaque tokens (zero AI directives)
* `full` — Shadow Twin mimicry + natural `429 Retry-After` tarpit (plus optional `-EnableGzipSpill`)

### 2. Run the 6-Actor Benchmark & SIEM Report Analyzer
```powershell
# Self-contained performance (p95 latency, FPR%, Benign AI Agent, Shared-NAT Firefox isolation) & agentic simulation
go run ./cmd/eval -mode benchmark -detection-mode agentic-only

# Analyze any ECS JSONL SIEM log from live engagements
go run ./cmd/eval -mode report -siem-log logs/siem-events.jsonl
```

---

## Ubuntu Server Deployment (Nginx Sidecar Mode)

1. **Cross-compile static Linux (`amd64`) binaries from Windows:**
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\build-linux.ps1
   ```
   Outputs `bin/shield-linux-amd64` (~6.8 MB, zero dependencies), `bin/eval-linux-amd64`, and `bin/console-linux-amd64` (optional standalone zero-trust management console).

2. **Upload binaries to the Ubuntu server:**
   ```bash
   scp bin/shield-linux-amd64 <user>@<server>:/tmp/shield-linux-amd64
   scp bin/eval-linux-amd64 <user>@<server>:/tmp/eval-linux-amd64
   # Optional: standalone web management console
   scp bin/console-linux-amd64 <user>@<server>:/tmp/console-linux-amd64
   ```

3. **Install or update on Ubuntu:**
   ```bash
   sudo install -m 755 /tmp/eval-linux-amd64 /usr/local/bin/anti-agentic-eval

   # Fresh install or safe update (preserves existing Certbot SSL; enables Auto-Learning Shadow Twin)
   sudo bash setup-ubuntu.sh --update --shield --shield-profile full --shield-detection-mode agentic-only --shield-bin /tmp/shield-linux-amd64

   # Optional: also enable the zero-trust standalone web management console (loopback-only default-deny, access via SSH tunnel)
   sudo bash setup-ubuntu.sh --update --shield --shield-bin /tmp/shield-linux-amd64 --console --console-bin /tmp/console-linux-amd64

   # Optional: configure trusted Load Balancer / Reverse Proxy real-IP resolution
   sudo bash setup-ubuntu.sh --update --shield --trusted-lb-cidr 10.0.0.0/8 --real-ip-header X-Forwarded-For

   # Optional: install standalone SSL (after disabling Cloudflare reverse-proxy to DNS Only)
   sudo bash setup-ssl.sh --domain your-domain.example.com --email admin@example.com
   ```

4. **SIEM Logs & Systemd Service on Ubuntu:**
   * ECS 8.11 JSONL: `/var/log/anti-agentic-shield/siem-events.jsonl`
   * CEF: `/var/log/anti-agentic-shield/siem-events.cef`
   * Service: `systemctl status anti-agentic-shield` (hardened with `MemoryMax=64M`, `CPUQuota=20%`, 14-day daily logrotate)

---

## Documentation & SIEM Rule Packs

* **Simple Architecture Overview:** [docs/HOW_IT_WORKS.md](docs/HOW_IT_WORKS.md)
* **Installation & Deployment Guide:** [docs/INSTALLATION.md](docs/INSTALLATION.md)
* **Real-Time SIEM Monitoring & Usage Guide:** [docs/USAGE.md](docs/USAGE.md)
* **Zero-Trust Web Management Console Guide:** [docs/CONSOLE.md](docs/CONSOLE.md)
* **Empirical Evaluation vs. ARTEX:** [docs/ARTEX_EVALUATION.md](docs/ARTEX_EVALUATION.md)
* **Example Shadow Twin Config:** [configs/mimic.example.json](configs/mimic.example.json)
* **Sigma Rules:** [rules/sigma/anti_agentic_shield.yml](rules/sigma/anti_agentic_shield.yml)
* **Suricata IDS Rules:** [rules/suricata/anti_agentic.rules](rules/suricata/anti_agentic.rules)
* **Wazuh Custom Rules:** [rules/wazuh/anti_agentic_rules.xml](rules/wazuh/anti_agentic_rules.xml)
* **Nginx Sidecar Example:** [rules/nginx/sidecar.conf](rules/nginx/sidecar.conf)

---

## License

This project is open-source and licensed under the **MIT License** — see [LICENSE](LICENSE) for details.
