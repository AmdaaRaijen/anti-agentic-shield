# How Anti-Agentic Shield Works

**Anti-Agentic Shield** is a lightweight Go sidecar and reverse proxy that sits alongside an existing web server (such as Nginx, PHP-FPM, Node.js, or Go) to detect autonomous automated agents, distinguish them from regular users and single-tool scanners, route confirmed automated sessions into an isolated synthetic environment, and emit structured telemetry logs for SIEM platforms.

---

## High-Level Flow

```mermaid
flowchart LR
  U["Incoming Client"] --> N["Existing Web Server (Nginx)"]
  N -->|"Fast check (<0.5 ms)"| S["Anti-Agentic Shield (~1.5 MB RAM)"]
  S -->|"Normal User / Standard Crawler"| A["Real Web Application"]
  S -->|"Confirmed Automated Agent (Score >= 70)"| D["Synthetic Decoy Environment"]
  S -. "Async Telemetry (LOW -> CRITICAL)" .-> SIEM["SIEM (ECS JSONL / CEF / Syslog)"]
```

---

## 1. Ultra-Lightweight Inspection on the Fast Path

* **Zero application code changes:** The existing web application stays untouched.
* **No response body buffering:** Normal user traffic passes straight through without reading or rewriting HTML/JSON response bodies. Static assets (CSS, images, icons) are served directly by Nginx.
* **Minimal footprint:** Compiled as a single static Go binary (~6 MB) with zero external runtime dependencies (no database or Redis required). In sidecar mode, memory usage stays around **1.5–25 MB** with a strict systemd cap (`MemoryMax=64M`, `CPUQuota=20%`), adding **< 0.5 ms** latency on normal requests.

---

## 2. Distinguishing Users, Manual Tools, and Autonomous Agents

Instead of using a single flat threshold, the detector tracks **two independent scores** per client IP in a fixed-size, bounded-memory LRU cache:

1. **General Activity Score (`offensive_score`, 0–100):** Tracks generic probing signals such as 404 bursts, common recon paths, or standard single-tool CLI headers.
2. **Autonomous Agent Confidence (`agentic_confidence`, 0–100):** Tracks behavioral patterns specific to multi-step autonomous LLM agents:
   * **Parallel multi-surface spread (`AG-207`):** A non-browser client simultaneously probing 3+ distinct application areas within 12 seconds (typical of parallel worker orchestration, unlike a human running a single-endpoint tool).
   * **Cross-tool orchestration (`AG-201`):** Switching across multiple automated HTTP client classes (e.g., Go HTTP client, `curl`, Python) from the same source IP within a single session window.
   * **Repeated bimodal cadence (`AG-202`):** Multiple repeated cycles of brief pauses (model inference time) followed by parallel request bursts.
   * **Hidden metadata extraction (`AG-204` / `AG-301`):** Following non-UI discovery paths advertised only in RFC `Link` headers or API metadata.
   * **Opaque token reuse (`AG-401`):** Extracting and replaying an opaque trackable token (`nwp_s26_...`) in headers, cookies, or query parameters—especially at machine speed (within 25 seconds).

### Detection Modes
* **`agentic-only` (default):** Alerts and containment activate only when autonomous agent signals appear (`SUSPECTED_AGENTIC` / `CONFIRMED_AGENTIC`). Normal browsers, standard web crawlers, and single-tool manual checks produce zero noise.
* **`classify-all`:** Logs both `HUMAN_TOOL_OR_SCANNER` and `SUSPECTED_AGENTIC` / `CONFIRMED_AGENTIC` to SIEM with explicit `actor_class` labels while keeping containment focused on confirmed autonomous agents.

---

## 3. Dual-Gate Shadow-Containment & Auto-Learning Shadow Twin

Once a client satisfies **both** Dual-Gate conditions — `agentic_confidence` reaches the containment threshold (default `70`) **AND** at least one malicious/boundary-violating signal occurred (e.g., decoy artifact hit, honeytoken replay, 404 enumeration burst, explicit offensive framework, or privileged attack-surface sweep):

* **Zero collateral damage to benign AI agents, crawlers, or humans:** Polite benign AI agents browsing public pages/APIs (even with LLM think-burst cadence or `429 Retry-After` retries) never cross Gate 2 and are never contained. Genuine browsers are also exempt from cadence (`AG-202`) and active `429` challenges, and all deception/Shadow Twin responses emit `X-Robots-Tag: noindex, nofollow, noarchive` to prevent search-engine indexing.
* **Explicit Fast-Path Allowlists:** Trusted IPs/CIDRs (`-allow-cidrs`) and authorized AI agents (`-allow-agent-token-file` via `X-Verified-Agent-Token`) bypass detection completely.
* Nginx transparently routes subsequent requests from that confirmed malicious bucket to the Shield's built-in **Deception Engine** (`@shield_deception`).
* **Real application load drops to zero** for that session—requests no longer reach the real backend or database.
* **Web-Agnostic Auto-Learning Shadow Twin:** At startup, Shield performs a single lightweight warmup against the protected web server (`-warmup-url`) to automatically learn its `<title>`, language (`lang`), CSS stylesheets, sanitized HTML shells (scripts stripped, visual layout preserved, opaque tokens embedded), session cookie name, and JSON error convention (`{"ok":false,"error":...}` / `{"detail":...}` / `{"status":"error","message":...}`). Optional manual overrides are also supported via `--mimic-config`.
* As a result, Shadow-Containment adapts automatically to **any web application** without hardcoding site-specific templates.

---

## 4. Real-Time SIEM Telemetry Across All Levels

Every detection—from initial low-severity signals (`LOW`) to behavioral correlations (`MEDIUM`), decoy interactions (`HIGH`), and confirmed token reuse or containment (`CRITICAL`)—is emitted asynchronously via a non-blocking channel so disk or network delays never slow down normal web traffic:

* **ECS 8.11 JSONL** (`/var/log/anti-agentic-shield/siem-events.jsonl`) — native ingestion for Elastic/ELK, Wazuh, Splunk, Microsoft Sentinel, and Graylog.
* **CEF** (`/var/log/anti-agentic-shield/siem-events.cef`) — for ArcSight, QRadar, and Wazuh.
* **RFC 5424 Syslog (UDP/TCP)** — optional real-time forwarding via `--syslog-addr`.
* **Local Metrics Endpoint** (`http://127.0.0.1:9090/metrics`) — live JSON and Prometheus (`?format=prom`) counters.

---

## 5. Shared NAT & Load Balancer Support (Zero Collateral Damage)

* **Shared NAT / Corporate Wi-Fi / Same-Host Isolation:** Sessions are tracked by a **composite bucket key** rather than raw IP alone:
  * **`<IP>|auto`:** Groups all automated executors (`curl`, Python, Go HTTP, scanners, and spoofed browser UAs lacking genuine browser Fetch Metadata + `Accept-Language` headers). Cross-tool and multi-worker correlation works seamlessly across all workers.
  * **`<IP>|browser:<ua-hash>`:** Isolates genuine interactive browsers (Firefox/Chrome/Safari/Edge sending real `Sec-Fetch-*` + `Accept-Language` headers). When an autonomous agent attacks from the same NAT IP as legitimate human users, only `<IP>|auto` is contained while genuine browsers continue accessing the real application uninterrupted.
* **Behind a Load Balancer / Reverse Proxy:** Pass `--trusted-lb-cidr <CIDR>` and `--real-ip-header <X-Forwarded-For|CF-Connecting-IP>` to `setup-ubuntu.sh` so Nginx resolves the true edge client IP via `ngx_http_realip_module` without trusting spoofed client headers.

---

## 6. Safe Integration & Fail-Safe Design

* **Two deployment modes:**
  * `inline`: Lightweight reverse proxy sitting directly in front of any existing HTTP server.
  * `sidecar`: Works behind an existing Nginx/Caddy server via `auth_request` and isolated decoy routes.
* **Fail-safe operation:** If the sidecar binary is absent, disabled (`--no-shield`), or unhealthy during deployment, Nginx hooks are automatically left inactive so the main web server continues serving traffic normally.
