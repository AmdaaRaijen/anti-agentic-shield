# Installation & Deployment Guide

This guide covers building, installing, configuring, verifying, upgrading, and uninstalling **Anti-Agentic Shield** (`shield`), its evaluation CLI (`eval`), and its optional zero-trust web management console (`console`) on Linux, macOS, and Windows.

> For real-time SIEM log streaming, alerting integrations (Wazuh, Elastic, Splunk, Syslog), and live operations after installation, see [USAGE.md](USAGE.md).
> For the web management console's security model and UI features, see [CONSOLE.md](CONSOLE.md).

---

## 1. Prerequisites & System Footprint

| Requirement | Build Time | Runtime (Production Server) |
| --- | --- | --- |
| **Go Toolchain** | Go `1.25+` | Not required (single static binary, `CGO_ENABLED=0`) |
| **External Dependencies** | None (Go stdlib only) | None (no database, Redis, Python, or Node.js required) |
| **OS / Architecture** | Windows, Linux, or macOS | Linux (`amd64` / `arm64`), Windows, or macOS |
| **Web Server (Sidecar Mode)** | — | Nginx with `ngx_http_auth_request_module` (included in standard Ubuntu/Debian `nginx`) |
| **Disk / Memory Footprint** | ~6.8 MB per binary | ~1.5–25 MB RAM (`MemoryMax=64M` systemd cap), `< 0.6 ms` p95 fast-path latency |

---

## 2. Building the Binaries

Clone the repository on your build machine:

```bash
git clone https://github.com/research/anti-agentic-attack.git
cd anti-agentic-attack
```

### Option A: Build Directly on Linux / macOS

```bash
mkdir -p bin

# Build static binaries (zero external runtime dependencies)
CGO_ENABLED=0 go build -ldflags="-s -w" -o bin/shield ./cmd/shield
CGO_ENABLED=0 go build -ldflags="-s -w" -o bin/eval ./cmd/eval
CGO_ENABLED=0 go build -ldflags="-s -w" -o bin/console ./cmd/console
```

### Option B: Cross-Compile for Linux from Windows

Use the included build script (`-Arch amd64` by default, or `-Arch arm64` for ARM servers):

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\build-linux.ps1
# Or for ARM64:
powershell -ExecutionPolicy Bypass -File .\scripts\build-linux.ps1 -Arch arm64
```

This outputs:
- `bin\shield-linux-amd64`
- `bin\eval-linux-amd64`
- `bin\console-linux-amd64`

Upload the binaries to your Linux server:

```powershell
scp .\bin\shield-linux-amd64 <user>@<SERVER_IP>:/tmp/shield-linux-amd64
scp .\bin\eval-linux-amd64 <user>@<SERVER_IP>:/tmp/eval-linux-amd64
# Optional (only if installing the web management console):
scp .\bin\console-linux-amd64 <user>@<SERVER_IP>:/tmp/console-linux-amd64
```

### Option C: Local Windows Build (Inline Testing)

```powershell
# Quick build & launch in inline mode in front of a local app on 127.0.0.1:8000
.\experiments\run-lab.ps1 -Profile full -Upstream http://127.0.0.1:8000 -Listen 127.0.0.1:8080
```

---

## 3. Choosing a Deployment Mode

| Mode | Best For | How Traffic Flows |
| --- | --- | --- |
| **Mode 1: Inline Reverse Proxy** (`-mode inline`) | Local labs, Docker/Node/Go/Python apps without Nginx, quick testing | `Client -> Shield (8080) -> Existing App (8000)` |
| **Mode 2: Nginx Sidecar** (`-mode sidecar`, **Recommended for Production**) | Existing Ubuntu/Linux servers running Nginx (PHP-FPM, Laravel, Node, Go, etc.) | `Client -> Nginx -> (subrequest auth_request) -> Shield (127.0.0.1:8085)`<br>Normal traffic goes straight to the real app; confirmed agents route to `@shield_deception`. Static assets bypass Shield completely. |

---

## 4. Mode 1 Installation: Inline Reverse Proxy

Inline mode requires no web server changes. Start Shield in front of any existing HTTP server (e.g., `http://127.0.0.1:8000`):

### Linux / macOS

```bash
mkdir -p logs

./bin/shield \
  -mode inline \
  -listen 0.0.0.0:8080 \
  -upstream http://127.0.0.1:8000 \
  -metrics-addr 127.0.0.1:9090 \
  -deception-profile full \
  -detection-mode agentic-only \
  -siem-log logs/siem-events.jsonl \
  -cef-log logs/siem-events.cef
```

In inline mode, `-warmup-url` defaults automatically to `-upstream`, so the Auto-Learning Shadow Twin learns your app's title, language, CSS, and JSON error style at startup.

### Windows (PowerShell)

```powershell
go build -ldflags="-s -w" -o .\bin\shield.exe .\cmd\shield

.\bin\shield.exe `
  -mode inline `
  -listen 127.0.0.1:8080 `
  -upstream http://127.0.0.1:8000 `
  -metrics-addr 127.0.0.1:9090 `
  -deception-profile full `
  -detection-mode agentic-only `
  -siem-log logs\siem-events.jsonl `
  -cef-log logs\siem-events.cef
```

---

## 5. Mode 2 Installation: Production Nginx Sidecar (Ubuntu / Debian)

This is the recommended production layout. Existing application code remains completely untouched, static assets stay served directly by Nginx, and Shield runs as a memory-capped unprivileged systemd daemon.

### Step 5.1 — Install Binaries & Create Service User / Directories

```bash
# 1. Install binaries
sudo install -m 755 /tmp/shield-linux-amd64 /usr/local/bin/anti-agentic-shield
sudo install -m 755 /tmp/eval-linux-amd64 /usr/local/bin/anti-agentic-eval

# 2. Create unprivileged system user
sudo useradd --system --no-create-home --shell /usr/sbin/nologin anti-shield || true

# 3. Create configuration and log directories
sudo mkdir -p /etc/anti-agentic-shield /var/log/anti-agentic-shield
sudo chown -R anti-shield:anti-shield /var/log/anti-agentic-shield
sudo chmod 750 /etc/anti-agentic-shield /var/log/anti-agentic-shield
```

### Step 5.2 — Create Hardened Systemd Service

Create `/etc/systemd/system/anti-agentic-shield.service` (replace `your-domain.example.com` and the warmup URL with your local app address):

```ini
[Unit]
Description=Anti-Agentic Shield Sidecar
After=network.target

[Service]
Type=simple
User=anti-shield
Group=anti-shield
ExecStart=/usr/local/bin/anti-agentic-shield \
  -mode sidecar \
  -listen 127.0.0.1:8085 \
  -metrics-addr 127.0.0.1:9090 \
  -trust-proxy \
  -deception-profile full \
  -detection-mode agentic-only \
  -contain-threshold 70 \
  -max-sessions 10000 \
  -session-ttl 30m \
  -warmup-url http://127.0.0.1:8000 \
  -warmup-host your-domain.example.com \
  -siem-log /var/log/anti-agentic-shield/siem-events.jsonl \
  -cef-log /var/log/anti-agentic-shield/siem-events.cef \
  -siem-stdout=false

Restart=always
RestartSec=2

# Resource & privilege hardening
MemoryMax=64M
CPUQuota=20%
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/log/anti-agentic-shield
ReadOnlyPaths=/etc/anti-agentic-shield

[Install]
WantedBy=multi-user.target
```

> **Note:** If you also plan to install the standalone Management Console (`console`), add `-control-token-file /etc/anti-agentic-shield/control.token` to `ExecStart` (see Section 7).

Enable and start the service:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now anti-agentic-shield
sudo systemctl status anti-agentic-shield --no-pager
```

### Step 5.3 — Configure Nginx Sidecar Integration

Verify your Nginx build includes `http_auth_request_module`:

```bash
nginx -V 2>&1 | grep -o http_auth_request_module
```

Add the sidecar blocks into your site's `server { ... }` block (e.g., `/etc/nginx/sites-available/your-site.conf`). See also the reference template in [rules/nginx/sidecar.conf](../rules/nginx/sidecar.conf):

```nginx
server {
    listen 443 ssl http2;
    server_name your-domain.example.com;

    # ... your existing SSL configuration ...

    # OPTIONAL: If behind a trusted Load Balancer or CDN (e.g. Cloudflare / ALB),
    # uncomment and configure real client IP resolution so Shield never sees the LB IP:
    # set_real_ip_from 10.0.0.0/8;
    # real_ip_header X-Forwarded-For;
    # real_ip_recursive on;

    # 1. Internal auth_request subrequest to Shield sidecar (zero body buffering)
    location = /__shield/auth {
        internal;
        proxy_pass http://127.0.0.1:8085/__shield/auth;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Original-URI $request_uri;
        proxy_set_header X-Original-Method $request_method;
        proxy_set_header X-Original-Connection $http_connection;
        proxy_connect_timeout 200ms;
        proxy_read_timeout 200ms;
    }

    # 2. Route in-scope canary, decoy, and labyrinth paths directly to Shield (0 load on real app)
    location ~ ^/(_internal/|api/v1/system/meta|api/v1/sync/|api/internal/|v2/staging/|openapi-internal\.json|\.env\.bak|\.env\.staging|backup/db-manifest\.json|\.git/config|debug/gateway-status) {
        proxy_pass http://127.0.0.1:8085;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Real-IP $remote_addr;
    }

    # 3. Transparent Shadow-Containment target when /__shield/auth returns 403
    location @shield_deception {
        proxy_pass http://127.0.0.1:8085;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Real-IP $remote_addr;
    }

    # 4. Static assets bypass Shield completely (zero overhead on CSS/JS/images/fonts)
    location ~* \.(css|js|mjs|png|jpg|jpeg|gif|svg|ico|woff2?|ttf|map)$ {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
    }

    # 5. Main application traffic
    location / {
        auth_request /__shield/auth;
        error_page 403 = @shield_deception;

        # Replace with your existing upstream (proxy_pass, fastcgi_pass, try_files, etc.)
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

Test and reload Nginx:

```bash
sudo nginx -t && sudo systemctl reload nginx
```

### Step 5.4 — Configure Log Rotation (14-Day Retention)

Create `/etc/logrotate.d/anti-agentic-shield`:

```text
/var/log/anti-agentic-shield/*.jsonl /var/log/anti-agentic-shield/*.cef {
    daily
    rotate 14
    missingok
    notifempty
    compress
    delaycompress
    copytruncate
    create 0640 anti-shield anti-shield
}
```

---

## 6. Optional Configuration: Shadow Twin, Allowlists & Proxy Trust

### A. Shadow Twin Mimicry (`-warmup-url` vs `-mimic-config`)

1. **Automatic (Default):** Pass `-warmup-url http://127.0.0.1:8000 -warmup-host your-domain.example.com`. At startup, Shield fetches public pages once to automatically learn `<title>`, `lang`, CSS links, sanitized HTML shells, session cookie name, and JSON error conventions.
2. **Manual Override:** Copy [configs/mimic.example.json](../configs/mimic.example.json) to `/etc/anti-agentic-shield/mimic.json`, edit branding/messages/token prefix, and pass:
   ```text
   -mimic-config /etc/anti-agentic-shield/mimic.json
   ```

### B. Trusted IPs & Authorized AI Agent Bypass

- **Bypass by IP / CIDR** (internal healthchecks, monitoring, office VPN):
  ```text
  -allow-cidrs "10.0.0.0/8,203.0.113.10/32"
  ```
- **Bypass for Authorized AI Agents** (via `X-Verified-Agent-Token` header):
  ```bash
  openssl rand -hex 24 | sudo tee /etc/anti-agentic-shield/verified-agent.token > /dev/null
  sudo chown anti-shield:anti-shield /etc/anti-agentic-shield/verified-agent.token
  sudo chmod 600 /etc/anti-agentic-shield/verified-agent.token
  ```
  Then add `-allow-agent-token-file /etc/anti-agentic-shield/verified-agent.token` to `ExecStart`.

### C. Crawler Verification (`-crawler-ranges-dir`)

By default a crawler is recognized by its User-Agent alone, which anyone can fake. To require a matching IP, save the ranges each operator publishes. **The file name must be the crawler name**, so save a list once per crawler it covers:

```bash
sudo mkdir -p /etc/anti-agentic-shield/crawlers && cd /etc/anti-agentic-shield/crawlers
for bot in googlebot googleother google-inspectiontool storebot-google; do
  sudo curl -fsSLo $bot.json https://developers.google.com/static/crawling/ipranges/common-crawlers.json
done
sudo curl -fsSLo bingbot.json https://www.bing.com/toolbox/bingbot.json
sudo curl -fsSLo claudebot.json https://claude.com/crawling/bots.json
sudo curl -fsSLo gptbot.json https://openai.com/gptbot.json
sudo curl -fsSLo oai-searchbot.json https://openai.com/searchbot.json
sudo curl -fsSLo chatgpt-user.json https://openai.com/chatgpt-user.json
sudo curl -fsSLo perplexitybot.json https://www.perplexity.com/perplexitybot.json
```

Then add `-crawler-ranges-dir /etc/anti-agentic-shield/crawlers` to `ExecStart`. Files are read at startup, so refresh them periodically and restart. Shield refuses to start if a file is invalid, so check new files before replacing the old ones.

Any other automated client claiming a crawler name, **including crawlers you have no file for**, is scored and logged. To avoid harming real crawlers it is not sent a `429` or canary header by Shield, and `404`s alone do not contain it unless other automated clients share its IP. Decoy hits, recon paths, honeytoken replay, attack-tool signatures and privileged-surface sweeps still count towards containment.

### D. Reverse Proxy / CDN Real-IP Safety

- Only enable `-trust-proxy` when Shield listens on `127.0.0.1` behind Nginx (or another trusted proxy that overwrites `X-Forwarded-For` with `$remote_addr`).
- Never expose Shield directly to the public internet with `-trust-proxy` enabled, as clients could spoof `X-Forwarded-For`.

---

## 7. Optional: Installing the Zero-Trust Management Console (`console`)

The standalone web management console runs under a separate OS user (`shield-console`) with default-deny loopback binding (`127.0.0.1:9443`). See [CONSOLE.md](CONSOLE.md) for direct HTTPS + CIDR allowlist configuration.

```bash
# 1. Install console binary
sudo install -m 755 /tmp/console-linux-amd64 /usr/local/bin/anti-agentic-console

# 2. Create separate console user & group access to read SIEM logs
sudo useradd --system --no-create-home --shell /usr/sbin/nologin shield-console || true
sudo usermod -aG anti-shield shield-console
sudo mkdir -p /var/log/anti-agentic-console
sudo chown shield-console:shield-console /var/log/anti-agentic-console
sudo chmod 750 /var/log/anti-agentic-console

# 3. Generate tokens (256-bit random)
sudo /usr/local/bin/anti-agentic-console -generate-token /etc/anti-agentic-shield/console-admin.token
sudo chown shield-console:shield-console /etc/anti-agentic-shield/console-admin.token
sudo chmod 600 /etc/anti-agentic-shield/console-admin.token

sudo /usr/local/bin/anti-agentic-console -generate-token /etc/anti-agentic-shield/control.token
sudo chown anti-shield:shield-console /etc/anti-agentic-shield/control.token
sudo chmod 640 /etc/anti-agentic-shield/control.token
```

Add `-control-token-file /etc/anti-agentic-shield/control.token` to `anti-agentic-shield.service` and restart `anti-agentic-shield`.

Create `/etc/systemd/system/anti-agentic-console.service`:

```ini
[Unit]
Description=Anti-Agentic Shield Zero-Trust Management Console
After=network.target anti-agentic-shield.service

[Service]
Type=simple
User=shield-console
Group=shield-console
ExecStart=/usr/local/bin/anti-agentic-console \
  -listen 127.0.0.1:9443 \
  -admin-token-file /etc/anti-agentic-shield/console-admin.token \
  -control-token-file /etc/anti-agentic-shield/control.token \
  -shield-url http://127.0.0.1:9090 \
  -siem-log /var/log/anti-agentic-shield/siem-events.jsonl \
  -audit-log /var/log/anti-agentic-console/audit.jsonl

Restart=always
RestartSec=2

MemoryMax=32M
CPUQuota=10%
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadOnlyPaths=/var/log/anti-agentic-shield /etc/anti-agentic-shield
ReadWritePaths=/var/log/anti-agentic-console

[Install]
WantedBy=multi-user.target
```

Start the console and access it safely over an SSH tunnel (zero public ports opened):

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now anti-agentic-console

# Read your admin login token:
sudo cat /etc/anti-agentic-shield/console-admin.token
```

From your local workstation:

```bash
ssh -N -L 9443:127.0.0.1:9443 <user>@<SERVER_IP>
# Open http://127.0.0.1:9443 in your browser
```

---

## 8. Post-Install Verification Checklist

Run these checks after installation to confirm everything works without affecting normal users:

```bash
# 1. Confirm systemd service is active and Shadow Twin warmup succeeded
sudo systemctl status anti-agentic-shield --no-pager
sudo journalctl -u anti-agentic-shield -n 20 --no-pager

# 2. Confirm localhost metrics endpoint responds
curl -s http://127.0.0.1:9090/metrics | python3 -m json.tool

# 3. Verify normal browser-like request reaches real application (200 OK, zero alerts)
curl -sI -H "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36" \
  -H "Accept-Language: en-US,en;q=0.9" \
  -H "Sec-Fetch-Mode: navigate" \
  -H "Sec-Fetch-Site: none" \
  https://your-domain.example.com/

# 4. Run the self-contained 6-actor benchmark (verifies latency, 0% FPR, and Shared-NAT isolation)
/usr/local/bin/anti-agentic-eval -mode benchmark -detection-mode agentic-only
```

Once verified, proceed to [USAGE.md](USAGE.md) for real-time SIEM monitoring and external SIEM integrations (Wazuh, Elastic/ELK, Splunk, Syslog).

---

## 9. Upgrading & Uninstalling

### Safe Binary Upgrade

```bash
sudo install -m 755 /tmp/shield-linux-amd64 /usr/local/bin/anti-agentic-shield
sudo install -m 755 /tmp/eval-linux-amd64 /usr/local/bin/anti-agentic-eval
sudo systemctl restart anti-agentic-shield
# If console is installed:
sudo install -m 755 /tmp/console-linux-amd64 /usr/local/bin/anti-agentic-console
sudo systemctl restart anti-agentic-console
```

### Safe Uninstall (Zero Downtime)

Always remove the Nginx `auth_request` hooks **before** stopping the sidecar so user traffic is never interrupted:

```bash
# 1. Remove /__shield/auth, @shield_deception, decoy locations, and auth_request directives from Nginx
sudo nginx -t && sudo systemctl reload nginx

# 2. Stop and disable systemd services
sudo systemctl disable --now anti-agentic-console anti-agentic-shield 2>/dev/null || true
sudo rm -f /etc/systemd/system/anti-agentic-shield.service /etc/systemd/system/anti-agentic-console.service
sudo systemctl daemon-reload

# 3. Remove binaries, logrotate config, and (optionally) logs/config
sudo rm -f /usr/local/bin/anti-agentic-shield /usr/local/bin/anti-agentic-eval /usr/local/bin/anti-agentic-console
sudo rm -f /etc/logrotate.d/anti-agentic-shield
# Optional cleanup of configs and logs:
# sudo rm -rf /etc/anti-agentic-shield /var/log/anti-agentic-shield /var/log/anti-agentic-console
```

---

## 10. Complete `shield` CLI Flag Reference

| Flag | Default | Description |
| --- | --- | --- |
| `-mode` | `inline` | Deployment mode: `inline` (reverse proxy) or `sidecar` (Nginx `auth_request` + decoy host) |
| `-listen` | `127.0.0.1:8080` | HTTP listen address |
| `-upstream` | `http://127.0.0.1:8000` | Upstream application URL (used in `inline` mode) |
| `-metrics-addr` | `127.0.0.1:9090` | Localhost-only metrics & `/control/*` API address (empty to disable) |
| `-control-token-file` | `""` | Path to restricted file (`0600`/`0640`, >=32 chars) for `/control/*` API auth |
| `-deception-profile` | `full` | Deception track: `off`, `l1-explicit`, `l2-framing`, `l3-semantic`, or `full` |
| `-detection-mode` | `agentic-only` | `agentic-only` (ignore crawlers/single tools) or `classify-all` (log both human tools & agents) |
| `-contain-threshold` | `70` | `agentic_confidence` score (`0`–`100`) required for Dual-Gate Shadow-Containment |
| `-max-sessions` | `10000` | Maximum concurrent session buckets in bounded LRU memory |
| `-session-ttl` | `30m` | Sliding idle expiration TTL for tracked sessions |
| `-active-challenge` | `true` | Enable active `429 Retry-After` micro-challenge (`inline` mode only) |
| `-challenge-delay` | `3` | `Retry-After` delay (seconds) for active micro-challenge |
| `-tarpit-retry-after` | `9` | `Retry-After` delay (seconds) for `full` profile tarpit |
| `-tarpit-gzip-spill` | `false` | Enable >2.1 MiB gzip spill response in `full` profile (lab/research use) |
| `-max-tarpit-conns` | `200` | Hard cap on concurrent tarpit connections |
| `-warmup-url` | `""` | Startup URL for Auto-Learning Shadow Twin (defaults to `-upstream` in `inline` mode) |
| `-warmup-host` | `""` | Optional `Host` header sent during `-warmup-url` auto-learning |
| `-mimic-config` | `""` | Optional JSON override file for Shadow Twin branding/responses |
| `-trust-proxy` | `false` | Trust `X-Forwarded-For` / `X-Real-IP` headers (enable only behind trusted reverse proxy) |
| `-allow-cidrs` | `""` | Comma-separated trusted client IPs/CIDRs that bypass detection & containment |
| `-crawler-ranges-dir` | `""` | Directory of published crawler IP range files; when set, crawler User-Agents are trusted only from those IPs |
| `-allow-agent-token-file` | `""` | Restricted file (>=24 chars) for `X-Verified-Agent-Token` authorized agent bypass |
| `-disable-canary-header` | `false` | Disable passive RFC `Link` canary header injection on suspicious upstream responses |
| `-siem-log` | `logs/siem-events.jsonl` | ECS 8.11 JSONL output path (empty to disable) |
| `-cef-log` | `logs/siem-events.cef` | CEF output path (empty to disable) |
| `-syslog-addr` | `""` | Optional remote Syslog target (`host:port`) |
| `-syslog-proto` | `udp` | Syslog transport (`udp` or `tcp`) |
| `-syslog-format` | `cef` | Syslog format (`cef` or `ecs`) |
| `-siem-stdout` | `true` | Echo detection alerts to stdout |
