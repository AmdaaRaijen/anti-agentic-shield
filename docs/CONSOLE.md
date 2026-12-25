# Anti-Agentic Shield Management Console (`console`)

A **standalone, zero-trust, least-privilege web management control plane** for **Anti-Agentic Shield**.

The console runs as a completely separate binary (`cmd/console`) and OS user (`shield-console`) from the main data plane (`cmd/shield`). This guarantees that:

* The core Shield sidecar/proxy remains ultra-lightweight (~1.5–25 MB RAM, zero UI/HTML/log-parsing bloat).
* Stopping, restarting, or never installing the console has **zero impact** on your protected website or active Shield detection/containment.
* Every inbound connection to the console is **default-deny** and restricted to explicitly whitelisted client IPs/CIDRs.

---

## 1. Security Architecture & Zero-Trust Model

```text
  [ Operator Browser ]
          │
          │  Option A (Recommended): SSH Local Port Forward (0 open ports)
          │     ssh -L 9443:127.0.0.1:9443 <user>@<YOUR_SERVER_IP>
          │
          │  Option B (Direct Remote): HTTPS + Strict TCP RemoteAddr CIDR Allowlist + UFW
          ▼
  ┌──────────────────────────────────────────────────────────────────────┐
  │  anti-agentic-console (User: shield-console, MemoryMax=32M, CPU=10%) │
  │  • Default-deny IP/CIDR allowlist checked strictly on TCP RemoteAddr │
  │    (X-Forwarded-For / X-Real-IP are NEVER trusted)                   │
  │  • Fail-closed startup: non-loopback listen REQUIRES both explicit   │
  │    -allow-cidrs (0.0.0.0/0 and ::/0 are forbidden) AND TLS 1.2+      │
  │  • Admin token auth (>=32 chars, 0600 file, constant-time compare)   │
  │  • Per-IP brute-force lockout (5 failures / 10m -> 15m lockout)      │
  │  • HttpOnly + SameSite=Strict (+ Secure on TLS) cookies, 30m TTL     │
  │  • CSRF validation (X-CSRF-Token + Sec-Fetch-Site) on all writes     │
  │  • Strict CSP (default-src 'self', zero inline JS/CSS, zero CDNs)    │
  │  • JSONL audit log for every auth, denial, and config change         │
  └───────────────────┬───────────────────────────────┬──────────────────┘
                      │ Localhost HTTP +              │ Read-Only FS
                      │ X-Control-Token (0640)        │ (ProtectSystem=strict)
                      ▼                               ▼
  ┌────────────────────────────────────┐   ┌────────────────────────────┐
  │ anti-agentic-shield (127.0.0.1:9090)│   │ /var/log/anti-agentic-     │
  │ • Only 4 scoped /control/* routes  │   │   shield/siem-events.jsonl │
  │ • Fails closed if token unset      │   │ (ReadOnlyPaths in systemd) │
  └────────────────────────────────────┘   └────────────────────────────┘
```

### Key Hardening Guarantees

| Control | Implementation |
| --- | --- |
| **Control / Data Plane Isolation** | Separate binary (`console`), separate systemd unit (`anti-agentic-console.service`), separate unprivileged user (`shield-console`). |
| **Default-Deny Traffic** | If `-allow-cidrs` is omitted, only loopback (`127.0.0.1/32`, `::1/128`) is allowed. Every other TCP source IP receives `403 Forbidden` before reaching any route, static asset, or login endpoint, and is written to the audit log. |
| **Fail-Closed Startup Validation** | The process **refuses to start** if: (1) `-listen` is non-loopback without explicit `-allow-cidrs`; (2) `-listen` is non-loopback without `-tls-cert` + `-tls-key`; (3) `-allow-cidrs` contains a wildcard CIDR (`0.0.0.0/0` or `::/0`); (4) `-admin-token-file` is missing or shorter than 32 characters. |
| **Spoof-Proof IP Check** | Allowlist matching always evaluates Go's `r.RemoteAddr` directly. Proxy headers (`X-Forwarded-For`, `X-Real-IP`, `Forwarded`) are ignored completely. |
| **Least-Privilege Shield Control API** | Shield's localhost-only `-metrics-addr` (`127.0.0.1:9090`) exposes only 4 bounded endpoints (`/control/status`, `/control/sessions`, `/control/sessions/release`, `/control/config`), all requiring a constant-time `X-Control-Token` loaded from a `0640` file. There is no shell execution, file browsing, log deletion, or upstream URL modification. |
| **Session & Browser Hardening** | 256-bit random session & CSRF tokens, bounded 64-session in-memory store, 30-minute sliding TTL, `HttpOnly`, `SameSite=Strict`, `Secure` (when TLS is active), `Content-Security-Policy: default-src 'self'`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store`. UI renders all attacker-controlled telemetry strictly via DOM `textContent` (XSS-safe). |
| **Full Security Audit Trail** | Every denied IP, failed/succeeded login, brute-force lockout, logout, live config change, and session release is logged in JSONL format (`-audit-log`, default `/var/log/anti-agentic-console/audit.jsonl`). |

---

## 2. What You Can Monitor & Manage

1. **Live Telemetry Overview:** Real-time cards for total requests, fast-path throughput, contained requests, SIEM alerts emitted/dropped, uptime, active Shadow Twin learned site profile (`title`, `lang`, `json_style`, `cookie_name`, learned HTML routes), and detection counts by severity (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) and rule ID (`AG-101` – `AG-403`).
2. **Real-Time SIEM Event Stream (SSE):** Streams new ECS 8.11 events directly from `siem-events.jsonl` via Server-Sent Events (with automatic logrotate/truncation recovery) plus client-side filtering by severity level, actor class, rule ID, or IP/path.
3. **Active & Contained Sessions Inspector:** View tracked session buckets (`<IP>|auto` and `<IP>|browser:<ua-hash>`), actor class (`BENIGN`, `HUMAN_TOOL_OR_SCANNER`, `SUSPECTED_AGENTIC`, `CONFIRMED_AGENTIC`), `agentic_confidence`, `offensive_score`, request counts, triggers, and **one-click Release** to uncontain a session immediately without restarting Shield.
4. **Live Runtime Controls (Zero Downtime):** Switch `detection_mode` (`agentic-only` / `classify-all`), `deception_profile` (`off` / `l1-explicit` / `l2-framing` / `l3-semantic` / `full`), and `contain_threshold` (`20`–`100`) live in memory without restarting Nginx or Shield.
5. **Auto-Alert Notifications (Telegram, Discord, Slack, Generic Webhook):** Tail `siem-events.jsonl` in the background and push deduplicated alerts directly from the Console UI (with severity filter, per-`(IP, rule)` anti-spam cooldown, default suppression of high-volume `AG-303`/`AG-304` events, one-click **Test** buttons, `0600` secret persistence, masked token previews, and strict HTTPS + public-IP anti-SSRF validation).

---

## 3. Recommended Deployment Modes (Ubuntu Server)

### Step 0: Build and Upload the Binaries (From Windows)

```powershell
# Cross-compile static Linux amd64 binaries (shield, eval, console)
powershell -ExecutionPolicy Bypass -File .\scripts\build-linux.ps1
```

Upload the updated `shield` (which includes the internal Control API) and `console` binaries to your Ubuntu VPS:

```powershell
scp .\bin\shield-linux-amd64 <user>@<YOUR_SERVER_IP>:/tmp/shield-linux-amd64
scp .\bin\console-linux-amd64 <user>@<YOUR_SERVER_IP>:/tmp/console-linux-amd64
```

---

### Option 1 (Most Secure — Recommended): Loopback-Only + SSH Tunnel

Zero additional public ports are opened on your server. The console binds strictly to `127.0.0.1:9443` and accepts only loopback TCP connections.

1. **Deploy on Ubuntu:**
   ```bash
   sudo bash /var/www/your-domain.example.com/setup-ubuntu.sh --update \
     --shield --shield-profile full --shield-detection-mode agentic-only \
     --shield-bin /tmp/shield-linux-amd64 \
     --console --console-bin /tmp/console-linux-amd64
   ```
2. **Retrieve your auto-generated 256-bit admin login token:**
   ```bash
   sudo cat /etc/anti-agentic-shield/console-admin.token
   ```
3. **Open an SSH tunnel from your workstation:**
   ```bash
   ssh -N -L 9443:127.0.0.1:9443 <user>@<YOUR_SERVER_IP>
   ```
4. **Open the Console in your local browser:**
   Navigate to `http://127.0.0.1:9443` and sign in with the admin token.

---

### Option 2 (Direct Whitelisted IP over HTTPS)

If you want direct browser access from a static office/VPN IP without an SSH tunnel, the console **requires** both an explicit IP/CIDR allowlist (`--console-allow-cidrs`) and a TLS certificate + key (`--console-tls-cert`, `--console-tls-key`).

1. **Deploy on Ubuntu (example allowing only your static IP `203.0.113.10/32`):**
   ```bash
   sudo bash /var/www/your-domain.example.com/setup-ubuntu.sh --update \
     --shield --shield-profile full --shield-detection-mode agentic-only \
     --shield-bin /tmp/shield-linux-amd64 \
     --console --console-bin /tmp/console-linux-amd64 \
     --console-listen 0.0.0.0:9443 \
     --console-allow-cidrs "203.0.113.10/32" \
     --console-tls-cert /etc/letsencrypt/live/your-domain.example.com/fullchain.pem \
     --console-tls-key /etc/letsencrypt/live/your-domain.example.com/privkey.pem
   ```
   *(Note: `setup-ubuntu.sh` copies the certificate and key into `/etc/anti-agentic-shield/console-tls.{crt,key}` with `shield-console:root` `0644`/`0600` permissions so the unprivileged `shield-console` service never needs root access to `/etc/letsencrypt`. Re-run the command or a Certbot deploy hook after certificate renewal.)*

2. **Restrict port `9443` at the OS firewall (UFW — defense in depth):**
   ```bash
   sudo ufw allow from 203.0.113.10 to any port 9443 proto tcp
   sudo ufw status numbered
   ```
   *(Never run `ufw allow 9443` globally — always scope it to your whitelisted CIDR.)*

3. **Retrieve your admin token and sign in via HTTPS:**
   ```bash
   sudo cat /etc/anti-agentic-shield/console-admin.token
   ```
   Open `https://your-domain.example.com:9443` from `203.0.113.10`. Any connection from a non-whitelisted IP is dropped by UFW and, even if it reached the socket, rejected immediately with `403 Forbidden` by the console's TCP allowlist.

---

## 4. Local Standalone Usage (Windows / Linux / macOS)

You can also run `shield` + `console` locally for development or testing:

```powershell
# 1. Generate two separate 256-bit tokens (control API + admin login)
.\bin\console.exe -generate-token .\secrets\control.token
.\bin\console.exe -generate-token .\secrets\console-admin.token

# 2. Start Shield with the internal Control API enabled on localhost:9090
.\bin\shield.exe `
  -mode inline `
  -listen 127.0.0.1:8080 `
  -upstream http://127.0.0.1:8000 `
  -metrics-addr 127.0.0.1:9090 `
  -control-token-file .\secrets\control.token `
  -siem-log .\logs\siem-events.jsonl

# 3. Start the Console in a second terminal (loopback-only default-deny)
.\bin\console.exe `
  -listen 127.0.0.1:9443 `
  -admin-token-file .\secrets\console-admin.token `
  -control-token-file .\secrets\control.token `
  -shield-url http://127.0.0.1:9090 `
  -siem-log .\logs\siem-events.jsonl `
  -audit-log .\logs\console-audit.jsonl
```

Then open `http://127.0.0.1:9443` and paste the token from `.\secrets\console-admin.token`.

---

## 5. CLI Flags Reference (`console`)

```text
console [flags]
  -listen string              Listen address (default "127.0.0.1:9443"; non-loopback requires -allow-cidrs and TLS)
  -allow-cidrs string         Comma-separated whitelisted client IPs/CIDRs (default-deny; wildcards 0.0.0.0/0 & ::/0 rejected)
  -tls-cert string            Path to TLS certificate PEM (required for non-loopback)
  -tls-key string             Path to TLS private key PEM (required for non-loopback)
  -admin-token-file string    Required path to restricted file (0600) containing >=32-char admin login token
  -control-token-file string  Path to restricted file (0640) containing Shield's internal X-Control-Token
  -shield-url string          Localhost Shield metrics/control base URL (default "http://127.0.0.1:9090")
  -siem-log string            Read-only path to Shield ECS JSONL SIEM log (default "logs/siem-events.jsonl")
  -audit-log string           Path to Console JSONL security audit log (default "logs/console-audit.jsonl")
  -notify-config string       Path to alert notification config JSON (mode 0600; defaults to notify.json beside -audit-log)
  -generate-token string      Generate a random 256-bit hex token into the target path (mode 0600) and exit
```

---

## 6. Operations, Token Rotation & Troubleshooting

### Check Service Health & Memory Footprint
```bash
sudo systemctl status anti-agentic-console --no-pager
sudo journalctl -u anti-agentic-console -n 30 --no-pager
```

### Inspect Console Security Audit Log
```bash
sudo tail -F /var/log/anti-agentic-console/audit.jsonl
```
Recorded actions include: `ip_denied`, `login_success`, `login_failed`, `login_locked`, `logout`, `csrf_denied`, `config_updated`, and `session_released`.

### Rotate the Admin Login Token (Zero Impact on Shield)
```bash
sudo /usr/local/bin/anti-agentic-console -generate-token /etc/anti-agentic-shield/console-admin.token
sudo chown shield-console:root /etc/anti-agentic-shield/console-admin.token
sudo chmod 600 /etc/anti-agentic-shield/console-admin.token
sudo systemctl restart anti-agentic-console
sudo cat /etc/anti-agentic-shield/console-admin.token
```

### Disable the Console Completely (Shield Keeps Running)
```bash
sudo bash /var/www/your-domain.example.com/setup-ubuntu.sh --update --shield --no-console
```

### Common Fail-Closed Errors
* **`non-loopback listen address requires explicit -allow-cidrs`**: You bound `-listen` to a non-loopback IP (like `0.0.0.0:9443`) without specifying `-allow-cidrs "<YOUR_IP>/32"`.
* **`wildcard CIDR ... is forbidden (default-deny)`**: Remove `0.0.0.0/0` or `::/0` and list only explicit operator IPs/CIDRs.
* **`non-loopback listen address requires both -tls-cert and -tls-key`**: Provide valid PEM certificate and private key paths, or switch back to loopback `127.0.0.1:9443` + SSH tunnel.
* **`403 Forbidden` when visiting the UI**: Your TCP source IP is not in `-allow-cidrs` (check `audit.jsonl` for the exact `remote_ip` seen by the server).
* **Control actions return `503` / `401` inside the UI**: Ensure `anti-agentic-shield` is running with `-control-token-file /etc/anti-agentic-shield/control.token` matching the console's `-control-token-file`.
