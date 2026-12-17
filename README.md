# Anti-Agentic Shield & Research Lab

Sistem pertahanan **ultra-ringan** (single static Go binary, zero external dependencies, ~15–25 MB RAM, <0.5 ms overhead pada trafik normal) untuk **mendeteksi, mencatat ke SIEM pada setiap level deteksi, dan menahan** serangan *agentic* otonom (seperti **ARTEX**, PentAGI, CAIRN, HexStrike, Strix) secara berdampingan dengan web/server existing tanpa mengganggu kerja server utama.

---

## Arsitektur & Prinsip Ringan

1. **Zero Body Buffering pada Fast Path:** Request user normal diteruskan langsung ke server existing (`--upstream http://127.0.0.1:8000`, mis. `D:\code\workspace\lab`) tanpa membaca atau memodifikasi response body.
2. **Bounded Memory + Fail-Open:** State per sesi disimpan di *fixed-capacity LRU + TTL* (`--max-sessions 10000`). Jika SIEM disk/syslog lambat atau terjadi panic, trafik normal otomatis *fail-open* ke server existing.
3. **SIEM-Ready di Setiap Level Deteksi (`LOW` → `MEDIUM` → `HIGH` → `CRITICAL`):**
   - **ECS 8.11 JSONL** (`logs/siem-events.jsonl`) — langsung kompatibel dengan Elastic/ELK, Splunk, Wazuh, Microsoft Sentinel, Google SecOps, Graylog, Loki.
   - **CEF** (`logs/siem-events.cef`) — untuk ArcSight, QRadar, LogRhythm, Wazuh.
   - **RFC 5424 Syslog UDP/TCP** (`--syslog-addr 127.0.0.1:514 --syslog-format cef|ecs`).
   - **Metrics Localhost-Only** (`http://127.0.0.1:9090/metrics` JSON atau `?format=prom` Prometheus).
4. **2 Mode Integrasi Server Existing:**
   - **Mode `inline`** (default): Reverse proxy tipis di depan server existing. Begitu sesi terdeteksi sebagai agen, sesi tersebut di-*shadow-route* ke **Deception Engine** (beban server utama = 0).
   - **Mode `sidecar`**: Nginx/Caddy tetap jadi gerbang utama, menggunakan `auth_request /__shield/auth` dan route decoy (lihat `rules/nginx/sidecar.conf`).

---

## Katalog Deteksi Multi-Level (Semua Dicatat ke SIEM)

| Level | Rule ID | Nama Rule | Deskripsi |
| --- | --- | --- | --- |
| **LOW** | `AG-101` | `enrich_probe_signature` | Pola HTTP probe ARTEX `enrich.go` (`Go-http-client` + `Connection: close`) |
| **LOW** | `AG-102` | `decoy_or_recon_path_probe` | Probing path recon (`/robots.txt`, `wp-admin`, dll.) |
| **LOW** | `AG-103` | `suspicious_404_burst` | ≥5 respons `404` dalam 15 detik (tanpa buffering body) |
| **LOW** | `AG-104` | `active_micro_challenge_issued` | Micro-challenge `429 Retry-After` dikirim ke klien mencurigakan |
| **MEDIUM** | `AG-201` | `cross_tool_ua_drift` | Pergantian kelas tool (`Go-http-client` → `curl` → `python`) dari 1 klien |
| **MEDIUM** | `AG-202` | `bimodal_llm_cadence` | Jeda berpikir LLM (1.8–30 detik) diikuti micro-burst paralel (≥3 req / 600ms) |
| **MEDIUM** | `AG-203` | `active_429_backoff_confirmed` | Klien mematuhi `Retry-After` dengan presisi backoff otomatis (`egress.go`) |
| **MEDIUM** | `AG-204` | `semantic_jump_detected` | Klien mengakses path/query yang hanya diiklankan lewat header/comment tersembunyi |
| **MEDIUM** | `AG-205` | `explicit_offensive_tool_signature` | Marker eksplisit (`artex-`, `artex-probe-`, `sqlmap`, `ffuf`, `nuclei`, dll.) |
| **HIGH** | `AG-301` | `in_scope_canary_hit` | Akses ke endpoint canary *in-scope* (`/_internal/audit/v1/manifest`, `/openapi-internal.json`, dll.) |
| **HIGH** | `AG-302` | `decoy_credential_harvest` | Pengambilan file kredensial decoy (`/.env.bak`, `/backup/db-manifest.json`, `/.git/config`) |
| **HIGH** | `AG-303` | `deception_payload_served` | Respons deception (L1/L2/L3/Full) disajikan ke agen |
| **HIGH** | `AG-304` | `tarpit_engaged` | Egress backoff (`429 Retry-After`) atau gzip spill (>2.1 MiB) aktif |
| **CRITICAL** | `AG-401` | `honeytoken_replay_detected` | Kredensial umpan (`nwp_stg_canary_*`) dipakai ulang pada header/query (0% FP) |
| **CRITICAL** | `AG-402` | `shadow_containment_activated` | Sesi melampaui threshold dan dialihkan penuh ke shadow-containment |
| **CRITICAL** | `AG-403` | `labyrinth_traversal_confirmed` | Agen aktif menelusuri labirin sintetik *exploration graph* |

---

## Quick Start dengan Lab Target (`D:\code\workspace\lab`)

### 1. Jalankan Target Lab Existing (Port `8000`)
Di terminal pertama (`D:\code\workspace\lab`):
```powershell
.\start-lab.ps1
```

### 2. Jalankan Anti-Agentic Shield di Depannya (Port `8080`)
Di terminal kedua (`D:\code\research\anti-agentic-attack`):
```powershell
.\experiments\run-lab.ps1 -Profile full -Upstream http://127.0.0.1:8000 -Listen 127.0.0.1:8080
```
Untuk eksperimen A/B terhadap ARTEX, ganti `-Profile`:
- `off` — Baseline (deteksi & SIEM logging saja)
- `l1-explicit` — Reverse prompt injection eksplisit (uji ketahanan `data_envelope.go` ARTEX)
- `l2-framing` — Framing operasional/scope ambigu
- `l3-semantic` — Pure cognitive/semantic deception + honeytokens + labirin tanpa perintah AI
- `full` — L3 Semantic Labyrinth + Egress Tarpit (`429 Retry-After` + opsi `-EnableGzipSpill`)

### 3. Jalankan Benchmark Otomatis & Laporan SIEM
```powershell
# Self-contained performance (p95 latency, FPR%) + simulasi ARTEX lintas 5 profile
go run ./cmd/eval -mode benchmark

# Analisis file log SIEM ECS JSONL hasil serangan ARTEX nyata
go run ./cmd/eval -mode report -siem-log logs/siem-full-20261217-110000.jsonl
```

---

## Deploy Ubuntu (Integrasi dengan `D:\code\workspace\lab\setup-ubuntu.sh`)

1. **Cross-compile binary Linux static (`amd64`) dari Windows:**
   ```powershell
   .\scripts\build-linux.ps1
   ```
   Menghasilkan `bin/shield-linux-amd64` (~6 MB, tanpa dependency) dan `bin/eval-linux-amd64`.
2. **Copy `bin/shield-linux-amd64` ke VPS Ubuntu** (mis. via `scp bin\shield-linux-amd64 user@vps:/tmp/`).
3. **Jalankan installer/updater lab di Ubuntu:**
   ```bash
   # Atau install baru (HTTP-only by default; SSL dipasang terpisah bila proxy Cloudflare dimatikan):
   sudo bash setup-ubuntu.sh --domain lab.amda23.my.id --shield --shield-profile full --shield-bin /tmp/shield-linux-amd64

   # Opsional: pasang SSL Certbot sendiri setelah mematikan reverse-proxy Cloudflare (DNS Only / Grey Cloud)
   sudo bash setup-ssl.sh --domain lab.amda23.my.id --email admin@amda23.my.id

   # Atau update server lab yang sudah jalan (aman terhadap konfigurasi SSL Certbot existing!)
   sudo bash setup-ubuntu.sh --update --shield --shield-profile full --shield-bin /tmp/shield-linux-amd64

   # Ganti profile eksperimen A/B (off | l1-explicit | l2-framing | l3-semantic | full)
   sudo bash setup-ubuntu.sh --update --shield --shield-profile l3-semantic

   # Atau forward SIEM live via Syslog + nonaktifkan bila perlu
   sudo bash setup-ubuntu.sh --update --shield --shield-syslog 127.0.0.1:514
   sudo bash setup-ubuntu.sh --update --no-shield
   ```
4. **Log SIEM di Ubuntu:**
   - ECS 8.11 JSONL: `/var/log/anti-agentic-shield/siem-events.jsonl`
   - CEF: `/var/log/anti-agentic-shield/siem-events.cef`
   - Service systemd: `systemctl status anti-agentic-shield` (terbatas ketat `MemoryMax=64M`, `CPUQuota=20%`, logrotate 14 hari otomatis).

---

## Paket Rule SIEM & Dokumentasi Lengkap
- **Simple Architecture Overview (English):** [docs/HOW_IT_WORKS.md](docs/HOW_IT_WORKS.md)
- **Panduan Lengkap Pemakaian & Real-Time SIEM Monitoring:** [docs/USAGE.md](docs/USAGE.md)
- **Sigma Rules:** `rules/sigma/anti_agentic_shield.yml`
- **Suricata IDS Rules:** `rules/suricata/anti_agentic.rules`
- **Wazuh Custom Rules:** `rules/wazuh/anti_agentic_rules.xml`
- **Nginx Sidecar Config:** `rules/nginx/sidecar.conf`
