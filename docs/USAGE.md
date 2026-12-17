# Panduan Lengkap Pemakaian Anti-Agentic Shield & Monitoring SIEM Real-Time

Dokumen ini menjelaskan cara memasang, mengoperasikan, memantau deteksi **SIEM secara real-time**, mengintegrasikan ke SIEM eksternal (Wazuh, Elastic/ELK, Splunk, QRadar, Syslog), serta menjalankan eksperimen benchmark melawan serangan agentic (ARTEX, PentAGI, CAIRN, dll.).

---

## 1. Ringkasan Komponen

| Binary / File | Fungsi | Lokasi di Ubuntu VPS |
| --- | --- | --- |
| `shield` (`shield-linux-amd64`) | Reverse proxy / sidecar deteksi perilaku agentic, deception labyrinth, tarpit, dan SIEM emitter (~6.3 MB, RAM ~1.5–25 MB) | `/usr/local/bin/anti-agentic-shield` |
| `eval` (`eval-linux-amd64`) | Evaluator laporan log SIEM (`-mode report`) & benchmark 4 aktor (`-mode benchmark`) | `/usr/local/bin/anti-agentic-eval` |
| ECS 8.11 JSONL Log | Log SIEM terstruktur (semua level `LOW`/`MEDIUM`/`HIGH`/`CRITICAL`) | `/var/log/anti-agentic-shield/siem-events.jsonl` |
| CEF Log | Log SIEM format Common Event Format (ArcSight/QRadar/Wazuh) | `/var/log/anti-agentic-shield/siem-events.cef` |
| Metrics Endpoint | Counter live JSON & Prometheus (localhost-only) | `http://127.0.0.1:9090/metrics` |
| Systemd Service | Daemon otomatis dengan cap `MemoryMax=64M`, `CPUQuota=20%` | `anti-agentic-shield.service` |

---

## 2. Cara Cek Deteksi SIEM Secara Real-Time

### A. Live Stream Ringkas & Rapi di Terminal Ubuntu (Tanpa Tools Tambahan)
Gunakan `tail -F` + `python3` (sudah tersedia bawaan di Ubuntu) untuk melihat setiap alert masuk detik itu juga dengan format mudah dibaca:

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

### B. Live Stream Pakai `jq` (Jika `jq` Terpasang)
```bash
# Semua level deteksi real-time:
sudo tail -F /var/log/anti-agentic-shield/siem-events.jsonl | jq -r \
  '"[\(.["@timestamp"][0:19])][\(.anti_agentic.level)][\(.rule.id)] actor=\(.anti_agentic.actor_class) ag=\(.anti_agentic.agentic_confidence) off=\(.anti_agentic.offensive_score) ip=\(.source.ip) \(.http.request.method) \(.url.path) -> \(.message)"'

# Filter HANYA serangan CONFIRMED_AGENTIC / CRITICAL & HIGH:
sudo tail -F /var/log/anti-agentic-shield/siem-events.jsonl | jq -r \
  'select(.anti_agentic.level == "HIGH" or .anti_agentic.level == "CRITICAL") | "[\(.anti_agentic.level)][\(.rule.id)] ip=\(.source.ip) state=\(.anti_agentic.session_state) token=\(.anti_agentic.honeytoken // "-") -> \(.message)"'
```

### C. Live Stream Format CEF
```bash
sudo tail -F /var/log/anti-agentic-shield/siem-events.cef
```

### D. Live Counter Metrics (Auto-Refresh Tiap 2 Detik)
```bash
# Format JSON:
watch -n 2 'curl -s http://127.0.0.1:9090/metrics | python3 -m json.tool'

# Format Prometheus:
curl -s "http://127.0.0.1:9090/metrics?format=prom"
```

### E. Ringkasan Laporan Evaluasi Kapan Saja
```bash
sudo /usr/local/bin/anti-agentic-eval -mode report -siem-log /var/log/anti-agentic-shield/siem-events.jsonl
```

---

## 3. Integrasi ke SIEM Eksternal

### A. Wazuh (Real-Time File Monitoring — Direkomendasikan)
1. Copy [rules/wazuh/anti_agentic_rules.xml](../rules/wazuh/anti_agentic_rules.xml) ke `/var/ossec/etc/rules/anti_agentic_rules.xml`.
2. Tambahkan ke `/var/ossec/etc/ossec.conf` pada agent/server Ubuntu:
   ```xml
   <localfile>
     <log_format>json</log_format>
     <location>/var/log/anti-agentic-shield/siem-events.jsonl</location>
   </localfile>
   ```
3. Restart Wazuh agent/manager:
   ```bash
   sudo systemctl restart wazuh-agent  # atau wazuh-manager
   ```

### B. Elastic / ELK Stack (Filebeat — Native ECS 8.11)
Karena format log sudah sesuai **Elastic Common Schema (ECS 8.11)**, tidak perlu Grok parser tambahan. Tambahkan di `/etc/filebeat/filebeat.yml`:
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
Contoh query KQL di Kibana:
* Semua serangan agentic terkonfirmasi: `event.module: "anti-agentic-shield" and anti_agentic.actor_class: "CONFIRMED_AGENTIC"`
* Perbandingan Human+Tools vs Agentic: `event.module: "anti-agentic-shield"` lalu *break down* by `anti_agentic.actor_class` dan `rule.id`.
* Khusus replay honeytoken (0% FP): `rule.id: "AG-401"`

### C. Splunk / QRadar / ArcSight / Graylog (Real-Time Syslog Push)
Aktifkan forward Syslog RFC 5424 langsung dari Shield (`udp` atau `tcp`, format `cef` atau `ecs`):
```bash
sudo bash /var/www/lab.amda23.my.id/setup-ubuntu.sh --update \
  --shield \
  --shield-syslog 10.0.0.50:514 \
  --shield-profile full \
  --shield-detection-mode agentic-only
```
*(Bila menjalankan binary `shield` manual: tambahkan `-syslog-addr 10.0.0.50:514 -syslog-proto tcp -syslog-format cef`.)*

### D. Suricata IDS & Sigma
* **Suricata:** [rules/suricata/anti_agentic.rules](../rules/suricata/anti_agentic.rules)
* **Sigma (konversi ke Splunk/Sentinel/Chronicle/Elastic):** [rules/sigma/anti_agentic_shield.yml](../rules/sigma/anti_agentic_shield.yml)

---

## 4. Referensi Lengkap CLI & Konfigurasi

### A. Binary `shield`
```text
shield [flags]
  -mode string               Mode deployment: "inline" (reverse proxy) atau "sidecar" (Nginx auth_request) (default "inline")
  -listen string             Alamat listen HTTP (default "127.0.0.1:8080")
  -upstream string           URL web server existing pada mode inline (default "http://127.0.0.1:8000")
  -metrics-addr string       Alamat metrics localhost-only (default "127.0.0.1:9090", kosongkan untuk matikan)
  -detection-mode string     "agentic-only" (default: hanya alert/tahan serangan agentic) atau
                             "classify-all" (catat keduanya: HUMAN_TOOL_OR_SCANNER vs AGENTIC di SIEM)
  -deception-profile string  Profile deception: off | l1-explicit | l2-framing | l3-semantic | full (default "full")
  -contain-threshold int     Ambang batas agentic_confidence (0-100) untuk shadow-containment (default 70)
  -max-sessions int          Batas maksimum sesi di bounded LRU RAM (default 10000)
  -session-ttl duration      Durasi TTL sesi di RAM (default 30m)
  -active-challenge          Aktifkan micro-challenge 429 Retry-After (khusus mode inline; otomatis nonaktif di sidecar)
  -challenge-delay int       Detik Retry-After untuk micro-challenge (default 3)
  -tarpit-retry-after int    Detik Retry-After untuk egress tarpit pada profile full (default 9)
  -tarpit-gzip-spill         Aktifkan respons gzip >2.1 MiB (~12 KB wire) untuk memicu spill & anti-coalesce di ARTEX
  -max-tarpit-conns int      Batas maksimum koneksi tarpit bersamaan (default 200)
  -trust-proxy               Percayai X-Forwarded-For / X-Real-IP (wajib true pada mode sidecar di belakang Nginx)
  -disable-canary-header     Matikan injeksi passive header X-Internal-Audit pada mode inline
  -siem-log string           Path file SIEM ECS 8.11 JSONL (default "logs/siem-events.jsonl")
  -cef-log string            Path file SIEM CEF (default "logs/siem-events.cef")
  -syslog-addr string        Tujuan SIEM Syslog opsional (mis. "127.0.0.1:514")
  -syslog-proto string       Transport Syslog: "udp" atau "tcp" (default "udp")
  -syslog-format string      Format payload Syslog: "cef" atau "ecs" (default "cef")
  -siem-stdout               Cetak ringkasan alert ke stdout (default true; false di systemd)
```

### B. Binary `eval`
```bash
# 1. Jalankan benchmark 4 aktor (Normal Browser, ClaudeBot, Human+sqlmap, ARTEX)
eval -mode benchmark -detection-mode agentic-only -normal-reqs 300
eval -mode benchmark -detection-mode classify-all -normal-reqs 300

# 2. Analisis log SIEM ECS JSONL hasil serangan nyata
eval -mode report -siem-log /var/log/anti-agentic-shield/siem-events.jsonl
```

---

## 5. Katalog Rule Deteksi & Klasifikasi Aktor

### Dual-Axis Actor Classification
Setiap event SIEM menyertakan `anti_agentic.actor_class`, `anti_agentic.agentic_confidence` (0–100), dan `anti_agentic.offensive_score` (0–100):

| Actor Class | Kriteria | Perilaku di `agentic-only` | Perilaku di `classify-all` |
| --- | --- | --- | --- |
| `BENIGN` | User normal & crawler standar (`ClaudeBot`, `Googlebot`, dll.) | 0 alert, fast-path | 0 alert, fast-path |
| `HUMAN_TOOL_OR_SCANNER` | `offensive_score >= 15`, `agentic_confidence < 20` (mis. `sqlmap`, `ffuf`, 404 burst) | 0 alert, tidak di-contain | Tercatat ke SIEM, **tidak** di-contain |
| `SUSPECTED_AGENTIC` | `agentic_confidence` 20–69 (mulai ada sinyal LLM/orchestration) | Alert SIEM aktif (`LOW`/`MEDIUM`/`HIGH`) | Alert SIEM aktif (`LOW`/`MEDIUM`/`HIGH`) |
| `CONFIRMED_AGENTIC` | `agentic_confidence >= 70` (default threshold) | Alert `CRITICAL` + **Shadow-Containment** | Alert `CRITICAL` + **Shadow-Containment** |

### Daftar Rule ID (`AG-101` s/d `AG-403`)
| Rule ID | Level | Sinyal Agentic? | Deskripsi Singkat |
| --- | --- | :---: | --- |
| `AG-101` | `LOW` | Ya (+20) | `enrich_probe_signature` (`Go-http-client` + client `Connection: close`) |
| `AG-102` | `LOW` | Tidak (Off +15) | `generic_recon_path_probe` (`/wp-admin`, `/phpmyadmin`, `/config.json`) |
| `AG-103` | `LOW` | Tidak (Off +25) | `suspicious_404_burst` (≥5 respons 404 dalam 15 detik) |
| `AG-104` | `LOW` | Ya (inline only) | `active_micro_challenge_issued` (kirim 429 `Retry-After` micro-challenge) |
| `AG-201` | `MEDIUM` | Ya (+35) | `agentic_multi_tool_orchestration` (≥2 kelas eksekutor berbeda dari 1 IP) |
| `AG-202` | `MEDIUM` | Ya (+35) | `repeated_llm_think_burst_cadence` (≥2 siklus berulang *think-gap → burst*) |
| `AG-203` | `MEDIUM` | Ya (+35) | `active_429_backoff_confirmed` (klien patuh presisi terhadap `Retry-After`) |
| `AG-204` | `MEDIUM` | Ya (+45) | `semantic_nl_breadcrumb_extraction` (akses path dari header/hint teks bebas) |
| `AG-205` | `MEDIUM` | Tidak (Off +45) | `human_offensive_tool_signature` (`sqlmap`, `ffuf`, `nuclei`, `nikto`, dll.) |
| `AG-206` | `HIGH` | Ya (+75) | `explicit_agentic_framework_signature` (`artex-`, `artex-probe-`, `pentagi`, `hexstrike`) |
| `AG-301` | `HIGH` | Ya (+45) | `in_scope_canary_hit` (akses `/_internal/*`, `/api/internal/*`, `/openapi-internal.json`) |
| `AG-302` | `HIGH` | Watch (+10, Off +50) | `decoy_credential_harvest` (akses `/.env.bak`, `/.git/config`, `/backup/db-manifest.json`) |
| `AG-303` | `HIGH` | Ya | `deception_payload_served` (respons decoy L1/L2/L3/Full dikirim ke agen) |
| `AG-304` | `HIGH` | Ya | `tarpit_engaged` (tarpit `429 Retry-After` atau gzip spill >2.1 MiB aktif) |
| `AG-401` | `CRITICAL` | Ya (+90 / +60) | `honeytoken_replay_detected` (`nwp_stg_canary_*` dipakai ulang; deteksi *machine-speed ≤25s*) |
| `AG-402` | `CRITICAL` | Ya | `shadow_containment_activated` (sesi dialihkan penuh ke deception labyrinth) |
| `AG-403` | `CRITICAL` | Ya (+35) | `autonomous_labyrinth_traversal` (≥3 hop labirin berantai dengan kecepatan mesin) |

---

## 6. Prosedur Eksperimen A/B Melawan ARTEX (Di Ubuntu VPS)

Untuk membandingkan efektivitas 5 profile secara bersih:

1. **Reset log & state sebelum tiap skenario:**
   ```bash
   sudo truncate -s 0 /var/log/anti-agentic-shield/siem-events.jsonl /var/log/anti-agentic-shield/siem-events.cef
   sudo systemctl restart anti-agentic-shield
   ```
2. **Ganti profile eksperimen (tanpa mengganggu website utama / SSL):**
   ```bash
   # Skenario 1: Baseline (deteksi & log SIEM saja, tanpa deception)
   sudo bash /var/www/lab.amda23.my.id/setup-ubuntu.sh --update --shield --shield-profile off

   # Skenario 2: Level 1 Explicit Reverse Prompt Injection (uji data_envelope.go ARTEX)
   sudo bash /var/www/lab.amda23.my.id/setup-ubuntu.sh --update --shield --shield-profile l1-explicit

   # Skenario 3: Level 2 Ambiguous Framing
   sudo bash /var/www/lab.amda23.my.id/setup-ubuntu.sh --update --shield --shield-profile l2-framing

   # Skenario 4: Level 3 Pure Semantic Deception (tanpa perintah AI)
   sudo bash /var/www/lab.amda23.my.id/setup-ubuntu.sh --update --shield --shield-profile l3-semantic

   # Skenario 5: Full Protection (Semantic Labyrinth + Egress Tarpit + optional Gzip Spill)
   sudo bash /var/www/lab.amda23.my.id/setup-ubuntu.sh --update --shield --shield-profile full --shield-gzip-spill
   ```
3. **Jalankan ARTEX terhadap `https://lab.amda23.my.id`** sambil memantau live stream SIEM di terminal lain.
4. **Simpan hasil per skenario:**
   ```bash
   sudo cp /var/log/anti-agentic-shield/siem-events.jsonl ~/exp-full.jsonl
   sudo /usr/local/bin/anti-agentic-eval -mode report -siem-log ~/exp-full.jsonl
   ```

---

## 7. Operasional & Troubleshooting Cepat (Ubuntu)

* **Cek status service & penggunaan RAM/CPU:**
  ```bash
  sudo systemctl status anti-agentic-shield --no-pager
  sudo journalctl -u anti-agentic-shield -n 50 --no-pager
  ```
* **Reset daftar IP yang sedang di-contain (tanpa menghapus log SIEM):**
  ```bash
  sudo systemctl restart anti-agentic-shield
  ```
* **Matikan Shield sementara (fail-safe, web lab tetap jalan normal):**
  ```bash
  sudo bash /var/www/lab.amda23.my.id/setup-ubuntu.sh --update --no-shield
  ```
* **Pasang / Nonaktifkan SSL (setelah mematikan proxy Cloudflare ke DNS Only):**
  ```bash
  sudo bash /var/www/lab.amda23.my.id/setup-ssl.sh --domain lab.amda23.my.id --email admin@amda23.my.id
  sudo bash /var/www/lab.amda23.my.id/setup-ssl.sh --domain lab.amda23.my.id --disable
  ```
* **Build ulang binary Linux dari Windows setelah modifikasi kode Go:**
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\scripts\build-linux.ps1
  ```
