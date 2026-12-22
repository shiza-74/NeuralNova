# NeuralNova — SDD / SRS Document Update List (English)

This list was prepared from the **actual source code** (20 Dec 2026). Each item is written as
**Old (currently in document)** → **New (now in code — write this)**.

---

## 1. Tools and Versions (Technology Stack / Environment)

| Item | Write in document |
|---|---|
| Python | **3.12** (training 3.12.3, laptop 3.12.10) — *previously 3.10* |
| ML libraries | numpy 2.5.5, pandas 3.1.2, **scikit-learn 1.10.0**, **xgboost 3.4.1**, **tensorflow 2.22.0**, joblib 1.6.0 |
| Database | **MongoDB 8.0** — *previously 6.x* |
| Backend | FastAPI + Uvicorn, slowapi (rate limiting), PyJWT, bcrypt |
| Packet capture | Scapy + **Npcap 1.90** (Windows) |
| Frontend | **React 18.3.1, Vite 8.4.4**, Chart.js + react-chartjs-2, axios, **react-router-dom 7.18.8 (HashRouter)**, vitest + **jsdom 29.1.1** |
| Firewall | Windows: `netsh advfirewall` ; Linux (testing): `iptables` |

**Remove the Computer Vision module** — the project no longer contains any Computer Vision component.

---

## 2. AI / ML Detection Model (MOD-03) — most important

### (a) Classes — now **6 classes**
`Normal, DoS, DDoS, Port Scan, Brute Force, Malware`

CICIDS2017 labels are mapped to these 6 classes:
- BENIGN → Normal
- DoS Hulk / DoS GoldenEye / DoS slowloris / DoS Slowhttptest → DoS
- DDoS → DDoS
- PortScan → Port Scan
- FTP-Patator / SSH-Patator / Web Attack Brute Force → Brute Force
- Bot → Malware

### (b) Dataset and features
- Dataset: **CICIDS2017 (MachineLearningCSV)**
- **78 flow features** (CICFlowMeter-style). The full list is stored in `models/model_meta.json`.
- Split: **blocks of 1000 consecutive flows, 70/10/20, seed 42** (not a random split — this avoids breaking the time order of flows).

### (c) Preprocessing
Non-finite values → 0, then **arcsinh** transform, then **StandardScaler** (`scaler.pkl`).
*(If the document mentions MinMax or StandardScaler only, update it to this.)*

### (d) Hybrid decision rule (actual logic)
1. Every flow is first classified by **Random Forest**.
2. If RF's maximum confidence is **< 0.70 (rf_confidence_threshold)** (borderline), then:
   - **XGBoost** is also run, and
   - if the flow history contains at least **50 flows** (sequence_length), the **LSTM** is also run.
   - The final probability is the **average** of these models (RF+XGB+LSTM ÷ 3, or RF+XGB ÷ 2 if LSTM is not yet available).
   - Such a result is labelled model **"Ensemble"**; otherwise the model is **"RF"**.
- LSTM sequence length = **50**.

### (e) Accuracy / Results table (actual numbers — test set = 553,608 flows)

| Model | Accuracy | F1 (macro) | F1 (weighted) | Avg latency |
|---|---|---|---|---|
| Random Forest | 99.71% | 0.9395 | 0.9972 | 6.59 ms |
| XGBoost | 99.83% | 0.9747 | 0.9983 | 0.47 ms |
| LSTM | 99.77% | 0.9478 | 0.9977 | 173.55 ms |
| **Hybrid (NeuralNova)** | **99.78%** | **0.9674** | **0.9978** | — |

> *Replace any old figures (e.g. "85% vs 95%") with these actual numbers.*
> Report F1 (macro) as well, because some classes (Malware/Bot) have fewer samples — accuracy alone does not give the full picture.

### (f) Model files (Design section)
`rf_model.pkl`, `xgb_model.json` (XGBoost saved in **JSON** format, not pickle), `lstm_model.h5`, `scaler.pkl`, `model_meta.json`.

---

## 3. Phishing Detection (MOD-04)

- Model: **Logistic Regression (SGD, log-loss)** on **TF-IDF** (char 1–6 grams + word 1–2 grams). *(Not deep learning.)*
- Dataset: **Kaggle "Phishing Site URLs" (taruntiwarihp/phishing-site-urls)** — 495,593 URLs used.
- Split: **by registered domain** (80/20, seed 42) — so the same website does not appear in both train and test.
- Results (test):
  - F1 = **0.9099**, Accuracy = 96.53%, ROC-AUC = 0.985
  - With **allowlist**: F1 = **0.9293**, Accuracy = 97.33% (very popular sites are treated as known-safe)
- **Honest limitation (state in document):** on a separate external dataset (PhiUSIIL) the F1 drops to **0.68** — i.e. the model performs well on its own dataset's style but less so on completely new URL styles. Reporting this generalization gap is good academic practice.
- **PhishTank API is no longer used** (service unavailable) — remove the PhishTank live-lookup from the document or mark it "unavailable".
- The model can be overconfident (probabilities near 0 or 1) — a threshold of 0.4 is used.

---

## 4. Malware / File Scan (MOD-05)

- **VirusTotal API** (file-hash lookup) is used. The API key is stored in **.env**, never in source code.
- If a file is unknown to VirusTotal, the result is shown as **"Unknown" / "Pending"** (not a false "Clean").
- Files are **not uploaded by default** (only the hash is sent — for privacy).
- Severity: Malware = **HIGH**.

---

## 5. Packet Capture (MOD-01) and Feature Extraction (MOD-02)

- Capture runs in a separate **thread** using Scapy (`modules/capture.py`), feeding the detector through a queue.
- **NEW:** on Linux the capture buffer is increased to **32 MB** (`SO_RCVBUFFORCE` / `SO_RCVBUF`) so packets are not dropped during scan bursts. No change on Windows (Npcap).
- The feature extractor (MOD-02) builds CICFlowMeter-style flows; **only flows with 2+ packets are reported** (1-packet flows are discarded — the Java CICFlowMeter does the same). *This is the reason the rule-based checks were needed (Section 6 below).*
- Flow close: on FIN, or on a **120 s** timeout.

---

## 6. Rule-Based Checks (NEW module — `modules/scan_rule.py`)

**Why?** The AI models are trained on CICFlowMeter flows, and when a firewall silently drops the
probes, each probe is a single **SYN packet** with no reply. Such 1-packet flows never reach the
models. Therefore, like real IDS tools (Snort sfPortscan, Suricata), **rules** were added. Rule
results also pass through the normal detection path (alert → database → dashboard) with
`model_used = "Rule"`.

### (a) Port Scan Rule
- If one source sends connection requests (TCP SYN without ACK) to **20+ distinct ports** of a single computer within **10 seconds** → **Port Scan**.
- Severity = **MEDIUM** (logged only, not auto-blocked).
- The same source→destination is reported again after **60 s**.

### (b) DoS Flood Rule
- If one source sends **250+ connection requests (SYN)** to a single computer within **5 seconds**, on **3 or fewer ports** (many ports → a scan, not a flood) → **DoS**.
- Severity = **HIGH** → a confident result is **auto-blocked** (FR008).
- The same source→destination is reported again after **30 s**.

> **Testing (add to the Testing section):** Both rules were tested live from a real Android phone (Termux + nmap/nping) — Port Scan was detected (MEDIUM), and the DoS flood was detected and the IP auto-blocked (all of the phone's connections failed, after which it was unblocked from the dashboard).

---

## 7. Severity and Auto-Block (FR008)

### Severity table (as in code)
| Threat | Base Severity |
|---|---|
| Normal | LOW |
| Port Scan | MEDIUM |
| Brute Force | HIGH |
| DoS | HIGH |
| Malware | HIGH |
| DDoS | CRITICAL |

- If confidence is **< 0.70**, the severity is lowered by **one level** (except for Normal).
- Confidence **< 0.50** → the result is marked "**suspicious**" (model unsure).

### Auto-block rules (FR008)
An IP is blocked only when the result is **FINAL**, severity is **HIGH or CRITICAL**, and confidence is **≥ 0.90 (AUTO_BLOCK_MIN_CONFIDENCE)**.
**Never blocked:** the laptop's own addresses, the router (default gateway), and the IPs in `PROTECTED_IPS`.
- Block command — Windows: `netsh advfirewall firewall add rule` (in + out), rule name `NeuralNova-Block-<ip>`. Linux: `iptables` DROP.

---

## 8. Authentication (MOD-06)

- **A single administrator account.** The password is stored only as a **bcrypt hash** in `.env` (created via `scripts/create_admin.py`) — the plain password is never stored.
- JWT (**HS256**): access token **8 hours**, refresh token **7 days**.
- Rate limit: **10/minute** on login, **30/minute** on refresh (to slow down password guessing).
- bcrypt is checked even for a wrong username (to avoid a timing attack).
- **NEW:** a failed login is now logged as a **WARNING event "login_failed"** (username + client IP); the **password is never logged**.

---

## 9. Database (MOD-08, MongoDB)

- Collections: threats, logs/events, blocked IPs, traffic statistics.
- Old data is deleted automatically after **90 days (DATA_RETENTION_DAYS)**.
- **traffic_stats:** rule results (`model_used = "Rule"`) are **not** counted as traffic flows (they are not real flows).
- `save_detections` upserts threats; a model's final "Normal" result replaces an earlier early alarm.

---

## 10. Backend API (MOD-07, FastAPI)

- Routers: `auth`, `monitoring`, `scans` (phishing + malware), `common`.
- **WebSocket `/ws/alerts`** pushes live alerts, blocked-IP events, and a status update **every 1 second**.
- **NEW (security fix):** the WebSocket token is no longer sent in the **URL**; it is sent in the **first message** `{"type":"auth","token":...}` (previously the token appeared in the server log). On invalid/late auth the connection is closed with code 1008.
- CORS allowed origins come from `.env`.

---

## 11. Dashboard / Frontend (MOD-09)

- A **React SPA** (Vite build) served by FastAPI from the same server (`main.py`).
- **HashRouter** is used (simpler file serving), `App.jsx` is the main component, the token is kept in `sessionStorage`.
- Pages: Login, Overview (stats + live chart), Threats, Phishing, Malware, Blocked IPs, System Logs.
- **NEW fixes (implementation/testing notes):**
  - Overview stat cards show **live "captured / open now"** counts while monitoring; updated **every second** over the WebSocket.
  - The traffic chart shows a **break** where minutes are missing (instead of a misleading straight line); an isolated minute is drawn as a **dot**.
  - The Threats detail view clearly explains a rule result (Model = "Rule"), showing the rule details instead of the 78 flow features.
  - Cache headers: `index.html` is **never cached** (so the old page does not appear after a rebuild), hashed assets are cached for 1 year (`immutable`). Includes a fix for the Windows `\` path separator.

---

## 12. Limitations / Honest Notes (Limitations section)

1. **ML-IDS generalization gap:** the models detect the CICIDS2017 DoS tools at 99–100%, but a completely new generic flood (that does not match the training flows) can be missed — this is why the **rule-based flood check** was added.
2. **Phishing:** F1 ~0.91–0.93 on its own dataset, but ~0.68 on an external dataset — weaker on new URL styles.
3. This is a **single-machine, single-admin** system (not enterprise multi-user).
4. **No GPU:** LSTM latency is ~174 ms (CPU) — this is why, in the hybrid, the LSTM runs only on borderline flows, not on every flow.

---

### Summary — the 6 most important changes to make
1. Python 3.12, MongoDB 8, React/Vite stack; **remove Computer Vision**.
2. **6 classes** + hybrid rule (RF → on borderline, average of XGB+LSTM, "Ensemble").
3. **Actual accuracy numbers** (Hybrid 99.78%, F1-macro 0.9674) and the latency table.
4. **Rule-based checks** (Port Scan MEDIUM, DoS flood HIGH + auto-block) — a brand-new module.
5. **Severity table + auto-block rules** (HIGH/CRITICAL, confidence ≥ 0.90, protected IPs).
6. **Honest limitations** (ML generalization gap, phishing external F1 0.68).
