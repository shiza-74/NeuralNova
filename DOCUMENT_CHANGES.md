# NeuralNova — Document (SDD / SRS) Update List

Yeh list aap ke **asli code** se banayi gayi hai (20 Dec 2026). Har point mein:
**Document mein abhi (purana)** → **Code mein ab (naya, yehi likhein)**.

> Note: Yeh file sirf aap ke liye hai (document update karne ke liye). Yeh **commit/push nahi** ki gayi.

---

## 1. Tools aur Versions (SDD Section: Technology Stack / Environment)

| Cheez | Document mein likhein |
|---|---|
| Python | **3.12** (training 3.12.3, laptop 3.12.10) — *pehle 3.10 tha* |
| ML libs | numpy 2.5.5, pandas 3.1.2, **scikit-learn 1.10.0**, **xgboost 3.4.1**, **tensorflow 2.22.0**, joblib 1.6.0 |
| Database | **MongoDB 8.0** — *pehle 6.x tha* |
| Backend | FastAPI + Uvicorn, slowapi (rate limiting), PyJWT, bcrypt |
| Packet capture | Scapy + **Npcap 1.90** (Windows) |
| Frontend | **React 18.3.1, Vite 8.4.4**, Chart.js + react-chartjs-2, axios, **react-router-dom 7.18.8 (HashRouter)**, vitest + **jsdom 29.1.1** |
| Firewall | Windows: `netsh advfirewall` ; Linux (testing): `iptables` |

**Computer Vision module HATA dein** — project mein ab koi Computer Vision nahi hai.

---

## 2. AI / ML Detection Model (MOD-03) — sab se zaroori

### (a) Classes — ab **6 classes** (document mein update karein)
`Normal, DoS, DDoS, Port Scan, Brute Force, Malware`

CICIDS2017 labels in 6 classes par map hoti hain:
- BENIGN → Normal
- DoS Hulk / DoS GoldenEye / DoS slowloris / DoS Slowhttptest → DoS
- DDoS → DDoS
- PortScan → Port Scan
- FTP-Patator / SSH-Patator / Web Attack Brute Force → Brute Force
- Bot → Malware

### (b) Dataset aur features
- Dataset: **CICIDS2017 (MachineLearningCSV)**
- **78 flow features** (CICFlowMeter wali). Model file `models/model_meta.json` mein poori list hai.
- Split: **blocks of 1000 consecutive flows, 70/10/20, seed 42** (random split nahi — time-order todne se bachne ke liye).

### (c) Preprocessing (document mein add karein)
`non-finite values -> 0`, phir **arcsinh** transform, phir **StandardScaler** (`scaler.pkl`).
*(Pehle agar MinMax / sirf StandardScaler likha tha to update karein.)*

### (d) Hybrid decision rule (asli logic — yeh likhein)
1. Har flow pehle **Random Forest** se check hota hai.
2. Agar RF ka max confidence **< 0.70 (rf_confidence_threshold)** ho (borderline), to:
   - **XGBoost** bhi chalta hai, aur
   - agar flow history mein kam az kam **50 flows** (sequence_length) ho to **LSTM** bhi chalta hai.
   - Final probability = in sab ka **average** (RF+XGB+LSTM ÷ 3, ya LSTM available na ho to RF+XGB ÷ 2).
   - Is result ka model naam **"Ensemble"** hota hai; warna **"RF"**.
- LSTM sequence length = **50**.

### (e) Accuracy / Results table (asli numbers — yeh daalein, test set = 553,608 flows)

| Model | Accuracy | F1 (macro) | F1 (weighted) | Avg latency |
|---|---|---|---|---|
| Random Forest | 99.71% | 0.9395 | 0.9972 | 6.59 ms |
| XGBoost | 99.83% | 0.9747 | 0.9983 | 0.47 ms |
| LSTM | 99.77% | 0.9478 | 0.9977 | 173.55 ms |
| **Hybrid (NeuralNova)** | **99.78%** | **0.9674** | **0.9978** | — |

> *Agar document mein "85% vs 95%" jaise purane numbers hain to unhe in asli numbers se replace karein.*
> F1 (macro) isliye bhi dikhayein kyun ke kuch classes (Malware/Bot) ke samples kam hain — sirf accuracy poori tasveer nahi deti.

### (f) Model files (Design section)
`rf_model.pkl`, `xgb_model.json` (XGBoost **JSON** format mein, pickle nahi), `lstm_model.h5`, `scaler.pkl`, `model_meta.json`.

---

## 3. Phishing Detection (MOD-04)

- Model: **Logistic Regression (SGD, log-loss)** on **TF-IDF** (char 1–6 grams + word 1–2 grams). *(Deep learning nahi.)*
- Dataset: **Kaggle "Phishing Site URLs" (taruntiwarihp/phishing-site-urls)** — 495,593 URLs use hue.
- Split: **by registered domain** (80/20, seed 42) — taake aik hi website train aur test dono mein na aaye.
- Results (test):
  - F1 = **0.9099**, Accuracy = 96.53%, ROC-AUC = 0.985
  - **Allowlist** ke saath: F1 = **0.9293**, Accuracy = 97.33% (bari maqbool sites known-safe maani jaati hain)
- **Honest limitation (document mein likhein):** aik alag external dataset (PhiUSIIL) par F1 sirf **0.68** aata hai — yani model apne dataset ke style par acha hai, bilkul naye style ke URLs par kam. Yeh generalization gap report karna academic honesty hai.
- **PhishTank API ab use nahi** (service band/unavailable) — document se PhishTank wala live-lookup hata dein ya "unavailable" likhein.
- Model overconfident ho sakta hai (0 ya 1 ke qareeb probabilities) — threshold 0.4 use hota hai.

---

## 4. Malware / File Scan (MOD-05)

- **VirusTotal API** (file hash lookup) use hoti hai. API key **.env** mein hai, code mein kabhi nahi.
- Agar file VirusTotal ko maaloom nahi, to result **"Unknown" / "Pending"** dikhtaya jaata hai (galat "Clean" nahi).
- **Default par file upload nahi** hoti (sirf hash bheja jaata hai — privacy).
- Severity: Malware = **HIGH**.

---

## 5. Packet Capture (MOD-01) aur Feature Extraction (MOD-02)

- Capture: Scapy se, alag **thread** mein (`modules/capture.py`), queue ke zariye detector ko.
- **NAYA:** Linux par capture buffer **32 MB** tak barha diya (`SO_RCVBUFFORCE`/`SO_RCVBUF`) taake scan ke burst mein packets na chhooten. Windows (Npcap) par koi farq nahi.
- Feature extractor (MOD-02) CICFlowMeter jaisa flow banata hai; **sirf 2+ packet wale flows** report hote hain (1-packet flows chhorh diye jaate hain — Java CICFlowMeter bhi aisa hi karta hai). *Yeh wajah hai ke rule-based checks zaroori the (neeche point 6).*
- Flow close: FIN par, ya **120 s** timeout par.

---

## 6. Rule-Based Checks (NAYA module — `modules/scan_rule.py`) — document mein add karein

**Kyun?** AI models CICFlowMeter flows par sikhe hain, aur jab firewall probes ko silently drop karta hai to har probe sirf **1 SYN packet** hota hai (koi jawab nahi). Aise 1-packet flows models tak pohanchte hi nahi. Isliye asli IDS tools (Snort sfPortscan, Suricata) ki tarah **rules** add kiye. Rule ke results bhi normal detection path (alert → database → dashboard) se guzarte hain, `model_used = "Rule"`.

### (a) Port Scan Rule
- Agar aik source **10 second** mein aik hi computer ke **20+ alag ports** par connection request (TCP SYN bina ACK) bheje → **Port Scan**.
- Severity = **MEDIUM** (sirf log hota hai, auto-block nahi).
- Wahi source→destination **60 s** baad dobara report hota hai.

### (b) DoS Flood Rule
- Agar aik source **5 second** mein aik computer ko **250+ connection requests (SYN)** bheje, aur woh bhi **3 ya kam ports** par (bohat saari ports → scan, flood nahi) → **DoS**.
- Severity = **HIGH** → yaqeeni result **auto-block** hota hai (FR008).
- Wahi source→destination **30 s** baad dobara report hota hai.

> **Testing (document ki Testing section mein likhein):** Dono rules asli phone (Android, Termux + nmap/nping) se live test huye — Port Scan detect hua (MEDIUM), aur DoS flood detect ho kar IP auto-block hui (phone ki saari connections fail hui, phir dashboard se unblock kiya).

---

## 7. Severity aur Auto-Block (FR008)

### Severity table (code ke mutabiq — document mein yehi likhein)
| Threat | Base Severity |
|---|---|
| Normal | LOW |
| Port Scan | MEDIUM |
| Brute Force | HIGH |
| DoS | HIGH |
| Malware | HIGH |
| DDoS | CRITICAL |

- Agar confidence **< 0.70** ho to severity **aik level neeche** kar di jaati hai (Normal ke ilawa).
- Confidence **< 0.50** → result "**suspicious**" (model unsure) mark hota hai.

### Auto-block rules (FR008)
Aik IP sirf tab block hoti hai jab result **FINAL** ho, severity **HIGH ya CRITICAL** ho, aur confidence **≥ 0.90 (AUTO_BLOCK_MIN_CONFIDENCE)** ho.
**Kabhi block nahi hote:** laptop ki apni IPs, router (default gateway), aur `PROTECTED_IPS` wali IPs.
- Block command — Windows: `netsh advfirewall firewall add rule` (in + out), rule naam `NeuralNova-Block-<ip>`. Linux: `iptables` DROP.

---

## 8. Authentication (MOD-06)

- **Aik hi admin account.** Password sirf **bcrypt hash** ki surat `.env` mein (`scripts/create_admin.py` se banta hai) — plain password kahin nahi.
- JWT (**HS256**): access token **8 ghante**, refresh token **7 din**.
- Login par **rate limit 10/minute**, refresh par **30/minute** (password guessing slow karne ke liye).
- Galat username par bhi bcrypt check hota hai (timing attack se bachne ke liye).
- **NAYA:** Failed login ab ek **WARNING event "login_failed"** ke tor par log hota hai (username + client IP); **password kabhi log nahi hota**.

---

## 9. Database (MOD-08, MongoDB)

- Collections: threats, logs/events, blocked IPs, traffic statistics.
- Purana data **90 din (DATA_RETENTION_DAYS)** baad khud delete ho jaata hai.
- **traffic_stats:** rule wale results (`model_used = "Rule"`) ko traffic-flow count mein shaamil **nahi** kiya jaata (woh asli flows nahi).
- `save_detections` threats ko upsert karta hai; model ka final "Normal" result pehle ke early alarm ko replace kar deta hai.

---

## 10. Backend API (MOD-07, FastAPI)

- Routers: `auth`, `monitoring`, `scans` (phishing + malware), `common`.
- **WebSocket `/ws/alerts`** live alerts, blocked-IP events aur **har 1 second** status push karta hai.
- **NAYA (security fix):** WebSocket ka token ab **URL mein nahi**, balke connection ke **pehle message** `{"type":"auth","token":...}` mein bheja jaata hai (pehle token server log mein aa jata tha). Galat/der se auth par connection 1008 code se band.
- CORS allowed origins `.env` se.

---

## 11. Dashboard / Frontend (MOD-09)

- **React SPA** (Vite build), FastAPI usi server se serve karta hai (`main.py`).
- **HashRouter** use hoti hai (file serve karne mein aasani), `App.jsx` main component, token `sessionStorage` mein.
- Pages: Login, Overview (stats + live chart), Threats, Phishing, Malware, Blocked IPs, System Logs.
- **NAYA fixes (document ki implementation/testing notes mein):**
  - Overview ke stat cards monitoring ke dauran **live "captured / open now"** counts dikhate hain; WebSocket se **har second** update.
  - Traffic chart mein jahan minute missing ho wahan line **tooti** dikhti hai (galat seedhi line nahi); akela minute **dot** se.
  - Threats detail mein rule wale result ka saaf matlab dikhta hai (Model = "Rule"), 78 features ki jagah rule ki tafseel.
  - Cache headers: `index.html` **kabhi cache nahi** (rebuild ke baad purana page nahi aata), hashed assets 1 saal cache (`immutable`). Windows ke `\` path separator ka fix bhi shaamil.

---

## 12. Limitations / Honest Notes (SDD ki Limitations section mein likhein)

1. **ML-IDS generalization gap:** Models CICIDS2017 ke DoS tools ko 99–100% pakadte hain, lekin bilkul naye style ka generic flood (jo training flows se match na kare) chooṭ sakta hai — isi liye **rule-based flood check** add kiya gaya.
2. **Phishing:** apne dataset par F1 ~0.91–0.93, magar external dataset par F1 ~0.68 — naye style ke URLs par kamzor.
3. **Single-machine, single-admin** system hai (enterprise multi-user nahi).
4. **No GPU:** LSTM latency ~174 ms (CPU) — isi liye hybrid mein LSTM sirf borderline flows par chalta hai, har flow par nahi.

---

### Khulasa — document mein sab se ahem 6 changes
1. Python 3.12, MongoDB 8, React/Vite stack; **Computer Vision hata dein**.
2. **6 classes** + hybrid rule (RF → borderline par XGB+LSTM average, "Ensemble").
3. **Asli accuracy numbers** (Hybrid 99.78%, F1-macro 0.9674) aur latency table.
4. **Rule-based checks** (Port Scan MEDIUM, DoS flood HIGH+auto-block) — bilkul naya module.
5. **Severity table + auto-block rules** (HIGH/CRITICAL, conf ≥ 0.90, protected IPs).
6. **Honest limitations** (ML generalization gap, phishing external F1 0.68).
