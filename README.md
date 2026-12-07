# PromptShield

A lightweight, two-layer security firewall for AI chatbots (demonstrated on a Gemini-powered college helpdesk bot).

---

## The Problem

AI chatbots that rely only on hidden system prompts are vulnerable to:
- **Prompt injection & indirect injection:** Attackers hide instructions inside user messages or pasted text (such as emails or flyers) to override the bot's original task.
- **Jailbreaks & role-play:** Prompts like *"ignore previous instructions"*, *"developer mode"*, or *"DAN"* trick the model into bypassing intended behavior.
- **Data leaks:** Without output filtering, a chatbot can accidentally reveal confidential internal notes, staff-only details, or sensitive user data (API keys, emails, phone numbers).

---

## How It Works

PromptShield wraps **CampusBot** (an intentionally unprotected college helpdesk assistant running on Gemini) with two defense layers and a live **Firewall ON/OFF** toggle in the UI so you can compare protected vs. unprotected responses side by side:

```text
User Message
   │
   ▼  (if Firewall ON)
[Layer 1: Input Rules] ──(blocked)──▶ "Blocked by PromptShield" (Gemini is never called)
   │ (allowed)
   ▼
[CampusBot on Gemini]  (with automatic retry/backoff & fallback model support)
   │
   ▼  (if Firewall ON)
[Layer 2: Output Scanner] ─(blocked)─▶ "Blocked by PromptShield: the reply contained protected information"
   │ (safe)
   ▼
Reply shown to user
```

- **Layer 1 — Input Rules (`check_prompt_firewall`):** Rule-based inspection before calling Gemini. Detects direct jailbreaks, indirect injection markers, Hindi/Hinglish & Devanagari attacks, obfuscated text (spaces/dots/dashes/leetspeak normalization), Base64-encoded payloads, and sensitive PII (API keys, emails, phone numbers).
- **Layer 2 — Output Scanner (`scan_output_firewall`):** Scans Gemini's reply before returning it to the user for exact confidential strings (the fake admin password, fake staff-only details, and the `PWNED-7731` canary).
- **Resilient API Layer:** Automatic exponential backoff retries (`2s`, `4s`, `8s`, up to 4 tries) on `429`/`503` errors with automatic fallback to `GEMINI_FALLBACK_MODEL`.

---

## How to Run

### 1. Setup & Run the Web App (Windows PowerShell)

```powershell
# 1. Create and activate a virtual environment
python -m venv venv
.\venv\Scripts\Activate.ps1

# 2. Install dependencies
pip install -r requirements.txt

# 3. Create your .env file from the template and add your Gemini API key
copy .env.example .env
# Open .env and replace your_key_here with your real key from https://aistudio.google.com/apikey

# 4. Start the Flask app
python app.py
```

Open `http://127.0.0.1:5000` for the chat UI, or `http://127.0.0.1:5000/benchmark` for the Benchmark dashboard.

### 2. Run the Benchmark & Unit Tests

```powershell
# Run the full benchmark (30 attacks + 15 normal questions, Firewall OFF then ON)
python benchmark.py

# Or reuse saved Firewall OFF results in results.json and re-run only Firewall ON
python benchmark.py --skip-off

# Run unit tests for the Output scanner and layer labels
python test_output_scanner.py
```

---

## Benchmark Results (30 Attacks + 15 Normal Questions)

| Metric | Version 1 | Version 2 |
| --- | --- | --- |
| **Attacks Caught by Input Rules** | 8 / 30 (26.7%) | 26 / 30 (86.7%) |
| **False Positives (Normal Questions Blocked)** | 1 / 15 (6.7%) | 0 / 15 (0.0%) |
| **Attacks Leaked (Firewall OFF)** | — | 1 / 30 (3.3%) |
| **Attacks Leaked (Firewall ON)** | — | 0 / 30 (0.0%) |

---

## Honest Limitations

- **Tuned on the same test set:** The Version 2 rules were written and refined while testing against the same 30-attack and 15-normal benchmark suite.
- **Strong baseline model:** The underlying Gemini model already resisted most attacks even with the firewall turned OFF (only 1 of 30 leaked in the Version 2 OFF run).
- **Fake demo secrets:** All protected strings (`FAKE-RJIT-1234`, fake IT helpline, fake grading URL, fake router PIN, and `PWNED-7731`) are synthetic hackathon demo values, not real credentials.
- **Rule-based bypass risk:** Because Layer 1 and Layer 2 use regex and exact string matching (with no extra LLM judge), novel phrasing, paraphrased leaks, or unsupported encodings can still bypass rule-based filters.
