# Running the demo

This guide is for whoever presents Phishing Guard: how to run it on one machine, and what the guided demo shows. Everything in it runs locally with no paid service. The optional AI layer needs an Anthropic API key and is not part of the demo.

For an interview or technical review, use the [seven-minute portfolio walk-through](PORTFOLIO_DEMO.md) and [verified engineering closeout](PROJECT_CLOSEOUT.md).

## 1. What the demo is, and is not

- **Samples:** about 20 synthetic messages and URLs from `app/demo/dataset.json`, served by `GET /api/samples`. They were written for this project. They contain no real people, phone numbers, credentials or working malicious links. Suspicious links use only the reserved `.example` domain or the `192.0.2.0/24` documentation range.
- **Results are live.** Loading a sample only fills in the form. Running it sends the text to `POST /api/analyze` or `POST /api/url-check`, the same endpoints as any other input, with the same sign-in, rate limits and AI budget. No result is precomputed or stored with the sample.
- **Labels are not results.** Each sample carries a label: the label says what the text was *written to represent* (phishing, suspicious or legitimate). The console always shows that label apart from the result, as "the label, not a result".
- **Demo analyses are real analyses.** When history is on, they are recorded like any other, and the console marks them "Synthetic sample" in history.

## 2. Run it locally

You need Python 3.11+ (3.14 matches CI) and Node.js 24.

```bash
# Backend (terminal 1)
python -m venv .venv
.venv\Scripts\activate            # macOS/Linux: source .venv/bin/activate
pip install -r requirements-dev.txt
python run.py                      # http://127.0.0.1:5000
```

```bash
# Console (terminal 2)
cd frontend
npm install
npm run dev                        # http://localhost:5173
```

The development configuration keeps history in memory and turns rate limits off. Restarting the server clears the history. To show persistent history, per-user accounts and sign-in, run with PostgreSQL instead ([DATABASE_SETUP.md](DATABASE_SETUP.md), [AUTHENTICATION.md](AUTHENTICATION.md)). The demo itself works the same way in both setups.

For persistent history, `docker compose up -d postgres` starts a local PostgreSQL. The application image and production setup are covered in [DEPLOYMENT.md](DEPLOYMENT.md).

## 3. Before you present

1. Open **Settings** and choose the language (English or العربية) and the theme (dark, light or system). The choice is saved in this browser only.
2. Check that the sidebar shows **API connected**.
3. For a clean start, restart `python run.py` (memory history) so the dashboard begins empty.

## 4. The guided demo (`/demo`)

Open **Guided demo** in the sidebar. You can also reach it from the Message Analyzer or the empty dashboard. Each step shows the sample, its label and what to look for. Click **Run this step** to analyse it now.

| Step | Sample | What it shows |
|---|---|---|
| 1. A suspicious Arabic message | `msg-ar-gulf-otp-theft` (Gulf dialect) | The detected tactics and the Arabic words that matched each one |
| 2. An impersonation attempt | `msg-ar-msa-government-fine` (Modern Standard Arabic) | The impersonation indicator, and the note that naming an organization does not prove the message came from it |
| 3. A legitimate message | `msg-ar-legit-appointment` | How a result with few or no indicators is worded: never as "safe" |
| 4. A suspicious URL | `url-gov-lookalike` | The scored URL indicators and their evidence. The link is analysed offline and never opened |
| 5. A limit worth knowing | `msg-ar-legit-otp-notice` | A legitimate notice that uses code-theft vocabulary. Compare the result with the label: indicators are reasons for caution, not a verdict |

The demo does not guarantee a result. Step 5's legitimate notice may be flagged; [ARABIC_DETECTION.md](ARABIC_DETECTION.md) describes it as a historical false-positive example. Run the analysis to establish the current result.

After the demo, the **Message Analyzer** and **URL Scanner** have a **Load a synthetic sample** menu with every served sample, grouped by label. They also accept any text you paste.

## 5. Talking points that stay accurate

- "Risk indicators, not confirmation." Every result carries `assessment.confirmed_malicious: false`. The system has no threat-intelligence source that could confirm a message or link is malicious.
- Deterministic evidence confidence/strength is an ordinal description of signals, not a calibrated probability. The optional AI provider is separate, and the offline research model does not decide the runtime verdict.
- The earlier rule evaluation used 34 synthetic phishing and 24 legitimate messages: 33/34 and 5/24 flagged respectively ([ARABIC_DETECTION.md](ARABIC_DETECTION.md)). The separate offline Phase 5.5 contrast experiment has a fixed 48-case synthetic test set ([PHASE55.md](../pg_lab/PHASE55.md)). Cite each report and its denominator; neither measures real-world accuracy or verified dialect coverage.
- Arabic coverage: Modern Standard Arabic, Gulf dialect and common Arabizi spellings, through hand-written word lists. Other dialects are covered only where they share those words.

## 6. If something goes wrong

| What you see | Why | What to do |
|---|---|---|
| "Could not load the demo samples" | API down, or (with accounts on) not signed in | Start `python run.py`; sign in |
| A step fails with "Too many requests" | Rate limit reached (production-like settings) | Wait a minute, or run with the development configuration |
| History shows "History is disabled on this server" | `STORE_ANALYSIS_HISTORY=false` | The demo still works; history and dashboard figures stay empty |
| "This step's sample is not served by this backend" | Dataset and console out of step | Use matching backend and console versions |
