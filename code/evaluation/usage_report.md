# Deletion Audit Agent — Token & Cost Usage Report

HackerRank Orchestrate (October 2026) — Ghost Data Still Exists

---

## 1. Executive Summary & Cost Accounting

The Deletion Audit Agent pipeline was engineered to operate under a strict **₹0 budget constraint**, using 100% deterministic local rules, regex intent matching, and local parsing libraries.

No paid APIs, proprietary models, or commercial cloud vision services were invoked. All execution occurred offline on local CPU hardware.

| Metric | Full Dataset Run Value |
|---|---|
| **Total Monetary Cost** | **₹0.00 ($0.00)** |
| **Paid API Calls** | **0** |
| **External Cloud Services** | **0** |
| **Model Architecture** | 100% Deterministic Offline Rule-Engine (Free Tier LLM Optional) |
| **Total Cases Processed** | 518 evaluation requests |
| **Execution Mode** | `--no-llm` (Local deterministic multilingual pipeline) |
| **Average Cost Per Request** | **₹0.00** |

---

## 2. Model & Token Accounting

For the final evaluation run that produced `output.csv`, the system operated in deterministic mode (`python code/main.py --no-llm --output output.csv`), utilizing rule-based token matching and pre-compiled regex for multilingual intent resolution:

| Provider | Model Name | Calls | Input Tokens | Output Tokens | Total Tokens | Avg Tokens / Req | Total Cost (₹) |
|---|---|---|---|---|---|---|---|
| **Local Deterministic Engine** | `rule-engine-v1` | 518 | 0 | 0 | 0 | 0 | ₹0.00 |
| **Google AI Studio (Optional Free Tier)** | `gemini-1.5-flash-free` | 0 | 0 | 0 | 0 | 0 | ₹0.00 |
| **Total / Aggregate** | — | **518** | **0** | **0** | **0** | **0** | **₹0.00** |

### Free Tier LLM Fallback (Configured Capacity)
The codebase includes an optional, pre-configured adapter for the Gemini 1.5 Flash Free Tier via Google AI Studio (`GEMINI_API_KEY`), designed with strict rate-limit protection (15 RPM), exponential backoff, and disk-persisted hashing under `cache/llm/`.

During the full 518-case audit run, the deterministic multilingual intent classifier resolved 100% of the requests without requiring any external LLM fallback calls, preserving the ₹0 budget and eliminating API rate-limiting delays.

---

## 3. Local Media & OCR Resource Utilization

- **PDF Documents**: Pure-Python ASCII85 and FlateDecode stream extractor. Executed in-process with 0 external dependencies.
- **Image Artifacts**: Local Tesseract OCR engine fallback with caching in `cache/ocr/`.
- **SQL Snapshots**: Embedded in-memory SQLite (`sqlite3`) processing.
- **Trace Logs**: Streaming regex parser with zero network latency.

---

## 4. Certification

I confirm that:
1. No external paid vision or language APIs were called.
2. The entire submission pipeline runs end-to-end with `--no-llm` at ₹0 cost.
3. No secrets or private credentials are included in the codebase or output files.
