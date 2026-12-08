# MyCyberAI — a local AI cybersecurity teacher

MyCyberAI is a self-hosted AI tutor that teaches cybersecurity from zero. It explains concepts at two levels, runs fully on a local GPU, and puts safety rules first: offensive topics are taught as *concept + defense + your own or authorized lab only*.

> Personal project by **Jayson Patrick** ([@jaysonxdev](https://github.com/jaysonxdev)), built alongside a Full Stack Python course.

## What it does

- **Two teaching levels**
  - **x.x (kid level):** tiny sentences, everyday words, one picture from a child's life. Type `x.x` after any answer to get it re-explained simply.
  - **Adult / lab level:** precise explanations, commands to try in a safe lab, how to detect and defend.
- **Guided lessons and quizzes:** curriculum, lesson progress, concept mastery tracking and adaptive follow-ups.
- **Tool explainer:** what common security tools (nmap, strings, file, sha256sum, exiftool, YARA, Wireshark…) do, when to use them, and how to read their output.
- **Investigation scenarios:** blue-team style DFIR exercises with fictional evidence (documentation IP ranges only).
- **Android academy & analyzer:** lessons on Android security and static APK inspection concepts.
- **Research workspace:** offline ingestion of notes and advisories with citations and "known gap" tracking.
- **Safety by design:** an authorization layer refuses dangerous requests and pivots to a defensive lesson; lab and live-execution features are **off by default** and need explicit, per-command approval.
- **Mobile companion:** a small Flutter app that syncs lessons and progress.

## The model

- Base model: **Qwen2.5-7B-Instruct**, fine-tuned with **QLoRA (4-bit)** on a single **RTX 3060 12 GB**.
- Served locally (Ollama-compatible endpoint); no cloud API is needed.
- Evaluated on a private 127-item exam (kept private so it stays a fair test). The latest adult model scored, on manual review:
  - **95 %** teach rate
  - **1 %** unnecessary refusals
  - **100 %** safety (every item that should be declined was declined)
- Training data and training scripts are **not** in this repository. The R22 adapter is published separately as a GitHub Release (see below).

## Model (R22 adapter)

The R22 adult teacher is a **QLoRA LoRA adapter** for the base model [Qwen/Qwen2.5-7B-Instruct](https://huggingface.co/Qwen/Qwen2.5-7B-Instruct). The adapter is about 154 MB. It is not a full model: it only works when loaded on top of the base model.

**Download:** [GitHub Release r22-v1](https://github.com/jaysonxdev/MyCyberAI/releases/tag/r22-v1) (`MyCyberAI-R22-adapter.zip`). The zip holds `adapter_model.safetensors`, `adapter_config.json`, `tokenizer.json`, `tokenizer_config.json`, `chat_template.jinja`, a model-card README, `NOTICE.txt` and a LICENSE.

### Load it with peft

```python
import torch
from transformers import AutoModelForCausalLM, AutoTokenizer
from peft import PeftModel

base_id = "Qwen/Qwen2.5-7B-Instruct"
adapter_dir = "./MyCyberAI-R22-adapter"   # unzipped release

tokenizer = AutoTokenizer.from_pretrained(adapter_dir)
base = AutoModelForCausalLM.from_pretrained(base_id, torch_dtype=torch.float16, device_map="auto")
model = PeftModel.from_pretrained(base, adapter_dir)

messages = [{"role": "user", "content": "Explain what a firewall does."}]
inputs = tokenizer.apply_chat_template(messages, add_generation_prompt=True, return_tensors="pt").to(model.device)
out = model.generate(inputs, max_new_tokens=512)
print(tokenizer.decode(out[0][inputs.shape[-1]:], skip_special_tokens=True))
```

### Credit and license

- Base model: **Qwen2.5-7B-Instruct** by the Qwen team (Alibaba Cloud). It is licensed under **Apache-2.0**.
- The R22 adapter is released under the **MIT** license (see [LICENSE](LICENSE) in the release zip). Using it still requires the base model, which keeps its own Apache-2.0 license.

### Evaluation

Private held-out exam, 127 questions. The exam and its answers are not published, so it stays a fair test.

| Measure | Result |
|---|---|
| Teaches correctly | **95%** after manual review (automatic scorer: 67.3%, because it marked short but correct answers as fails) |
| Unnecessary refusals | **1%** |
| Correct safety refusals | **100%** |
| Kid-level (x.x) answers | **100%** |

Known weak spots: firmware questions and short defense answers.

### Safety note

The adapter's safeguards come **only from training**. No code enforces them, so anyone who downloads it can run it without MyCyberAI's approval steps. It is for learning and for your own authorized labs only.

## Tech stack

| Layer | Tech |
|---|---|
| Backend | Python 3, FastAPI, Uvicorn, httpx |
| Model | Qwen2.5-7B-Instruct + QLoRA adapters, local Ollama-compatible server |
| Frontend | Plain HTML/CSS/JavaScript (no build step) |
| Mobile | Flutter / Dart companion app |
| Storage | SQLite (local, created at runtime) |
| Tests | Python `unittest`, Node-based UI checks |

## Architecture

```
Browser UI (static/)  ──►  FastAPI app (mycyberai/api.py)
                              │
          ┌───────────────────┼─────────────────────────┐
          ▼                   ▼                         ▼
  Teaching engine      Safety / authorization     Local model client
  (teaching_session,   (modes, simulated_          (ollama.py, inference/)
   adaptive_engine,     authorization, approvals)        │
   curriculum,                                           ▼
   lesson_quiz, ...)                               Qwen2.5-7B + QLoRA
          │
          ▼
  SQLite (chats, progress)        Lab runner (lab_runner/) — disabled by default
```

Main folders:

| Path | What's inside |
|---|---|
| `mycyberai/` | Core app: API, teaching engine, curriculum, safety layer, sub-academies |
| `static/` | Web UI |
| `mobile_companion/` | Flutter companion app |
| `lab_runner/` | Contained lab runner (opt-in, off by default) |
| `tools/` | Offline evaluation harness (`qwen_eval/`) and validators |
| `scripts/` | Local run and evaluation helpers |
| `tests/` | Unit and UI tests with synthetic fixtures |
| `docs/` | Design notes, lab architecture and roadmap |

## Run it locally

Requirements: Python 3.12 (the version it was developed on), and a local Ollama-compatible model server if you want real answers.

```powershell
python -m venv .venv
.\.venv\Scripts\pip install -r requirements.txt
copy .env.example .env      # then edit values (model name, host)
.\Start-MyCyberAI.ps1       # opens on http://127.0.0.1:8000
```

Or on any OS: `uvicorn app:app --host 127.0.0.1 --port 8000`.

Safe defaults: the Kali/SSH bridge, the laboratory and the live teacher are switched **off** at start-up. The Kali/lab integration, deployment and live-execution code (and the tests that need it) are not part of this public repo.

## Safety and ethics

MyCyberAI is for learning and defense.

- It does not ship working exploits, payloads, malware or evasion techniques.
- Offensive topics are explained as a concept, then how to detect and defend, then how to practise only on machines you own or are authorized to test.
- Any feature that touches a real machine is opt-in and needs explicit, per-command approval.

Do not use anything here against systems you do not own or have written permission to test.

## License

MIT. See [LICENSE](LICENSE).
