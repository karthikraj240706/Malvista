# MALVISTA

> Don't just detect malware. Understand its intentions.

MALVISTA is an educational **static malware analysis** platform. It reads a suspicious file as data, **never executes it**, and explains what it found and why it matters.

> ⚠️ This is a learning project, not an antivirus. A low score does not prove a file is safe.

## Features

- **Windows executable analysis** (`.exe`, `.dll`, `.sys`, `.scr`, `.bin`): PE structure, sections, entropy, imported APIs, strings and YARA matches
- **Explainable risk score (0–100):** every point is traced to evidence
- **Intent mapping and timeline:** shows what the program appears capable of doing
- **Digital DNA and comparison:** measures how similar two executables are
- **Triage for other files:** extra checks for PDF, HTML and ZIP files
- **Local AI investigator:** answers questions from the saved analysis, with no external AI service
- **PDF reports** for executable analyses
- **History** with investigation IDs, stored in SQLite

## Tech stack

| Layer | Tools |
|---|---|
| Backend | Python, FastAPI, Uvicorn |
| Analysis | pefile, yara-python |
| Database | SQLite |
| Reports | ReportLab |
| ML pipeline | scikit-learn |
| Frontend | HTML, CSS, JavaScript |

## Getting started

Requires Python 3.12 (developed on Windows).

```powershell
git clone https://github.com/karthikraj240706/Malvista.git
cd Malvista
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
uvicorn backend.main:app --reload
```

Open <http://127.0.0.1:8000>. API documentation is at <http://127.0.0.1:8000/docs>.

## Usage

1. Upload a Windows executable on the **Analyze File** page (maximum 20 MB).
2. Read the risk score, findings and timeline.
3. Ask the investigator about the result, or download the PDF report.
4. Use **Compare Samples** to check two files for similarity.

The `tests/` folder has harmless demo files to try.

## Risk bands

| Score | Band |
|---|---|
| 0–19 | Low |
| 20–39 | Guarded |
| 40–59 | Moderate |
| 60–79 | High |
| 80–100 | Critical |

The score is a heuristic, not a probability of infection.

## Running tests

```powershell
python -m unittest discover -s tests
```

## Project structure

```
backend/
  analyzer/      PE, strings, entropy, YARA and triage analysis
  intelligence/  risk score, intent, timeline, explanations
  database/      SQLite history
  ml/            training and prediction code
  reports/       PDF report generator
  main.py        API entry point
frontend/        web pages, CSS and JavaScript
yara_rules/      detection rules
tests/           unit tests and demo files
```

## Safety

- Uploaded files are never run.
- They are saved under random names and deleted after analysis.
- ZIP entries are never extracted.
- Do not expose this app to the public internet. It has no login.

## Limitations

- Static analysis only, so behaviour that appears at run time can be missed.
- The bundled YARA rules are a small demonstration set.
- **Machine learning is not active:** the training code exists, but no dataset or trained model is included.
- Similar files are not necessarily related.

## Author

Karthik Raj
