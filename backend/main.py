"""MALVISTA backend entry point."""
from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.responses import Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from backend import config
from backend.analysis_service import run_analysis
from backend.analyzer.similarity_engine import compare_features
from backend.analyzer.triage_assessment import build_assessment
from backend.analyzer.triage_engine import run_triage
from backend.database import db
from backend.intelligence.explanation_engine import SUGGESTED_QUESTIONS, answer_question
from backend.ml.predict import ml_status
from backend.overview import build_overview
from backend.reports.report_generator import build_report
from backend.upload_handler import save_upload, save_upload_any

app = FastAPI(
    title=f"{config.APP_NAME} API",
    version=config.APP_VERSION,
    description="Educational static malware analysis platform. Files are never executed.",
)

db.init_db()


class Question(BaseModel):
    investigation_id: str
    question: str = Field(..., min_length=1, max_length=300)


@app.get("/api/health")
def health():
    # Deliberately exposes no filesystem paths.
    return {
        "app": config.APP_NAME,
        "version": config.APP_VERSION,
        "tagline": config.TAGLINE,
        "status": "ok",
        "max_upload_mb": config.MAX_UPLOAD_MB,
        "notice": "Educational static analyzer. Not an antivirus replacement.",
    }


@app.get("/api/overview")
def overview():
    """Live statistics for the Overview page, counted from the saved investigations."""
    return build_overview()


@app.get("/api/ml/status")
def machine_learning_status():
    """Whether the optional ML classifier is usable. Metrics appear only if a real model card exists."""
    return ml_status()


@app.post("/api/upload")
async def upload_file(file: UploadFile = File(...)):
    path, info = await save_upload(file)
    try:
        result, _features = run_analysis(path, info)  # reads bytes only, never executes the file
    finally:
        path.unlink(missing_ok=True)  # always delete the temporary file
    try:
        investigation_id, created_at = db.save_analysis(result)
    except Exception as exc:  # the analysis is still shown even if it could not be saved
        print("Could not save the analysis:", exc)
        investigation_id, created_at = None, None
    return {**result, "investigation_id": investigation_id, "created_at": created_at}


@app.post("/api/triage")
async def triage_file(file: UploadFile = File(...)):
    """Basic static triage for ANY file type. The file is only read as data and is deleted afterwards."""
    path, info = await save_upload_any(file)
    try:
        result = run_triage(path, info)
    finally:
        path.unlink(missing_ok=True)
    try:
        investigation_id, created_at = db.save_analysis(result)
    except Exception as exc:  # the result is still shown even if it could not be saved
        print("Could not save the triage result:", exc)
        investigation_id, created_at = None, None
    return {**result, "investigation_id": investigation_id, "created_at": created_at}


@app.get("/api/history")
def history(limit: int = Query(100, ge=1, le=500)):
    return {"items": db.list_analyses(limit)}


@app.get("/api/analysis/{investigation_id}")
def get_analysis(investigation_id: str):
    result = db.get_analysis(investigation_id)
    if result is None:
        raise HTTPException(status_code=404, detail="Investigation not found.")
    if result.get("kind") == "triage" and "assessment" not in result:
        try:  # triage results saved before this feature are upgraded on the fly from their stored data
            result["assessment"] = build_assessment(result)
        except Exception as exc:
            print("Could not build the assessment:", exc)
    return result


@app.delete("/api/analysis/{investigation_id}")
def delete_analysis(investigation_id: str):
    if not db.delete_analysis(investigation_id):
        raise HTTPException(status_code=404, detail="Investigation not found.")
    return {"deleted": investigation_id}


@app.get("/api/report/{investigation_id}")
def download_report(investigation_id: str, download: bool = Query(False)):
    """Build a PDF report from a saved analysis. The ID is validated before anything else happens."""
    analysis = db.get_analysis(investigation_id)
    if analysis is None:
        raise HTTPException(status_code=404, detail="Investigation not found.")
    if analysis.get("kind") == "triage":
        raise HTTPException(status_code=400, detail="PDF reports are available for Windows executable analyses only.")
    try:
        pdf = build_report(analysis)
    except Exception as exc:  # details stay in the server terminal, never in the response
        print("Could not build the report:", exc)
        raise HTTPException(status_code=500, detail="Could not build the report.")
    disposition = "attachment" if download else "inline"
    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={"Content-Disposition": f'{disposition}; filename="MALVISTA-{analysis["investigation_id"]}.pdf"'},
    )


@app.get("/api/investigator/questions")
def investigator_questions():
    return {"questions": SUGGESTED_QUESTIONS}


@app.post("/api/investigate")
def investigate(body: Question):
    """Answer a question using only the saved analysis. No external AI service is used."""
    analysis = db.get_analysis(body.investigation_id)
    if analysis is None:
        raise HTTPException(status_code=404, detail="Investigation not found.")
    if analysis.get("kind") == "triage":
        return {
            "intent": "unsupported",
            "title": "Not available for this kind of analysis",
            "answer": [
                "The investigator currently answers questions about Windows executable analyses only. This "
                "investigation is a basic triage of another kind of file. Its score breakdown, findings and "
                "checks are shown on the triage page."
            ],
            "evidence": [],
            "limitations": [],
            "sources": ["Triage results"],
            "answered_by": "MALVISTA local explanation engine",
            "note": "Built only from the saved analysis. No external AI service was used.",
        }
    return answer_question(analysis, body.question)


def _summary(result):
    """The small part of an analysis the comparison page needs."""
    return {
        "file_name": result["file_name"],
        "size_bytes": result["size_bytes"],
        "sha256": result["sha256"],
        "md5": result["md5"],
        "risk": {"score": result["risk"]["score"], "category": result["risk"]["category"]},
        "dna": {
            "id": result["dna"]["id"],
            "sha256": result["dna"]["sha256"],
            "rows": result["dna"]["rows"],
        },
    }


@app.post("/api/compare")
async def compare_files(file_a: UploadFile = File(...), file_b: UploadFile = File(...)):
    path_a, info_a = await save_upload(file_a)
    try:
        path_b, info_b = await save_upload(file_b)
    except Exception:
        path_a.unlink(missing_ok=True)  # never leave the first file behind
        raise
    try:
        result_a, features_a = run_analysis(path_a, info_a)
        result_b, features_b = run_analysis(path_b, info_b)
    finally:
        path_a.unlink(missing_ok=True)
        path_b.unlink(missing_ok=True)
    return {
        "a": _summary(result_a),
        "b": _summary(result_b),
        "similarity": compare_features(features_a, features_b, result_a["dna"]["id"], result_b["dna"]["id"]),
    }


# Mounted last so /api/* routes take priority.
app.mount("/", StaticFiles(directory=config.FRONTEND_DIR, html=True), name="frontend")