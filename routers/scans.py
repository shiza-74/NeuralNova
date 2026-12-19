"""/api/scan endpoints: file malware scan (FR006, MOD-04) and URL phishing check (FR007, MOD-05).

* POST /api/scan/file          multipart upload "file" (max 32 MB) + optional "upload_unknown"
* POST /api/scan/url           {"url": "..."}
* GET  /api/scan/files         latest file scans
* GET  /api/scan/urls          latest URL checks
Rate limit on the scan endpoints: 100 requests per minute per IP (SDD 6).
Every result is saved in MongoDB (collections scans / urls) and written to the system log.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, File, Form, Query, Request, UploadFile
from pydantic import BaseModel, Field

from modules.malware import MAX_FILE_BYTES, MalwareError
from modules.phishing import MAX_URL_LENGTH, PhishingError
from routers.auth import require_user
from routers.common import ApiError, get_db, limiter, ok

router = APIRouter(prefix="/api/scan", tags=["scans"], dependencies=[Depends(require_user)])

MALWARE_STATUS = {"NO_API_KEY": 503, "INVALID_API_KEY": 502, "FILE_TOO_LARGE": 413, "FILE_EMPTY": 400,
                  "FILE_TYPE_NOT_ALLOWED": 415, "QUOTA_EXCEEDED": 429, "VIRUSTOTAL_UNAVAILABLE": 502}
PHISHING_STATUS = {"INVALID_URL": 400, "MODEL_MISSING": 503}


class UrlRequest(BaseModel):
    url: str = Field(min_length=1, max_length=MAX_URL_LENGTH, examples=["http://paypal-login-verify.xyz/signin"])


def get_scanner(request: Request):
    return request.app.state.malware_scanner


def get_phishing(request: Request):
    return request.app.state.phishing_detector


@router.post("/file")
@limiter.limit("100/minute")
def scan_file(request: Request, file: UploadFile = File(..., description="File to check (max 32 MB)"),
              upload_unknown: bool = Form(False, description="Upload the file to VirusTotal if it has never been "
                                                             "seen there (the file becomes visible to VirusTotal)"),
              db=Depends(get_db), scanner=Depends(get_scanner)):
    content = file.file.read(MAX_FILE_BYTES + 1)        # never read more than the limit + 1 byte
    try:
        result = scanner.scan(file.filename or "file", content, upload_unknown=upload_unknown)
    except MalwareError as exc:
        db.log_event("file_scan_failed", str(exc), level="WARNING", code=exc.code,
                     file_name=(file.filename or "")[:255])
        raise ApiError(MALWARE_STATUS.get(exc.code, 500), exc.code, str(exc))
    data = result.to_dict()
    data["id"] = db.save_scan(result.file_name, result.sha256, result.verdict, result.engine_hits,
                              result.total_engines, result.vt_report_url, md5=result.md5, size=result.size,
                              suspicious_hits=result.suspicious_hits, source=result.source, details=result.details)
    db.log_event("file_scanned", f"{result.file_name}: {result.verdict}",
                 level="WARNING" if result.verdict in ("Malicious", "Suspicious") else "INFO",
                 sha256=result.sha256, verdict=result.verdict, engine_hits=result.engine_hits)
    return ok(data)


@router.post("/url")
@limiter.limit("100/minute")
def scan_url(request: Request, body: UrlRequest, db=Depends(get_db), detector=Depends(get_phishing)):
    try:
        result = detector.check(body.url)
    except PhishingError as exc:
        raise ApiError(PHISHING_STATUS.get(exc.code, 500), exc.code, str(exc))
    data = result.to_dict()
    data["id"] = db.save_url_check(result.url, result.verdict, result.confidence, result.source,
                                   phishing_probability=result.phishing_probability, details=result.details)
    db.log_event("url_checked", f"{result.url[:200]}: {result.verdict}",
                 level="WARNING" if result.verdict == "Phishing" else "INFO",
                 verdict=result.verdict, confidence=round(result.confidence, 4), source=result.source)
    return ok(data)


@router.get("/files")
def list_file_scans(limit: int = Query(50, ge=1, le=500), db=Depends(get_db)):
    return ok(db.get_scans(limit=limit))


@router.get("/urls")
def list_url_checks(limit: int = Query(50, ge=1, le=500), db=Depends(get_db)):
    return ok(db.get_url_checks(limit=limit))
