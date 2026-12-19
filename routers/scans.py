"""/api/scan endpoints: file malware scan and URL phishing check (FR006, FR007).

The endpoints (POST /api/scan/file, POST /api/scan/url) are added in Step 8.
"""
from fastapi import APIRouter, Depends

from routers.auth import require_user

router = APIRouter(prefix="/api/scan", tags=["scans"], dependencies=[Depends(require_user)])
