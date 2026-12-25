from fastapi import APIRouter, Depends, HTTPException

from app.detection.alert_service import run_detection
from app.security import AuthPrincipal, require_auth

router = APIRouter()


@router.post("/run")
def run_detection_api(_principal: AuthPrincipal = Depends(require_auth)):
    try:
        result = run_detection()
        return {
            "status": "success",
            "message": "Detection completed",
            "result": result,
        }
    except Exception as error:
        raise HTTPException(status_code=500, detail=str(error))
