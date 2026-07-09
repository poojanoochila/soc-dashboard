from fastapi import APIRouter, Depends, HTTPException
from app.core.security import get_current_user
from app.services.virustotal_service import check_ip, check_domain
from app.models.schemas import VTResult

router = APIRouter(prefix="/vt", tags=["virustotal"])


@router.get("/ip/{ip}", response_model=VTResult)
async def lookup_ip(
    ip: str,
    current_user: dict = Depends(get_current_user),
):
    """Look up an IP address in VirusTotal."""
    result = await check_ip(ip)
    if result is None:
        raise HTTPException(
            status_code=404,
            detail="No VT data found (IP may be private, or VT API key not configured)",
        )
    return VTResult(**{k: result.get(k) for k in VTResult.model_fields})


@router.get("/domain/{domain}", response_model=VTResult)
async def lookup_domain(
    domain: str,
    current_user: dict = Depends(get_current_user),
):
    """Look up a domain in VirusTotal."""
    result = await check_domain(domain)
    if result is None:
        raise HTTPException(
            status_code=404,
            detail="No VT data found (VT API key may not be configured)",
        )
    return VTResult(**{k: result.get(k) for k in VTResult.model_fields})


@router.get("/cache/stats")
async def vt_cache_stats(current_user: dict = Depends(get_current_user)):
    """Return VT cache statistics."""
    from app.core.database import get_db
    db = get_db()
    total = await db.vt_cache.count_documents({})
    malicious = await db.vt_cache.count_documents({"malicious": {"$gt": 0}})
    return {
        "total_cached": total,
        "malicious_count": malicious,
        "clean_count": total - malicious,
    }
