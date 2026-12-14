"""배포물 검사·초안 글 검사의 HTTP 입구.

1. 요청 모델과 인증 의존성으로 입력을 확인한다.
2. 서비스가 처리한 결과를 기존 HTTP 형식으로 돌려준다.
3. 라우터 묶음은 main에서 기존 등록 순서를 유지하도록 조립한다.
"""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from cremore.controller.control_dependency import Person, operator
from cremore.controller.dependency import app_context
from cremore.controller.text_request_model import TextBody
from cremore.service import artifact_upload_service, finding_annotation_service

router = APIRouter()
text_check_router = APIRouter()


# 배포물 스캔
# /api/v1/scans/artifact
@router.post("/api/v1/scans/artifact", status_code=202, operation_id="scan_artifact_upload")
async def scan_artifact_upload(request: Request, name: str = Query(..., min_length=1, max_length=256),
                               size: int | None = Query(None, ge=1), who: Person = Depends(operator),
                               ctx=Depends(app_context)) -> dict:
    """
    콘솔에 올린 빌드 파일(본문 그대로)을 흘려 받아 임시 파일에 두고 끝까지 검사하고, 저장은 작업자에게 맡긴다

    Args:
        request: 본문이 파일인 요청 (본문 크기 한도 없이 흘려 받는다)
        name: 파일 이름 (결과 위치의 첫 마디)
        size: 파일 크기 (없으면 Content-Length — 받기 전에 디스크 여유를 본다)
        who: 수행자 (늘 operator)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: {'detections', 'findings', 'complete', 'reason', 'reasons', 'sha256', 'bytes', 'reused'}, 202
    """
    limit = ctx.settings.artifact_max_upload_bytes
    length = request.headers.get("content-length")
    if (length and length.isdigit() and int(length) > limit) or (size is not None and size > limit):
        raise HTTPException(status_code=413, detail="ARTIFACT_UPLOAD_LIMIT")
    gate = ctx.artifact_upload_gate
    if gate.locked():
        raise HTTPException(status_code=429, detail="ARTIFACT_UPLOAD_CONCURRENCY_LIMIT")
    async with gate:
        upload = artifact_upload_service.Upload(str(size) if size else length, max_bytes=limit)
        try:
            try:
                async with asyncio.timeout(ctx.settings.artifact_upload_timeout_seconds):
                    async for chunk in request.stream():
                        upload.write(chunk)
            except TimeoutError as exc:
                raise HTTPException(status_code=408, detail="ARTIFACT_UPLOAD_TIMEOUT") from exc
            return await artifact_upload_service.scan_upload(ctx, upload, name, who.subject)
        finally:
            upload.close()


# 텍스트 스캔
# /api/v1/text-check
@text_check_router.post("/api/v1/text-check")
def text_check(body: TextBody, _who: Person = Depends(operator), ctx=Depends(app_context)) -> dict:
    """
    초안 글 검사: 저장하지 않고 자격증명과 숨는 문자만 본다

    Args:
        body (TextBody): 글 하나 (댓글·초안 검사)
        _who: 수행자 (값은 쓰지 않는다)
        ctx: AppContext (저장소·설정 등 앱 단위 의존성)

    Returns:
        dict: 자격증명이 있는지, 그 종류, 둘 수 없는 문자가 있는지
    """
    return finding_annotation_service.text_check(ctx, body.text)
