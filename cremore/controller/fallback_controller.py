"""
이 API가 구현하지 않은 /api/v1 경로 controller

main이 맨 마지막에 등록한다. 없는 경로는 404와 경로를 돌려준다
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

from cremore.controller.control_dependency import Person, operator

router = APIRouter()


"""
구현하지 않은 대시보드 경로(모든 메서드)
/api/v1/{path}
"""
@router.api_route("/api/v1/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"], include_in_schema=False)
def not_supported(path: str, _who: Person = Depends(operator)):
    """
    없는 경로는 404와 경로를 돌려준다

    Args:
        path: /api/v1/ 뒤의 경로
        _who: 수행자 (값은 쓰지 않는다)
    """
    raise HTTPException(status_code=404, detail=f"not found: /api/v1/{path}")
