"""
격리 설치의 프로세스 권한과 대기열 소유를 명시적으로 확인

이 확인은 설정 실수를 막는다. 프로세스 안의 임의 코드에 대한 경계는 OS 키 마운트, DB 권한, 클라우드 정책이다.
"""
from __future__ import annotations

ROLES = ("mixed", "collector", "control")
# api가 검사한 글의 탐지를 작업자가 저장하는 작업(service/detection_save_service가 이 이름을 쓴다)
DETECTION_SAVE_JOB_KIND = "detection-save"
# 짧은 작업 전용 실행기(check_only)가 맡는 작업: 연동 권한·AWS 역할 확인과 탐지 저장. api가 결과를 기다리는
# 탐지 저장이 긴 수집·검사 뒤에 줄 서지 않게 여기에 둔다
CHECK_JOB_KINDS = ("provider-check", "aws-role-check", DETECTION_SAVE_JOB_KIND)


def _job_kinds(collection_only, check_only):
    """접수와 실행이 같은 작업 종류를 허용하도록 전용 실행기의 범위를 한 곳에서 정한다.

    Args:
        collection_only: 수집 전용 여부.
        check_only: 짧은 작업(권한 확인·탐지 저장) 전용 여부. 수집 전용과 동시에 켜면 거절한다.

    Returns:
        tuple | None: 허용할 작업 종류. 일반 실행기는 None.
    """
    if collection_only and check_only:
        raise ValueError("WORKER_QUEUE_FILTER_CONFLICT")
    if check_only:
        return CHECK_JOB_KINDS
    if collection_only:
        from cremore.engine.coverage import JOB_KIND, METADATA_JOB_KIND

        return (JOB_KIND, METADATA_JOB_KIND)
    return None


def execution_role(settings):
    """
    작업자 실행 역할

    Args:
        settings: 설정 (worker_execution_role·isolated_deployment)

    Returns:
        str: mixed·collector·control. 알 수 없는 값, 격리 설치의 mixed이면 ValueError
    """
    role = getattr(settings, "worker_execution_role", "mixed")
    if role not in ROLES:
        raise ValueError("WORKER_EXECUTION_ROLE_INVALID")
    if getattr(settings, "isolated_deployment", False) and role == "mixed":
        raise ValueError("ISOLATED_WORKER_ROLE_REQUIRED")
    return role


def accepts(repo, job, role, *, collection_only=False, check_only=False):
    """
    이 역할이 작업을 맡을 수 있는지

    Args:
        repo: 저장소
        job: 작업 (없으면 None)
        role: 실행 역할
        collection_only: True면 발급 목록·메타데이터 수집만 허용한다.
        check_only: True면 연동 권한·AWS 역할 확인과 탐지 저장만 허용한다.

    Returns:
        bool: 실행 역할과 전용 실행기의 작업 범위가 모두 허용하는지.
    """
    kinds = _job_kinds(collection_only, check_only)
    allowed = role == "mixed" or (role == "collector" and job is not None)
    if not allowed or kinds is None:
        return allowed
    return job is not None and job.kind in kinds


def job_predicate(jobs, role, *, collection_only=False, check_only=False):
    """
    SQL로 작업을 가져가기(LIMIT) 전에 거는 조건

    Args:
        jobs: 작업 테이블
        role: 실행 역할
        collection_only: True면 발급 목록·메타데이터 수집만 고른다.
        check_only: True면 연동 권한·AWS 역할 확인과 탐지 저장만 고른다.

    Returns:
        SQL 조건: control은 거절하고, 다른 역할은 모든 작업을 고른다. 전용 실행기는 담당 작업 종류만 허용한다.
    """
    from sqlalchemy import false, true

    kinds = _job_kinds(collection_only, check_only)
    if role not in ROLES:
        raise ValueError("WORKER_EXECUTION_ROLE_INVALID")
    if role == "control":
        return false()
    return true() if kinds is None else jobs.c.kind.in_(kinds)
