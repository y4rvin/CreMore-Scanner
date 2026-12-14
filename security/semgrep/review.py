"""원문 보고서를 보존하고, 코드가 그대로인 검토 항목만 CI에서 구분한다."""

import argparse
import hashlib
import json
import os
from collections import Counter
from pathlib import Path

DISPOSITIONS = {"false_positive", "duplicate", "example", "deployment_condition"}


def evaluate(report: dict, reviewed: dict, root: Path, scan_exit: int) -> dict:
    """새 탐지, 분석 실패, 바뀐 검토 근거가 있으면 실패를 반환한다."""
    if reviewed["schema_version"] != 1 or report["version"] != reviewed["semgrep_version"]:
        raise ValueError("검토 형식 또는 도구 버전이 달라 재검토가 필요합니다")
    results, errors, scanned = report["results"], report["errors"], report["paths"]["scanned"]
    if not all(isinstance(value, list) for value in (results, errors, scanned)) or not scanned:
        raise ValueError("보고서 형식 또는 분석 대상이 올바르지 않습니다")
    entries = {}
    for entry in reviewed["findings"]:
        key = (entry["rule"], entry["path"], entry["line"], entry["end_line"])
        if key in entries or entry["disposition"] not in DISPOSITIONS:
            raise ValueError("검토 항목이 중복되거나 판정이 올바르지 않습니다")
        if not entry["reason"] or entry["path"] not in entry["sources"]:
            raise ValueError("검토 사유 또는 원본 코드 근거가 없습니다")
        entries[key] = entry

    # 파일 전체의 지문을 비교해 같은 줄에 남은 탐지도 코드가 바뀌면 다시 검토한다.
    checked = {}

    def unchanged(relative: str) -> bool:
        if relative not in checked:
            path = root / relative
            if path.is_symlink() or not path.resolve().is_relative_to(root.resolve()):
                raise ValueError("검토 파일이 저장소 경계를 벗어났습니다")
            checked[relative] = (
                "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest() == reviewed["files"][relative]
            )
        return checked[relative]

    counts = Counter()
    seen = Counter()
    for result in results:
        key = (result["check_id"], result["path"], result["start"]["line"], result["end"]["line"])
        entry = entries.get(key)
        seen[key] += 1
        if (
            entry is None
            or seen[key] > 1
            or result["path"] not in scanned
            or not all(unchanged(source) for source in entry["sources"])
        ):
            counts["unreviewed"] += 1
        else:
            counts[entry["disposition"]] += 1

    # --error의 탐지 종료(1)만 판정으로 처리한다. 다른 도구 실패와 모든 파싱 오류는 막는다.
    valid_exit = scan_exit == (1 if results else 0)
    return {
        "passed": valid_exit and not errors and not counts["unreviewed"],
        "findings": len(results),
        "errors": len(errors),
        "targets": len(scanned),
        "counts": counts,
    }


def main() -> int:
    """CI 요약에는 원문 건수와 판정을 함께 남기며 비밀이나 소스 본문은 출력하지 않는다."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--scan-exit", type=int, required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    try:
        report = json.loads(args.report.read_text(encoding="utf-8"))
        reviewed = json.loads((root / "security/semgrep/reviewed.json").read_text(encoding="utf-8"))
        result = evaluate(report, reviewed, root, args.scan_exit)
    except (OSError, ValueError, KeyError, TypeError):
        print("Semgrep 판정 실패: 보고서·검토 목록·근거 파일을 확인하세요.")
        return 2
    counts = result["counts"]
    summary = (
        f"Semgrep CE: 탐지 **{result['findings']}건**, 스캔 오류 **{result['errors']}건**, "
        f"분석 파일 **{result['targets']}개**.\n\n"
        f"검토 일치: 오탐 {counts['false_positive']}, 중복 {counts['duplicate']}, "
        f"예제 {counts['example']}, 배포 조건 {counts['deployment_condition']}. "
        f"미검토·근거 변경 **{counts['unreviewed']}건**.\n\n"
        "배포 조건 항목은 실서버 안전 판정이 아닙니다. 해당 검토 사유의 실제 설치 조건·네트워크 경계를 확인하세요.\n\n"
        "원문: `semgrep-report/semgrep-results.json`. 판정 근거: `security/semgrep/reviewed.json`.\n\n"
        f"CI 판정: **{'통과' if result['passed'] else '실패'}**.\n"
    )
    print(summary)
    if counts["deployment_condition"]:
        print("::warning::해당 검토 사유의 실제 설치 조건·네트워크 경계는 미확인입니다.")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as output:
            output.write(summary)
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
