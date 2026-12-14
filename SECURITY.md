# 보안 정책

## 지원하는 판

| 판 | 보안 수정 |
| --- | --- |
| 0.1.x | 지원 |
| 그 이전 | 지원하지 않음 |

보안 수정은 지원하는 판의 다음 릴리스로 냅니다.

## 취약점 신고

취약점은 공개 이슈·토론·PR에 올리지 마세요. 이 저장소의 **Security** 탭에서 **Report a vulnerability**(GitHub 비공개 취약점 신고)로 알려 주세요. 신고 내용은 저장소 관리자만 봅니다.

적어 주시면 확인이 빨라집니다.

- 영향받는 판(릴리스 태그·이미지 digest·커밋)과 설치 방식(Docker Compose·Helm)
- 재현 순서와 필요한 설정·권한
- 예상 영향(무엇을 읽거나 바꿀 수 있는지)

실제 키·토큰·개인정보는 신고에 넣지 마세요. 재현에 필요하면 가짜 값을 씁니다.

## 처리

받은 신고는 최선을 다해 확인하고, 진행 상황은 신고 창에서 알립니다. 응답과 수정 시점은 약속하지 않습니다. 수정판을 낸 뒤 GitHub 보안 권고(Security Advisory)로 알리고, 신고자가 원하면 이름을 밝힙니다.

## 범위

CreMore의 콘솔과 API에는 로그인이 없습니다. 콘솔·API를 사내망 밖(인터넷)에서 닿게 연 설치는 지원하는 배치가 아닙니다. 설계상 신뢰 경계와 다루지 않는 위협은 [위협 모델](docs/THREAT_MODEL.md)에 있습니다.

## English

Please do not report security vulnerabilities through public issues, discussions or pull requests. Use **Security → Report a vulnerability** in this repository (GitHub private vulnerability reporting). Supported version: 0.1.x. Reports are handled on a best-effort basis; no response or fix time is promised.
