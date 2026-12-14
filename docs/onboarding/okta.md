# Okta 연결

Okta 조직의 API 토큰 목록과 선택한 System Log 이벤트를 읽습니다. 연결 자격은 CreMore가 만든 공개 JWK를 등록한 API 서비스 앱입니다. 토큰 값은 가져오지 않습니다.

## 권한

| 선택한 기능 | 앱에 허용할 OAuth scope | 읽는 내용 |
|---|---|---|
| 키 목록(API 토큰) | `okta.apiTokens.read` | 활성 API 토큰 ID·생성/만료/변경 시각·주인 ID |
| 감사(System Log) | `okta.logs.read` | API 토큰 생성·폐기·활성화·변경 이벤트 |

감사를 고르면 키 목록도 함께 켭니다. `okta.users.read`, `okta.groups.read`, `okta.apps.read`는 요구하지 않습니다.

앱의 OAuth scope와 관리자 역할은 별개입니다. 읽기 전용 관리자는 System Log를 볼 수 있지만, Okta 관리자 비교표의 API 토큰 조회는 자기 토큰으로 제한됩니다. 회사 전체 API 토큰을 읽는 서비스 앱의 최소 관리자 역할은 실제 조직에서 확인해야 합니다. 화면의 읽기 전용 관리자 안내만으로 회사 전체 목록이 확인됐다고 판단하지 마세요. 목록 호출의 성공은 조직 전체 토큰이 보인다는 증명이 아닙니다.

## 서비스 앱 등록

1. CreMore의 **연동 서비스**에서 Okta를 고르고 조직 호스트(예: `acme.okta.com`)와 기능을 선택합니다.
2. Okta Admin Console › **Applications and Resources › Applications › Create App Integration › API Services**로 앱을 만듭니다([Okta 문서](https://developer.okta.com/docs/guides/implement-oauth-for-okta-serviceapp/main/)). 앱의 Client ID를 CreMore에 입력하고 키 만들기를 진행합니다. 개인 키는 CreMore가 봉인하며 공개 JWK만 표시합니다.
3. 표시된 공개 JWK를 그 앱의 **General › Client Credentials › Edit › Public key/Private key › Add key**에 등록합니다. 이 연결은 `private_key_jwt`로 조직의 `/oauth2/v1/token`에서 scope별 접근 토큰을 받습니다. 앱이 DPoP를 요구하면 그 증명을 붙입니다.
4. 그 앱의 **Okta API Scopes**에서 선택한 scope마다 **Grant**를 누릅니다. scope를 허용하는 설치 관리자는 Super Admin이어야 하지만, 이것이 수집 앱에도 Super Admin을 주라는 뜻은 아닙니다. **Public client app admins**를 꺼 앱에 Super Admin 역할이 자동으로 붙지 않게 합니다.
5. 조직의 보안 정책에 맞는 앱 관리자 역할을 지정하고, 서로 다른 관리자가 만든 토큰까지 목록에 보이는지 확인합니다.
6. CreMore에서 권한 확인을 실행한 뒤 저장합니다. 키 목록은 `GET /api/v1/api-tokens`, 감사는 `GET /api/v1/logs?limit=1`로 확인합니다.

Okta 관리 콘솔의 메뉴 위치는 판에 따라 달라질 수 있습니다.

## 수집과 조회

키 목록은 하루에 한 번, 선택한 감사는 한 시간에 한 번 수집합니다. 감사의 기본 조회 기간은 최근 7일이며 수집 설정은 1~90일을 받습니다. 매 실행마다 그 기간을 다시 읽고 같은 이벤트 ID는 조회에서 최신 기록 하나로 보입니다.

감사는 `system.api_token.create`, `system.api_token.revoke`, `system.api_token.enable`, `system.api_token.update`만 필터로 요청합니다. `update`는 속도 제한 같은 토큰 설정 변경도 포함합니다. 이벤트의 대상이 API 토큰 하나로 분명하고 그 ID가 토큰 목록의 ID 모양일 때만 목록의 같은 토큰과 잇고 토큰 이름을 남깁니다. 성공한 만들기·지우기만 그 토큰의 생성자·폐기자로 남기며, 발급 목록의 **생성자**에 보입니다. 생성 이벤트는 Okta Mobile 세션 토큰에도 생길 수 있는데, 그런 토큰은 API 토큰 목록에 없으므로 목록 항목에 붙지 않습니다. 행위에 쓴 토큰(`requestApiTokenId`)은 대상으로 쓰지 않습니다. 이벤트 행위자의 `alternateId`는 항상 로그인 이름이라는 보장이 없으며, 없으면 행위자 ID를 쓰고 둘 다 없으면 행위자를 비웁니다(그때는 관계를 만들지 않습니다).

IP 주소, User-Agent, `client`, `debugContext`, 원본 응답은 저장하지 않습니다. 다음 쪽은 같은 조직의 같은 로그 경로만 따릅니다. 권한 거절은 실패로, 페이지·요청 예산이나 잘못된 이벤트는 불완전한 결과로 남습니다. 429는 Okta의 `X-Rate-Limit-Reset` 시각까지 기다렸다가 제한된 횟수 안에서 재개합니다. 늦게 기록된 이벤트나 Okta 보존 기간 밖의 이벤트는 조회에서 빠질 수 있습니다.

연결을 멈추려면 연동 서비스에서 연동을 해제합니다. 수집 기록의 정리·삭제는 [철수 안내](../TEARDOWN.md)를 따르고, Okta 쪽 서비스 앱의 역할·scope·공개키도 직접 회수합니다.

## 공식 문서

- [서비스 앱 OAuth와 관리자 역할](https://developer.okta.com/docs/guides/implement-oauth-for-okta-serviceapp/main/)
- [관리자 역할 비교](https://help.okta.com/oie/en-us/content/topics/security/administrators-admin-comparison.htm)
- [API 토큰 목록](https://developer.okta.com/docs/api/openapi/okta-management/management/tags/apitoken/other/listapitokens)
- [System Log 조회와 페이지 이동](https://developer.okta.com/docs/reference/system-log-query/)
- [이벤트 종류](https://developer.okta.com/docs/reference/api/event-types/)
- [속도 제한 머리글](https://developer.okta.com/docs/reference/rl2-monitor/)
- [Okta Mobile의 API 토큰 생성 이벤트](https://support.okta.com/help/s/article/system-log-events-show-end-users-creating-api-tokens?language=en_US)
