# 서버 인증서와 클라우드 기본 신원

인증서 요청 → 회사 서명 → 클라우드 신뢰 → 서명 도우미 → 설치 → 연결 → 확인의 7단계입니다.

사내 서버에는 클라우드가 주는 인스턴스 역할이 없습니다. CreMore는 회사 PKI가 낸 **서버 인증서**로 AWS·GCP의 임시 자격을 받습니다. 인증서는 수집 쪽 하나입니다.

| 인증서 | 쓰는 곳 | 하는 일 |
|---|---|---|
| 수집 쪽 | 관리 서버의 api·worker | 읽기: 계정·키 목록 수집(AWS IAM Roles Anywhere, GCP Workload Identity Federation) |

클라우드의 신뢰 정책은 인증서 주체(CN)가 수집 쪽 CN인 인증서만 받습니다.

## 인증서 조건

AWS와 GCP가 함께 받는 조건입니다.

- 끝 개체 인증서(CA가 아님), 회사 CA까지 사슬
- 키: RSA 2048 이상 또는 EC P-256(수집 쪽은 P-384도 됩니다)
- 서명: SHA-256 이상
- 키 쓰임 `digitalSignature`, 확장 키 쓰임 `clientAuth`
- 주체: CN `cremore-collector.<설치 이름>`, 같은 뜻의 SAN URI `spiffe://<회사 도메인>/cremore/collector`. 회사 규칙이 따로 있으면 그 CN을 `CREMORE_SERVER_IDENTITY_CN`에 적습니다
- 개인키 파일은 그 서비스 사용자만 읽게(VM은 0400 또는 0600, Kubernetes Secret은 0440 — Pod 그룹만). 다른 사용자가 읽을 수 있으면 쓰지 않습니다
- 유효 기간은 짧게(30~90일 권장), 자동 갱신

## 갱신

| 환경 | 발급·갱신 | 설정 값(`renewal`) |
|---|---|---|
| Kubernetes | cert-manager `Certificate`(회사 CA 발급자·사내 ACME·회사 PKI 연동 발급자). Vault PKI 발급자는 쓰지 않습니다 | `cert_manager` |
| VM | 회사 PKI의 자동 갱신 도구가 정해진 경로의 파일을 원자적으로 바꿉니다 | `company_pki` |
| 도구 없음 | 관리자가 파일을 넣습니다 | `manual` |

CreMore는 인증서·키를 쓸 때마다 파일에서 다시 읽습니다. 파일을 바꾸면 다시 시작하지 않아도 다음 사용부터 새 인증서입니다. 남은 기간이 전체 유효 기간의 1/3보다 적으면 설치 진단이 "갱신 임박"으로, 지나면 "만료"로 알립니다(cert-manager 기본 갱신 시점과 같아 제때 갱신되면 알림이 뜨지 않습니다).

## AWS — IAM Roles Anywhere

설치 담당이 저장소 폴더에서 명령 넷(1·4·5·7)을 차례로 돌리고, 그 사이에 회사 PKI 팀과 AWS 관리자가 한 번씩 일합니다. 명령은 다음에 할 일과 값을 채운 명령을 그대로 보여 줍니다. 서버를 나눈 설치는 관리 서버(수집 쪽)에서 1·5·7을 돌립니다.

| 단계 | 누가 | 할 일 | 예상 시간 |
|---|---|---|---|
| 1 | 설치 담당 | 키와 CSR 만들기 | 2분 |
| 2 | 회사 PKI 팀 | CSR 서명 | 회사 절차(자동 발급이면 10분) |
| 3 | AWS 관리자 | 보안 계정 스택 | 15분 |
| 4 | 설치 담당 | 서명 도우미 받기 | 2분 |
| 5 | 설치 담당 | 설치(파일·권한·`.env`) | 2분 |
| 6 | AWS 관리자 | 계정마다 역할(StackSet) | 15분 |
| 7 | 설치 담당 | 시작하고 점검 | 5분 |

1. **키와 CSR(설치 담당).** 역할마다 이 서버에서 개인키(EC P-256)를 만들고 CSR을 냅니다. 개인키는 서버 밖으로 나가지 않고 서비스 사용자(`.env`의 `CREMORE_UID`, 없으면 이미지 기본 사용자 65532 — Compose의 `user:`와 같은 규칙)만 읽습니다.

   ```sh
   docker compose -f deploy/compose/setup.yml run --rm setup cremore-setup /project --identity request \
     --domain corp.example --region ap-northeast-2 --organization-id o-xxxxxxxxxx
   ```

   CN은 `cremore-collector.<설치 이름>`(`--install-name`, 기본은 도메인), SAN URI는 `spiffe://<도메인>/cremore/collector`입니다. 결과: `secrets/identity/collector.csr`. 데모처럼 회사 PKI가 없을 때만 `--test-ca`를 붙이면 이 서버가 시험 CA를 만들어 바로 서명합니다(CA 개인키가 설치 서버에 남으므로 운영에는 쓰지 않습니다).
2. **CSR 서명(회사 PKI 팀).** CSR을 클라이언트 인증서로 서명합니다: 키 쓰임 `digitalSignature`, 확장 키 쓰임 `clientAuth`, CA 아님, SHA-256 이상, 90일 이하. 돌려줄 파일은 `secrets/identity/collector.crt`(인증서 다음에 중간 CA를 차례로)와 AWS가 믿을 CA 사슬 `secrets/identity/ca-bundle.pem`입니다. Kubernetes는 cert-manager와 회사 발급자가 이 단계를 대신합니다(아래 Kubernetes).
3. **보안 계정 스택(AWS 관리자).** 1이 보여 준 두 명령을 같은 판의 저장소 폴더에서 돌립니다(`ca-bundle.pem`을 그 폴더의 `secrets/identity/`에 둡니다). 첫 명령이 [`roles-anywhere-security-account.yaml`](../../deploy/cloudformation/roles-anywhere-security-account.yaml)을 배포하고, 둘째가 그 출력을 `secrets/identity/stack-outputs.json`에 씁니다 — 이 파일을 설치 서버의 같은 자리에 둡니다.

   ```sh
   aws cloudformation deploy --region ap-northeast-2 --stack-name cremore-roles-anywhere \
     --template-file deploy/cloudformation/roles-anywhere-security-account.yaml --capabilities CAPABILITY_NAMED_IAM \
     --parameter-overrides "CompanyCaBundle=$(cat secrets/identity/ca-bundle.pem)" \
     CollectorCommonName=cremore-collector.corp.example OrganizationId=o-xxxxxxxxxx
   aws cloudformation describe-stacks --region ap-northeast-2 --stack-name cremore-roles-anywhere \
     --query 'Stacks[0].Outputs' --output json > secrets/identity/stack-outputs.json
   ```

   이미 배포한 스택은 같은 명령이 변경 세트로 갱신합니다(자원을 바꿔 만들지 않습니다). 손으로 붙였던 신뢰·권한과 같은 이름의 인라인 정책(`read-organization` 등)은 템플릿 값으로 덮이므로 따로 지우지 않습니다.

   스택은 trust anchor 하나(회사 CA 묶음), 수집 기본 역할 `CreMoreCollectorBase`와 그 profile을 만듭니다. 기본 역할의 신뢰 정책은 `aws:PrincipalTag/x509Subject/CN`이 그 역할의 CN인 인증서만 받고, 조직 안의 계정마다 역할만 넘겨받습니다. Roles Anywhere 세션의 원천 신원(인증서 CN)과 세션 태그(`x509Subject`·`x509Issuer`·`x509SAN`)는 넘겨받은 계정 역할 세션에도 이어지므로, 기본 역할의 권한과 계정 역할의 신뢰 정책 모두 `sts:AssumeRole`·`sts:SetSourceIdentity`·`sts:TagSession`을 허락합니다. `sts:ExternalId` 조건은 `sts:AssumeRole`에만 있는 키라 계정 역할의 신뢰 정책은 `sts:AssumeRole`(ExternalId·조직 ID)과 `sts:SetSourceIdentity`·`sts:TagSession`(조직 ID)을 다른 문장으로 둡니다([역할 사슬의 원천 신원](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_monitor.html), [세션 태그](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_session-tags.html), [STS 작업별 조건 키](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awssecuritytokenservice.html)). 보안 계정이 Organizations 관리 계정이거나 위임 관리자이면 매개변수 `EnableOrganizationsRead`(기본 `true`)가 수집 기본 역할에 조직 읽기(`DescribeOrganization`·`DescribeAccount`·`ListAccounts`·`ListAccountsForParent`·`ListOrganizationalUnitsForParent`·`ListRoots`)를 주어 콘솔의 대상 불러오기가 조직 계정을 읽습니다. 위임 관리자는 관리 계정이 이 읽기 작업을 그 계정에 넘기는 리소스 기반 위임 정책을 둡니다([Organizations 위임 관리자](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_delegate_policies.html), [위임 정책 예](https://docs.aws.amazon.com/organizations/latest/userguide/security_iam_resource-based-policy-examples.html)). 둘 다 아니면 `false`로 두고 계정 ID로 직접 연결합니다.
4. **서명 도우미(설치 담당).** 수집 쪽(api·worker)은 AWS가 공개한 서명 도우미 [1.8.6](https://docs.aws.amazon.com/rolesanywhere/latest/userguide/credential-helper.html)으로 임시 자격을 받습니다. 이 서버의 CPU에 맞는 파일을 받습니다 — 1이 이 서버에 맞는 명령을 보여 줍니다.

   | CPU | 받는 주소 | SHA-256 |
   |---|---|---|
   | x86-64 | `https://rolesanywhere.amazonaws.com/releases/1.8.6/X86_64/Linux/Amzn2023/aws_signing_helper` | `3553fdc515e5682541a9ebdd37031ec7f461169aa13ccbb6fbd5b7259644113d` |
   | Aarch64 | `https://rolesanywhere.amazonaws.com/releases/1.8.6/Aarch64/Linux/Amzn2023/aws_signing_helper` | `b8a1800a9f483674a376170e1eabc0796a4ad3b7ac048670de9346975e9925dc` |

   ```sh
   curl -fsSLo secrets/identity/aws_signing_helper https://rolesanywhere.amazonaws.com/releases/1.8.6/X86_64/Linux/Amzn2023/aws_signing_helper
   ```

   설치 서버가 인터넷에 닿지 않으면(폐쇄망) 닿는 PC에서 같은 주소로 받아 SHA-256을 대조한 뒤 이 자리에 복사합니다. 5가 해시를 다시 대조하고, 다르면 설치하지 않습니다.
5. **설치(설치 담당).** 받은 인증서·사슬·스택 출력·도우미를 확인하고, 서비스가 마운트할 폴더(`secrets/identity/collector`)의 파일·주인·권한(폴더 0500·키 0400은 서비스 사용자, 나머지 root 0444, 도우미 root 0555)과 `.env`(`AWS_ROLES_ANYWHERE_DIRECTORY`·`AWS_SIGNING_HELPER_PATH`·overlay를 더한 `COMPOSE_FILE`)를 맞춥니다. 빠진 것이 있으면 아무것도 바꾸지 않고 무엇을 어떻게 할지 보입니다.

   ```sh
   docker compose -f deploy/compose/setup.yml run --rm setup cremore-setup /project --identity install
   ```

   인증서를 갱신할 때도 같습니다: 새 인증서를 `<역할>.crt`에 두고 이 명령을 다시 돌리면 파일을 원자적으로 바꾸고, 서비스는 다시 시작하지 않아도 다음 세션부터 새 인증서를 씁니다. Kubernetes 값(`secrets/identity/helm-values.yaml`)도 같은 ARN으로 씁니다.
6. **계정마다 역할(AWS 관리자).** 콘솔은 서비스를 띄워야 열리므로 먼저 `docker compose up -d`(7의 첫 명령)를 돌립니다. 콘솔 **연동 서비스 → 연동 서비스 추가 → AWS**에서 기능을 고르고 **서버 신원 승인** → **인증 확인**을 누르면 계정마다 **역할 설정값 복사**(StackSet·스택 명령)와 **Terraform 받기**가 나옵니다. 그 명령으로 [계정 역할 템플릿](../../deploy/cloudformation/member-account-role.yaml)을 배포한 뒤 **권한 확인** → **저장**합니다. `CollectorBaseRoleArn`은 3의 출력(5가 보여 줍니다), `ExternalId`는 콘솔 값입니다. 처음이면 Organizations에서 StackSets 신뢰할 수 있는 액세스를 켭니다.
7. **시작하고 점검(설치 담당).**

   ```sh
   docker compose up -d
   sh ./install.sh --check      # Windows: powershell -ExecutionPolicy Bypass -File .\install.ps1 -Check
   ```

   점검 줄마다 고칠 방법이 그 아래(`  -> …`)에 나옵니다. 6을 하기 전이면 `TODO AWS_MEMBER_ROLE_UNSET`이 나오고, 6 뒤에 다시 돌리면 `AWS_MEMBER_ROLE_ASSUMED`입니다. 띄운 CreMore가 쓰는 콘솔·API 포트는 `PORT_IN_USE`로 보지 않습니다. 서버 기본 신원 줄은 둘로 나뉩니다.
   - 파일(망 없는 setup 컨테이너): `IDENTITY_CERT_MISSING`·`SERVER_CERT_*`(만료·`clientAuth`·CN)·`IDENTITY_CERT_CHAIN_BROKEN`·`AWS_HELPER_MISSING`·`AWS_HELPER_UNVERIFIED`·`AWS_STACK_OUTPUTS_MISSING`·`IDENTITY_FILE_PERMISSIONS`(주인·권한)·`IDENTITY_NOT_INSTALLED`(`.env`).
   - AWS(관리 서버 컨테이너): `AWS_COLLECTOR_SESSION_READY <STS 신원>`(수집 기본 역할 세션), `AWS_MEMBER_ROLE_ASSUMED`(콘솔에 등록한 계정의 수집 역할 하나를 넘겨받음). 원천 신원·세션 태그 거절은 `AWS_MEMBER_ROLE_SESSION_TAGS`로, 갱신할 스택(보안 계정 또는 계정 역할)을 이름으로 알려 줍니다.

**나가는 길.** 회사 송신 프록시만 열린 망이면 관리 서버에서 `rolesanywhere.<지역>.amazonaws.com`·`sts.<지역>.amazonaws.com`(트러스트 앵커 지역)과, 콘솔·작업자의 서버 신원 확인이 부르는 `sts.<AWS_REGION>.amazonaws.com`(설치 설정 `AWS_REGION`, 기본 `us-east-1`)·`iam.amazonaws.com`을 엽니다. 뒤의 둘이 막히면 점검의 `AWS_COLLECTOR_SESSION_READY`는 OK여도 콘솔은 "임시 자격을 새로 받지 못했습니다"를 보입니다. 같은 주소가 도입 전 점검과 콘솔의 허용 주소 목록(CSV)에 나옵니다. 수집 쪽 도우미는 `HTTPS_PROXY`가 있으면 그 프록시로 나갑니다(`--with-proxy`, `NO_PROXY`에 든 주소면 직접). 도우미를 받는 4는 받는 PC에서 `rolesanywhere.amazonaws.com`이 열려 있어야 합니다([나가는 길](../NETWORK.md)).

## GCP — Workload Identity Federation(X.509)

GCP 쪽 1·2는 [GCP 공식 안내(X.509 인증서로 워크로드 ID 연합)](https://docs.cloud.google.com/iam/docs/workload-identity-federation-with-x509-certificates)의 신뢰 저장소·풀·신원 공급자 만들기와 서비스 계정 가장 순서와 같습니다. 콘솔의 Google Cloud 연결 창은 설치 진단 결과에 맞춰 이 가운데 남은 할 일 한 줄을 보입니다.

1. 조직 수준 워크로드 ID 풀에 X.509 신원 공급자(provider)를 만들고 회사 CA를 신뢰 저장소로 넣습니다. 속성 대응은 `google.subject = assertion.subject.dn.cn`, 조건으로 수집 쪽 CN만 받습니다.
2. 수집 서비스 계정에 그 풀의 주체가 가장(`roles/iam.workloadIdentityUser`)할 수 있게 합니다.
3. 관리 서버: 수집 쪽 인증서 폴더를 `SERVER_IDENTITY_DIRECTORY`, 신원 공급자 이름(`//iam.googleapis.com/projects/<번호>/locations/global/workloadIdentityPools/<풀>/providers/<이름>`)을 `GCP_X509_AUDIENCE`, 서비스 계정 이메일을 `GCP_X509_SERVICE_ACCOUNT`에 적고 `gcp-x509.yml`을 더합니다. AWS와 같은 인증서를 쓰면 `SERVER_IDENTITY_DIRECTORY`를 Roles Anywhere 폴더와 같은 폴더로 둡니다.
4. 회사 송신 프록시에서 `sts.mtls.googleapis.com`·`iamcredentials.googleapis.com`을 엽니다(관리 서버). mTLS라 프록시가 TLS를 검사하면 이 두 주소는 검사에서 뺍니다.

## Kubernetes

Compose의 1~7과 같은 결과·같은 점검입니다. 차이는 인증서를 cert-manager가 내고, 도우미를 initContainer가 받고, 점검을 `helm test`가 돌린다는 것입니다.

| 단계 | 누가 | 할 일 | 예상 시간 |
|---|---|---|---|
| 1 | 설치 담당 | 인증서 값(회사 발급자 또는 Secret) | 5분 |
| 2 | AWS 관리자 | 보안 계정 스택(Compose 3과 같은 명령) | 15분 |
| 3 | 설치 담당 | ARN·도우미 값 적고 설치 | 5분 |
| 4 | AWS 관리자 | 계정마다 역할(Compose 6과 같다) | 15분 |
| 5 | 설치 담당 | `helm test`로 점검 | 5분 |

1. **인증서(설치 담당).** `my-values.yaml`의 `serverIdentity`에 `installName`·`spiffeDomain`, `collector.enabled: true`를 적습니다. 회사 cert-manager 발급자가 있으면 `issuerRef`에 적습니다 — 차트가 `Certificate`(EC P-256·PKCS#8·`client auth`, CN·SAN URI는 Compose와 같은 규칙)를 만들어 키는 클러스터 밖으로 나가지 않습니다. 발급자가 없으면 Compose 1·2처럼 `--identity request`로 키·CSR을 만들어 회사 PKI 서명을 받은 뒤 같은 이름의 Secret을 만듭니다: `kubectl -n cremore create secret tls cremore-collector-identity --cert=secrets/identity/collector.crt --key=secrets/identity/collector/private.pem`. 차트는 Secret을 0440(Pod 그룹만)으로 수집 쪽(api·worker)에만 붙입니다.
2. **보안 계정 스택(AWS 관리자).** Compose 3과 같은 두 명령입니다. `CompanyCaBundle`은 1의 회사 발급자가 서명하는 CA 사슬입니다.
3. **ARN·도우미 값과 설치(설치 담당).** `stack-outputs.json`의 수집 쪽 세 출력을 적습니다(Compose 5를 돌렸다면 `secrets/identity/helm-values.yaml`이 같은 값입니다).

   ```yaml
   serverIdentity:
     collector:
       rolesAnywhere: {trustAnchorArn: <TrustAnchorArn>, profileArn: <CollectorProfileArn>, roleArn: <CollectorBaseRoleArn>}
   ```

   수집 쪽 `roleArn`을 적으면 api·worker의 initContainer가 서명 도우미를 `serverIdentity.signingHelper.url`(기본 AWS 공식 x86-64 1.8.6)에서 관리 구역의 송신 프록시(`management.egressProxy`)로 받아 `serverIdentity.signingHelper.sha256`과 대조하고, 다르면 Pod가 시작하지 않습니다. 노드가 Aarch64면 위 표의 Aarch64 주소·해시를, 폐쇄망이면 같은 파일을 둔 회사 미러 주소(https)를 적습니다. 미러는 `noProxy`에 든 사내 주소면 프록시 없이 직접 받고, 그 인증서의 회사 CA는 관리 Secret의 `PRIVATE_CA`에 둡니다. `networkPolicy.managementEgress`가 그 주소(또는 회사 송신 프록시)로 나가게 둡니다. Pod가 `Init:Error`면 `kubectl -n cremore logs deploy/api -c signing-helper`가 까닭을 한 줄로 보입니다: `AWS_HELPER_UNVERIFIED`(받은 파일의 SHA-256이 `sha256`과 다름 — 노드 CPU에 맞는 주소·해시인지), `AWS_HELPER_DOWNLOAD_FAILED`(주소·송신 길·미러의 회사 CA). 그다음 `helm upgrade --install`(사내 설치 안내의 명령)을 돌립니다.
4. **계정마다 역할(AWS 관리자).** Compose 6과 같습니다.
5. **점검(설치 담당).**

   ```sh
   helm test cremore -n cremore
   kubectl -n cremore logs preflight
   ```

   관리 구역에서 Compose `install.sh --check`의 관리 서버 몫과 같은 점검(`python -m cremore.main_preflight`)을 같은 마운트·같은 도우미로 돌립니다: DB TLS·회사 CA·수집 쪽 인증서·허용 주소·`AWS_COLLECTOR_SESSION_READY`·`AWS_MEMBER_ROLE_ASSUMED`. 줄 아래 고칠 방법도 같습니다. FAIL이 있으면 `helm test`가 실패합니다.

## 확인

운영 상태 현황의 설치 진단에 세 항목이 보입니다: 수집 쪽 인증서, AWS 기본 신원(마지막으로 받은 시각, 실패했으면 그 까닭과 할 일 한 줄), GCP 기본 신원. AWS 실패의 할 일은 AWS 공식 안내의 조건을 따릅니다: 서명 도우미의 받는 주소·SHA-256과 `--with-proxy`·`HTTPS_PROXY`([서명 도우미](https://docs.aws.amazon.com/rolesanywhere/latest/userguide/credential-helper.html)), 끝 개체 인증서 조건·신뢰 앵커의 CA·역할 신뢰 정책의 `rolesanywhere.amazonaws.com`과 CN 조건·인증서 해지([신뢰 모델](https://docs.aws.amazon.com/rolesanywhere/latest/userguide/trust-model.html)), 프로필에 든 역할([시작하기](https://docs.aws.amazon.com/rolesanywhere/latest/userguide/getting-started.html)), 켜진 신뢰 앵커·프로필([EnableTrustAnchor](https://docs.aws.amazon.com/rolesanywhere/latest/APIReference/API_EnableTrustAnchor.html), [EnableProfile](https://docs.aws.amazon.com/rolesanywhere/latest/APIReference/API_EnableProfile.html)), 세션 요청([CreateSession](https://docs.aws.amazon.com/rolesanywhere/latest/userguide/authentication-create-session.html)), 나가는 주소 `rolesanywhere.<지역>.amazonaws.com`(HTTPS, [엔드포인트](https://docs.aws.amazon.com/general/latest/gr/rolesanywhere.html)). 파일·권한·설치 명령은 이 문서의 1~7을 따릅니다. 인증서 칸은 주체·SAN·발급자·기간·지문만 싣고 개인키는 싣지 않습니다. 클라우드 신뢰 정책에 적을 값은 주체의 CN과 발급자입니다. 관리 서버는 6시간마다 한 번 임시 자격을 받아 보고 결과를 남깁니다(받은 자격은 버립니다).
