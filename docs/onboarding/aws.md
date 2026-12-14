# AWS 연결

준비 → 서버 신원 → 수집 역할 배포 → 기능·범위 확인 → 저장의 5단계입니다.

이 연결로 CreMore는 AWS 계정을 읽기 전용으로 읽습니다. IAM 액세스 키·STS 세션·공개키 같은 발급 자격증명 목록을 가져오고,
S3 버킷 객체에서 평문으로 적힌 자격증명을 찾습니다.
CreMore는 AWS 리소스를 만들거나 바꾸지 않습니다(예외: 전용 Control Tower 수명주기 큐를 쓰면 처리한 메시지를 지웁니다).
계정마다 두는 읽기 역할은 계정 관리자가 직접 배포합니다.

## 할 수 있는 것

| 기능 | 하는 일 | 지원 에디션 |
| --- | --- | --- |
| 발급 목록 수집 | IAM 사용자 액세스 키·SSH 공개키·서명 인증서, CloudTrail에서 관측한 STS 세션 발급, Roles Anywhere·EC2 키 페어·IAM 서버 인증서·CloudFront·IoT·ACM의 공개키와 인증서, API Gateway·AppSync·Cognito·Amazon Location 키의 목록과 메타데이터를 가져옵니다 | AWS |
| 평문 노출 검사 | 검사 범위로 고른 S3 버킷·접두사의 객체를 읽어 평문 자격증명을 찾습니다. 콘솔에서는 **Amazon S3** 카드로 엽니다 | AWS |

비밀값 원문은 저장하지 않습니다. 값은 메모리에서 지문(HMAC)으로 바꾼 뒤 버립니다([개인정보](../PRIVACY.md)).

## 준비할 것

- CreMore 콘솔에 닿는 운영자. 로그인 없이 관리하므로 설치망 접근을 제한합니다.
- CreMore 서버의 AWS 신원. 아래 [CreMore 서버의 AWS 신원](#cremore-서버의-aws-신원)을 먼저 맞춥니다.
- 대상 계정마다 CloudFormation 스택과 이름 있는 IAM 역할을 만들 수 있는 AWS 로그인(배포 명령이 `CAPABILITY_NAMED_IAM`을 씁니다).
- 조직 전체에 한 번에 배포하려면 AWS Organizations 관리 계정이나 위임된 관리자 계정의 로그인, 그리고 Organizations에서 켠
  CloudFormation StackSets의 신뢰할 수 있는 액세스.
- 수집 서버의 IAM 역할에 계정별 수집 역할을 맡을 `sts:AssumeRole` 권한을 줍니다. 조직 계정을 자동으로 불러오면 관리·위임 계정에서 `organizations:ListAccounts`도 허용합니다. 수집 서버가 자기 역할 ARN을 알아내려면 `iam:GetRole`을 허용합니다.
- 방화벽에서 열어 둘 AWS 주소는 [회사 네트워크에서 쓰기](../NETWORK.md)에 있습니다.

AWS와 관련된 설치 설정은 이렇습니다. 전체 목록은 [README 4. 설정](../../README.md)을 보세요.

| 설정 | 하는 일 |
| --- | --- |
| `AWS_REGION` | 배포 명령의 스택 리전과 CreMore가 기본으로 부르는 AWS 리전입니다. 기본값 `us-east-1`. IAM 역할은 전역이라 스택은 한 리전에만 둡니다 |

토큰 봉인 키를 AWS KMS에 두는 것은 연결과 별개인 설치 주제입니다([README 3-1](../../README.md) 5번).

### CreMore 서버의 AWS 신원

CreMore는 AWS 액세스 키를 입력받지 않습니다. API와 워커 프로세스가 실행 환경의 AWS 자격증명으로 AWS에 닿고,
관리자가 연동 설정에서 그 신원을 승인합니다. 계정마다 둔 수집 역할은 승인한 이 신원만 믿습니다.

새 AWS 연결은 그 신원이 사람의 로그인 없이 스스로 갱신되는 **서버 워크로드 IAM 역할**일 때만 만들 수 있습니다.

서버에 아직 신원이 없으면 **연동 서비스 → AWS** 연결 창이 아래와 같은 단계를 **EC2 | ECS·EKS | 사내 서버·PC** 갈래로 보입니다. 처음 갈래는 서버가 알아챈 실행 환경이고, 모르면 EC2입니다. 단계를 마치면 **AWS 신원 다시 확인**을 누릅니다.

**EC2** — 인스턴스 역할

1. IAM 역할 만들기: IAM 콘솔 › Roles › Create role › AWS service › EC2([AWS 문서](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-service.html)).
2. 역할에 권한 넣기: IAM 콘솔 › Roles › 만든 역할 › Permissions › Add permissions › Create inline policy › JSON([AWS 문서](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_manage-attach-detach.html)). 넣을 정책은 연결 창의 **정책 복사**입니다(계정마다 둔 수집 역할 `CreMoreCollector`에 대한 `sts:AssumeRole`).
3. 인스턴스에 역할 붙이기: EC2 콘솔 › Instances › CreMore 인스턴스 › Actions › Security › Modify IAM role › Update IAM role([AWS 문서](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/attach-iam-role.html)).
4. 컨테이너가 인스턴스 메타데이터를 읽게 하기([AWS 문서](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-IMDS-existing-instances.html#modify-PUT-response-hop-limit)):

   ```sh
   aws ec2 modify-instance-metadata-options --instance-id <ID> --http-put-response-hop-limit 2 --http-endpoint enabled
   ```

   `.env`에는 `AWS_EC2_METADATA_DISABLED=false`가 있어야 합니다. 처음 설치할 때 `install.sh`·`install.ps1`이 EC2인 것을 알아채(IMDSv2 토큰이 1초 안에 오면) 이 줄을 씁니다(`OK AWS_EC2_INSTANCE_ROLE`) — overlay도 다시 띄우기도 없습니다. 이미 그 값을 적어 두었으면 건드리지 않습니다. 뜬 뒤 컨테이너가 IMDSv2에 닿지 않으면 `WARN EC2_METADATA_HOP_LIMIT`와 함께 위 명령을 하라는 한 줄이 나옵니다(스크립트는 바꾸지 않습니다). 서버에 `~/.aws` 프로필도 있어 그것보다 인스턴스 역할을 먼저 쓰게 하려면 예전처럼 overlay를 더합니다(`docker compose -f docker-compose.yml -f deploy/compose/ec2-instance-profile.yml up -d` — 프로필·설정 파일을 비움).

**ECS·EKS** — 갈래 안에서 **ECS | EKS**를 고릅니다(처음은 ECS, 서버에 웹 신원 토큰 파일이 있으면 EKS).

ECS — 작업 역할(task role)

1. 작업 역할 만들기: IAM 콘솔 › Roles › Create role › AWS service › Elastic Container Service › Elastic Container Service Task([AWS 문서](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html)).
2. 역할에 권한 넣기: EC2의 2와 같습니다.
3. API·worker 작업 정의에 넣기: ECS 콘솔 › Task definitions › 작업 정의 › Create new revision › Task role. API와 worker 둘 다 같은 역할입니다([AWS 문서](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/update-task-definition-console-v2.html)).
4. 서비스에 새 revision 배포: ECS 콘솔 › Clusters › 클러스터 › Services › 서비스 › Update › Task definition · Force new deployment. API와 worker 서비스 둘 다입니다([AWS 문서](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/update-service-console-v2.html)).

EKS — 서비스 계정 역할(IRSA). Helm 차트는 API와 worker를 서비스 계정 `cremore-server`(관리 네임스페이스 `cremore`)로 돌립니다(`management.serviceAccount` — `create`·`name`·`annotations`). slack-events·web은 이 계정을 쓰지 않고, Kubernetes API 토큰은 어느 파드에도 붙이지 않습니다(AWS 토큰은 EKS가 따로 붙입니다).

1. 클러스터 OIDC 공급자 연결([AWS 문서](https://docs.aws.amazon.com/eks/latest/userguide/enable-iam-roles-for-service-accounts.html)). 이미 있으면 건너뜁니다.

   ```sh
   eksctl utils associate-iam-oidc-provider --cluster <cluster> --approve
   ```

   콘솔이면 IAM 콘솔 › Identity providers › Add provider › OpenID Connect, Provider URL은 EKS 콘솔 › Clusters › 클러스터의 OpenID Connect provider URL, Audience `sts.amazonaws.com`.
2. 역할 만들기(신뢰: CreMore 서비스 계정): IAM 콘솔 › Roles › Create role › Custom trust policy([AWS 문서](https://docs.aws.amazon.com/eks/latest/userguide/associate-service-account-role.html)). 신뢰 정책은 연결 창의 **신뢰 정책 복사**이고 `<account-id>`·`<oidc-provider>`(`oidc.eks.<리전>.amazonaws.com/id/<ID>`)만 바꿉니다. 조건은 `<oidc-provider>:aud` = `sts.amazonaws.com`, `<oidc-provider>:sub` = `system:serviceaccount:cremore:cremore-server`, 동작은 `sts:AssumeRoleWithWebIdentity`입니다.
3. 역할에 권한 넣기: EC2의 2와 같습니다.
4. 차트에 역할 넣기:

   ```sh
   helm upgrade cremore deploy/helm/cremore -n cremore --reuse-values --set-string 'management.serviceAccount.annotations.eks\.amazonaws\.com/role-arn=arn:aws:iam::<account-id>:role/<role>'
   ```
5. API·worker 다시 시작. 주석만 바뀌면 파드가 그대로라 새 파드부터 역할을 받습니다.

   ```sh
   kubectl -n cremore rollout restart deployment/api deployment/worker
   ```

EKS Pod Identity도 됩니다([AWS 문서](https://docs.aws.amazon.com/eks/latest/userguide/pod-id-association.html)). 클러스터에 EKS Pod Identity Agent 추가 기능이 있어야 하고, 1·2·4 대신 신뢰가 `pods.eks.amazonaws.com`(`sts:AssumeRole`·`sts:TagSession`)인 역할을 EKS 콘솔 › Clusters › 클러스터 › Access › Pod Identity › Create에서 네임스페이스 `cremore`, 서비스 계정 `cremore-server`에 연결하고 **Disable session tags**를 고릅니다(`aws eks create-pod-identity-association --cluster-name <cluster> --namespace cremore --service-account cremore-server --role-arn <역할 ARN> --disable-session-tags`). Pod Identity가 붙이는 세션 태그는 다음 역할로 넘어가므로, 끄지 않으면 계정마다 둔 수집 역할을 넘겨받을 때 그 역할의 신뢰에 없는 `sts:TagSession`으로 거절됩니다. 차트 값은 바꾸지 않고 5만 합니다. NetworkPolicy를 집행하는 클러스터는 `networkPolicy.managementEgress`에 STS(IRSA) 또는 Pod Identity Agent `169.254.170.23/32` TCP 80으로 가는 길을 더합니다.

차트는 키 파일 Secret을 `/run/cremore-secrets`(`CREMORE_SECRETS_DIR`)에 붙입니다. `/run/secrets`에 붙이면 EKS가 토큰을 붙이는 `/var/run/secrets/eks.amazonaws.com/serviceaccount`(이미지의 `/var/run`은 `/run`) 자리를 읽기 전용 Secret 안에 만들지 못해 파드가 뜨지 않습니다.

**사내 서버·PC** — IAM Roles Anywhere

[서버 인증서와 클라우드 기본 신원](server-identity.md#aws--iam-roles-anywhere)의 Compose 1~5·7을 설치 폴더에서 차례로 합니다(키와 CSR → CSR 서명(회사 PKI 팀) → 보안 계정 스택(AWS 관리자) → 서명 도우미 받기 → 설치 → 시작하고 점검). 명령은 Linux·macOS와 Windows가 같고, 다른 것은 도우미 받기(Windows는 `curl.exe`)와 점검(Windows는 `powershell -ExecutionPolicy Bypass -File .\install.ps1 -Check`)입니다. 서버 신원 설치가 인증서와 `deploy/compose/identity/aws-roles-anywhere.yml`을 맞춥니다.

- 역할에는 자기 역할을 읽는 `iam:GetRole`을 넣어 두면 CreMore가 역할의 전체 ARN을 스스로 찾습니다.
- API와 워커는 같은 신원으로 실행해야 합니다. 워커는 1분 안에 자기 신원을 보고합니다.
- 루트 사용자는 승인할 수 없습니다.
- 개인 `aws sso login` 로그인이나 IAM 사용자 키도 화면에는 신원으로 보입니다. 하지만 새 연결은
  "API와 worker에 EC2·ECS·EKS 역할 또는 온프레미스 워크로드 신원을 연결하고 AWS 신원 설정에서 승인하세요. 개인 SSO·고정 키는
  새 서버 연결에 사용할 수 없습니다."라는 안내와 함께 거절됩니다.
- 콘솔에는 IAM Identity Center 로그인을 장치 코드로 다시 하는 **AWS에서 로그인** 버튼이 없습니다. 사람의 로그인 세션을 CreMore가
  대신 쥐지 않으므로, 위 표의 서버 역할이나 IAM Roles Anywhere 서버 신원을 씁니다.

사내 설치에서는 [AWS IAM Roles Anywhere](server-identity.md#aws--iam-roles-anywhere)로 수집 서버 인증서를 준비할 수 있습니다. 그 문서의 1~7단계(설치 담당의 명령 넷 `cremore-setup /project --identity request`·도우미 받기·`--identity install`·`install.sh --check`, 회사 PKI 팀의 CSR 서명, AWS 관리자의 보안 계정 스택과 계정 역할)를 차례로 따릅니다. **연동 서비스 → AWS**의 **AWS 서버 신원**에서 수집 서버 상태를 확인하고 승인합니다.

## 연결하기

1. **연동 서비스 → AWS**에서 필요한 기능을 선택합니다. 수집 역할을 맡을 관리 서버 신원을 확인합니다.
2. [계정 역할 배포 템플릿](../../deploy/cloudformation/member-account-role.yaml)에 수집 신원 ARN(`CollectorBaseRoleArn`)과 화면에 안내된 역할 이름·`ExternalId`를 넣습니다. 수집 역할은 대상 계정마다 있어야 합니다.
3. 표에서 선택한 기능의 스택 파라미터를 켭니다.
4. 계정이 하나면 스택으로 배포합니다. 여러 독립 계정이면 계정마다 스택을 둡니다. Organizations는 위임 관리 계정을 등록하고, StackSet을 대상 OU에 자동 배포합니다. 관리 계정에는 같은 템플릿으로 스택을 한 번 배포합니다. **배포 명령 만들기**는 고른 기능의 `Enable*` 매개변수를 모두 넣습니다.
5. **인증 확인**을 누르고 계정을 불러옵니다. 예전 방식(이 설치의 AWS 신원·Identity Center 권한 세트)으로 등록된 계정은 목록에 **옮김**이 붙고, 저장하면 기록·이력을 그대로 둔 채 역할 방식으로 옮겨집니다(그 계정을 쓰는 연동이 꺼져 있을 때만). 역할 설정값을 확인해 각 계정에 배포한 뒤 **권한 확인**을 누릅니다. S3 노출 탐지는 검사 범위를 고릅니다.

| 기능 | 스택에서 켤 파라미터 |
| --- | --- |
| 발급 목록 수집 | `EnableInventory`. 키를 만든 사람의 감사 기록도 읽을 때 `EnableCreatorLookup`(CloudTrail 조회와 기존 trail 찾기 `cloudtrail:DescribeTrails`). |
| 노출 탐지 | `EnableExposure`. S3 버킷 객체 검사(기본 켬)는 따로 켤 것이 없고(`EnableS3Scan` 기본 `true`), 고객 관리형 KMS 키가 필요한 버킷은 `EnableKmsDecrypt`와 `KmsKeyArns`. 권한 확인이 버킷 기본 암호화에서 그 키를 찾으면 **연결 대상 현황**의 계정 배포 명령에 두 값이 채워집니다. EC2 서버만 검사하면 `EnableS3Scan=false` — 수집 역할이 버킷을 읽지 못합니다. 노출 탐지를 켜고 S3·EC2를 둘 다 끄면 스택이 만들어지지 않습니다. |
| EC2 서버 안 파일 검사(노출 탐지의 선택, 기본 끔) | `EnableServerScan`과 두 번째 스택 [server-scan.yaml](../../deploy/cloudformation/server-scan.yaml). 아래 **EC2 서버 안 파일 검사**. |

### 계정 역할을 만드는 세 가지 방법

계정 역할 배포에서 **빠른 생성 · 수동 JSON · IaC**를 고릅니다. 같은 계정과 기능이면 세 방법의 역할·신뢰 정책·권한 정책이 같습니다.

- **빠른 생성:** 회사가 `AWS_ONBOARDING_TEMPLATE_URL`을 설정했으면 계정마다 **CloudFormation에서 만들기**를 누릅니다. 주소가 없으면 **템플릿 받기**로 받은 파일을 회사 S3 버킷에 올리고 그 주소를 설치 설정에 넣어 다시 시작합니다.
- **수동 JSON:** 계정을 고른 뒤 신뢰 정책·권한 정책·역할 이름을 복사해 IAM 콘솔에 붙여 넣습니다.
- **IaC:** 계정마다 **Terraform 받기**로 받은 zip을 빈 폴더에 풉니다. 대상 계정에서 IAM 역할을 만들 수 있는 자격으로 `terraform init`, `terraform plan`, `terraform apply`를 실행합니다. 다른 계정 자격이면 계정 확인에서 멈춥니다. 만든 역할을 **권한 확인**으로 확인합니다.

Terraform 묶음은 `main.tf`·`variables.tf`·`outputs.tf`이며 IAM 역할과 인라인 정책을 직접 만듭니다. 저장소의 `deploy/terraform/aws-account-role/`과 같은 파일이고, 받은 묶음은 변수 기본값을 이 계정 값으로 채운 것이라 값 파일 없이 바로 적용됩니다. 자격과 리전은 회사 Terraform 설정을 씁니다. 기능·신뢰 종류를 바꾸면 다시 받고, 로그 출처·버킷·경로를 바꿨으면 **권한 확인**을 다시 눌러 배포 안내를 갱신합니다. EC2 서버 검사의 두 번째 스택과 Organizations StackSet은 CloudFormation 안내를 사용합니다. 서비스 키 값 읽기는 기본으로 꺼져 있으며 이 Terraform 받기 경로에서 켜지 않습니다.

### 수집 옵션

옵션은 **권한 확인** 단계에 있습니다.
옵션을 켜면 필요한 권한이 늘고, 끄면 그 권한을 묻지 않습니다.

#### S3 노출 탐지의 주소

보통은 비워 둡니다. CreMore 서버가 S3 공인 주소로 나가지 못하고 사설 DNS를 켜지 않은 인터페이스 VPC 엔드포인트로만 S3에 닿으면 **S3 주소**에 VPC 콘솔의 엔드포인트 DNS 이름(`*.vpce-….s3.<리전>.vpce.amazonaws.com`)을 그대로 붙여 넣습니다. 그 주소로는 엔드포인트 리전의 버킷을 읽습니다. FIPS 주소나 IPv6 겸용 주소가 필요하면 **S3 주소 종류**에서 고릅니다(FIPS VPC 엔드포인트는 S3 주소 칸에 `s3-fips` 주소를 넣고 종류는 기본으로 둡니다). **연결 확인**의 버킷 목록 읽기가 그 주소로 갑니다.

#### 발급 목록 수집

| 옵션 | 기본값 | 하는 일 |
| --- | --- | --- |
| IAM 정책 메타데이터 수집 | 새 연결은 켬 | IAM 사용자·그룹 정책 이름, Allow 작업 요약, 거부·조건부 문장 수와 권한 경계 여부를 읽습니다. 기존 연결은 옵션을 켜고 권한을 다시 확인한 뒤 적용해야 수집합니다. 리소스 정책·SCP 등을 합산한 실효 권한은 아닙니다 |
| CloudTrail 키 생성·사용 및 STS 발급 기록 | 발급 목록과 함께 켬 | 로그 출처 기본은 Event History(최근 90일)입니다. 기존 trail이 있으면 **기존 S3 trail**을 골라 S3 로그를 읽고, 그 이전의 관리 이벤트는 최근 90일까지 Event History로 보완합니다. 권한 확인이 `cloudtrail:DescribeTrails`로 trail을 찾으면(조직 trail 먼저 — 구성원 계정에도 조직 trail 사본이 보입니다) 로그 출처를 **기존 S3 trail**로 바꾸고 버킷·경로·KMS 키를 채웁니다. 계정 역할 스택의 `TrailBucket`·`TrailPrefix`(·`TrailKmsKeyArn`)를 같은 값으로 맞추고, 로그 보관 계정의 버킷 정책이 이 계정 수집 역할의 읽기를 허락하는지 본 뒤 권한 확인을 다시 누릅니다. Event History로 두려면 로그 출처를 되돌립니다 |
| CloudTrail 수집 리전 | IAM 전역 이벤트 리전 포함 | 수집할 리전을 고릅니다. 새 선택에는 IAM 전역 이벤트 리전(일반 AWS는 `us-east-1`)을 중복 없이 추가합니다. 자격증명 수집 리전은 바뀌지 않습니다. Event History는 계정·리전당 초당 2회의 조회 한도가 있어 리전과 이벤트 수가 많으면 과거 이력을 채우는 데 시간이 걸립니다 |
| 자격증명 수집 리전 | 비어 있음 | 공개키 인벤토리와 서비스 키 값 대조를 할 리전입니다. CloudTrail과 별도로 쓰는 리전만 고릅니다. 비우면 IAM·CloudFront 전역 메타데이터만 읽습니다 |

IAM 사용자 키·SSH 공개키·서명 인증서와 공개키·인증서 인벤토리는 옵션 없이 수집합니다. 리전이 있는 인벤토리는 자격증명 수집 리전에서만 읽습니다.
STS 임시 자격증명은 선택한 기간과 리전의 CloudTrail에서 발급을 확인한 경우에 목록에 표시합니다.

#### 고급 선택 항목

**추가 설정**에 접혀 있는 항목입니다. 대부분 서비스별 읽기 권한을 따로 더해야 하며, 그 권한은 CreMore 템플릿에 들어 있지 않습니다.

| 옵션 | 하는 일 |
| --- | --- |
| 승인할 서비스 리소스 ARN | 계정·자격증명 수집 리전 안의 정확한 리소스 ARN을 지정합니다(RDS·Redshift·Lightsail·Amplify·IVS, 로그 쿼리 출처). 발견으로 승인을 넓히지 않습니다 |
| 선택적 로그 쿼리 → 승인한 기존 로그 쿼리 실행(비용 발생 가능) | 승인한 기존 로그 출처를 조회합니다 |
| 승인한 기존 로그 쿼리 출처 | 한 줄에 `CLOUDTRAIL_LAKE\|EDS ARN`, `CLOUDWATCH_LOGS\|로그 그룹 ARN`, 또는 `ATHENA\|workgroup ARN\|완료 쿼리 ID\|s3://출력/key\|database\|table`. 위 리소스 ARN도 함께 승인합니다. Athena는 새 쿼리를 실행하지 않고 기존 결과만 읽습니다 |
| 등록된 관리자 계정, 리전별 STS 엔드포인트 리전 | root 자격증명 감사. 모든 대상과 다른, 등록·승인한 관리 계정이나 위임 관리자 계정과 일반 AWS 리전을 넣습니다. 사전 점검은 `sts:AssumeRoot` 정책 시뮬레이션만 하고 root 세션을 만들지 않습니다 |

#### EC2 서버 안 파일 검사

서버에 남은 설정 파일(`.env`, `~/.aws/credentials`, `application.yml`, `web.config` 같은 것)의 키를 찾습니다. Systems Manager로 서버에서 명령을 실행하므로 기본은 꺼져 있고, 기능 카드 **EC2 서버에서 노출된 키·토큰 찾기**를 켤 때만 돕니다. 노출 탐지의 검사할 곳은 카드 두 장 — **S3 버킷에서 노출된 키·토큰 찾기**(기본 켬)와 이것 — 이고 하나 이상 켜야 합니다. S3는 빼고 서버만 검사하려면 **S3 버킷에서 노출된 키·토큰 찾기** 카드를 끕니다 — 그러면 버킷 읽기 권한을 묻지 않고, 계정 역할 스택에 `EnableS3Scan=false`를 넣습니다(연동 화면의 배포 안내에 붙습니다).

켜는 곳: **연동 서비스 › 연동 서비스 추가 › 콘텐츠 검사 위치 연동**의 **AWS** 카드에서 기능 카드 **EC2 서버에서 노출된 키·토큰 찾기**를 켭니다. 이미 연결한 AWS면 연동 현황의 그 연결 **⋮ › 수집 범위 및 인증 설정 › 기능 설정**에서도 켭니다.

1. 계정 역할 스택을 `EnableServerScan=true`로 갱신합니다. 수집 역할에는 서버 검사 역할을 맡을 권한만 더해집니다.
2. 연동의 **서버 리전**에 넣은 리전마다 두 번째 스택을 만듭니다. 연동 화면의 **서버 검사 템플릿 받기**와 **서버 검사 명령 복사**를 씁니다. 첫 명령(설치 리전, 없으면 첫 리전)이 `Scope=AccountAndRegion`으로 역할까지 만들고, 나머지 리전은 `Scope=RegionOnly`로 문서와 출력 버킷만 만듭니다.
   ```
   aws cloudformation deploy --region <리전> --stack-name cremore-server-scan --template-file server-scan.yaml \
     --capabilities CAPABILITY_NAMED_IAM --parameter-overrides 'ScannerRoleName=CreMoreCollector' 'ExternalId=<ExternalId>' \
     'Scope=AccountAndRegion' 'ServerScanRegions=<리전,리전>' 'ServerScanTargets=AllInstances' 'ServerScanPublicKey=<공개 키>'
   ```
   이 스택이 만드는 것: 고정 읽기 전용 문서 `CreMore-ServerScan`(매개변수 없음 — CreMore는 실행 내용을 바꿀 수 없습니다), 리전마다 출력 버킷 `cremore-server-scan-<계정 ID>-<리전>`(판 관리, 하루 뒤 지워짐, CreMore가 읽자마자 판까지 지움. 버킷 정책이 있는 동안 CreMore 역할 말고는 이 계정의 관리자도 읽거나 나열하거나 지울 수 없습니다 — 관리자는 정책 자체를 지울 수 있습니다. 쓰기는 이 계정의 EC2 인스턴스 자격이면 어느 서버든 됩니다. 같은 출력 자리에 또 쓰면 판이 둘이 되어 CreMore는 그 결과를 읽지 않습니다), 역할 `CreMoreServerScan`(이 계정의 수집 역할만 맡을 수 있고, 스택이 만든 그 문서만 `ServerScanRegions`의 리전에만 보낼 수 있으며 `AWS-RunShellScript` 같은 다른 문서는 거부).
3. 서버는 읽은 파일을 압축한 뒤 `ServerScanPublicKey`(CreMore 공개 키)로 잠가 내보냅니다. 잠그는 키는 서버의 명령줄에도 남지 않습니다(셸의 `printf`가 내장 명령이 아닌 서버는 읽지 않습니다). 잠근 결과에는 서버 시각이 들어 있어, 지난 결과를 다시 넣으면 CreMore가 읽지 않습니다 — 서버 시계가 10분 넘게 어긋나도 마찬가지입니다(EC2는 기본으로 Amazon Time Sync를 씁니다). 출력 버킷, Systems Manager 명령 기록(이 계정의 ReadOnlyAccess로도 앞부분을 볼 수 있습니다), 서버에 남는 출력 사본에는 암호문만 있습니다. 잠금은 읽기를 막을 뿐 누가 썼는지는 증명하지 않습니다 — 그래서 위의 판 관리로 덮어쓰기를 잡습니다. 리눅스 서버에 openssl(1.0.2 이상 — 1.0.2k·1.1.1f·3.x에서 확인)이 없으면 그 서버는 읽지 않고 평문을 내지 않습니다.
4. CreMore는 보내기 전에 리전마다 문서를 읽어 템플릿이 만든 그대로인지 확인하고, 출력 버킷도 같은 스택이 만든 그대로인지(태그·판 관리·버킷 정책의 두 거부 문장) 본 뒤 확인한 판만 보냅니다. 누가 문서를 고쳤거나 스택 없이 같은 이름의 문서를 만들었으면 보내지 않습니다.
5. 모든 서버(`AllInstances`, 기본)일 때 역할은 `ServerScanRegions` 리전의 모든 EC2 인스턴스에 그 문서를 보낼 수 있습니다. 서버를 좁히려면 태그를 씁니다: 스택에 `ServerScanTargets=TaggedInstances`, 연동의 **검사할 서버**에 "태그를 붙인 서버만"을 고르고 서버에 `cremore-server-scan=true` 태그를 붙입니다.
6. 기본 위치 밖의 파일은 스택의 `ServerScanExtraPaths`에 쉼표로 적습니다(예: `/opt/game/conf,C:\game\conf`). 따옴표·셸 문자는 받지 않습니다.
7. 공개 키를 바꾸려면 연동 화면의 **키 바꾸기**를 누르고, 모든 서버 검사 스택의 `ServerScanPublicKey`를 새 값으로 갱신합니다. 갱신하기 전의 스택도 이전 키로 계속 읽습니다. 모든 스택을 갱신하기 전에 다시 바꾸면 그 이전 키가 사라집니다(화면이 경고합니다).

조직 StackSet으로 배포하면 조직 배포 명령에 두 번째 StackSet(`cremore-server-scan`)의 매개변수 파일과 명령이 함께 나옵니다. 연동의 **검사할 서버**를 "태그를 붙인 서버만"으로 고르면 그 매개변수 파일의 `ServerScanTargets`도 `TaggedInstances`입니다. 설치 리전에 먼저 만들고, 다른 리전은 `ServerScanRegions`에 넣어 StackSet을 갱신한 뒤 `Scope=RegionOnly`로 스택 인스턴스를 더합니다.

서버 조건: SSM 에이전트가 켜져 있고 인스턴스 프로필(또는 기본 호스트 관리 구성의 기본 역할 `service-role/AWSSystemsManagerDefaultEC2InstanceManagementRole`)로 Systems Manager에 등록되어 있어야 합니다(`AmazonSSMManagedInstanceCore`면 됩니다). 기본 호스트 관리 구성의 역할 이름을 바꾼 계정은 출력 업로드가 버킷 정책에 막힙니다(그 자격에는 인스턴스 표시가 없어 기본 역할 이름으로만 허용합니다). 서버가 그 리전의 Amazon S3에 닿아야 출력이 올라갑니다(사설망이면 그 리전의 S3 게이트웨이 엔드포인트). 서버의 IAM 역할에 S3 권한을 더할 필요는 없습니다 — 출력 버킷 정책이 이 계정 서버의 쓰기를 허락합니다.

읽는 양은 서버마다 파일 하나 1 MiB, 합계 8 MiB, 2,000개, 폴더 깊이 4까지이고 낮은 우선순위로 돕니다. 서버 검사는 전체 검사 때 돌고, 몇 분마다 도는 증분 실행에서는 하루 안에 서버를 검사했으면 보내지 않습니다(전체 검사가 하루 넘게 없으면 증분 실행이 보냅니다). 보낸 뒤 실패한 검사는 곧바로 다시 보내지 않고 한 시간, 두 시간, … 하루까지 늘려 가며 기다립니다(전체 검사는 기다리지 않습니다). Run Command는 EC2에서 추가 요금이 없고, 비용은 출력 버킷의 요청 몇 건입니다. 관리되지 않는·멈춘 서버는 실패가 아니라 검사 기록의 **읽지 않음**에 보입니다. 서버에서 파일이 지워졌거나 서버가 종료되면 그 노출은 두 번 이어 보이지 않을 때 닫힙니다(한 번 빠진 것으로는 닫지 않습니다). 서버가 나열하지 못한 폴더가 있거나 멈춘 서버의 노출은 그대로 둡니다.

#### 수집 주기와 정기 값 읽기

대상을 불러온 뒤 권한 확인 전에 기능마다 주기를 정합니다. 이 주기는 이 연결에서 고른 계정·기능에만 적용됩니다.
정기 수집은 연결의 주기가 0보다 클 때만 돕니다. 값 읽기도 같습니다: 연결의 **비밀값 대조**가 켜져 있고 주기가 0보다 클 때만 주기마다 값을 읽습니다.
주기를 **수동 수집**(0)으로 두면 직접 시작할 때만 읽습니다.
다음 정기 수집은 이전 작업이 끝난 시각부터 주기를 계산합니다. 같은 연결의 작업이 실행 중이면 새 작업을 중복으로 시작하지 않습니다.

#### CloudTrail의 최근 기록과 과거 이력 수집

작업자가 Event History를 수집할 때는 다음 순서로 진행합니다.

1. 선택한 CloudTrail 리전의 **최근 15분**부터 확인합니다. 페이지가 DB에 저장되면 그 페이지의 안전한 관측 결과를 바로 보여 줍니다.
2. 선택한 조회 기간(연동 기본값 **90일**)의 과거 이력을 백그라운드에서 채웁니다. 진행 위치는 연결별로 저장하므로
   작업자 재시작 뒤에도 다음 페이지부터 이어 갑니다. 같은 이벤트는 중복 저장하지 않으며, 매 작업마다 이전 이력 전체를 복사하지 않습니다.
3. 과거 이력을 읽는 중에도 설정한 주기에 따라 최근 기록을 갱신합니다. 직전 조회 끝에서 **15분을 겹쳐** 다시 읽습니다.
   과거 이력을 다 읽은 뒤에는 **하루마다 최근 7일**을, **일주일마다 고른 조회 기간 전체**를 백그라운드에서 다시 대조합니다.
   전체를 지금 다시 읽는 단추는 없습니다.

Event History는 계정·리전마다 **최근 90일의 관리 이벤트**만 줍니다. 모든 이벤트나 조직 전체의 기록을 기한 없이 주지
않으므로, 다시 대조해도 90일보다 오래된 기간이나 Event History에 없는 이벤트(데이터 이벤트 등)는 되찾지 못합니다.
실행 상세의 **CloudTrail 수집 진행**에 리전마다 **끝까지 읽은 기간**과 **아직 읽지 못한 기간**이 보입니다. 읽지 못한
기간은 조회 실패·진행 중·아직 시작 전 어느 것이든 그 기간의 기록이 없다는 뜻이 아닙니다.

한 차례에 최대 **25페이지 또는 30초**를 처리한 뒤 다른 대기 작업에 차례를 넘깁니다. 진행 중인 AWS 호출은 응답을 기다린 뒤
넘기므로 30초가 엄격한 응답 시간 제한은 아닙니다. `max_records`·`max_requests`도 이 경로에서는 한 차례의 처리량을 제한하며,
누적 수집 이력을 그 건수에서 잘라 내지 않습니다. 다른 연결을 동시에 처리하려면 작업자의 동시 실행 수가 2 이상이어야 합니다.
동시 실행 수가 1이면 연결들이 차례로 진행하고, 같은 연결은 설정과 관계없이 동시에 수집하지 않습니다.

한 작업이 실행 유효 기간인 **6시간**에 가까워지면 종료합니다. 과거 이력이 남아 있어도 진행 위치와 저장한 관측은 유지하며,
다음 정기 작업이나 수동 수집이 이어서 처리합니다. **90일보다 오래된** 색인 관측은 control의 정기 정리에서 삭제합니다.
전체 이력이 아직 채워지지 않은 상태와 조회 실패 사유는 수집 상태에 남습니다. 이 동작은 작업자의 **Event History** 수집에
적용하며, 고객 측 CLI와 S3 원본 수집의 처리 방식은 바뀌지 않습니다.

### 기존 조직 CloudTrail 연결

AWS가 발급한 키의 소유자·생성자·사용 이력을 확인하려면 연동에서 IAM 자격증명 목록을 선택합니다. GitHub나 GitLab에서 발견된 AWS 키에도 적용됩니다. 로그 출처에서 **기존 S3 trail**을 선택하고 기존 버킷 이름과 `AWSLogs/o-조직ID`까지의 경로를 입력합니다. 앞에 별도 경로가 있으면 함께 입력합니다. 단일 계정 trail은 `AWSLogs`까지 입력합니다. 수집할 리전을 선택합니다.

계정 수집 역할에는 해당 계정의 trail 경로에 대한 `s3:ListBucket`·`s3:GetObject`와 `cloudtrail:LookupEvents`가 필요합니다. 중앙 버킷이 다른 계정에 있으면 버킷 정책에서도 해당 수집 역할에 같은 경로의 읽기를 허용합니다. 고객 관리 KMS 키로 암호화한 경우 키 ARN을 입력하고 키 정책에서도 해당 역할에 `kms:Decrypt`를 허용합니다. 연동 화면에서 복사하는 계정 역할 설정값에 버킷·경로와 입력한 키 ARN이 포함됩니다.

계정·리전별로 첫 로그 날짜에서 하루 겹치도록 Event History의 관리 이벤트를 읽어 최근 90일의 과거 기록을 보완합니다. S3 파일이 없는 리전은 Event History를 사용합니다. 파일과 페이지의 진행 위치가 저장되므로 중단된 수집은 그 위치부터 이어집니다. S3가 담는 이벤트의 종류는 회사의 trail 설정에 따릅니다. 기존 trail 재사용에는 S3 요청과 사용하는 경우 KMS 요청 요금이 적용됩니다. [AWS CloudTrail 요금](https://aws.amazon.com/cloudtrail/pricing/)

## 기능별 필요한 권한

권한 표의 이름은 연동 화면의 **기능별 필요한 권한**·**필요한 권한**에 나오는 그대로입니다. 별다른 표시가 없으면 계정별 수집 역할·현재 서버 권한·권한 세트 방식에 모두 적용됩니다.
CreMore 템플릿으로 만든 수집 역할에는 아래 작업이 이미 들어 있습니다(따로 적은 것은 예외). 현재 서버 권한 방식은 **CreMore 신원에 읽기 정책 넣기**의 정책을 씁니다.
발급 목록 수집이나 노출 탐지를 켜면 템플릿은 찾은 키를 조사할 때 쓰는 읽기도 함께 줍니다: Secrets Manager 시크릿의 메타데이터(`secretsmanager:DescribeSecret`·`ListSecretVersionIds`·`GetResourcePolicy`, 값은 읽지 않음)와 그 계정 KMS 키의 키 정책(`kms:GetKeyPolicy`).

### 발급 목록 수집

| 권한 | 필수 | 조건 | 설명 |
| --- | --- | --- | --- |
| 계정 스캐너 접근 | 필수 | 항상 | CreMore 신원이 수집 역할을 맡습니다(`sts:AssumeRole`, 역할의 신뢰와 ExternalId). 현재 서버 권한 방식은 서버 신원 자신입니다 |
| IAM 사용자 목록(iam:ListUsers) | 필수 | 항상 | 확인은 `iam:ListUsers`만 묻습니다. 수집은 `ListAccessKeys`·`GetAccessKeyLastUsed`·`GenerateCredentialReport`·`GetCredentialReport`·`ListSSHPublicKeys`·`GetSSHPublicKey`·`ListSigningCertificates`도 쓰며, 거절되면 수집 때 알립니다 |
| 노출 개인키 연결용 공개키·인증서 읽기 | 필수 | 항상(리전 항목은 자격증명 수집 리전마다) | `rolesanywhere:ListTrustAnchors`·`ListProfiles`·`ListCrls`·`ListSubjects`·`GetSubject`, `ec2:DescribeKeyPairs`, `iam:ListServerCertificates`·`GetServerCertificate`, `cloudfront:ListPublicKeys`, `iot:ListCertificates`·`DescribeCertificate`, `acm:ListCertificates`·`GetCertificate` |
| 노출된 키 ID의 sts:GetAccessKeyInfo·iam:GetAccessKeyLastUsed | 필수 | 항상(서버 수집) | 노출된 키 ID의 소유 계정과 마지막 사용을 찾습니다. 발견한 키로 인증하지 않습니다. AWS가 그 키 ID를 받지 않거나 계정 ID가 아닌 값을 주면 그 키만 주인 모름으로 두고 수집은 끝냅니다 |
| IAM 사용자·그룹 정책 메타데이터 조회 | 선택한 기능에 필수 | **IAM 정책 메타데이터 수집**을 켰을 때 | `GetUser`, 사용자·그룹 인라인/관리형 정책 목록·본문, `GetPolicy`·`GetPolicyVersion`. 사전 점검은 사용자 한 명을 실제로 읽고, 다른 사용자의 개별 권한 거절은 수집 결과에 남깁니다 |
| 서비스 키 지문 대조용 값 읽기(비밀값 대조를 켠 경우에만 필요) | 선택한 기능에 필수 | **비밀값 대조**를 켜고 자격증명 수집 리전이 있을 때 | `apigateway:GET`(`/apikeys`), `appsync:ListGraphqlApis`·`ListApis`·`ListApiKeys`, `cognito-idp:ListUserPools`·`ListUserPoolClients`·`DescribeUserPoolClient`, `geo:ListKeys`·`DescribeKey`. 템플릿의 `EnableServiceKeyValueRead`(기본 `false`)가 줍니다. 현재 서버 권한 방식은 **CreMore 신원에 읽기 정책 넣기**의 정책에 들어 있습니다. 이 권한이 없어도 비밀값 대조를 끄면 IAM 기본 메타데이터 수집은 계속할 수 있습니다 |
| CloudTrail 이벤트 조회 | 필수 | **CloudTrail 사용 기록도 수집**을 켰을 때 | `cloudtrail:LookupEvents`를 CloudTrail 수집 리전마다 확인합니다. 새 선택에 추가된 IAM 전역 이벤트 리전도 포함합니다 |
| 명시 승인한 서비스 리소스·값·로그 쿼리 읽기 | 필수 | **승인할 서비스 리소스 ARN**을 적었을 때 | 적은 서비스의 읽기 권한과 쿼리 비용 승인. 템플릿에 들어 있지 않습니다 |
| 관리자 sts:AssumeRoot(정책 시뮬레이션만) | 선택 | **등록된 관리자 계정**을 적었을 때 | 관리자 계정 스택의 `EnableRootCredentialAudit`·`RootAuditMemberArns`와 `iam:SimulatePrincipalPolicy`. 없어도 기능은 켜지고 root 감사만 빠집니다 |

발급 목록 유형과 그 유형을 읽는 권한입니다. 공개키·인증서 유형은 노출된 개인키와 짝을 찾는 데 씁니다.

| 유형 | 담는 것 | 권한 | 언제 수집 |
| --- | --- | --- | --- |
| STS 세션 발급 관측 | 승인한 CloudTrail 기간의 세션 키 ID·역할·만료 | CloudTrail 이벤트 조회 | CloudTrail 사용 기록을 켰을 때 |
| IAM 사용자 액세스 키 | 키 ID·상태·생성일·마지막 사용 | IAM 사용자 목록 | 항상 |
| IAM SSH 공개키 | 사용자별 SSH 키 ID·공개키 지문(개인키는 읽지 않음) | IAM 사용자 목록 | 항상 |
| IAM 서명 인증서 | 사용자별 서명 인증서 ID·SPKI 지문 | IAM 사용자 목록 | 항상 |
| Roles Anywhere 트러스트 앵커 | 인증서 번들의 SPKI 지문 | 공개키·인증서 읽기 | 자격증명 수집 리전이 있을 때 |
| Roles Anywhere 클라이언트 인증서 | 주체별로 관측한 클라이언트 인증서의 SPKI 지문 | 공개키·인증서 읽기 | 자격증명 수집 리전이 있을 때 |
| EC2 키 페어 | 키 페어 ID·이름·공개키 지문 | 공개키·인증서 읽기 | 자격증명 수집 리전이 있을 때 |
| IAM 서버 인증서 | 만료일·인증서 SPKI 지문(IAM은 개인키를 주지 않음) | 공개키·인증서 읽기 | 항상(전역) |
| CloudFront 공개키 | 서명 URL·쿠키용 공개키의 SPKI 지문 | 공개키·인증서 읽기 | 항상(전역) |
| IoT 인증서 | 기기 인증서의 상태·유효기간·SPKI 지문 | 공개키·인증서 읽기 | 자격증명 수집 리전이 있을 때 |
| ACM 인증서 | 인증서 상태·유효기간·내보내기 여부·SPKI 지문 | 공개키·인증서 읽기 | 자격증명 수집 리전이 있을 때 |
| API Gateway API 키 | API 키와 스테이지, 값의 키 지문 | 키 지문 대조용 값 읽기 | 비밀값 대조를 켰을 때 |
| AppSync GraphQL/Event API 키 | 키와 만료일, 키 지문 | 키 지문 대조용 값 읽기 | 비밀값 대조를 켰을 때 |
| Cognito 앱 클라이언트 시크릿 | 기밀 앱 클라이언트 시크릿의 키 지문과 OAuth를 켠 클라이언트의 허용 범위 설정(개별 토큰의 최종 권한은 아님) | 키 지문 대조용 값 읽기 | 비밀값 대조를 켰을 때 |
| Amazon Location API 키 | 만료일·허용 작업, 값의 키 지문 | 키 지문 대조용 값 읽기 | 비밀값 대조를 켰을 때 |
| Lightsail DB 암호 버전 | 명시 승인한 서비스 인벤토리(설치 HMAC만) | 키 지문 대조용 값 읽기 | 비밀값 대조와 승인한 Lightsail ARN이 있을 때 |
| IVS 스트림 키 값 | 명시 승인한 서비스 인벤토리(설치 HMAC만) | 키 지문 대조용 값 읽기 | 비밀값 대조와 승인한 IVS ARN이 있을 때 |

SaaS·클라우드가 주지 않는 값은 비워 둡니다. 예를 들어 액세스 키에는 이름과 만료일이 없습니다. IAM 정책은 위 옵션을 켜면 수집하지만 실효 권한 판정은 아닙니다.
API Gateway의 권한 표시는 API가 반환한 연결 스테이지에 한하며, Lightsail·IVS 수집은 만료일이나 권한 목록을 제공하지 않습니다. RDS·Redshift는 관리형 암호 비밀의 ARN·상태만 보여 주고 값은 읽지 않습니다.
수집이 오래됐거나 연결 설정·접근 승인이 바뀌면 과거 관측을 현재 활성 상태로 표시하지 않습니다. 연결을 확인하고 다시 수집하세요.

### 평문 노출 검사 (Amazon S3)

| 권한 | 필수 | 조건 | 설명 |
| --- | --- | --- | --- |
| 계정 스캐너 접근 | 필수 | 항상 | 위와 같습니다 |
| S3 버킷 목록 | 필수 | 항상 | `s3:ListAllMyBuckets`. 검사는 `s3:ListBucket`·`ListBucketVersions`·`GetObject`·`GetObjectVersion`·`GetObjectTagging`과 버킷 위치·공개 여부·정책·ACL 읽기도 씁니다. SSE-KMS 객체는 `kms:Decrypt`(템플릿의 `EnableKmsDecrypt`·`KmsKeyArns`) |
| S3 인벤토리 설정 읽기 | 선택 | 버킷에 S3 인벤토리(CSV) 보고서가 있을 때 | `s3:GetInventoryConfiguration`(배포 템플릿에 들어 있습니다). 버킷 전체를 처음 검사할 때 최신 보고서로 버킷을 키 구간 여러 개로 나눠 작업자 여럿이 함께 읽습니다. 읽는 객체는 나누지 않을 때와 같습니다. 보고서가 없어도 객체가 1만 개를 넘는 버킷은 목록을 한 번 읽어 나눕니다(목록 요청이 1천 개마다 하나 더 듭니다) |
| 버킷 KMS 키 찾기 | 선택 | 노출 탐지 | `s3:GetEncryptionConfiguration`(배포 템플릿에 들어 있습니다). 권한 확인이 버킷 50개까지 기본 암호화를 읽어 고객 관리 KMS 키를 찾고, **연결 대상 현황**의 계정 배포·갱신 명령에 `EnableKmsDecrypt=true`·`KmsKeyArns`를 채웁니다. 그 명령으로 스택을 갱신하면 그 키로 암호화한 객체도 읽습니다. 별칭(`alias/…`)으로 적은 키와 객체마다 고른 키는 찾지 못하니 `KmsKeyArns`에 직접 넣으세요. 권한이 없어도 검사는 됩니다 |

## 연결 확인

- **연동 서비스**의 연동 행에서 **기능** 배지, **상태**, **마지막 수집**, **수집 결과**를 봅니다. 기능 배지는 준비 상태를 보입니다(**사용 가능**, **준비 완료 · 첫 수집 대기**, **○○ 필요**, **확인 실패 · 다시 확인**, **지원 전 구성**, **적용 대상 아님**, **설정 확인 필요**). 노출 검사 배지는 **켜짐**·**꺼짐**·**권한 부족**·**설정 중**입니다. 첫 수집 중이면 "첫 수집 중"이 보입니다.
- 연동 메뉴의 **연결 대상 현황**(관리자)에서 계정마다 **스캔 접근** 상태를 봅니다. **스캔 접근 확인**으로 다시 확인하고, **배포 보기**로 그 계정의 배포 명령을 다시 엽니다.
- 연동 메뉴의 **권한 다시 확인**은 워커가 권한을 다시 확인합니다. **지금 수집**은 **수집 선택** 창에서 고른 수집만 바로 시작합니다(주기는 바꾸지 않습니다).
- 연동 메뉴의 **수집·탐지 현황 보기**에서 실행 기록과 실패 이유를 봅니다.
- 첫 수집이 끝나면 결과가 Credential 목록과 Credential 관리 현황에 나타납니다.
- 계정을 지운 뒤 확인하는 방법은 [연결 해제](#연결-해제)에 있습니다.

## 자주 막히는 곳

| 증상 | 원인 | 할 일 |
| --- | --- | --- |
| AWS 서버 신원을 확인할 수 없음 | API·워커에 AWS 신원이 없음 | [CreMore 서버의 AWS 신원](#cremore-서버의-aws-신원)을 설정하고 **AWS 신원 다시 확인**(작업자도 곧바로 다시 확인합니다 — 다시 시작하지 않아도 됩니다) |
| "API와 worker에 EC2·ECS·EKS 역할 또는 온프레미스 워크로드 신원을 연결하고…" | 승인한 신원이 개인 SSO 로그인이나 IAM 사용자 키 | 서버 워크로드 IAM 역할(인스턴스 역할, ECS 작업 역할, IRSA·Pod Identity, Roles Anywhere)로 실행하고 다시 승인 |
| "워커가 AWS 신원을 보고하지 않았습니다", "API와 워커가 서로 다른 AWS 신원으로 실행 중입니다" | 워커가 꺼져 있거나 다른 자격증명으로 실행 | 워커를 실행하고 API와 같은 신원을 쓰게 맞춤 |
| "이 신원이 쓰는 IAM 역할의 전체 ARN을 입력하세요" | 서버 역할 경로를 `iam:GetRole`로 읽지 못함 | **자기 역할 조회 정책 복사**의 정책을 넣거나 바로 아래 **이 신원이 쓰는 IAM 역할 ARN(경로 포함)** 칸에 넣습니다. IAM Roles Anywhere 서버 신원은 브리지 설정의 `role_arn`을 써서 이 칸이 나오지 않습니다 |
| **계정 스캐너 접근**이 없음, "서버가 수집 역할을 맡지 못했습니다…" | 스택이 없음, ExternalId·역할 이름이 다름, 서버 역할에 역할 맡기 정책이 없거나 새 계정이 조건에 없음 | **역할 설정값 복사**의 값과 스택을 비교하고, 서버 역할의 정책을 지금 보이는 정책으로 바꾼 뒤 **권한 확인**을 다시 누릅니다 |
| 스택 만들기가 "Sign in to the target AWS account before creating this stack."로 실패 | 대상 계정이 아닌 계정에 로그인 | 대상 계정에 로그인해 다시 실행 |
| "AWS Organizations 계정 목록 조회가 거절되었습니다…", "Organizations 목록은 조회하지 못했습니다…" | 서버 역할에 조직 조회 권한이 없거나 관리·위임 관리자 계정이 아님 | **조직 목록 조회 정책 복사**의 정책을 넣거나 **계정 ID로 직접 연결**. Roles Anywhere 보안 계정 템플릿은 `EnableOrganizationsRead`(기본 `true`)로 수집 기본 역할에 같은 읽기를 준다 — 보안 계정이 관리 계정이거나 Organizations 위임 관리자여야 한다 |
| "이 AWS 계정은 다른 접근 방식으로 등록돼 있습니다." | 그 계정을 켜진 다른 연동이 쓰고 있음 | 이 설치의 AWS 신원이나 Identity Center로 예전에 등록한 계정은 그 연동을 끄면, 역할 방식으로 저장할 때 기록을 그대로 두고 접근 방식만 역할로 옮겨집니다 |
| "선택한 계정에 수집용 멤버 역할 또는 StackSet과 동일한 ExternalId를 먼저 구성하세요." | 계정의 역할 설정이 비어 있음 | 그 계정에 스택을 배포하거나 StackSet의 공유 ExternalId를 저장 |
| "역할·승인·조직 설정이 변경되었습니다. 다시 인증하고 계정 목록을 조회하세요." | 진행 중에 조직 설정이나 신원 승인이 바뀜 | 인증 단계부터 다시 합니다(대상은 인증이 확인되면 다시 불러옵니다) |
| "배포할 OU가 없어 명령에 r-xxxx가 들어 있습니다…" | **대상 OU**가 비어 있음 | 조직 루트 ID(`r-…`)나 OU를 넣고 저장한 뒤 명령을 다시 만듦 |
| **노출 개인키 연결용 공개키·인증서 읽기**나 **키 지문 대조용 값 읽기**가 "확인 실패"로 남음 | 자격증명 수집 리전에 계정에서 켜지 않은 리전이 들어 있을 수 있음 | 그 리전을 빼거나 계정에서 켠 뒤 다시 확인. 그 리전에 서비스가 없는 경우(예: 오사카의 IoT, 서울의 Amazon Location)는 실패로 치지 않고 건너뜁니다 |
| 권한 확인이 오래 걸린 뒤 "호출 한도에 도달했습니다…"나 "시간 한도를 넘었습니다…" | 고른 계정·리전 수로 정한 확인 작업의 호출·시간 한도를 넘음(대상에 리소스가 많으면 목록을 더 넘김) | 쓰는 리전만 남기고 **권한 확인**을 다시 누릅니다 |
| CloudTrail 수집 리전을 고르라는 안내가 나옴 | **CloudTrail 사용 기록도 수집**을 켰는데 CloudTrail 수집 리전이 비어 있음 | **CloudTrail 수집 리전**을 하나 이상 고르거나 사용 기록 수집을 끔. 자격증명 수집 리전과는 별도 설정 |
| **키 지문 대조용 값 읽기**가 "없음"(현재 서버 권한 방식) | 서버 신원에 예전에 복사한 읽기 정책을 넣어 서비스 키 값 읽기 작업이 없음 | **CreMore 신원에 읽기 정책 넣기**의 정책을 다시 복사해 넣거나 **비밀값 대조**를 끔 |
| "수집 역할이 서버 검사 역할(CreMoreServerScan)을 맡지 못했습니다…" | `EnableServerScan=true` 갱신이나 `server-scan.yaml` 스택이 없음, ExternalId가 다름 | 두 스택을 같은 ExternalId로 |
| "서버 검사 역할이 CreMore 문서 말고 다른 문서(…)나 고르지 않은 리전에도 보낼 수 있어 쓰지 않습니다" | `CreMoreServerScan`에 다른 정책을 붙였거나 옛 템플릿 | 붙인 정책을 떼고 최신 템플릿으로 갱신 |
| 검사 기록·권한 확인 "서버 검사 스택이 만든 CreMore-ServerScan 문서가 없거나…" | 서버 리전에 스택이 없음, 그 리전이 `ServerScanRegions`에 없음, 사람이 만든 같은 이름 문서 | 그 리전에 `server-scan.yaml`을 `Scope=RegionOnly`로, `ServerScanRegions`에 그 리전 |
| "CreMore-ServerScan 문서가 템플릿이 만드는 것과 다름" | 누가 문서를 고쳤거나 옛 템플릿 | 스택을 최신 템플릿으로 갱신하고 문서를 고친 주체 확인(CloudTrail `UpdateDocument`) |
| "서버 검사 스택의 공개 키가 CreMore에 없는 키" | 키를 두 번 바꾸는 동안 스택을 갱신하지 않음, 다른 CreMore 설치의 값 | `ServerScanPublicKey`를 연동 화면의 값으로 갱신 |
| 검사 기록 "서버가 결과를 암호화할 수 없음" | 리눅스에 openssl이 없거나 1.0.1 이하, `/bin/sh`의 `printf`·`[`가 내장 명령이 아님, 윈도우 .NET 4.6 미만 | 그 서버에 openssl 설치(대부분의 배포판에 기본) |
| 검사 기록·권한 확인 "이 리전의 cremore-server-scan 버킷이 서버 검사 스택이 만든 그대로가 아님" | 같은 이름의 버킷을 사람이 먼저 만들었거나 다른 스택이 만듦(버킷의 `aws:cloudformation:stack-id`·`logical-id` 태그가 문서와 다름), 판 관리를 껐음, 버킷 정책의 `OnlyServersWrite`·`OnlyCreMoreReads`를 고쳤음 | `server-scan.yaml` 스택을 갱신(정책·판 관리가 템플릿대로 돌아옴), 따로 만든 같은 이름 버킷이면 지움 |
| 검사 기록 "출력에 적힌 서버 시각이 이번 실행과 멂" | 지난 출력을 그 자리에 다시 넣었거나 서버 시계가 10분 넘게 어긋남 | 서버의 시간 동기화(Amazon Time Sync `169.254.169.123`) 확인, S3 데이터 이벤트로 쓴 주체 확인 |
| 검사 기록 "서버가 아닌 무언가가 출력 자리에 쓰거나 덮어쓰거나 지움" | 같은 계정의 다른 EC2 인스턴스 자격(또는 그 서버 자신)이 출력 자리에 썼음 — 버킷 판 관리가 두 번째 판을 보임 | S3 데이터 이벤트(CloudTrail `PutObject`)로 쓴 주체를 확인 |
| 검사 기록 "서버에서 문서가 나열하지 못한 폴더" | 그 서버의 폴더가 SYSTEM·root에게도 막힘(거부 ACL·보안 모듈) | 그 폴더 권한 확인. 온전히 나열할 때까지 그 서버의 노출은 닫지 않음 |
| 검사 기록 "서버의 SSM 에이전트가 명령에 인스턴스 ID를 주지 않음" | 옛 SSM 에이전트 | `AWS-UpdateSSMAgent`로 에이전트 갱신 |
| 검사 기록 "서버 출력이 그 리전의 출력 버킷에 오지 않음" | 서버가 그 리전의 S3에 닿지 않음, 인스턴스 프로필도 기본 호스트 관리 기본 역할도 아닌 자격 | 그 리전의 S3 게이트웨이 엔드포인트, 버킷 정책은 템플릿 그대로 |
| "CreMore의 AWS 로그인이 만료됐습니다" | 서버 실행 환경의 개인 AWS 로그인(IAM Identity Center 등)이 만료됨 | 콘솔에는 다시 로그인하는 버튼이 없습니다. 서버 워크로드 IAM 역할이나 IAM Roles Anywhere 서버 신원으로 바꿉니다([CreMore 서버의 AWS 신원](#cremore-서버의-aws-신원)) |

권한 확인 요청 자체가 실패하면 "필수 권한을 확인하는 요청이 실패했습니다…"가 나옵니다. 권한 부족이 아닐 수 있으니 잠시 뒤 다시 확인하고, 계속되면 서버가 AWS에 닿는지 확인합니다.

## 연결 해제

1. **연동 서비스**에서 그 AWS 연동의 메뉴를 열고 **연동 해제**를 누릅니다. 확인 창에서 다시 **연동 해제**를 누릅니다.
   수집을 멈추고, 지금까지 수집한 기록은 남습니다. **다시 켜기**로 이어서 수집할 수 있습니다.
   수집 기록이 있는 연동은 **삭제**할 수 없습니다.
2. AWS 쪽에서 준 접근을 회수합니다. 순서와 명령은 [철수 2. SaaS·클라우드에 준 접근 회수](../TEARDOWN.md)에 있습니다.
   - 서버 검사를 켰으면 `cremore-server-scan` 스택(리전마다)을 먼저 지웁니다. 출력 버킷이 비어 있어야 지워집니다(CreMore가 읽자마자 지우고, 남은 것도 하루 안에 지워집니다). 바로 지우려면 버킷 정책이 CreMore 역할 말고는 나열·지우기를 막으므로, 관리자가 그 버킷의 정책을 먼저 지운 뒤 판까지 비우고(판 관리가 켜져 있어 S3 콘솔의 **비우기**를 씁니다) 스택을 지웁니다.
   - 계정마다 `cremore-scanner` 스택을 지웁니다.
   - 조직 StackSet은 관리 계정(위임된 관리자는 `--call-as DELEGATED_ADMIN`)에서 인스턴스를 지운 뒤 StackSet을 지웁니다.
   - Terraform으로 배포했으면 그 구성에서 `terraform destroy`를 실행합니다.
   - CreMore 서버 역할에 넣은 역할 맡기·조직 조회·자기 역할 조회 인라인 정책을 지웁니다. 권한 세트 방식이었다면 그 권한 세트의 읽기 정책도 지웁니다.
3. 계정마다 `aws iam get-role --role-name CredentialExposureScannerRole`이 `NoSuchEntity`를 돌려주는지 봅니다.

## 수동 JSON·Terraform 묶음

수동 JSON·순수 Terraform 묶음은 CloudFormation 템플릿과 같은 정책을 담고, Terraform 파일은 AWS provider의 `terraform validate`를 통과합니다.
받은 묶음을 실제 계정에 적용한 결과는 검증 범위 밖이니, 배포 전에 선택한 기능의 역할·정책을 검토하세요.

| 호출 주소 | 용도 |
| --- | --- |
| 선택 리전의 STS·IAM·CloudTrail·S3 API | 역할 받기·목록·감사·객체 읽기 |
| 선택 리전의 Systems Manager·EC2 API | 선택 서버 검사, 고정 읽기 문서 실행 |
| 승인한 출력 버킷 | 봉인된 검사 출력 읽기와 정리 |

정확한 기능별 권한은 위 표를 따르며 서비스 키 값 읽기·루트 감사·서버 검사는 기본 읽기보다 넓은 별도 선택입니다.
