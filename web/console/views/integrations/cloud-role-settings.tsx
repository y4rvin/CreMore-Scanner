"use client";

import { useState } from "react";
import { copyText } from "@/console/clipboard";
import { getFile, reasonText, send, useApi } from "@/console/data";
import { Modal } from "@/console/layer";
import { useL } from "@/console/use-language";
import { Banner, ErrorLine, SelectField, TextField } from "@/console/ui";
import { AwsIdentityPanel, useServerIdentity } from "@/console/views/integrations/aws-identity";
import { AwsConnectTabs, type AwsRoleDeployment } from "@/console/views/integrations/aws-connect-tabs";
import { AwsOrganizations } from "@/console/views/integrations/aws-settings";
import { detailText, label, type Descriptor, type Values } from "@/console/views/integrations/model";
import type { ProviderConnection } from "@/console/connection-model";
import { downloadFile, type Say } from "@/console/text";

type Options = Record<string, Record<string, boolean>>;
type PreparationProps = { descriptor: Descriptor; features: readonly string[]; choices: Options; inventoryPlan?: Values; onPlanChange?: (field: string, value: string) => void; generated?: Record<string, unknown>; serverScanTargets?: string };
type Diagnostic = { id: string; state: string; roles?: { role: string; role_arn?: string }[]; last_error_code?: string | null };

function cloudSetup(checks: Diagnostic[] | undefined, id: string) {
  return checks?.find(item => item.id === id);
}

type ServerScanKeyView = { public_key: string | null; created_at: string | null; previous_created_at: string | null };

/** 서버 검사 출력 암호화 공개 키: 바꾸면 서버 검사 스택의 ServerScanPublicKey를 새 값으로 갱신한다 */
function ServerScanKey() {
  const L = useL();
  const key = useApi<ServerScanKeyView>("aws/onboarding/server-scan-key", { every: 0 });
  const [asking, setAsking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function rotate() {
    setBusy(true);
    setError("");
    try {
      await send<ServerScanKeyView>("aws/onboarding/server-scan-key/rotate", "POST");
      setAsking(false);
      key.reload();
    } catch (reason) {
      setError(reasonText(reason, L));
    } finally {
      setBusy(false);
    }
  }
  if (!key.data?.public_key) return null;
  return <div className="ig-section">
    <p>{L("서버는 결과를 아래 공개 키로 잠급니다. 키를 바꾸면 모든 서버 검사 스택의 ServerScanPublicKey를 새 값으로 갱신하세요. 갱신 전 결과도 이전 키로 읽습니다.",
      "Servers lock their results with the public key below. After replacing it, update ServerScanPublicKey on every server scan stack; results from before the update are still read with the previous key.")}</p>
    <div className="ig-perms"><code className="tag">ServerScanPublicKey</code>
      <button type="button" className="ghost-btn" onClick={() => void copyText(key.data?.public_key ?? "")}>{L("공개 키 복사", "Copy public key")}</button>
      {asking ? <>
        <button type="button" className="danger-btn" disabled={busy} onClick={() => void rotate()}>{busy ? L("바꾸는 중", "Replacing") : L("새 키로 바꾸기", "Replace with a new key")}</button>
        <button type="button" className="ghost-btn" disabled={busy} onClick={() => setAsking(false)}>{L("그만두기", "Cancel")}</button>
      </> : <button type="button" className="ghost-btn" onClick={() => setAsking(true)}>{L("키 바꾸기", "Replace key")}</button>}
    </div>
    {asking && key.data.previous_created_at ? <Banner tone="warn" icon="alert">{L("교체 전 키가 이미 있습니다. 지금 바꾸면 그 키가 사라져, 아직 갱신하지 않은 서버 검사 스택은 검사하지 못합니다.",
      "A previous key is still kept. Replacing now drops it, and server scan stacks not yet updated can no longer be scanned.")}</Banner> : null}
    {error ? <Banner tone="bad" icon="alert">{error}</Banner> : null}
  </div>;
}

export function AwsRolePreparation({ descriptor, features, choices, generated, inventoryPlan, onPlanChange, serverScanTargets }: PreparationProps) {
  const L = useL();
  const server = useServerIdentity(true);
  const gate = server.gate(true, L);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [deployError, setDeployError] = useState("");
  const copy = (value: string) => {
    setDeployError("");
    void copyText(value).catch(() => setDeployError(L("복사하지 못했습니다. 직접 복사하세요.", "Could not copy. Copy it by hand.")));
  };
  async function terraform(query: string) {
    setDeployError("");
    try {
      downloadFile("cremore-aws-terraform.zip", await getFile(`aws/onboarding/terraform?${query}`), "application/zip");
    } catch (reason) {
      setDeployError(reasonText(reason, L));
    }
  }
  // 승인할 신원이 바뀌었으면 옛 승인 신원을 배포 값으로 보이지 않는다(승인한 뒤의 값이 CollectorBaseRoleArn이다)
  const collector = gate.approving ? undefined : gate.view?.approved?.principal_arn ?? undefined;
  const deployments = generated?.aws_roles as AwsRoleDeployment[] | undefined;
  const flags = [
    ["inventory", "EnableInventory"], ["exposure", "EnableExposure"],
  ].filter(([feature]) => features.includes(feature)).map(([, flag]) => flag);
  if (features.includes("inventory") && choices.inventory?.creator) flags.push("EnableCreatorLookup");
  // 따로 켜는 EC2 서버 안 키 검사: 계정 역할 스택의 스위치와 두 번째 스택(server-scan.yaml)
  const serverScan = features.includes("exposure") && Boolean(choices.exposure?.server_scan);
  if (serverScan) flags.push("EnableServerScan");
  // S3 검사를 끈 노출 탐지(EC2 서버만): 계정 역할 스택이 버킷 읽기 권한을 빼게(템플릿 기본은 켬)
  const s3Off = features.includes("exposure") && choices.exposure?.s3_scan === false;
  const trailEnabled = features.includes("inventory") && choices.inventory?.creator;
  const useBucket = trailEnabled && inventoryPlan?.cloudtrail_source === "s3_history";
  const trailParameters = useBucket ? { TrailBucket: inventoryPlan.trail_bucket, TrailPrefix: inventoryPlan.trail_prefix,
    ...(inventoryPlan.trail_kms_key_arn ? { TrailKmsKeyArn: inventoryPlan.trail_kms_key_arn } : {}) } : {};
  // 권한 확인이 만든 배포 값이 있고 그 뒤 신원·CloudTrail 설정이 바뀌었을 때만 — 확인 전에는 숨길 옛 값이 없다
  const pendingParameters = Boolean(deployments?.length && (gate.approving || deployments.some(item =>
    (collector && item.parameters.CollectorBaseRoleArn && item.parameters.CollectorBaseRoleArn !== collector)
    || (inventoryPlan &&
    ["TrailBucket", "TrailPrefix", "TrailKmsKeyArn"].some(key =>
      String(item.parameters[key] ?? "") !== String((trailParameters as Values)[key] ?? ""))))));
  const regions = descriptor.purposes.inventory?.plan?.find(field => field.name === "inventory_regions")?.options ?? [];
  async function approve() {
    setBusy(true);
    setError("");
    try {
      await server.approve();
    } catch (reason) {
      setError(server.refused(reason, L) || reasonText(reason, L));
    } finally {
      setBusy(false);
    }
  }
  return <section className="ig-section">
    <h3>{L("AWS 서버 신원", "AWS server identity")}</h3>
    <AwsIdentityPanel d={descriptor} server={server} gate={gate} errorText={error || null} onRefresh={() => void server.refresh()} />
    {gate.approving && !gate.issue?.setup ? <button type="button" className="ghost-btn" disabled={gate.blocked || busy} onClick={() => void approve()}>
      {L("서버 신원 승인", "Approve server identity")}</button> : null}
    {trailEnabled && onPlanChange && inventoryPlan ? <fieldset className="ig-section">
      <legend>CloudTrail</legend>
      <SelectField label={L("로그 출처", "Log source")} value={String(inventoryPlan.cloudtrail_source)}
        options={[{ id: "event_history", label: L("Event History만 사용", "Event History only") },
          { id: "s3_history", label: L("기존 S3 trail", "Existing S3 trail") }]}
        onChange={value => onPlanChange("cloudtrail_source", value)} />
      {useBucket ? <>
        <div className="ig-perms" aria-label={L("로그 경로 읽기 권한", "Trail log permissions")}>
          <code className="tag">s3:ListBucket</code><code className="tag">s3:GetObject</code>
          {inventoryPlan.trail_kms_key_arn ? <code className="tag">kms:Decrypt</code> : null}
        </div>
        <TextField label={L("trail 로그 버킷", "Trail log bucket")} value={String(inventoryPlan.trail_bucket)}
          onChange={value => onPlanChange("trail_bucket", value)} />
        <TextField label={L("로그 경로 (예: AWSLogs/o-abcdefghij)", "Log prefix (e.g. AWSLogs/o-abcdefghij)")}
          value={String(inventoryPlan.trail_prefix)} onChange={value => onPlanChange("trail_prefix", value)} />
        <TextField label={L("KMS 키 ARN (고객 관리 키로 암호화한 경우)", "KMS key ARN (customer-managed encryption)")}
          value={String(inventoryPlan.trail_kms_key_arn)} onChange={value => onPlanChange("trail_kms_key_arn", value)} />
        <p>{L("기존 로그 이전의 관리 이벤트는 최근 90일까지 Event History에서 가져옵니다.",
          "Event History fills up to 90 days of management events preceding the trail logs.")}</p>
      </> : null}
    </fieldset> : null}
    <h3>{L("계정 역할 배포", "Deploy account roles")}</h3>
    {!deployments?.length ? <p className="ig-hint">{L("인증 확인과 권한 확인을 마치면 계정마다 배포 값이 여기에 나옵니다.",
      "Each account's deployment values appear here after the sign-in check and the access check.")}</p> : null}
    {pendingParameters ? <Banner tone="warn" icon="info">{L("바꾼 서버 신원·CloudTrail 설정이 이번 권한 확인에 들어가지 않았습니다. 권한 확인을 다시 누르세요.",
      "The changed server identity or CloudTrail settings are not part of this access check. Run the access check again.")}</Banner> : null}
    {!pendingParameters ? <AwsConnectTabs deployments={deployments ?? []}>
    <a className="ghost-btn" href="/api/backend/aws/onboarding/template" download="member-account-role.yaml">{L("템플릿 받기", "Download template")}</a>
    {deployError ? <ErrorLine>{deployError}</ErrorLine> : null}
    {collector || flags.length || s3Off ? <div className="ig-section" role="group" aria-label={L("스택 매개변수", "Stack parameters")}>
      <small className="ig-todo-tag">{L("스택 매개변수", "Stack parameters")}</small>
      {collector ? <p className="cell-wrap"><code>CollectorBaseRoleArn</code> {collector}</p> : null}
      {flags.length || s3Off ? <div className="ig-perms">{flags.map(flag => <code className="tag" key={flag}>{flag}=true</code>)}
        {s3Off ? <code className="tag">EnableS3Scan=false</code> : null}</div> : null}
    </div> : null}
    {!pendingParameters && deployments?.map(item => {
      const parameters = item.parameters;
      const query = String(new URLSearchParams(parameters as Record<string, string>));
      return <div className="ig-section ig-perms" key={item.account_id}>
      <b>{item.account_id}</b>
      <button type="button" className="ghost-btn" onClick={() => copy(JSON.stringify(parameters, null, 2))}>{L("역할 설정값 복사", "Copy role parameters")}</button>
      {/* 링크는 그대로 두되 직접 받아, 거절(예: 템플릿 규칙 위반)이면 JSON을 zip으로 저장하지 않고 사유를 보인다 */}
      <a className="ghost-btn" href={`/api/backend/aws/onboarding/terraform?${query}`} download="cremore-aws-terraform.zip"
        onClick={event => { event.preventDefault(); void terraform(query); }}>{L("Terraform 받기", "Download Terraform")}</a>
      {item.server_scan ? <button type="button" className="ghost-btn" onClick={() => copy(JSON.stringify(item.server_scan?.parameters, null, 2))}>
        {L("서버 검사 설정값 복사", "Copy server scan parameters")}</button> : null}
      {item.server_scan?.commands?.length ? <button type="button" className="ghost-btn" onClick={() => copy(item.server_scan?.commands?.join("\n") ?? "")}>
        {L("서버 검사 명령 복사", "Copy server scan commands")}</button> : null}
    </div>; })}
    </AwsConnectTabs> : null}
    {serverScan ? <div className="ig-section">
      <p>{L("서버 검사는 계정 역할 스택 뒤에 서버 검사 스택을 리전마다 하나씩 더 만듭니다(첫 리전만 역할을 만듭니다). 그 역할은 고른 리전에서 CreMore의 고정 읽기 전용 문서만 서버에 보낼 수 있고, 서버는 결과를 CreMore 공개 키로 잠가 올립니다.",
        "Server scanning needs one more stack per Region after the account role stack (only the first creates the role). That role can send only CreMore's fixed read-only document to servers in the chosen Regions, and the servers lock their results with CreMore's public key.")}</p>
      <a className="ghost-btn" href="/api/backend/aws/onboarding/template?name=server-scan" download="server-scan.yaml">{L("서버 검사 템플릿 받기", "Download server scan template")}</a>
      <ServerScanKey />
    </div> : null}
    <details className="ig-perm-group"><summary>AWS Organizations</summary>
      <AwsOrganizations regionOptions={regions.map(item => ({ id: item.id, label: label(item, L) }))} features={features} choices={choices}
        serverScanTargets={serverScanTargets} />
    </details>
  </section>;
}

export function AwsRoleSettings({ descriptor, connection, onClose, onScan, onTargets, onFeatures }: {
  descriptor: Descriptor; connection: ProviderConnection; onClose: () => void; onScan: () => void; onTargets: () => void; onFeatures: () => void;
}) {
  const L = useL();
  const features: Record<string, string> = { inventory: "inventory", exposure: "exposure" };
  return <Modal labelledBy="aws-role-settings" size="wide" onClose={onClose} className="ig-wiz">
    <div className="modal-head"><h2 id="aws-role-settings">{L("수집 범위 및 인증 설정", "Scope & sign-in settings")}</h2></div>
    <div className="modal-body ig-wiz-body">
      <AwsRolePreparation descriptor={descriptor} features={connection.purposes.map(purpose => features[purpose])} choices={{}} />
    </div>
    <div className="modal-foot">
      <button type="button" className="ghost-btn" onClick={onFeatures}>{L("기능 설정", "Features")}</button>
      {connection.plans.exposure ? <button type="button" className="ghost-btn" onClick={onScan}>{L("검사 대상 설정", "Scan targets")}</button> : null}
      <button type="button" className="ghost-btn" onClick={onTargets}>{L("연동 대상 현황", "Connected targets")}</button>
      <button type="button" className="primary-btn" onClick={onClose}>{L("닫기", "Close")}</button>
    </div>
  </Modal>;
}

// GCP 공식 안내: 인증서 연합(워크로드 ID 풀·X.509 신원 공급자·서비스 계정 가장) 만들기
const GCP_X509_GUIDE = "https://docs.cloud.google.com/iam/docs/workload-identity-federation-with-x509-certificates";

/** 설치 진단의 GCP 인증서 연합 상태(cloud_identity_gcp)와 수집 서버 인증서가 있는지로 할 일 한 줄 */
function gcpFederationText(identity: Diagnostic | undefined, collectorCertificate: boolean, L: Say): string {
  if (!identity || identity.state === "TODO") return L("GCP가 CreMore 수집 서버의 인증서를 아직 믿지 않습니다. GCP에 인증서 연합(Workload Identity Federation)을 만들고 설치 설정의 GCP_X509_AUDIENCE·GCP_X509_SERVICE_ACCOUNT를 채우세요.",
    "GCP does not trust the CreMore collection server's certificate yet. Create a certificate federation (Workload Identity Federation) in GCP and fill in GCP_X509_AUDIENCE and GCP_X509_SERVICE_ACCOUNT in the installation settings.");
  if (identity.state === "FAIL") {
    const known = detailText(identity.last_error_code ?? undefined, L);
    return known && known !== identity.last_error_code ? known : L("GCP 접근 토큰을 받지 못했습니다. GCP 안내 문서대로 인증서 연합 설정을 다시 확인하세요.",
      "No GCP access token was received. Check the certificate federation settings against the GCP guide.");
  }
  if (!collectorCertificate) return L("수집 서버 인증서가 없어 GCP 접근을 확인하지 못합니다. 설치 설정의 SERVER_IDENTITY_DIRECTORY에 수집 서버 인증서를 넣으세요.",
    "There is no collection server certificate, so GCP access cannot be checked. Put the collection certificate in SERVER_IDENTITY_DIRECTORY in the installation settings.");
  return L("설정이 들어 있습니다. 수집 서버가 곧 GCP 접근 토큰을 받아 봅니다.", "The settings are in place. The collection server will try a GCP access token shortly.");
}

export function GcpCertificatePreparation() {
  const L = useL();
  const setup = useApi<{ checks: Diagnostic[] }>("operations/setup", { every: 0 });
  const identity = cloudSetup(setup.data?.checks, "cloud_identity_gcp");
  const collector = Boolean(cloudSetup(setup.data?.checks, "server_identity_collector"));
  return <section className="ig-section">
    <h3>{L("수집 서버 인증서", "Collection server certificate")}</h3>
    {identity?.state === "OK" ? <span className="tag">{L("인증서 연합 준비 완료", "Certificate federation ready")}</span>
      : setup.data ? <Banner tone={identity?.state === "WARN" && collector ? undefined : "warn"} icon="info">
        {gcpFederationText(identity, collector, L)}{" "}
        <a className="link-btn" href="/?view=operations" target="_blank" rel="noopener noreferrer">{L("설치 진단 보기", "Open installation check")}</a>{" "}
        <a className="link-btn" href={GCP_X509_GUIDE} target="_blank" rel="noopener noreferrer">{L("GCP 안내 문서", "GCP guide")}</a>
      </Banner> : null}
  </section>;
}
