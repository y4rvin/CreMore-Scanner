/* AWS의 화면 없는 연동 규칙: CloudTrail 리전 계획의 입력·본문, 조직 배포 명령 쿼리, 발급 목록·콘텐츠 소스가
 * 부르는 이름, 노출 검사 상태를 따르는 계정 기록. 콘텐츠 검사 카드는 서비스 이름 "AWS"다(S3 버킷과 EC2 서버를 함께 검사한다)
 *
 * 연동 데이터 규칙(model.ts)이 provider-rules.ts를 거쳐 쓴다. model.ts를 실행 시점에 import하지 않는다(순환). */

import type { ProviderRules } from "@/console/views/integrations/provider-rules";

// model.ts의 목록 나누기와 같은 규칙(순환을 피해 여기 둔다)
const split = (text: string) => text.split(/[\s,]+/).map(part => part.trim()).filter(Boolean);

/** AWS의 연동 규칙 */
export const AWS_RULES: ProviderRules = {
  // 구형 계획은 실제 CloudTrail 범위를 먼저 고정해 표시한다. 새 계획은 분리된 리전 선택을 쓴다
  planInput: (purpose, fields, stored, values) => {
    if (purpose !== "inventory" || !fields.some(field => field.name === "cloudtrail_region_mode")) return values;
    if (!Object.keys(stored).length) return { ...values, cloudtrail_region_mode: "independent" };
    if (values.cloudtrail_region_mode === "independent") return values;
    const explicit = typeof values.cloudtrail_regions === "string" ? split(values.cloudtrail_regions) : [];
    // 예전 명시 목록은 토글보다 우선했으므로, 실제로 수집 중이던 범위를 꺼진 것으로 보이면 안 된다.
    if (explicit.length) return { ...values, cloudtrail_usage: true };
    const inventory = typeof values.inventory_regions === "string" ? split(values.inventory_regions) : [];
    if (values.cloudtrail_usage !== true || !inventory.length) return values;
    const home = inventory.every(region => region.startsWith("us-gov-")) ? "us-gov-west-1"
      : inventory.every(region => region.startsWith("cn-")) ? "cn-north-1" : "us-east-1";
    return { ...values, cloudtrail_regions: [...new Set([...inventory, home])].sort().join(", ") };
  },
  // 사용자가 CloudTrail 선택을 바꿀 때에만 구형 호환 규칙을 끝낸다
  planChange: (purpose, field) => purpose === "inventory" && ["cloudtrail_usage", "cloudtrail_regions"].includes(field)
    ? { cloudtrail_region_mode: "independent" } : null,
  // 켠 CloudTrail의 전용 리전은 입력과 다음 단계 검사에서 필수로 표시한다
  planFields: (purpose, fields, values) => purpose === "inventory" && values.cloudtrail_usage === true
    ? fields.map(field => field.name === "cloudtrail_regions" ? { ...field, required: true } : field) : fields,
  // 분리된 CloudTrail 리전의 명시적인 전체 해제를 필드 누락과 구별한다
  planBody: (purpose, values, body) => {
    if (purpose === "inventory" && values.cloudtrail_region_mode === "independent") {
      body.cloudtrail_regions = typeof values.cloudtrail_regions === "string" ? split(values.cloudtrail_regions) : [];
    }
  },
  issuers: ["aws_iam"],
  sources: ["s3", "ec2"],
  // 계정 기록의 콘텐츠 검사 칸 상태는 계정의 첫 기능이 아니라 노출 검사 기능이 켜졌는지로 고른다
  scanRecordKinds: ["aws_account"],
};

/**
 * 조직 배포 명령 요청(aws/onboarding/organization)의 쿼리: 조직 ID와 연동에서 고른 기능·선택
 *
 * @param organizationId 조직 ID
 * @param features 고른 기능
 * @param choices 기능 선택
 * @returns 쿼리 문자열
 * @example deploymentQuery("o-abcd123456", ["inventory", "exposure"], { inventory: { creator: true } })
 *   // "organization_id=o-abcd123456&features=inventory&features=exposure&creator=true"
 */
export function deploymentQuery(organizationId: string, features: readonly string[], choices: Record<string, Record<string, boolean>>, serverScanTargets = "all"): string {
  const query = new URLSearchParams({ organization_id: organizationId });
  for (const feature of features) query.append("features", feature);
  if (features.includes("inventory") && choices.inventory?.creator) query.set("creator", "true");
  if (features.includes("exposure") && choices.exposure?.server_scan) {
    query.set("server_scan", "true");
    // 서버 검사 StackSet의 ServerScanTargets는 노출 탐지 계획의 '검사할 서버'를 따른다
    if (serverScanTargets === "tagged") query.set("server_scan_targets", "tagged");
  }
  // S3 검사를 끈 노출 탐지(EC2 서버만)는 EnableS3Scan=false로
  if (features.includes("exposure") && choices.exposure?.s3_scan === false) query.set("s3_scan", "false");
  return query.toString();
}
