/* GitHub의 화면 없는 연동 규칙: 대상별 발급 목록의 대상 키와 인증만 저장한 연결의 상태
 *
 * 연동 데이터 규칙(model.ts)이 provider-rules.ts를 거쳐 쓴다. model.ts를 실행 시점에 import하지 않는다(순환). */

import type { Say } from "@/console/text";
import type { ProviderRules } from "@/console/views/integrations/provider-rules";

/**
 * Enterprise 자격증명 목록과 Organization API 선택값의 안정적인 대상 키
 *
 * @param target 대상 값
 * @returns "organization:<이름>" 또는 "enterprise:<이름>"(소문자), 둘 다 없으면 null
 */
function githubInventoryTargetKey(target: Record<string, unknown>): string | null {
  if (typeof target.organization === "string" && target.organization) return `organization:${target.organization.toLowerCase()}`;
  if (typeof target.enterprise === "string" && target.enterprise) return `enterprise:${target.enterprise.toLowerCase()}`;
  return null;
}

/** GitHub의 연동 규칙 */
export const GITHUB_RULES: ProviderRules = {
  targetKey: githubInventoryTargetKey,
  // GitHub 화면은 번역되지 않는다: 권한 이름은 GitHub에 보이는 영문 그대로("Metadata: read")
  nativePermissionNames: true,
  // 저장했을 뿐 수집 준비는 끝나지 않았다(준비 완료처럼 보이지 않는다)
  authOnlyState: (c, L: Say) => c.target.enterprise ? { tone: "setup", label: L("App 연결 정보 저장 완료", "App connection saved"),
    note: L("Enterprise 소유·설치·필수 권한 확인 필요", "Enterprise ownership, installation and required permissions need checking") } : null,
};
