/* 연동 마법사가 정하는 노출 검사 범위: 연결의 카탈로그가 나열하는 전체, 또는 관리자가 넣은 패턴에 이름이 맞는 리소스
 *
 * 1. 카탈로그를 먼저 나열한다(작업자가 돌리는 메타데이터 새로 고침이며, 나열은 아무것도 승인하지 않는다)
 * 2. 맞는 리소스를 정확한 리소스 ID로 고정한다(선택 초안)
 * 3. 승인된 범위 프로필로 저장한다
 * 4. 실행 계획을 미리 보고 첫 실행으로 시작한다
 */

import type { Say } from "@/console/text";
import type { ProviderConnection } from "@/console/connection-model";
import { api } from "@/lib/dashboard-api";

/** 노출 검사가 읽는 대상: 콘텐츠 소스나 AWS 계정 */
export type ScopeTarget = { kind: "source" | "aws"; id: string; sourceType: string; name: string };

/**
 * 연결의 노출 검사가 읽는 곳: 콘텐츠 소스, AWS면 계정의 버킷
 *
 * @param c SaaS·클라우드 연동
 * @returns 검사 대상, 노출 검사 계획이 없으면 빈 목록
 */
export function scopeTargets(c: ProviderConnection): ScopeTarget[] {
  if (!c.plans.exposure) return [];
  const content = c.children.filter(child => child.kind === "content" && child.purpose === "exposure")
    .map(child => ({ kind: "source" as const, id: child.id, sourceType: child.source_type ?? c.provider, name: child.name ?? "" }));
  const accounts = c.provider === "aws" ? c.children.filter(child => child.kind === "aws_account")
    .map(child => ({ kind: "aws" as const, id: child.id, sourceType: "s3", name: child.account_id ?? child.name ?? "" })) : [];
  return [...content, ...accounts];
}

const base = (target: ScopeTarget) => `connections/${target.kind}/${encodeURIComponent(target.id)}`;

/** 저장된 검사 범위 프로필 */
type SavedProfile = { id: string; version: number; name: string; state: string; selected_roots: { resource_id: string }[]; excluded_ids: string[]; approved_at: string;
  event_mode?: string; include_new_resources?: boolean };

/**
 * 대상의 범위 가운데 앞으로 생기는 것도 검사하는 것이 있는지(고른 것이 없어도 끄지 않은 것·새로 생기는 것을 읽는다)
 *
 * @param profiles 대상의 범위 프로필
 * @returns 있으면 true
 */
export function includesNew(profiles: SavedProfile[]): boolean {
  return profiles.some(profile => profile.include_new_resources === true);
}
type Profiles = { profiles: SavedProfile[]; state: string };

/** 저장된 범위가 읽는 서로 다른 리소스 ID(제외하지 않은 루트), 대상의 모든 프로필을 합친다 */
function scopedIds(profiles: SavedProfile[]): string[] {
  const ids = new Set<string>();
  for (const profile of profiles) {
    const excluded = new Set(profile.excluded_ids);
    for (const root of profile.selected_roots) if (!excluded.has(root.resource_id)) ids.add(root.resource_id);
  }
  return [...ids];
}

/**
 * 저장된 범위가 읽는 리소스 수(제외하지 않은 루트), 대상의 모든 프로필을 합친다
 *
 * @param profiles 대상의 범위 프로필
 * @returns 서로 다른 리소스 수
 */
export function scopedCount(profiles: SavedProfile[]): number {
  return scopedIds(profiles).length;
}

/**
 * 연동 현황 줄에 보일 고른 대상 수(단위는 unitOf). Jenkins는 고른 것 가운데 작업만 센다 — 카탈로그가 폴더로 적은 것은 뺀다.
 * 그 밖은 scopedCount
 *
 * @param target 검사 대상
 * @param profiles 대상의 범위 프로필
 * @returns 보일 수
 */
export async function shownScopedCount(target: ScopeTarget, profiles: SavedProfile[]): Promise<number> {
  const ids = scopedIds(profiles);
  if (target.sourceType !== "jenkins" || !ids.length) return ids.length;
  const page = await api<{ known_count: number; folder_count?: number }>(`${base(target)}/resources/search`,
    { method: "POST", body: JSON.stringify({ selected: "true", selected_ids: ids, page_size: 1 }) });
  return page.known_count - (page.folder_count ?? 0);
}

/**
 * 대상의 검사 범위 프로필을 읽음
 *
 * @param target 검사 대상
 * @returns 프로필 목록과 상태
 */
export function readProfiles(target: ScopeTarget): Promise<Profiles> {
  return api<Profiles>(`${base(target)}/scan-scope-profiles`);
}

/**
 * 대상이 읽는 리소스의 단위 이름: 저장소·버킷·페이지·작업·채널
 *
 * Jenkins 리소스는 작업과 폴더가 한 종류(JENKINS_JOB)라, 그 수는 작업만 센다 — 목록 머리는 맞는 수에서 폴더 수(folder_count)를,
 * 연동 현황 줄은 고른 것에서 폴더를 뺀다(shownScopedCount).
 *
 * @param sourceType 소스 유형(예: "s3", "notion", "jenkins")
 * @param L 언어 선택 함수
 * @returns 단위 이름, 그 밖의 유형(GitHub·GitLab·SVN)은 저장소
 */
export function unitOf(sourceType: string, L: Say): string {
  if (sourceType === "s3" || sourceType === "s3_compatible") return L("버킷", "buckets");
  if (sourceType === "notion") return L("페이지", "pages");
  if (sourceType === "jenkins") return L("작업", "jobs");
  if (sourceType === "teams") return L("채널", "channels");
  if (sourceType === "ec2") return L("서버 리전", "server regions");
  return L("저장소", "repositories");
}



// 카탈로그 새로 고침이 아직 도는 상태
