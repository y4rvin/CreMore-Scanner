/* 검사 대상 창이 정하는 것 (React 없이): 목록의 리소스를 어떻게 보일지, 고르면 무엇을 선택하는지, 선택을 얼마나 좁혔는지,
 * 서버가 무엇을 거절할지, 저장할 때 보내는 본문
 *
 * 대상은 노출 검사가 읽는 곳 하나다(콘텐츠 소스, 또는 AWS 계정의 버킷). 대상의 카탈로그는 메타데이터만으로 리소스를 나열하고,
 * 여기서 리소스를 골라 저장하는 것이 Admin이 그것을 읽도록 승인하는 일이다. */

import type { DisplayTimezone } from "@/components/display-timezone";
import type { ScopeResource, ScopeSelection } from "@/lib/scan-scope";
import { defaultScopeInput } from "@/lib/scan-scope";
import type { Say } from "@/console/text";

/** 리소스 선택을 좁히는 방식: 버킷(접두어), 저장소(브랜치·경로), 폴더 나무(Subversion — 브랜치 없이 폴더를 체크로),
 * 페이지(하위 페이지), 데이터베이스(행), 통째로만(좁히지 않음 — Jenkins 작업), 없음 */
type Narrow = "bucket" | "repo" | "folders" | "page" | "rows" | "whole" | "none";

/**
 * 리소스 종류에 맞는 좁히기 방식
 *
 * @param resourceType 리소스 종류 (예: 'S3_BUCKET')
 * @returns 좁히기 방식, 지원하지 않는 종류면 none
 */
export function narrowOf(resourceType: string): Narrow {
  switch (resourceType) {
    case "S3_BUCKET": return "bucket";
    case "S3_COMPATIBLE_BUCKET": return "bucket";
    case "GITHUB_REPOSITORY": return "repo";
    case "GITLAB_PROJECT": return "repo";
    case "GITEA_REPOSITORY": return "repo";
    case "BITBUCKET_REPOSITORY": return "repo";
    case "SVN_REPOSITORY": return "folders";
    case "NOTION_PAGE": return "page";
    case "NOTION_DATA_SOURCE": return "rows";
    case "JENKINS_JOB": return "whole";
    // 계정·리전 하나의 서버들: 서버는 실행마다 찾으니 리전을 통째로 고른다(없으면 "고를 수 없음"이라 서버 검사를 켤 길이 없었다)
    case "EC2_SERVERS": return "whole";
    default: return "none";
  }
}

/**
 * 목록의 리소스를 고를 수 있는지와 그 이유
 *
 * 계정이 이름은 알지만 열 수 없는 리소스도 목록에 남기되 고를 수 없게 한다. "목록에 없음"과 "읽을 수 없음"은 다른 사실이다.
 *
 * @param item 카탈로그의 리소스
 * @returns 고를 수 있으면 { ok: true }, 아니면 { ok: false, reason: 이유 코드 }
 */
export function pickable(item: ScopeResource): { ok: boolean; reason?: string } {
  if (item.list_visibility === "DENIED") return { ok: false, reason: item.reason_code || "LIST_DENIED" };
  if (item.list_visibility !== "VISIBLE") return { ok: false, reason: item.reason_code || "NOT_LISTED" };
  if (!["READY", "NEEDS_RUNTIME_CHECK", "NOT_PROBED"].includes(item.content_readiness)) return { ok: false, reason: item.content_readiness || "NOT_READABLE" };
  if (narrowOf(item.resource_type) === "none") return { ok: false, reason: "UNSUPPORTED_RESOURCE" };
  return { ok: true };
}

/**
 * 아직 좁히지 않았을 때 리소스를 고르면 선택되는 것
 *
 * 버킷은 지금의 모든 객체, 저장소는 기본 브랜치, 페이지는 그 페이지만, 데이터베이스는 행 없음(행은 하나씩 고른다).
 *
 * @param item 카탈로그의 리소스
 * @returns 기본 선택
 */
export function defaultRoot(item: ScopeResource): ScopeSelection {
  const narrow = narrowOf(item.resource_type);
  const branch = item.default_branch ? `refs/heads/${item.default_branch.replace(/^refs\/heads\//, "")}` : undefined;
  return {
    resource_id: item.id,
    all_current_objects: narrow === "bucket",
    prefixes: [], excluded_prefixes: [],
    ref: narrow === "repo" ? branch : undefined,
    // Subversion 표준 구조(trunk·branches·tags)는 연결할 때와 같이 tags를 뺀다 — 태그는 보통 그대로 복사본이다
    paths: [], excluded_paths: narrow === "folders" && item.layout === "standard" ? ["tags"] : [],
    page_mode: narrow === "rows" ? "DATA_SOURCE_SELECTED_PAGES" : item.resource_type === "NOTION_PAGE" ? "PAGE_ONLY" : undefined,
    descendant_ids: [], include_future_descendants: false,
  };
}

/**
 * 선택 하나에 대해 서버가 거절할 이유를 저장 전에 미리 확인 (cremore/engine/scanning/scope_engine.py의 _root_problem)
 *
 * @param root 선택
 * @param resourceType 리소스 종류
 * @returns 거절 코드, 문제가 없으면 null
 */
export function rootProblem(root: ScopeSelection, resourceType: string): string | null {
  if (root.include_future_descendants) return "FUTURE_DESCENDANTS_NOT_SUPPORTED";
  const narrow = narrowOf(resourceType);
  if (narrow === "bucket" && !root.all_current_objects && !root.prefixes.length) return "BUCKET_OBJECT_SELECTION_REQUIRED";
  if (narrow === "rows" && !root.descendant_ids.length) return "DATA_SOURCE_ROWS_REQUIRED";
  if (narrow === "rows" && root.page_mode === "PAGE_ONLY") return "DATA_SOURCE_PAGE_MODE_INVALID";
  return null;
}

/**
 * 선택이 닿는 범위를 목록에 보일 몇 낱말로
 *
 * @param root 선택
 * @param resourceType 리소스 종류
 * @param L 문구 고르기 함수
 * @returns 예: '경로 2개 · 제외 1개', '기본 브랜치 · 경로 3개'
 */
export function reachText(root: ScopeSelection, resourceType: string, L: Say): string {
  const narrow = narrowOf(resourceType);
  const excluded = root.excluded_prefixes.length + root.excluded_paths.length;
  const minus = excluded ? L(` · 제외 ${excluded}개`, ` · ${excluded} excluded`) : "";
  if (narrow === "bucket") {
    if (root.prefixes.length) return L(`경로 ${root.prefixes.length}개`, `${root.prefixes.length} path${root.prefixes.length > 1 ? "s" : ""}`) + minus;
    return (root.all_current_objects ? L("모든 객체", "Every object") : L("객체 미지정", "No objects chosen")) + minus;
  }
  if (narrow === "repo") {
    const branch = root.ref ? root.ref.replace(/^refs\/heads\//, "") : L("기본 브랜치", "Default branch");
    const paths = root.paths.length ? L(` · 경로 ${root.paths.length}개`, ` · ${root.paths.length} path${root.paths.length > 1 ? "s" : ""}`) : "";
    return branch + paths + minus;
  }
  if (narrow === "folders") return (root.paths.length
    ? L(`폴더 ${root.paths.length}개`, `${root.paths.length} folder${root.paths.length > 1 ? "s" : ""}`) : L("저장소 전체", "Whole repository")) + minus;
  if (narrow === "page") return root.page_mode !== "PAGE_ONLY" && root.descendant_ids.length
    ? L("선택한 하위 페이지 포함", "With selected subpages") : L("이 페이지만", "This page only");
  if (narrow === "rows") return root.descendant_ids.length ? L(`페이지 ${root.descendant_ids.length}개`, `${root.descendant_ids.length} page${root.descendant_ids.length > 1 ? "s" : ""}`) : L("페이지를 선택하세요", "Choose pages");
  if (narrow === "whole") return L("전체", "All");
  return "";
}

/**
 * 선택이 리소스 전체보다 좁은지 (목록에 좁혔다고 보이기 위해)
 *
 * @param root 선택
 * @param resourceType 리소스 종류
 * @returns 제외가 있거나 접두어·경로·하위 페이지·행으로 좁혔으면 true
 */
export function narrowed(root: ScopeSelection, resourceType: string): boolean {
  const narrow = narrowOf(resourceType);
  if (root.excluded_prefixes.length || root.excluded_paths.length) return true;
  if (narrow === "bucket") return root.prefixes.length > 0;
  if (narrow === "repo" || narrow === "folders") return root.paths.length > 0;
  if (narrow === "page") return root.page_mode === "PAGE_WITH_DESCENDANTS";
  return narrow === "rows";
}

/** 폴더 나무의 한 폴더: 모두 읽음·읽지 않음·그 아래 일부만 */
type FolderState = "on" | "off" | "mixed";

/** path가 root와 같거나 그 아래인지(맨 위 ""는 모든 것) */
const within = (path: string, root: string) => root === "" || path === root || path.startsWith(root + "/");
const below = (path: string, root: string) => path !== root && within(path, root);

/**
 * 폴더가 읽히는지 — 서버의 범위 판정(scope_engine.path_allowed)과 같은 뜻: 제외가 이기고, 대상 경로가 있으면 그 아래만
 *
 * @example folderReads("tags/v1", { paths: [], excluded_paths: ["tags"] }) // false
 */
function folderReads(path: string, root: Pick<ScopeSelection, "paths" | "excluded_paths">): boolean {
  return !root.excluded_paths.some(excluded => within(path, excluded)) && (!root.paths.length || root.paths.some(read => within(path, read)));
}

/**
 * 폴더 나무에 보일 폴더 하나의 체크: 읽히는데 그 아래에 끈 폴더가 있거나, 읽히지 않는데 그 아래에 켠 폴더가 있으면 일부(mixed)
 */
export function folderState(path: string, root: Pick<ScopeSelection, "paths" | "excluded_paths">): FolderState {
  if (folderReads(path, root)) return root.excluded_paths.some(excluded => below(excluded, path)) ? "mixed" : "on";
  const cut = root.excluded_paths.some(excluded => within(path, excluded));
  return !cut && root.paths.some(read => below(read, path)) ? "mixed" : "off";
}

/** 같은 뜻에서 군더더기를 뺀다: 다른 대상 아래의 대상, 다른 제외 아래의 제외, 대상 밖의 제외 */
function tidy(paths: string[], excluded: string[]): Pick<ScopeSelection, "paths" | "excluded_paths"> {
  const reads = [...new Set(paths)].filter((path, _, all) => !all.some(other => below(path, other))).sort();
  const cuts = [...new Set(excluded)].filter((path, _, all) => !all.some(other => below(path, other))
    && (!reads.length || reads.some(read => below(path, read)))).sort();
  return { paths: reads, excluded_paths: cuts };
}

/**
 * 폴더 하나를 켜거나 끈 선택(그 폴더 아래는 모두 같은 값이 된다). 끈 폴더 안의 폴더를 켜면 그 끈 폴더를 풀고 길 옆의 형제 폴더를
 * 대신 끈다(형제는 펼쳐 둔 단계의 목록 `listed` — 다 받지 못한 단계면 형제를 모르니 "UNLISTED"). 고른 폴더를 모두 끄면
 * "NOTHING"(대상 경로가 비면 저장소 전체가 되므로 — 저장소를 빼려면 목록에서 그 저장소 고르기를 푼다)
 *
 * @param listed 폴더 바로 아래 폴더의 전체 목록(받지 못했거나 일부만 받았으면 undefined). 맨 위는 ""
 */
export function toggleFolder(root: ScopeSelection, path: string, on: boolean,
  listed: (folder: string) => string[] | undefined): ScopeSelection | "NOTHING" | "UNLISTED" {
  // 대상 경로가 있던 선택은 그 목록이 비어도 "전체"가 아니다(그 뜻을 지킨다)
  const scoped = root.paths.length > 0;
  const paths = root.paths.filter(read => !within(read, path));
  let excluded = root.excluded_paths.filter(cut => !within(cut, path));
  const reads = (folder: string) => !excluded.some(cut => within(folder, cut)) && (!scoped || paths.some(read => within(folder, read)));
  if (on && !reads(path)) {
    const blocker = excluded.find(cut => within(path, cut));
    if (blocker !== undefined) {
      excluded = excluded.filter(cut => cut !== blocker);
      for (let at = blocker; at !== path;) {
        const step = (at === "" ? "" : at + "/") + path.slice(at === "" ? 0 : at.length + 1).split("/", 1)[0];
        const siblings = listed(at);
        if (!siblings) return "UNLISTED";
        excluded.push(...siblings.filter(sibling => sibling !== step));
        at = step;
      }
    }
    if (!reads(path)) paths.push(path);
  } else if (!on && reads(path)) {
    excluded.push(path);
  }
  if (scoped && !paths.length) return "NOTHING";
  return { ...root, ...tidy(paths, excluded) };
}

/**
 * 한 줄에 하나씩 적은 접두어·경로를 그대로 나눔 (공백과 쉼표는 리소스 이름에 쓰이는 글자라 나누지 않는다)
 *
 * @param text 입력한 글
 * @returns 중복과 빈 줄을 뺀 줄
 * @example lines('a b\n\na b\nc') // ['a b', 'c']
 */
export function lines(text: string): string[] {
  return [...new Set(text.split(/\r?\n/).filter(item => item !== ""))];
}

/**
 * 목록에서 리소스에 붙일 상태 칩
 *
 * @param item 카탈로그의 리소스
 * @param L 문구 고르기 함수
 * @returns 색, 문구, 툴팁
 */
export function readiness(item: ScopeResource, L: Say): { tone: "ok" | "warn" | "partial" | "running"; text: string; tip?: string } {
  if (item.list_visibility === "DENIED") return { tone: "partial", text: L("목록 권한 없음", "Cannot list"), tip: L("연동 계정이 이 항목을 열 수 없습니다", "The connected account cannot open it") };
  switch (item.content_readiness) {
    case "READY": return { tone: "ok", text: L("읽기 가능", "Readable") };
    case "NEEDS_RUNTIME_CHECK": return { tone: "running", text: L("검사할 때 확인", "Checked when scanned"), tip: L("읽기 권한은 검사할 때 확인합니다", "Read access is checked when the scan runs") };
    case "NOT_PROBED": return { tone: "running", text: L("읽기 확인 전", "Not checked yet"), tip: L("목록만 읽었고 내용을 읽을 수 있는지는 검사할 때 확인합니다", "Only the list was read; read access is confirmed when the scan runs") };
    case "INSUFFICIENT_PERMISSION": return { tone: "partial", text: L("읽기 권한 없음", "No read access"), tip: L("연동 계정에 내용 읽기 권한이 없습니다", "The connected account cannot read its content") };
    default: return { tone: "warn", text: L("확인 필요", "Needs a look"), tip: item.content_readiness };
  }
}

/**
 * 리소스 이름 아래에 보일 사실: 어디에 있는지와 마지막으로 본 모습
 *
 * @param item 카탈로그의 리소스
 * @param L 문구 고르기 함수
 * @param inAccount true면 탭이 이미 보여 주는 계정은 뺀다
 * @returns 계정, 리전, 저장소의 공개 범위·보관·포크, 데이터베이스 표시
 */
export function facts(item: ScopeResource, L: Say, inAccount = false): string[] {
  const out: string[] = [];
  const narrow = narrowOf(item.resource_type);
  if (item.account_id && !inAccount) out.push(L(`계정 ${item.account_id}`, `Account ${item.account_id}`));
  if (item.region) out.push(item.region);
  if (narrow === "repo") {
    // 공개·비공개 둘로만: 내부(조직 안에서만 보임)도 바깥에서는 볼 수 없어 비공개로 보인다
    if (item.visibility && item.visibility !== "UNKNOWN") out.push({ PUBLIC: L("공개", "Public"), PRIVATE: L("비공개", "Private"), INTERNAL: L("비공개", "Private") }[item.visibility] ?? item.visibility);
    // 기본 브랜치 이름은 빼고 공개 여부만: 읽기 범위 칸이 이미 "기본 브랜치"라 같은 것을 두 번 보였다.
    // 이름은 브랜치·경로 설정을 열면 브랜치 칸의 예시로 보인다
    if (item.archived) out.push(L("보관", "Archived"));
    if (item.fork) out.push(L("포크", "Fork"));
  }
  if (item.resource_type === "NOTION_DATA_SOURCE") out.push(L("데이터베이스", "Database"));
  return out;
}

/**
 * 여러 종류가 섞인 목록에 보일 리소스 종류 한 낱말
 *
 * @param resourceType 리소스 종류
 * @param L 문구 고르기 함수
 * @returns 종류 이름, 모르는 종류면 그대로
 */
export function kindName(resourceType: string, L: Say): string {
  return ({
    S3_BUCKET: L("S3 버킷", "S3 bucket"), S3_COMPATIBLE_BUCKET: L("버킷", "Bucket"), JENKINS_JOB: L("작업·폴더", "Job or folder"), GITHUB_REPOSITORY: L("저장소", "Repository"), GITLAB_PROJECT: L("프로젝트", "Project"), GITEA_REPOSITORY: L("저장소", "Repository"), BITBUCKET_REPOSITORY: L("저장소", "Repository"),
    NOTION_PAGE: L("페이지", "Page"), NOTION_DATA_SOURCE: L("데이터베이스", "Database"), TEAMS_TEAM: L("팀", "Team"),
    EC2_SERVERS: L("EC2 서버", "EC2 servers"),
  } as Record<string, string>)[resourceType] ?? resourceType;
}

/** 저장하면 바뀌는 선택 수: 더한 것, 뺀 것, 바꾼 것 */
export type Change = { added: number; removed: number; changed: number };

/**
 * 저장된 선택과 비교해 저장하면 바뀌는 것
 *
 * @param saved 저장된 선택
 * @param current 지금 선택 (리소스 id별)
 * @returns 더한 것, 뺀 것, 바꾼 것의 수 (목록 순서는 무시한다)
 */
export function changes(saved: ScopeSelection[], current: Map<string, ScopeSelection>): Change {
  const before = new Map(saved.map(root => [root.resource_id, root]));
  let added = 0, changed = 0;
  for (const [id, root] of current) {
    const was = before.get(id);
    if (!was) added++;
    else if (JSON.stringify(canonical(was)) !== JSON.stringify(canonical(root))) changed++;
  }
  const removed = [...before.keys()].filter(id => !current.has(id)).length;
  return { added, removed, changed };
}

/** 비교용 선택 (목록은 정렬하고 빈 값은 ""로) */
function canonical(root: ScopeSelection) {
  return {
    all: root.all_current_objects, prefixes: [...root.prefixes].sort(), excludedPrefixes: [...root.excluded_prefixes].sort(),
    ref: root.ref || "", paths: [...root.paths].sort(), excludedPaths: [...root.excluded_paths].sort(), mode: root.page_mode || "",
    rows: [...root.descendant_ids].sort(),
  };
}

/** 저장된 검사 범위 프로필 */
export type SavedProfile = {
  id: string; version: number; name: string; state: string; selected_roots: ScopeSelection[]; excluded_ids: string[];
  budgets: { bytes: number; requests: number; seconds: number }; schedule_minutes: number; full_scan_minutes?: number | null; event_mode: string;
  catalog_snapshot_id: string; approved_by?: string; approved_at?: string;
  /** 고른 것에 더해 목록에서 끄지 않은(excluded_ids에 없는) 것과 앞으로 생기는 저장소·프로젝트·버킷도 읽는다 */
  include_new_resources?: boolean;
};

/**
 * 목록의 한 줄을 읽는지: 고른 것, 또는 "앞으로 생기는 것도 검사"를 켠 곳에서 끄지 않은 것(서버 scope_engine._new_resource —
 * 그곳은 끈 것만 빼고 목록 전체와 앞으로 생기는 것을 읽는다)
 *
 * @param chosen 고른 것인지
 * @param includeNew 그곳이 새 리소스도 읽는지
 * @param excluded 목록에서 끈 것인지
 * @param canPick 고를 수 있는 항목인지(읽을 수 없는 것은 새 리소스로도 읽지 않는다)
 * @returns 읽으면 true
 * @example readsItem(false, true, false, true) // true — 고르지 않았어도 끄지 않았으면 읽는다
 */
export function readsItem(chosen: boolean, includeNew: boolean, excluded: boolean, canPick: boolean): boolean {
  return chosen || (includeNew && canPick && !excluded);
}

/**
 * 고르기를 바꾼 뒤의 끈 것: 켜면 끈 것에서 빼고, 끄면 새 리소스도 읽는 곳일 때 끈 것에 더한다(그러지 않으면 고르지 않은 것도
 * 새 리소스로 읽힌다). 고른 것은 부르는 쪽이 바꾼다(켜면 고르고 끄면 푼다)
 *
 * @param excludedIds 끈 리소스 ID
 * @param id 바꾸는 리소스 ID
 * @param on 읽게 하는지
 * @param includeNew 그곳이 새 리소스도 읽는지
 * @returns 바뀐 끈 것 ID
 */
export function flipExcluded(excludedIds: Iterable<string>, id: string, on: boolean, includeNew: boolean): Set<string> {
  const excluded = new Set(excludedIds);
  if (on) excluded.delete(id);
  else if (includeNew) excluded.add(id);
  return excluded;
}

/**
 * 저장된 범위가 다시 승인을 기다리는지: 연결 인증이 바뀌면(토큰을 바꿈) 서버가 NEEDS_SCOPE_REVIEW로 보이고, 그동안 정기 검사·변경
 * 검사가 돌지 않는다. 바뀐 것이 없어도 저장하면 지금 인증으로 다시 승인한다
 *
 * @param saved 저장된 범위 (없으면 null·undefined)
 * @returns 다시 승인해야 하면 true
 */
export function needsReview(saved: Pick<SavedProfile, "state"> | null | undefined): boolean {
  return saved?.state === "NEEDS_SCOPE_REVIEW";
}

/** 계획을 막지 않는 경고(서버 scope_engine.build_plan — 목록이 저장 뒤 새로 고쳐짐, 일정·이벤트 미설정) */
const ADVISORY_WARNINGS = new Set(["CATALOG_REFRESHED_SINCE_SAVE", "SCHEDULE_NOT_CONFIGURED", "EVENTS_NOT_CONFIGURED"]);

/**
 * 실행할 수 없는 계획의 까닭 하나: 경고 가운데 막는 것의 첫째(다시 승인 필요·연결 꺼짐·없어진 대상·대상 없음·루트 규칙)
 *
 * @param warnings 계획 미리보기의 warnings
 * @returns 막는 경고 코드, 모르면 SCOPE_PLAN_NOT_EXECUTABLE
 * @example blockingWarning(["CATALOG_REFRESHED_SINCE_SAVE", "NEEDS_SCOPE_REVIEW"]) // "NEEDS_SCOPE_REVIEW"
 */
export function blockingWarning(warnings: string[] | undefined): string {
  return (warnings ?? []).find(code => !ADVISORY_WARNINGS.has(code)) ?? "SCOPE_PLAN_NOT_EXECUTABLE";
}

/** 저장한 선택을 다시 검사하는 주기 (분, 0은 직접 시작할 때만) */
export const SCHEDULES = [0, 5, 15, 30, 60, 360, 1440, 10080] as const;
/** 처음 저장하는 검사 범위의 변경점 검사 주기(분): 바뀐 곳만 읽어 부담이 작아 켜 둔다 — 직접 실행할 때만이면 다음 전체 검사까지
 * 최대 하루를 기다렸다 */
export const NEW_SCHEDULE = 60;
/** 범위 전체를 검사하는 주기: 하루 1·2·3·4·6·8·12·24회 또는 끄기(0). 설치 기본값도 같은 선택지를 쓴다
 * (cremore/engine/scanning/trigger_setting_store.py의 FULL_SCAN_CHOICES). null로 저장한 범위는 설치 기본값을 따른다. */
export const FULL_SCHEDULES = [1440, 720, 480, 360, 240, 180, 120, 60, 0] as const;
/** full_scan_minutes를 null로 저장하는 선택: 검사할 때의 설치 기본값을 따른다 (-1은 온보딩 검토의 "기존 주기 유지") */
export const INSTALLATION_DEFAULT = -2;

/**
 * 전체 검사 주기를 하루 횟수로 씀
 *
 * @param minutes 주기 (분, 0은 끄기)
 * @param L 문구 고르기 함수
 * @returns '하루 1회'·'하루 N회', 하루를 나누어떨어지지 않으면 scheduleText, 0이면 '끄기'
 */
export function fullScanText(minutes: number, L: Say): string {
  if (!minutes) return L("끄기", "Off");
  const runs = 1440 / minutes;
  if (!Number.isInteger(runs)) return scheduleText(minutes, L);
  return runs === 1 ? L("하루 1회", "Once a day") : L(`하루 ${runs}회`, `${runs} times a day`);
}

/**
 * 표시 시간대의 UTC 차이 (분)
 *
 * @param zone 표시 시간대
 * @param at 기준 시각 (기기 시간대의 서머타임 반영)
 * @returns KST는 +540, UTC는 0, 그 밖에는 기기의 차이
 */
function zoneOffset(zone: DisplayTimezone, at = new Date()): number {
  return zone === "Asia/Seoul" ? 540 : zone === "UTC" ? 0 : -at.getTimezoneOffset();
}

/**
 * 하루 안의 분을 차이만큼 옮기고 0~1439로 감음 (UTC→현지는 +offset, 되돌릴 때는 -offset)
 *
 * @param minute 하루 안의 분
 * @param offset 옮길 분
 * @returns 0~1439
 * @example shiftMinute(1020, 540) // 120
 */
function shiftMinute(minute: number, offset: number): number {
  return (((minute + offset) % 1440) + 1440) % 1440;
}

/**
 * 하루 안의 분을 hh:mm으로
 *
 * @param minute 하루 안의 분
 * @returns 'hh:mm'
 * @example clock(125) // '02:05'
 */
function clock(minute: number): string {
  return `${String(Math.floor(minute / 60)).padStart(2, "0")}:${String(minute % 60).padStart(2, "0")}`;
}

/**
 * 표시 시간대의 짧은 이름 (콘솔의 시각에 붙는 이름)
 *
 * @param zone 표시 시간대
 * @param L 문구 고르기 함수
 * @returns KST · UTC · 기기 시간대 이름
 */
function zoneName(zone: DisplayTimezone, L: Say): string {
  return zone === "Asia/Seoul" ? "KST" : zone === "UTC" ? "UTC" : Intl.DateTimeFormat().resolvedOptions().timeZone || L("기기 시간", "device time");
}

/**
 * UTC 기준 하루 안의 분을 표시 시간대의 시각으로
 *
 * @param start UTC 기준 하루 안의 분
 * @param zone 표시 시간대
 * @param L 문구 고르기 함수
 * @returns 시각과 시간대 이름
 * @example startText(1020, 'Asia/Seoul', L) // '02:00 KST'
 */
function startText(start: number, zone: DisplayTimezone, L: Say): string {
  return `${clock(shiftMinute(start, zoneOffset(zone)))} ${zoneName(zone, L)}`;
}

const scanSpread = (minutes: number) => Math.min(240, minutes / 2);

/** 하루 한 번 검사하는 경우에만 시작 가능 시간을 하루 안의 구간으로 표시한다. */
export function scanWindow(minutes: number, start: number, zone: DisplayTimezone, L: Say): string {
  if (minutes !== 1440 || start === undefined) return defaultText(minutes, start, zone, L);
  const from = shiftMinute(start, zoneOffset(zone));
  const until = shiftMinute(from, scanSpread(minutes));
  const next = until < from ? L("다음 날 ", "next day ") : "";
  const range = `${clock(from)}~${next}${clock(until)}`;
  return L(`검사 일정을 따로 정하지 않으면 매일 ${range}(${zoneName(zone, L)}) 사이에 한 번 검사합니다.`,
    `Unless a custom schedule is set, scans start once a day between ${clock(from)} and ${next}${clock(until)} (${zoneName(zone, L)}).`);
}

/**
 * 시작 시각 뒤 범위의 전체 검사가 시작될 수 있는 폭: min(4시간, 주기의 절반)
 *
 * worker는 슬롯마다의 전체 검사를 범위마다 고정된 시각으로 흩뜨린다
 * (cremore/engine/scanning/trigger_plan_engine.py의 full_scan_offset).
 *
 * @param minutes 전체 검사 주기 (분)
 * @param L 문구 고르기 함수
 * @returns 'N시간' 또는 'N분'
 */
function spreadText(minutes: number, L: Say): string {
  const spread = scanSpread(minutes);
  if (spread % 60) return L(`${spread}분`, `${spread} minutes`);
  const hours = spread / 60;
  return L(`${hours}시간`, hours === 1 ? "1 hour" : `${hours} hours`);
}

/**
 * 설치 기본값이 지금 뜻하는 주기 (설치 기본값을 따르는 선택에 보인다)
 *
 * @param minutes 설치 기본 전체 검사 주기 (모르면 undefined)
 * @param start UTC 기준 시작 분
 * @param zone 표시 시간대
 * @param L 문구 고르기 함수
 * @returns 예: '설치 기본값 · 하루 1회, 02:00 KST부터 4시간 안'
 */
export function defaultText(minutes: number | undefined, start: number | undefined, zone: DisplayTimezone, L: Say): string {
  if (minutes === undefined) return L("설치 기본값", "Installation default");
  const when = minutes && start !== undefined
    ? L(`, ${startText(start, zone, L)}부터 ${spreadText(minutes, L)} 안`, ` from ${startText(start, zone, L)}, within ${spreadText(minutes, L)}`) : "";
  return L(`설치 기본값 · ${fullScanText(minutes, L)}${when}`, `Installation default · ${fullScanText(minutes, L)}${when}`);
}

/**
 * 검사 주기의 문구
 *
 * @param minutes 주기 (분, 0은 직접 시작할 때만)
 * @param L 문구 고르기 함수
 * @returns 예: '1시간마다', '매일', 'N일마다', 'N분마다'
 */
export function scheduleText(minutes: number, L: Say): string {
  if (!minutes) return L("직접 실행할 때만", "Only when started");
  if (minutes === 60) return L("1시간마다", "Every hour");
  if (minutes === 360) return L("6시간마다", "Every 6 hours");
  if (minutes === 1440) return L("매일", "Daily");
  if (minutes === 10080) return L("매주", "Weekly");
  if (minutes % 1440 === 0) return L(`${minutes / 1440}일마다`, `Every ${minutes / 1440} days`);
  if (minutes % 60 === 0) return L(`${minutes / 60}시간마다`, `Every ${minutes / 60} hours`);
  return L(`${minutes}분마다`, `Every ${minutes} minutes`);
}

/**
 * 저장된 위치 모두가 같은 값 (Admin이 건드리기 전에 검토 화면이 보이는 값)
 *
 * @param values 위치마다 저장된 값
 * @returns 모두 같으면 그 값, 다르거나 저장된 것이 없으면 null
 */
export function sharedChoice<T>(values: T[]): T | null {
  return values.length && values.every(value => value === values[0]) ? values[0] : null;
}

/**
 * 검토 화면이 모든 위치에 한꺼번에 내놓는 선택에서 한 위치가 저장할 값
 *
 * Admin이 건드렸으면 그 값, 아니면 그 위치에 저장된 값, 처음 저장하는 위치는 검토 화면이 보이는 값이다. 건드리지 않은 선택은
 * 다른 위치에 저장된 값을 덮어쓰지 않는다.
 *
 * @param chosen Admin이 고른 값 (건드리지 않았으면 null)
 * @param saved 그 위치에 저장된 값
 * @param shown 검토 화면이 보이는 값
 * @returns 저장할 값
 */
export function placeChoice<T>(chosen: T | null, saved: T | undefined, shown: T): T {
  return chosen !== null ? chosen : saved !== undefined ? saved : shown;
}

/**
 * 대상의 선택을 저장하는 본문: Admin이 본 카탈로그 스냅숏의 정확한 리소스 id로 저장한다
 *
 * @param options 저장된 프로필, 선택, 카탈로그 스냅숏 id, 주기, 전체 검사 주기, 변경 이유, 이름, 변경 이벤트로 검사할지
 * @returns 검사 범위 프로필 저장 본문
 */
export function profileBody(options: {
  saved?: SavedProfile; roots: ScopeSelection[]; snapshot: string; schedule: number; fullScan?: number | null; reason: string; name: string; events?: boolean;
  /** 앞으로 생기는 것도 검사(없으면 저장된 값 — 빼고 보내면 서버가 꺼 버린다) */
  includeNew?: boolean;
  /** 목록에서 끈 것(없으면 저장된 값) */
  excluded?: string[];
}) {
  const { saved, roots } = options;
  const chosen = new Set(roots.map(root => root.resource_id));
  return {
    ...defaultScopeInput(),
    expected_version: saved?.version ?? 0,
    name: saved?.name || options.name,
    selected_roots: roots.map(root => ({ ...root, ref: root.ref || undefined, page_mode: root.page_mode || undefined })),
    // 다시 고른 것의 제외가 남으면 선택을 지워 버린다. 나머지 제외는 저장된 대로(또는 창에서 끈 대로) 둔다
    excluded_ids: [...new Set(options.excluded ?? saved?.excluded_ids ?? [])].filter(id => !chosen.has(id)),
    include_new_resources: options.includeNew ?? saved?.include_new_resources ?? false,
    budgets: saved?.budgets ?? defaultScopeInput().budgets,
    schedule_minutes: options.schedule,
    full_scan_minutes: options.fullScan === undefined ? saved?.full_scan_minutes ?? null : options.fullScan,
    // 변경 피드나 큐 알림으로 바뀐 것을 검사해도 되는지 (환경 설정 > 검사를 시작하는 것)
    event_mode: options.events === undefined ? saved?.event_mode ?? "DISABLED" : options.events ? "ENABLED" : "DISABLED",
    change_reason: options.reason,
    catalog_snapshot_id: options.snapshot,
  };
}
