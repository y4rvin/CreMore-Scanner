/* 기능 설정 창(feature-setup.tsx)의 화면 없는 규칙: 권한 확인 결과를 기능·대상별 줄로
 *
 * 모든 SaaS·클라우드가 같이 쓴다. 다른 모듈을 실행 시점에 import하지 않는다(시험이 node로 바로 읽는다). */

type Say = (ko: string, en: string) => string;

/**
 * 연동 대상 목록의 한 줄: 예전 접근 방식에서 역할 방식으로 옮겨질 대상(AWS)은 '옮김'을 붙인다
 *
 * @param root 서버가 찾은 대상 (label, moves)
 * @param L 문구 고르기 함수
 * @returns 목록에 보일 이름
 * @example rootLabel({ label: "management · 123456789012", moves: true }, L) // "management · 123456789012 · 옮김"
 */
export function rootLabel(root: { label: string; moves?: boolean }, L: Say): string {
  return root.moves ? `${root.label} · ${L("옮김", "moves to role")}` : root.label;
}

/** 권한 확인이 찾은 계획 값 {칸: [값]} */
export type Found = Record<string, string[]>;
type Results = Record<string, { items?: { found?: Found }[] }> | undefined;
type Spec = { name: string; kind?: string; default?: unknown; filled_by_check?: boolean; suggest_found?: boolean; suggestions?: string[] };
type Value = string | boolean | string[];

/**
 * 찾은 값을 제안으로만 보이는 칸(suggest_found — 예: Jenkins가 산출물을 넘기는 저장소 주소)에 권한 확인이 찾은 값을 붙인다
 *
 * 칸에 채우지 않는다: 새 주소로 따라가는 것은 관리자가 '더하기'를 눌러 승인한다. 이미 칸에 있는 값은 빼고 붙인다.
 *
 * @param fields 계획 칸
 * @param found 이 용도에서 찾은 값
 * @param values 지금 칸 값(목록은 쉼표·공백으로 이은 글)
 * @returns 제안이 있는 칸은 suggestions를 가진 칸
 * @example suggested([{ name: "artifact_hosts", suggest_found: true }], { artifact_hosts: ["https://b.example"] }, {})
 *   // [{ name: "artifact_hosts", suggest_found: true, suggestions: ["https://b.example"] }]
 */
export function suggested<T extends Spec>(fields: T[], found: Found | undefined, values: Record<string, Value>): T[] {
  return fields.map(field => {
    if (!field.suggest_found) return field;
    const now = values[field.name];
    const have = new Set((Array.isArray(now) ? now : String(now ?? "").split(/[\s,;]+/)).filter(Boolean));
    const fresh = (found?.[field.name] ?? []).filter(item => !have.has(item));
    return fresh.length ? { ...field, suggestions: fresh } : field;
  });
}

/**
 * 호스트 칩(item_kind "host" — 경로 없는 주소: 호스트[:포트], scheme은 없거나 http·https)이 틀렸으면 그 까닭
 *
 * 서버가 같은 규칙으로 다시 보고 정규화한다(cremore/engine/jenkins/call_engine.py storage_origins) — 화면은 어느 칩이 틀렸는지 먼저 보인다.
 *
 * @param item 칩 하나
 * @returns "scheme"(http·https 밖)·"path"(경로·질의)·"form"(호스트 꼴이 아님), 맞으면 null
 * @example hostProblem("my-bucket.s3.ap-northeast-2.amazonaws.com") // null
 * @example hostProblem("https://minio.example.com:9000/bucket") // "path"
 */
export function hostProblem(item: string): "scheme" | "path" | "form" | null {
  const scheme = /^([a-z][a-z0-9+.-]*):\/\//i.exec(item);
  if (scheme && !/^https?$/i.test(scheme[1])) return "scheme";
  const rest = scheme ? item.slice(scheme[0].length) : item;
  const cut = rest.search(/[/?#]/);
  if (cut >= 0 && rest.slice(cut) !== "/") return "path";
  const host = cut >= 0 ? rest.slice(0, cut) : rest;
  return /^(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*|\[[0-9A-Fa-f:.]+\])(?::\d{1,5})?$/.test(host)
    ? null : "form";
}

/**
 * 저장된 계획에서 이번에 보낼 본문과 합칠 것: 화면에 보인 칸을 비웠으면(본문에서 빠짐) 저장된 값도 뺀다
 *
 * 저장된 계획을 먼저 펼치고 본문을 덮으면 비운 칸은 본문에 없어 앞 값이 남는다 — 한 번 적은 선택 칸(버킷 이름·산출물 저장소 주소 등)을
 * 지울 수 없었다. 권한 확인이 채우는 칸(filled_by_check)과 화면에 보이지 않은 칸은 그대로 둔다.
 *
 * @param saved 저장된 계획(없으면 빈 것)
 * @param fields 화면에 보인 계획 칸
 * @param body 이번 본문(planPayload — 빈 칸은 빠져 있다)
 * @returns 본문 앞에 펼칠 저장된 계획
 * @example keptPlan({ buckets: ["a"], style: "path" }, [{ name: "buckets" }], {}) // { style: "path" }
 */
export function keptPlan(saved: Record<string, unknown> | undefined, fields: Spec[], body: Record<string, unknown>): Record<string, unknown> {
  const out = { ...saved };
  for (const field of fields) if (!field.filled_by_check && !(field.name in body)) delete out[field.name];
  return out;
}

/**
 * 권한 확인 답(checks.results)의 found를 용도·칸마다 모은다(중복 없이)
 *
 * @param results 세션의 checks.results
 * @returns {용도: {칸: [값]}}
 * @example foundValues({ identity: { items: [{ found: { identity_store: ["d-1"] } }] } }) // { identity: { identity_store: ["d-1"] } }
 */
export function foundValues(results: Results): Record<string, Found> {
  const out: Record<string, Found> = {};
  for (const [purpose, result] of Object.entries(results ?? {})) {
    for (const item of result.items ?? []) {
      for (const [name, values] of Object.entries(item.found ?? {})) {
        const into = (out[purpose] ??= {});
        into[name] = [...new Set([...(into[name] ?? []), ...values])].sort();
      }
    }
  }
  return out;
}

/**
 * 찾은 값이 여럿인 칸은 그 값에서 고르는 칸으로
 *
 * @param fields 계획 칸
 * @param found 이 용도에서 찾은 값
 * @returns 고를 값이 있는 칸은 choice 칸(선택지 = 찾은 값)
 */
export function choosable<T extends Spec>(fields: T[], found: Found | undefined): T[] {
  return fields.map(field => !field.suggest_found && (found?.[field.name]?.length ?? 0) > 1
    ? { ...field, kind: "choice", options: found![field.name].map(value => ({ id: value, label: value, label_ko: value })) } as T : field);
}

/**
 * 권한 확인이 끝난 뒤의 칸 값
 *
 * 서버가 채운 칸(filled_by_check)은 비어 있으면 서버 계획의 값을 보인다(확인한 값 그대로). 찾은 값이 하나인 다른 칸은 비었거나
 * 기본값 그대로일 때 그 값으로 미리 채운다 — 확인하지 않은 값이라 다시 확인해야 한다(changed).
 *
 * @param fields 칸 (이름·기본값·filled_by_check)
 * @param values 지금 칸 값
 * @param plan 서버가 확인한 계획
 * @param found 이 용도에서 찾은 값
 * @returns 새 값과, 다시 확인할 값을 채웠는지
 */
export function checkedValues(fields: Spec[], values: Record<string, Value>, plan: Record<string, unknown> | undefined,
  found: Found | undefined): { values: Record<string, Value>; changed: boolean } {
  const out = { ...values };
  let changed = false;
  for (const field of fields) {
    const now = out[field.name];
    const blank = now === undefined || now === "";
    const checked = plan?.[field.name];
    if (field.filled_by_check) {
      if (blank && typeof checked === "string" && checked) out[field.name] = checked;
      continue;
    }
    if (field.suggest_found) continue;  // 찾은 값은 제안으로만(suggested) — 관리자가 눌러 더한다
    const one = found?.[field.name];
    if (one?.length === 1 && now !== one[0] && (blank || String(now) === String(field.default ?? ""))) {
      out[field.name] = one[0];
      changed = true;
    }
  }
  return { values: out, changed };
}

/**
 * 기능 카드 하나를 누른 뒤의 체크: 누른 기능만 켜고 끈다. 노출 탐지와 함께 켤 수 있는 발급 목록(카탈로그 suggests)은
 * 기본 꺼짐이라 따로 켜고, 노출 탐지를 꺼도 그대로 둔다
 *
 * @param features 지금 체크한 기능
 * @param id 누른 기능
 * @param checked 누르기 전에 체크돼 있었는지
 * @returns 새 체크
 * @example toggleFeature([], "exposure", false) // ["exposure"]
 */
export function toggleFeature(features: string[], id: string, checked: boolean): string[] {
  return checked ? features.filter(item => item !== id) : [...new Set([...features, id])];
}

/**
 * 검사할 곳마다 따로 보이는 카드(AWS 노출 탐지의 S3 버킷·EC2 서버 — 기능의 at_least_one 선택) 하나를 누른 뒤의 체크와 선택.
 * 꺼진 기능의 카드를 켜면 그곳만 켠다(나머지 곳의 기본값을 따라 켜지 않는다). 켜진 곳을 다 끄면 기능도 끈다
 *
 * @param features 지금 체크한 기능
 * @param choices 기능별 선택
 * @param id 그 카드의 기능
 * @param places 그 기능에서 카드로 보이는 선택 이름(at_least_one)
 * @param name 누른 카드의 선택 이름
 * @param on 그 기능이 켜져 있을 때 선택이 지금 켜졌는지(기본값 포함)
 * @returns [새 체크, 새 선택]
 * @example togglePlace([], {}, "exposure", ["s3_scan", "server_scan"], "server_scan", () => true)
 * // [["exposure"], { exposure: { s3_scan: false, server_scan: true } }]
 */
export function togglePlace(features: string[], choices: Record<string, Record<string, boolean>>, id: string, places: string[],
  name: string, on: (name: string) => boolean): [string[], Record<string, Record<string, boolean>>] {
  const was = features.includes(id);
  const next = Object.fromEntries(places.map(place => [place, was && on(place)]));
  next[name] = !next[name];
  const any = places.some(place => next[place]);
  return [any ? (was ? features : [...features, id]) : features.filter(item => item !== id),
    { ...choices, [id]: { ...choices[id], ...next } }];
}

/**
 * 켠 기능과 함께 켜 둔 기능(카탈로그 suggests — 노출 탐지와 함께 켠 발급 목록, 다른 기능이 잠가 켠 것은 뺀다): 권한 안내에서
 * 그 기능만 쓰는 권한을 따로 묶는다
 *
 * @param selected 켜진 기능(체크한 것과 잠긴 것)
 * @param suggestsOf 기능 → 그 판에서 함께 켤 수 있는 기능(기본 꺼짐)
 * @param locked 잠긴 기능인지
 * @returns 함께 켜 둔 기능
 * @example suggestedFeatures(new Set(["exposure", "inventory"]), id => id === "exposure" ? ["inventory"] : [], () => false) // Set {"inventory"}
 */
export function suggestedFeatures(selected: Set<string>, suggestsOf: (id: string) => string[], locked: (id: string) => boolean) {
  return new Set([...selected].flatMap(suggestsOf).filter(id => selected.has(id) && !locked(id)));
}

/**
 * 권한 안내에서 권한 하나의 묶음: 선택(없어도 기능이 돈다·대상에 따라 필요), 함께 켠 기능만 쓰는 것(없어도 노출 탐지는 된다),
 * 꼭 필요한 것
 *
 * @param permission 서버 requirements의 권한 줄
 * @param companions 함께 켜 둔 기능(suggestedFeatures)
 * @returns "optional"·"companion"·"required"
 * @example permissionKind({ features: ["inventory"], partial: false, conditional: false }, new Set(["inventory"])) // "companion"
 */
export function permissionKind(permission: { features: string[]; partial: boolean; conditional: boolean },
  companions: Set<string>): "optional" | "companion" | "required" {
  if (permission.partial || permission.conditional) return "optional";
  return permission.features.length && permission.features.every(id => companions.has(id)) ? "companion" : "required";
}

type PermissionLine = { id: string; features: string[]; partial: boolean; conditional: boolean };

/**
 * 권한 안내에 보일 권한: 더 높은 단계에 들어 있는 권한(impliedBy — 예: GitLab Reporter는 Owner에)은 그 높은 권한 하나로 묶는다.
 * 다만 높은 권한이 함께 켠 기능에만 필요하면 낮은 권한은 꼭 필요한 것으로 남기고, 높은 권한은 그 낮은 권한 대신 올리는 값(raises)으로
 * 보인다 — 높은 권한을 주지 않아도 노출 탐지는 되지만 낮은 권한은 꼭 있어야 한다
 *
 * @param permissions 한 칸의 권한 줄(서버 requirements)
 * @param impliedBy 권한 → 그것을 품은 더 높은 권한
 * @param companions 함께 켜 둔 기능(suggestedFeatures)
 * @returns 보일 권한(raises = 이 권한이 대신하는 낮은 권한)
 * @example shownPermissions([reporter, owner], { reporter: "owner" }, new Set(["inventory"])) // [reporter, {...owner, raises: reporter}]
 */
export function shownPermissions<T extends PermissionLine>(permissions: T[], impliedBy: Record<string, string> | undefined,
  companions: Set<string>): (T & { raises?: T })[] {
  const higherOf = (permission: T) => permissions.find(other => other.id === impliedBy?.[permission.id]);
  const kept = (permission: T) => {
    const higher = higherOf(permission);
    return !higher || (permissionKind(higher, companions) === "companion" && permissionKind(permission, companions) === "required");
  };
  const shown = permissions.filter(kept);
  return shown.map(permission => {
    const raises = shown.find(lower => higherOf(lower) === permission);
    return raises ? { ...permission, raises } : permission;
  });
}

/** 권한 확인 결과의 답 하나(서버 feature_results의 missing·unchecked·partial) */
export type CheckAnswer = { permission?: string; detail?: string; status?: string; subject?: string; target_id?: string; sso_url?: string };
type FeatureResult = { feature: string; status: string; missing: CheckAnswer[]; unchecked?: CheckAnswer[]; partial?: CheckAnswer[] };

/**
 * 기능 하나의 결과를 보일 모양으로: 확인이 실패한 답(ERROR)이 있으면 '확인 전'이 아니라 '확인 실패', 답은 대상(계정·조직·그룹)마다
 *
 * 답에 subject가 없으면 target_id의 대상 이름으로 묶는다 — GitLab 그룹이 여럿이면 같은 감사 안내가 이름 없이 그룹 수만큼 되풀이됐다.
 * 지원 안 함에 까닭 답이 있으면 판이 아니라 그 요금제에 없는 것이다(GitLab Free·CE에서 고른 감사 로그): UNAVAILABLE
 *
 * @param result 서버의 기능 결과
 * @param targets 대상 ID → 화면 이름(연동 대상 목록)
 * @returns status(PASSED·LACKING·FAILED·UNCHECKED·UNSUPPORTED·UNAVAILABLE)와 대상별 답 줄(대상 없는 답은 subject 없음)
 * @example resultView({ feature: "inventory", status: "UNCHECKED", missing: [], unchecked: [{ subject: "1", status: "ERROR" }] }).status // "FAILED"
 */
export function resultView(result: FeatureResult, targets: Record<string, string> = {}) {
  const rows = [...result.missing, ...(result.unchecked ?? []), ...(result.partial ?? [])];
  const failed = result.status === "UNCHECKED" && (result.unchecked ?? []).some(item => item.status === "ERROR");
  const where = (item: CheckAnswer) => item.subject ?? (item.target_id ? targets[item.target_id] ?? "" : "");
  const subjects = [...new Set(rows.map(where))];
  return {
    status: failed ? "FAILED" : result.status === "UNSUPPORTED" && rows.length ? "UNAVAILABLE" : result.status,
    groups: subjects.map(subject => ({ subject: subject || undefined, rows: rows.filter(item => where(item) === subject) })),
  };
}

/**
 * 제품(판)을 바꿀 때 남길 기능 체크: 새 제품이 지원하는 것만(자체 운영으로 바꾸면 체크가 다 풀려 튜토리얼이 막혔다)
 *
 * @param all 서비스의 기능(지원하는 제품 목록과 함께)
 * @param chosen 체크한 기능 ID
 * @param edition 새 제품 ID
 * @returns 남길 기능 ID
 * @example keptFeatures([{ id: "exposure", editions: ["cloud", "self_managed"] }], ["exposure"], "self_managed") // ["exposure"]
 */
export function keptFeatures(all: { id: string; editions: string[] }[], chosen: string[], edition: string): string[] {
  return chosen.filter(id => all.some(feature => feature.id === id && feature.editions.includes(edition)));
}

/**
 * 권한이 모자란 대상만 빼고 다시 확인할 대상(GitLab Guest 그룹처럼 대상 일부만 막혔을 때)
 *
 * 막는 답이 모두 대상을 가리키고, 빼고도 남는 대상이 있을 때만 — 대상을 가리키지 않는 답(확인이 낡음·인증)은 대상을 빼도 풀리지 않는다
 *
 * @param targets 고른 대상 ID
 * @param blockers 서버의 막는 답
 * @returns 남길 대상 ID, 뺄 것이 없거나 다 빠지면 null
 * @example withoutBlockedTargets(["a", "b"], [{ target_id: "b" }]) // ["a"]
 */
export function withoutBlockedTargets(targets: string[], blockers: { target_id?: string }[] | undefined): string[] | null {
  if (!blockers?.length || blockers.some(item => !item.target_id)) return null;
  const blocked = new Set(blockers.map(item => item.target_id));
  const rest = targets.filter(id => !blocked.has(id));
  return rest.length && rest.length < targets.length ? rest : null;
}

/** 연결 확인이 이만큼 넘게 "확인 중"이면 작업 서비스를 의심한다(연결 확인은 작업 서비스가 한다) */
const CHECK_SLOW_MS = 60_000;

/**
 * 연결 확인이 오래 걸릴 때 확인 중 옆에 보일 한 줄
 *
 * @param elapsed 확인 중이 된 뒤 지난 시간(ms)
 * @param L 문구 고르기 함수
 * @returns 오래 걸리면 할 일 한 줄, 아니면 ""
 */
export function slowCheckHint(elapsed: number, L: Say): string {
  return elapsed > CHECK_SLOW_MS
    ? L("1분 넘게 걸립니다. 작업 서비스가 멈췄는지 운영 상태 현황에서 확인하세요.",
      "This has taken over a minute. Check under Operations status whether the worker service has stopped.")
    : "";
}
