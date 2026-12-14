"use client";
import { POLL_STANDARD_MS } from "@/lib/client-config";

/* CreMore의 GitHub App이 설치된 엔터프라이즈의 다른 조직을 연결
 *
 * 1. GitHub에서 단계를 한 번 마친다
 *    1-2. App에 "Enterprise organization installations: read" 권한을 준다(조직 목록 읽기)
 *    1-3. App을 엔터프라이즈 계정과 연결할 조직에 설치한다 — CreMore는 조직에 App을 설치하지 않는다
 * 2. 관리자가 App이 설치된 조직을 고른다
 * 3. 작업자가 그 조직의 필수 권한이 허용되면 이 연동에 루트로 더한다 */

import { useEffect, useRef, useState } from "react";

import { useLocale } from "@/components/locale";
import { reasonText as apiReasonText, send, useApi, useSaved } from "@/console/data";
import { Ic } from "@/console/icons";
import { DetailPopover, Modal, useToast } from "@/console/layer";
import { Logo } from "@/console/logos";
import { fmtDT, type Say } from "@/console/text";
import { useL } from "@/console/use-language";
import { Banner, Check, EmptyRow, Loading, SelectField, StateChip } from "@/console/ui";
import { featureName } from "@/console/views/integrations/copy";
import { applies, checkLabel, connectionTitle, detailText, onboardingText, type Descriptor } from "@/console/views/integrations/model";
import { CONNECTIONS_PATH, type ProviderConnection, type Purpose } from "@/console/connection-model";

type Result = { state: string; code?: string; connection_id?: string; by?: string; at?: string };
/** 조직에서 기능 하나를 보류한 까닭: 막은 권한과 그 답 */
type HeldReason = { permission?: string; status?: string; detail?: string };
type Row = { organization: string; display_name: string; installed: boolean; connection: { id: string; status: string; name: string } | null;
  permissions: "GRANTED" | "PENDING" | "BLOCKED" | "NOT_CHECKED"; requested: boolean; result: Result | null;
  /** 이 조직에서 보류한 핵심 기능(나머지 기능은 수집한다) */
  held?: Partial<Record<Purpose, HeldReason>> };
/** 엔터프라이즈 설치 상태 응답: 단계 상태, App, 조직별 설치·연동·진행 */
type EnterpriseStatus = {
  enterprise: string; host: string | null; organization: string | null; source_status: string; auto: boolean; reason?: string;
  state: "READY" | "REFRESHING" | "TRANSFER_REQUIRED" | "ENTERPRISE_INSTALL_REQUIRED" | "GITHUB_ENTERPRISE_PERMISSION_REQUIRED" | "GITHUB_UNAVAILABLE";
  app: { slug: string; owner: string; owner_type: string } | null; organizations: Row[];
  paused_until: string | null; paused_code: string | null; refresh_pending?: boolean; checked_at?: string;
  verification?: { app_auth: boolean; enterprise_owner: boolean; enterprise_installation: boolean; organization_roster: boolean };
};

type AuthorizationSummary = {
  state: "COMPLETE" | "INCOMPLETE" | "NOT_COLLECTED"; run_id: string | null;
  finished_at: string | null; current_revision: boolean;
  organizations: { organization: string; authorization_count: number }[];
};

/**
 * 연동의 엔터프라이즈 설치 API 경로
 *
 * @param id 연동 ID
 * @returns 연동 경로 아래 github-enterprise 경로
 */
const enterprisePath = (id: string) => `${CONNECTIONS_PATH}/${id}/github-enterprise`;

/**
 * 엔터프라이즈의 다른 조직에 App을 설치할 수 있는 연동인지 확인
 *
 * CreMore의 App으로 로그인하고 엔터프라이즈를 가리키는, 꺼지지 않은 GitHub 연동이어야 한다.
 *
 * @param c SaaS·클라우드 연동
 * @returns 설치할 수 있으면 true
 */
export function enterpriseReady(c: ProviderConnection) {
  const auth = c.target.auth as Record<string, unknown> | undefined;
  return c.provider === "github" && c.auth_method === "github_app" && Boolean(c.target.enterprise || auth?.github_enterprise)
    && c.status !== "DISABLED";
}

/** 연동 화면에서 엔터프라이즈 설치 창을 여는 곳: 연결 행의 링크와 행 메뉴(창의 처음 화면별) */
export const ENTERPRISE_ENTRY = {
  link: (L: Say) => L("Enterprise 연동 확인", "Verify Enterprise connection"),  // 창 제목과 같은 이름
  menu: [
    { view: "enterprise" as const, icon: "shield" as const, label: (L: Say) => L("Enterprise App 설치", "Install Enterprise App") },
    { view: "organizations" as const, icon: "users" as const, label: (L: Say) => L("조직 조회 및 연동", "Find and connect Organizations") },
  ],
};

function githubPages(status: Pick<EnterpriseStatus, "host" | "organization" | "enterprise" | "app">) {
  const host = status.host?.replace(/^https?:\/\//, "").replace(/\/+$/, "");
  const web = host ? `https://${host}` : "https://github.com";
  const slug = status.app?.slug ?? "";
  // GitHub Enterprise Server의 App 경로는 github-apps, GitHub.com과 GHE.com은 apps다
  const apps = host && !host.endsWith(".ghe.com") ? "github-apps" : "apps";
  return {
    permissions: `${web}/enterprises/${encodeURIComponent(status.enterprise)}/settings/apps`,
    install: slug ? `${web}/${apps}/${encodeURIComponent(slug)}/installations/new` : undefined,
  };
}

// 조직별 진행 상태의 이름과 칩 색
const STATES: Record<string, [[string, string], "ok" | "warn" | "running" | "bad" | undefined]> = {
  REQUESTED: [["연결 대기", "Connection pending"], "running"], INSTALLING: [["연결 중", "Connecting"], "running"],
  CHECKING: [["권한 확인 중", "Checking access"], "running"], NEEDS_REVIEW: [["확인 필요", "Needs review"], "warn"],
  FAILED: [["실패", "Failed"], "bad"],
};
/** 작업자가 아직 처리 중인 결과: 창이 그 진행을 따라간다 */
const MOVING = ["REQUESTED", "INSTALLING", "CHECKING"];

// 엔터프라이즈 설치 오류 코드 문구
const CODES: Record<string, [string, string]> = {
  GITHUB_ENTERPRISE_PERMISSION_REQUIRED: ["App에 Enterprise 조직 조회(Enterprise organization installations 읽기) 권한이 없거나 아직 승인되지 않았습니다.", "The App lacks Enterprise organization installations: read, or it is not approved yet."],
  GITHUB_ORGANIZATION_APP_NOT_INSTALLED: ["이 조직에 App이 설치되어 있지 않습니다. GitHub에서 그 조직에 App을 설치한 뒤 다시 연결하세요.", "The App is not installed on this organization. Install it there on GitHub, then connect again."],
  GITHUB_ENTERPRISE_NOT_FOUND: ["이 서버에서 Enterprise를 찾지 못했습니다. Enterprise 이름과, GitHub Enterprise Server라면 3.19 이상인지 확인하세요.", "The enterprise was not found here. Check its name and, on GitHub Enterprise Server, version 3.19 or later."],
  GITHUB_ORGANIZATION_NOT_IN_ENTERPRISE: ["Enterprise가 설치할 수 있는 조직으로 알려 주지 않은 조직입니다.", "The enterprise does not list this organization as installable."],
  GITHUB_LIST_TRUNCATED: ["GitHub 목록이 1,000개를 넘어 끝까지 읽지 못했습니다.", "GitHub's list has more than 1,000 entries and could not be read to the end."],
  PERMISSIONS_NOT_GRANTED: ["권한 확인에서 허용되지 않은 권한이 있습니다. 연동에서 확인하세요.", "The access check found permissions not granted. Review the integration."],
  SOURCE_NOT_ACTIVE: ["이 연동에 수집 계획이 없어 켜지 않았습니다.", "Not turned on: this integration has no collection plan."],
  GITHUB_ENTERPRISE_SOURCE_NOT_ACTIVE: ["조직 연결은 Enterprise 발급 목록 수집을 저장한 뒤에 시작합니다. 이 창을 닫고 연동 메뉴 → 수집 범위 및 인증 설정 → ‘Enterprise 수집 설정’에서 발급 목록을 저장한 뒤 다시 여세요.", "Organizations are connected after the Enterprise inventory collection is saved. Close this window, save the inventory under Scope & sign-in settings → ‘Configure Enterprise collection’, then open it again."],
  GITHUB_ENTERPRISE_INVENTORY_PLAN_REQUIRED: ["조직 수집 설정을 사용하려면 먼저 Enterprise 발급 목록 계획이 필요합니다.", "Save an Enterprise inventory plan before configuring Organization collection."],
  GITHUB_ORGANIZATION_COLLECTION_INVALID: ["조직의 수집 유형과 주기를 다시 확인하세요.", "Check the Organization's credential types and collection interval."],
  GITHUB_ENTERPRISE_QUEUE_FULL: ["연결 대기가 1,000곳을 넘었습니다. 처리된 뒤 다시 요청하세요.", "More than 1,000 organizations are waiting. Ask again once they are done."],
  GITHUB_ENTERPRISE_ROOT_LIMIT: ["연동 하나에 조직은 100개까지입니다. 기존 조직을 제외하거나 다른 연동을 사용하세요.", "An integration supports up to 100 organizations. Remove an existing organization or use another integration."],
  GITHUB_APP_REJECTED: ["GitHub가 App의 키를 받아들이지 않았습니다.", "GitHub did not accept the App's key."],
  GITHUB_APP_UNAVAILABLE: ["GitHub에 연결하지 못했습니다. 잠시 후 다시 확인하세요.", "Could not reach GitHub. Check again shortly."],
  GITHUB_TOO_SLOW: ["GitHub 응답이 느려 이 연동에 주어진 시간 안에 끝내지 못했습니다.", "GitHub answered too slowly to finish within this integration's time."],
  PROVIDER_CONNECTION_NOT_FOUND: ["이 연동이 없습니다.", "This integration is gone."],
};

/**
 * 엔터프라이즈 설치 코드의 문구
 *
 * @param code 코드
 * @param L 언어 선택 함수
 * @returns 문구, 모르는 코드면 코드 그대로(코드가 없으면 빈 문자열)
 */
function codeText(code: string | undefined, L: Say) {
  const known = code ? CODES[code] : undefined;
  return known ? L(...known) : code ?? "";
}

/** 거절 사유: 이 화면의 코드, 온보딩 코드, 공통 API 문구 순으로 읽는다 */
function reasonText(reason: unknown, L: Say) {
  const code = reason instanceof Error ? reason.message : "";
  return CODES[code] ? codeText(code, L) : onboardingText(code, [], L) ?? apiReasonText(reason, L);
}

/**
 * 엔터프라이즈 조직 설치 창: GitHub의 세 단계, 조직 고르기와 설치
 *
 * @param conn GitHub 연동
 * @param descriptor SaaS·클라우드 descriptor (조직마다 고를 수 있는 수집 유형 정의)
 * @param onClose 창을 닫는 함수
 * @param onConfigure 있으면 조직 목록에서 발급 목록 수집 설정으로 가는 버튼을 보인다 (계정 연결만 한 연동이 준비됐을 때)
 * @param initialView 처음 보일 영역: enterprise(GitHub에서 마칠 세 단계 안내) 또는 organizations(조직 고르기와 설치)
 */
export function GitHubEnterpriseModal({ conn, descriptor, onClose, onConfigure, initialView = "enterprise" }: {
  conn: ProviderConnection; onClose: () => void; onConfigure?: () => void;
  descriptor?: Descriptor;
  initialView?: "enterprise" | "organizations";
}) {
  const L = useL();
  const locale = useLocale();
  const toast = useToast();
  const saved = useSaved();
  // useApi의 기본 주기 읽기(창이 보일 때)로 작업자가 남기는 상태를 따라간다
  const status = useApi<EnterpriseStatus>(enterprisePath(conn.id));
  const authorizations = useApi<AuthorizationSummary>(`${enterprisePath(conn.id)}/authorizations`, { every: POLL_STANDARD_MS });
  const [requested, setPicked] = useState<Set<string>>(new Set());
  const [view, setView] = useState(initialView);
  const refreshOnOpen = useRef(initialView === "organizations");
  const [collectionTypes, setCollectionTypes] = useState<Record<string, string[]>>({});
  const [collectionMinutes, setCollectionMinutes] = useState<Record<string, number>>({});
  const [busy, setBusy] = useState(false);
  const [checking, setChecking] = useState(false);
  const [manualCheckedAt, setManualCheckedAt] = useState<string | null>(null);
  const [editingName, setEditingName] = useState<string | null>(null);
  const [displayName, setDisplayName] = useState("");
  const s = status.data;
  const grants = authorizations.data;
  const roster = new Set((s?.organizations ?? []).map(row => row.organization.toLowerCase()));
  const unlisted = (grants?.organizations ?? []).filter(row => !roster.has(row.organization.toLowerCase()));
  const active = s?.source_status === "ACTIVE";
  const authOnly = s?.source_status === "CHECKED" && Boolean(conn.checks.authentication_only);
  // App이 설치된 조직만 고른다: CreMore는 조직에 App을 설치하지 않는다(연결한 서비스에 쓰기 호출 없음)
  const open = (s?.organizations ?? []).filter(row => !row.connection && !(row.result && MOVING.includes(row.result.state))
    && row.installed && (active || authOnly));
  const picked = new Set(open.filter(row => requested.has(row.organization)).map(row => row.organization));
  const excluded = requested.size - picked.size;
  const allOpen = open.length > 0 && open.every(row => picked.has(row.organization));
  const allowedTypes = (login: string) => {
    const selectable = new Set((descriptor?.purposes.inventory?.plan ?? []).find(field => field.name === "inventory_types")
      ?.options?.map(option => option.id) ?? []);
    return (descriptor?.purposes.inventory?.types ?? []).filter(type => selectable.has(type.id)
      && (!type.editions || type.editions.includes(conn.edition)) && applies(type, { organization: login }));
  };
  const chosenTypes = (login: string) => collectionTypes[login] ?? allowedTypes(login).map(type => type.id);
  const collectionReady = Boolean(conn.plans.inventory && descriptor) && [...picked].every(login => chosenTypes(login).length > 0);
  const paused = s?.paused_until && Date.parse(s.paused_until) > Date.now() ? s.paused_until : null;
  const toggle = (names: string[], on: boolean) => setPicked(current => {
    const next = new Set(current);
    for (const name of names) if (on) next.add(name); else next.delete(name);
    return next;
  });

  async function queueConnect() {
    setBusy(true);
    const names = [...picked];
    let queued = 0;
    try {
      for (let start = 0; start < names.length; start += 100) {
        const batch = names.slice(start, start + 100);
        const collection = Object.fromEntries(batch.map(login => [login, {
          inventory_types: chosenTypes(login), schedule_minutes: collectionMinutes[login] ?? 0,
        }]));
        const answer = await send<{ requested: string[] }>(`${enterprisePath(conn.id)}/install`, "POST",
          { organizations: batch, collection });
        queued += answer.requested.length;
      }
      toast(L(`${queued}개 조직의 연결 작업을 접수했습니다.`, `Queued connection for ${queued} organizations.`));
      setPicked(new Set());
    } catch (reason) { toast(reasonText(reason, L), "bad"); }
    finally { setBusy(false); status.reload(); saved(); }
  }

  /** 조직에서 보류한 기능과 까닭 */
  const held = (row: Row) => Object.entries(row.held ?? {}) as [Purpose, HeldReason][];
  const heldReason = (purpose: Purpose, why: HeldReason) => {
    const permission = descriptor?.purposes[purpose]?.permissions?.find(item => item.id === why.permission);
    const name = why.permission && checkLabel("github", why.permission, permission, L);
    const status = why.status === "MISSING" ? L("설정 필요", "Setup required") : L("확인 실패", "Check failed");
    return [status, name, detailText(why.detail, L)].filter(Boolean).join(" · ");
  };
  /** 보류한 기능만 다시 확인 대기로: 권한을 준 뒤 누른다. 돌고 있는 기능의 수집은 그대로다 */
  async function recheck(login: string) {
    setBusy(true);
    try {
      await send(`${enterprisePath(conn.id)}/install`, "POST", { organizations: [login] });
      toast(L(`${login}의 보류한 기능을 다시 확인합니다.`, `Checking the held features of ${login} again.`));
    } catch (reason) { toast(reasonText(reason, L), "bad"); }
    finally { setBusy(false); status.reload(); saved(); }
  }

  async function connectInstalled() {
    setBusy(true);
    try {
      const answer = await send<{ connected: string[] }>(`${enterprisePath(conn.id)}/connect`, "POST", { organizations: [...picked] });
      toast(L(`${answer.connected.length}개 조직을 연결했습니다. 발급 목록 수집을 설정해 저장하면 수집을 시작하고 그 조직의 핵심 기능도 함께 준비합니다.`,
        `Connected ${answer.connected.length} organizations. Collection starts once you save the inventory settings, and their core features are prepared too.`));
      setPicked(new Set());
    } catch (reason) { toast(reasonText(reason, L), "bad"); }
    finally { setBusy(false); status.reload(); saved(); }
  }

  async function saveDisplayName(login: string) {
    setBusy(true);
    try {
      await send(`${enterprisePath(conn.id)}/organizations/${encodeURIComponent(login)}/display-name`, "PUT",
        { display_name: displayName.trim() });
      setEditingName(null);
      toast(L("조직 표시 이름을 저장했습니다.", "Organization display name saved."));
      status.reload();
    } catch (reason) { toast(reasonText(reason, L), "bad"); }
    finally { setBusy(false); }
  }

  async function cancel(login: string) {
    setBusy(true);
    try {
      await send(`${enterprisePath(conn.id)}/cancel`, "POST", { organizations: [login] });
      toast(L(`${login} 연결 대기를 취소했습니다.`, `Cancelled pending connection for ${login}.`));
      status.reload();
    } catch (reason) { toast(reasonText(reason, L), "bad"); }
    finally { setBusy(false); }
  }

  async function refresh() {
    setChecking(true);
    try {
      const updated = await send<EnterpriseStatus>(`${enterprisePath(conn.id)}/refresh`, "POST");
      status.replace(updated);
      authorizations.reload();
      setManualCheckedAt(updated.refresh_pending ? null : updated.checked_at ?? null);
      if (updated.refresh_pending) {
        toast(L("GitHub 상태 재확인을 요청했습니다.", "Requested a fresh GitHub status check."));
      } else {
        toast(L("GitHub 상태를 다시 확인했습니다.", "GitHub status checked again."));
      }
    } catch (reason) { toast(reasonText(reason, L), "bad"); }
    finally { setChecking(false); }
  }

  useEffect(() => {
    if (!refreshOnOpen.current) return;
    refreshOnOpen.current = false;
    void refresh();
  }, []);

  const pages = s ? githubPages(s) : null;
  return <Modal onClose={onClose} labelledBy="ge-title" className="integ ge">
    <h2 id="ge-title"><Logo id="github" size={26} />{view === "enterprise"
      ? L("Enterprise 연동 확인", "Verify Enterprise connection")
      : L("조직 조회 및 연동", "Find and connect Organizations")} <small>{connectionTitle(descriptor, conn, L)}</small></h2>
    {status.error ? <Banner tone="bad" icon="alert">{reasonText(status.error, L)}</Banner> : !s ? <Loading shape="facts" />
      : s.state === "REFRESHING" ? <p role="status">{L("Enterprise 설치 상태를 확인하고 있습니다.", "Checking enterprise installation status.")}</p> : <>
      {s.refresh_pending ? <Banner icon="info">{L("이전 조회 결과입니다. 최신 상태를 확인하고 있습니다.", "Showing the previous result while the latest status is checked.")}</Banner> : null}
      {view !== "enterprise" && open.length ? <p className="ig-sub">{L(`새로 연결할 ${s.enterprise} 하위 조직을 선택하세요.`,
        `Select an Organization under ${s.enterprise} to connect.`)}</p> : null}
      {view === "enterprise" ? <>
      {/* 창 제목과 같은 소제목은 두지 않는다 */}
      <section className="ig-section" aria-label={L("Enterprise 연동 확인", "Enterprise connection verification")}>
        {s.checked_at ? <p className="meta">{L("GitHub 확인 시각", "Checked with GitHub")}: {fmtDT(s.checked_at, locale)}
          {manualCheckedAt && s.checked_at === manualCheckedAt ? <span className="tone-ok"> {L("새로 확인 완료", "Fresh check complete")}</span> : null}</p> : null}
        {([[
          "app_auth", L("App ID와 개인키 인증", "App ID and private key"),
        ], [
          "enterprise_owner", L("입력한 Enterprise의 App 소유", "App owned by the selected enterprise"),
        ], [
          "enterprise_installation", L("Enterprise에 App 설치", "App installed on the enterprise"),
        ], [
          "organization_roster", L("Enterprise의 전체 조직 목록 조회", "Enterprise organization roster"),
        ]] as const).map(([key, label]) => <p className="meta" key={key}>{label}: {s.verification?.[key]
          ? <span className="tone-ok">{L("확인 완료", "Verified")}</span>
          : <span className="tone-warn">{L("미확인", "Not verified")}</span>}</p>)}
        {s.verification?.organization_roster ? <p className="meta">{L(`조회된 조직 ${s.organizations.length}개`, `${s.organizations.length} organizations found`)}</p> : null}
      </section>
      <section className="ig-section" aria-label={L("자격증명 승인 관계", "Credential authorizations")}>
        <b>{L("Enterprise 자격증명 목록의 조직 승인 관계", "Organization authorizations in the Enterprise credential inventory")}</b>
        {authorizations.error ? <Banner tone="bad" icon="alert">{reasonText(authorizations.error, L)}</Banner>
          : !grants ? <Loading /> : grants.state === "NOT_COLLECTED" ? <p className="meta">{L("완료된 Enterprise 자격증명 목록 수집 결과가 없습니다. 먼저 목록을 수집해야 승인 관계를 확인할 수 있습니다.", "No completed Enterprise credential inventory is available. Collect the inventory to see authorizations.")}</p>
          : grants.state === "INCOMPLETE" ? <p className="meta tone-warn">{L("최근 목록 수집이 완전하지 않아 조직별 승인 건수를 표시하지 않습니다.", "The latest inventory collection is incomplete, so authorization counts are unavailable.")}</p>
          : <p className="meta">{L(`완료된 목록에서 ${grants.organizations.length}개 조직의 승인 관계를 관측했습니다.`,
            `The completed inventory reports authorizations for ${grants.organizations.length} organizations.`)}
            {grants.finished_at ? ` (${fmtDT(grants.finished_at, locale)})` : ""}</p>}
        {grants?.state === "COMPLETE" && !grants.current_revision ? <p className="meta tone-warn">{L("이 결과는 이전 설정으로 수집한 목록입니다.", "This inventory used an older configuration.")}</p> : null}
        {grants?.state === "COMPLETE" && s.state === "READY" && unlisted.length ? <Banner tone="warn" icon="alert">{L(`자격증명 목록에는 있으나 현재 조직 목록에는 없는 조직 ${unlisted.length}개: ${unlisted.slice(0, 20).map(row => row.organization).join(", ")}${unlisted.length > 20 ? " …" : ""}`,
          `${unlisted.length} organizations in the credential inventory are absent from the current organization roster: ${unlisted.slice(0, 20).map(row => row.organization).join(", ")}${unlisted.length > 20 ? " …" : ""}`)}</Banner> : null}
        {grants?.state === "COMPLETE" && s.state !== "READY" && grants.organizations.length ? <p className="meta">{L(`자격증명 목록에서 관측한 Organization ${grants.organizations.length}개: ${grants.organizations.slice(0, 20).map(row => `${row.organization} (${row.authorization_count})`).join(", ")}${grants.organizations.length > 20 ? " …" : ""} · 부분 목록`,
          `${grants.organizations.length} organizations observed in the credential inventory: ${grants.organizations.slice(0, 20).map(row => `${row.organization} (${row.authorization_count})`).join(", ")}${grants.organizations.length > 20 ? " …" : ""} · partial list`)}</p> : null}
      </section>
      <ol className="ge-steps">
        <Step n={1} done={Boolean(s.verification?.organization_roster)} current={s.state === "ENTERPRISE_INSTALL_REQUIRED" || s.state === "GITHUB_ENTERPRISE_PERMISSION_REQUIRED"}
          title={L("Enterprise 조직 조회 권한 확인", "Verify enterprise organization access")}
          text={L("조직 목록 조회에는 'Enterprise organization installations' 읽기 권한이 필요합니다. Enterprise 발급 목록에는 'Enterprise credentials' 읽기도 필요합니다. 목록에서 App 옆 Edit → Permissions & events에서 바꾼 뒤 Enterprise 설치에서 변경 사항을 승인하세요.",
            "Reading the organization roster requires Enterprise organization installations: read. The enterprise inventory also requires Enterprise credentials: read. Change them under Edit → Permissions & events next to the App in the list, then approve the change on the enterprise installation.")}
          href={pages?.permissions} link={L("Enterprise App 열기", "Open enterprise Apps")} />
        <Step n={2} done={Boolean(s.verification?.enterprise_installation)} current={s.state === "ENTERPRISE_INSTALL_REQUIRED"} title={L("Enterprise 계정에 설치", "Install it on the enterprise account")}
          text={L("설치할 위치에서 Enterprise를 고릅니다. 조직 목록 조회에는 Enterprise 설치가 필요하고, 조직 저장소 수집에는 각 조직에도 App을 설치해야 합니다.", "Install on the enterprise to read its organization roster. Install the App separately on each organization to collect its repositories.")}
          href={pages?.install} link={L("설치 페이지 열기", "Open the install page")} />
      </ol>
      </> : <section className="ig-section" aria-label={L("조직 조회 상태", "Organization listing status")}>
        <b>{L("GitHub 조직 목록", "GitHub Organization roster")}</b>
        {s.checked_at ? <p className="meta">{L("GitHub 확인 시각", "Checked with GitHub")}: {fmtDT(s.checked_at, locale)}
          {manualCheckedAt && s.checked_at === manualCheckedAt ? <span className="tone-ok"> {L("새로 확인 완료", "Fresh check complete")}</span> : null}</p> : null}
        {s.verification?.organization_roster ? <p className="meta">{L(`조회된 조직 ${s.organizations.length}개`, `${s.organizations.length} Organizations found`)}</p> : null}
        {s.state !== "READY" ? <Banner tone="warn" icon="info">{L("Enterprise App 소유권, Enterprise 설치 및 조직 목록 조회 권한을 먼저 확인하세요.",
          "Verify App ownership, Enterprise installation and organization listing permission first.")}</Banner> : null}
      </section>}
      {s.state === "GITHUB_UNAVAILABLE" ? <Banner tone="bad" icon="alert">{codeText(s.reason ?? "GITHUB_APP_UNAVAILABLE", L)}</Banner> : null}
      {s.state === "GITHUB_ENTERPRISE_PERMISSION_REQUIRED" ? <Banner tone="warn" icon="alert">{codeText(s.state, L)}</Banner> : null}
      {view === "organizations" && authOnly ? <Banner icon="info">{L("이 단계에서는 자격증명 수집이 시작되지 않습니다. 발급 목록 수집을 저장하면 기능마다 권한을 확인합니다.",
        "This step does not start credential collection. Once the inventory is saved, access is checked per feature.")}</Banner>
        : view === "organizations" && !active ? <Banner tone="warn" icon="alert">{codeText("GITHUB_ENTERPRISE_SOURCE_NOT_ACTIVE", L)}</Banner> : null}
      {paused ? <Banner tone="warn" icon="alert">{L(`${codeText(s.paused_code ?? "", L)} ${fmtDT(paused, locale)}에 다시 시도합니다.`,
        `${codeText(s.paused_code ?? "", L)} The worker tries again at ${fmtDT(paused, locale)}.`)}</Banner> : null}
      {view === "organizations" && s.state === "READY" ? <>
        {!open.length && s.organizations.length > 0 && s.organizations.every(row => Boolean(row.connection))
          ? <p className="ig-hint">{L("조회된 조직이 모두 연결되어 있어 선택할 항목이 없습니다. 수집 범위를 바꾸려면 계정 연동 메뉴의 ‘수집 범위 및 인증 설정’을 사용하세요.",
            "All listed organizations are already connected, so there is nothing to select. Use ‘Collection scope and sign-in’ in the account integration menu to change collection settings.")}</p> : null}
        {!open.length && s.organizations.some(row => row.result && MOVING.includes(row.result.state))
          ? <p className="ig-hint">{L("연결 작업이 진행 중인 조직은 끝날 때까지 선택할 수 없습니다.",
            "Organizations with a pending connection cannot be selected until it finishes.")}</p> : null}
        <div className="table-wrap ge-orgs"><table className="tbl">
          <thead><tr>
            <th className="sel-cell">{open.length ? <button type="button" className="sel-btn" role="checkbox" aria-checked={allOpen} disabled={busy}
              aria-label={L("연결할 수 있는 조직 모두 선택", "Select every organization to connect")}
              onClick={() => toggle(open.map(row => row.organization), !allOpen)}><Check on={allOpen} /></button> : null}</th>
            <th>{L("조직", "Organization")}</th>
            <th className="ge-more">{L("App 설치", "App installed")}</th>
            <th className="ge-more">{L("권한 확인", "Permission check")}</th>
            <th>{L("CreMore 연동", "CreMore integration")}</th>
          </tr></thead>
          <tbody>
            {s.organizations.length ? s.organizations.map(row => {
              const selectable = open.includes(row);
              const connection = row.connection;
              const heldFeatures = held(row);
              // 연결 여부와 진행 중이거나 실패한 연결 작업을 같은 열에 표시한다.
              const state = row.result ? STATES[row.result.state] : undefined;
              return <tr key={row.organization}>
                <td className="sel-cell">{selectable ? <button type="button" className="sel-btn" role="checkbox" aria-checked={picked.has(row.organization)}
                  aria-label={L(`${row.organization} 선택`, `Select ${row.organization}`)} onClick={() => toggle([row.organization], !picked.has(row.organization))}><Check on={picked.has(row.organization)} /></button> : null}</td>
                <td><div className="ge-org-name">
                  {editingName === row.organization ? <>
                    <input value={displayName} maxLength={80} aria-label={L(`${row.organization} 표시 이름`, `Display name for ${row.organization}`)}
                      onChange={event => setDisplayName(event.target.value)}
                      onKeyDown={event => { if (event.key === "Enter") void saveDisplayName(row.organization);
                        if (event.key === "Escape") setEditingName(null); }} />
                    <button type="button" className="link-btn" disabled={busy} onClick={() => void saveDisplayName(row.organization)}>{L("저장", "Save")}</button>
                    <button type="button" className="link-btn" disabled={busy} onClick={() => setEditingName(null)}>{L("취소", "Cancel")}</button>
                  </> : <>
                    <span className="cred-name">{row.display_name || row.organization}</span>
                    <button type="button" className="link-btn" disabled={busy}
                      aria-label={L(`${row.organization} 표시 이름 변경`, `Rename display for ${row.organization}`)}
                      onClick={() => { setEditingName(row.organization); setDisplayName(row.display_name || row.organization); }}>
                      {L("이름 변경", "Rename")}</button>
                  </>}
                  {row.display_name && row.display_name !== row.organization ? <small className="subtle">GitHub: {row.organization}</small> : null}
                </div>
                  {heldFeatures.length > 0 && <div className="ge-org-task">
                    <DetailPopover label={L(`보류 기능 ${heldFeatures.length}개`, `Features on hold (${heldFeatures.length})`)}>
                      <ul>{heldFeatures.map(([purpose, why]) => <li key={purpose}><b>{featureName(purpose, L)}</b><br />{heldReason(purpose, why)}</li>)}</ul>
                    </DetailPopover>
                    {!(row.result && MOVING.includes(row.result.state)) && <button type="button" className="link-btn" disabled={busy}
                      aria-label={L(`${row.organization} 보류 기능 다시 확인`, `Check held features of ${row.organization} again`)}
                      onClick={() => void recheck(row.organization)}>{L("다시 확인", "Check again")}</button>}
                  </div>}</td>
                <td className="ge-more">{row.installed ? <span className="tone-ok">{L("설치 완료", "Installed")}</span> : <span className="subtle">{L("없음", "No")}</span>}</td>
                <td className="ge-more">{row.permissions === "GRANTED" ? <span className="tone-ok">{L("통과", "Passed")}</span>
                  : row.permissions === "BLOCKED" ? <span className="tone-warn">{L("권한 부족", "Blocked")}</span>
                  : row.permissions === "PENDING" ? <span className="tone-warn">{L("재확인 필요", "Recheck needed")}</span> : <span className="subtle">{L("미확인", "Not checked")}</span>}
                </td>
                {/* 다른 상태 칸과 같은 점 칩 — 빨강은 노출만 뜻한다 */}
                <td>{connection ? <StateChip tone="ok" tip={L(`연결 이름: ${connection.name}`, `Connection: ${connection.name}`)}>{L("연결 완료", "Connected")}</StateChip>
                  : <StateChip tone="warn">{L("미연결", "Not connected")}</StateChip>}
                  {state || row.result?.code ? <div className="ge-org-task">
                    {state ? <StateChip tone={state[1]}>{row.installed && row.result?.state === "REQUESTED"
                      ? L("연결 대기", "Connection pending") : L(...state[0])}</StateChip> : null}
                    {row.result?.state === "REQUESTED" ? <button type="button" className="link-btn ge-cancel" disabled={busy}
                      aria-label={L(`${row.organization} 연결 대기 취소`, `Cancel ${row.organization}`)} onClick={() => void cancel(row.organization)}>{L("취소", "Cancel")}</button> : null}
                    {row.result?.code ? <span className="subtle small">{codeText(row.result.code, L)}</span> : null}
                  </div> : null}</td>
              </tr>;
            }) : <EmptyRow colSpan={5}>{L("연결할 수 있는 조직이 없습니다.", "No organization to connect.")}</EmptyRow>}
          </tbody>
        </table></div>
        {active && picked.size ? <section className="ig-section" aria-label={L("선택한 조직 수집 설정", "Collection settings for selected Organizations")}>
          <h3>{L("선택한 조직 수집 설정", "Collection settings for selected Organizations")}</h3>
          <p className="ig-hint">{L("각 조직의 수집 항목과 주기를 정한 뒤 연결합니다. Enterprise 목록 설정은 유지됩니다.",
            "Choose collection items and intervals for each Organization before connecting it. Enterprise inventory settings stay unchanged.")}</p>
          <p className="ig-hint">{L("연결하면 기능마다 권한을 따로 확인합니다. 권한이 모자란 기능만 보류하고 조직과 나머지 기능은 수집합니다. 고르지 않은 조직은 더하지 않습니다. 저장소 본문 검사는 검사 위치 연결에서 따로 정합니다.",
            "Connecting checks access per feature. Only a feature without access is held; the Organization and its other features are collected. Organizations you did not choose are not added. Repository content scanning is set separately under scan locations.")}</p>
          {!conn.plans.inventory ? <Banner tone="warn" icon="info">{L("먼저 Enterprise 발급 목록 수집 계획을 저장하세요.",
            "Save an Enterprise credential inventory plan first.")}</Banner> : null}
          <div className="ig-scope-grid">{[...picked].map(login => <div className="ig-scope-card" key={login}>
            <div className="ig-scope-card-head"><strong>Organization: {login}</strong><span className="tag">Organization API</span></div>
            <b>{L("수집 항목", "Items to collect")}</b>
            <div className="ig-opts">{allowedTypes(login).map(type => <label className="ig-opt" key={type.id}>
              <input type="checkbox" checked={chosenTypes(login).includes(type.id)} onChange={event => {
                const next = event.target.checked ? [...chosenTypes(login), type.id] : chosenTypes(login).filter(id => id !== type.id);
                setCollectionTypes(current => ({ ...current, [login]: next }));
              }} /><span className="nm">{L(type.label_ko, type.label)}</span></label>)}</div>
            {!chosenTypes(login).length ? <p className="ig-hint tone-warn">{L("유형을 하나 이상 선택하세요.", "Select at least one type.")}</p> : null}
            <SelectField label={L("조직 수집 주기", "Organization collection interval")}
              value={String(collectionMinutes[login] ?? 0)} onChange={value => setCollectionMinutes(current => ({ ...current, [login]: Number(value) }))}
              options={[0, 5, 15, 30, 60, 360, 1440, 10080].map(minutes => ({ id: String(minutes),
                label: minutes ? L(`${minutes}분마다`, `Every ${minutes} minutes`) : L("수동 수집", "Manual collection") }))} />
          </div>)}</div>
        </section> : null}
        <p className="meta">{L("표시 이름만 바꿀 수 있습니다. 비워 저장하면 GitHub 이름으로 돌아갑니다.",
          "Only the display name can be changed; save an empty name to reset it to the GitHub name.")}</p>
        <p className="meta">{L("App 설치가 확인된 Org만 연결할 수 있습니다. 설치되지 않은 Org는 GitHub에서 App을 설치한 뒤 다시 확인하세요.",
          "Only organizations with the App installed can be connected. Install the App on GitHub for other organizations, then check again.")}</p>
      </> : null}
    </>}
    <div className="modal-foot">
      {view === "enterprise" && s?.state === "READY" ? <button type="button" className="ghost-btn" onClick={() => { setView("organizations"); void refresh(); }}>
        {L("조직 조회 및 연동", "Find and connect Organizations")}</button> : null}
      {view === "organizations" ? <button type="button" className="ghost-btn" onClick={() => setView("enterprise")}>
        {L("Enterprise 연동 확인", "Verify Enterprise connection")}</button> : null}
      <button type="button" className="ghost-btn ig-push" disabled={checking}
        onClick={() => void refresh()}>{checking ? L("확인 요청 중…", "Requesting check…") : view === "organizations"
          ? L("GitHub에서 새로 조회", "Refresh from GitHub") : L("다시 확인", "Check again")}</button>
      <button type="button" className="ghost-btn" onClick={onClose}>{L("닫기", "Close")}</button>
      {view === "organizations" && authOnly && s?.state === "READY" && onConfigure ? <button type="button" className="ghost-btn" onClick={onConfigure}>
        {L("발급 목록 수집 설정", "Configure credential collection")}</button> : null}
      {view === "organizations" && excluded > 0 ? <span role="status">{L(`상태가 바뀐 조직 ${excluded}곳을 제외했습니다.`, `Excluded ${excluded} organizations whose status changed.`)}</span> : null}
      {view === "organizations" && s?.state === "READY" && open.length ? <button type="button" className="primary-btn" disabled={busy || !picked.size || !(active || authOnly) || Boolean(s.refresh_pending) || (active && !collectionReady)}
        onClick={() => void (authOnly ? connectInstalled() : queueConnect())}>
        <Ic name="plus" size={15} />{authOnly ? L(`선택한 ${picked.size}개 조직 연결`, `Connect ${picked.size} selected organizations`)
          : L(`선택한 ${picked.size}개 조직 연결 요청`, `Connect ${picked.size} selected organizations`)}</button> : null}
    </div>
  </Modal>;
}

/** GitHub의 세 단계 가운데 하나 */
function Step({ n, done, current, title, text, href, link }: { n: number; done: boolean; current: boolean; title: string; text: string; href?: string; link: string }) {
  return <li className={done ? "ge-step is-done" : current ? "ge-step is-current" : "ge-step"}>
    <span className="ge-n" aria-hidden="true">{done ? <Ic name="checkCircle" size={18} /> : n}</span>
    {/* 끝난 단계는 제목만 남긴다 */}
    <div><b>{title}</b>{done ? null : <><div className="meta">{text}</div>
      {href ? <a className="link-btn" href={href} target="_blank" rel="noopener noreferrer"><Ic name="ext" size={14} />{link}</a> : null}</>}</div>
  </li>;
}
