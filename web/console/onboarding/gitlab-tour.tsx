"use client";

import { createContext, type ReactNode, useCallback, useContext, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { BrandMark, Ic } from "@/console/icons";
import { Modal } from "@/console/layer";
import type { ViewProps } from "@/console/shell";
import { useL } from "@/console/use-language";
import { readTourSnooze, snoozeTour } from "@/console/onboarding/tour-preferences";

// Automatic guidance may be snoozed for a day. Credentials stay in the existing setup form.
const ORDER = ["menu", "settings", "integrations", "add", "card", "token", "verify", "targets", "access", "resources", "save", "done", "other-services"] as const;
type Step = typeof ORDER[number] | "reopen-guide";
type Phase = "waiting" | "preview" | "focusing" | "ready";
type Tour = { active: boolean; step: Step | null; savedId: string | null; start: () => void; saved: (id: string) => void };
const TourContext = createContext<Tour>({ active: false, step: null, savedId: null, start: () => {}, saved: () => {} });
export const useGitLabTour = () => useContext(TourContext);
// 연동 화면(여러 SaaS가 같이 쓰는 파일)이 부르는 이름: 그 파일에는 SaaS 이름을 쓰지 않는다
export const useConnectTour = useGitLabTour;
const anchor = (name: string) => `[data-onboarding="${name}"]`;
const FOCUSABLE = "button:not(:disabled),a[href],input:not(:disabled),select:not(:disabled),textarea:not(:disabled),[tabindex='0']";

type Definition = { target: string; title: string; body: ReactNode; kind?: "confirm" | "info" | "async"; button: string; busyButton?: string; previous?: Step };
function definitions(L: (ko: string, en: string) => string): Record<Step, Definition> {
  return {
    menu: { target: anchor("menu"), title: L("전체 메뉴를 열어주세요", "Open the main menu"), button: L("전체 메뉴 열기", "Open main menu"), body: L("처음 연결할 서비스는 전체 메뉴에서 찾을 수 있어요. 밝게 표시된 메뉴 버튼을 직접 눌러보세요.", "Find your first connection in the main menu. Select the highlighted menu button.") },
    settings: { target: anchor("settings"), title: L("‘설정’을 선택하세요", "Select Settings"), button: L("설정 열기", "Open settings"), body: L("전체 메뉴 왼쪽의 설정을 누르세요. 오른쪽에 설정 관련 화면이 나타나요.", "Select Settings on the left to see its screens on the right."), previous: "menu" },
    integrations: { target: anchor("integrations"), title: L("‘연동 서비스’를 선택하세요", "Select Integrations"), button: L("연동 서비스 열기", "Open integrations"), body: L("오른쪽 목록에서 연동 서비스를 누르세요. 계정·발급 목록과 콘텐츠 검사 위치를 연결하는 곳이에요.", "Select Integrations on the right to connect accounts, inventories and content scan locations."), previous: "settings" },
    add: { target: `${anchor("integration-tabs")} [role="tab"][data-tab="add"]`, title: L("‘연동 서비스 추가’에서 시작해요", "Start on the Add integrations tab"), button: L("연동 추가 열기", "Open add integrations"), body: L("상단 숫자는 연결 상태를 보여줘요. 새 서비스를 연결하려면 연동 서비스 추가 탭을 누르세요.", "The summary shows your connection status. Select Add integrations to connect a service."), previous: "integrations" },
    card: { target: anchor("gitlab-connect"), title: L("GitLab을 연결해 볼게요", "Let's connect GitLab"), button: L("GitLab 연결 열기", "Open GitLab setup"), body: L("첫 연동은 GitLab으로 시작해 볼게요. 콘텐츠 검사 위치 연동의 GitLab 카드를 눌러주세요.", "Let's start with GitLab. Select its card under Content scan connections."), previous: "add" },
    // 만드는 순서는 창의 'GitLab에서 할 일'(내 계정·서비스 계정 갈래)이 정본이다. 여기서 따로 적으면 창과 어긋난다
    token: { target: anchor("gitlab-token"), title: L("GitLab 토큰을 준비해 주세요", "Prepare your GitLab token"), kind: "confirm", previous: "card", button: L("입력 완료", "Done entering"), body: <><p>{L("화면 안내에 따라 토큰을 발급받아 붙여 넣고 ‘입력 완료’를 누르세요.", "Follow the on-screen instructions to create a token, paste it in, then select Done entering.")}</p><a href="https://docs.gitlab.com/user/profile/personal_access_tokens/" target="_blank" rel="noopener noreferrer">{L("PAT 공식 안내", "PAT docs")} <Ic name="ext" size={14} /></a> <a href="https://docs.gitlab.com/user/profile/service_accounts/" target="_blank" rel="noopener noreferrer">{L("서비스 계정 공식 안내", "Service account docs")} <Ic name="ext" size={14} /></a></> },
    verify: { target: anchor("gitlab-verify"), title: L("‘인증 확인’을 눌러주세요", "Check sign-in"), kind: "async", button: L("인증 확인", "Check sign-in"), busyButton: L("확인 중…", "Checking…"), previous: "token", body: L("입력한 토큰의 인증과 읽기 권한을 확인한 뒤 접근 가능한 그룹을 불러와요. 성공하면 다음 단계로 안내해요. 실패하면 화면의 사유를 확인하고 이전 단계에서 입력을 수정하세요.", "Check the token and list accessible groups. The guide continues after success. On failure, review the form's error and go back to correct the input.") },
    targets: { target: anchor("gitlab-targets"), title: L("검사할 그룹을 선택하세요", "Choose groups to scan"), kind: "confirm", button: L("선택 완료", "Done selecting"), body: L("접근 가능한 최상위 그룹 중 검사할 대상을 고르세요. 여러 그룹을 선택할 수 있어요. 모두 고른 뒤 선택 완료를 누르세요.", "Choose the accessible top-level groups to scan, then select Done selecting.") },
    access: { target: anchor("gitlab-access"), title: L("선택한 그룹의 권한을 확인해요", "Check access to your groups"), kind: "async", button: L("권한 확인", "Check access"), busyButton: L("확인 중…", "Checking…"), previous: "targets", body: L("권한 확인을 누르면 선택한 그룹에서 필요한 읽기 권한과 검사 가능한 프로젝트를 확인해요. 권한 확인에 성공해야 저장 단계로 진행해요.", "Check access verifies read permissions and finds projects in the selected groups. The guide continues only after a successful check.") },
    resources: { target: anchor("gitlab-resources"), title: L("검사 범위를 정해 주세요", "Choose your scan scope"), kind: "confirm", button: L("선택 완료", "Done selecting"), body: L("검사할 프로젝트와 연동 이름을 확인하세요. 첫 수집을 바로 시작할지도 여기에서 선택할 수 있어요. 검사 범위가 비어 있으면 다음 단계로 진행하지 않아요.", "Choose projects and an integration name. You can also choose whether to start the first collection. Select at least one project to continue.") },
    save: { target: anchor("gitlab-save"), title: L("선택한 연결을 저장해요", "Save your connection"), kind: "async", button: L("연결 저장", "Save connection"), busyButton: L("저장 중…", "Saving…"), previous: "resources", body: L("저장을 누르면 실제 연결 정보와 검사 범위가 저장돼요. 첫 수집 시작을 선택했다면 수집도 요청해요. 저장 성공 후 연동 현황으로 안내해요.", "Save stores the connection and scan scope. If Start first collection is selected, it also requests collection. The guide continues when saving succeeds.") },
    done: { target: anchor("gitlab-result"), title: L("연동 현황에서 확인하세요", "Check the connection status"), kind: "info", button: L("다른 서비스 연동 보기", "View other integrations"), body: L("연결한 GitLab이 여기에 표시돼요. 대상 칸에서 고른 그룹을, 기능 칸에서 켠 기능을 확인하세요. 수집과 검사가 끝나면 자격증명 노출 현황에서 결과를 확인하세요.", "Your GitLab connection appears here. Check the chosen groups under Target and the features under Features. After collection and scanning finish, see the results in Credential exposure.") },
    "other-services": { target: anchor("service-categories"), title: L("다른 SaaS도 연결해 보세요", "Connect other services too"), kind: "info", previous: "done", button: L("가이드 마치기", "Finish guide"), body: L("다시 연동 서비스 추가 탭으로 왔어요. 연결할 서비스를 고르면 값을 발급받는 방법, 필요한 권한, 입력할 위치가 자세히 안내돼요. GitLab처럼 각 서비스의 안내를 따라 나머지 SaaS도 연결해 보세요.", "You're back on Add integrations. Each service explains where to issue credentials, which permissions are needed and where to enter them. Follow those instructions to connect other services just as you did with GitLab.") },
    "reopen-guide": { target: anchor("guide-help"), title: L("튜토리얼은 여기에서 다시 시작할 수 있어요", "Restart the tutorial here"), kind: "info", button: L("알겠어요", "Got it"), body: L("상단의 인포(ⓘ) 버튼을 누른 뒤 ‘연동 튜토리얼 시작하기’를 클릭하면 언제든 튜토리얼을 다시 진행할 수 있어요.", "Select the info (ⓘ) button above, then Start integration tutorial to restart the tutorial whenever you need it.") },
  };
}

export function GitLabTourProvider({ ready, view, go, children }: { ready: boolean; view?: string; go: ViewProps["go"]; children: ReactNode }) {
  const L = useL();
  const [step, setStep] = useState<Step | null>(null);
  const [welcomeOpen, setWelcomeOpen] = useState(false);
  const [savedId, setSavedId] = useState<string | null>(null);
  const [launcherHidden, setLauncherHidden] = useState(false);
  const [snoozedUntil, setSnoozedUntil] = useState<number | null>(null);
  const [snoozeFailed, setSnoozeFailed] = useState(false);
  const attempted = useRef(false);
  const current = useRef(step); current.current = step;
  const activate = useCallback((next: Step) => {
    if (["menu", "settings", "integrations"].includes(next)) go("dashboard");
    if (next === "add" || next === "done") go("sources");
    if (next === "card" || next === "other-services") go("sources", { tab: "add" });
    setStep(next);
  }, [go]);
  const start = useCallback(() => { attempted.current = true; setSnoozeFailed(false); setSavedId(null); setStep(null); setWelcomeOpen(true); }, []);
  const begin = useCallback(() => { setWelcomeOpen(false); activate("menu"); }, [activate]);
  const stop = useCallback(() => { setWelcomeOpen(false); setStep(null); }, []);
  useEffect(() => {
    let until = 0;
    try { until = readTourSnooze(window.localStorage); } catch { /* The storage getter itself may be blocked. */ }
    setSnoozedUntil(until);
  }, []);
  const snooze = useCallback(() => {
    try {
      setSnoozedUntil(snoozeTour(window.localStorage));
      setSnoozeFailed(false);
      stop();
    } catch { setSnoozeFailed(true); }
  }, [stop]);
  useEffect(() => {
    if (!ready || view !== "dashboard" || snoozedUntil === null || attempted.current) return;
    attempted.current = true;
    if (snoozedUntil > Date.now()) return;
    start();
  }, [ready, view, snoozedUntil, start]);
  const saved = useCallback((id: string) => {
    if (!current.current || current.current === "reopen-guide") return;
    setSavedId(id); activate("done");
  }, [activate]);
  const value = useMemo(() => ({ active: welcomeOpen || step !== null, step, savedId, start, saved }), [welcomeOpen, step, savedId, start, saved]);
  return <TourContext.Provider value={value}>{children}{step && <TourOverlay step={step} activate={activate} stop={stop} />}
    {welcomeOpen ? <TourWelcome begin={begin} stop={stop} snooze={snooze} snoozeFailed={snoozeFailed} /> : null}
    {ready && snoozedUntil !== null && snoozedUntil <= Date.now() && !step && !welcomeOpen && !launcherHidden ? createPortal(<aside className="onboarding-launcher" aria-label={L("연동 튜토리얼", "Integration tutorial")}>
      <button type="button" className="onboarding-launcher-start" onClick={start}>
        <span className="onboarding-launcher-icon"><Ic name="book" size={20} /></span>
        <strong>{L("연동 튜토리얼", "Integration tutorial")}</strong>
        <span className="onboarding-launcher-copy">{L("GitLab 연동부터 차근차근 시작해 보세요. 단계별로 안내해 드릴게요.", "Start by connecting GitLab. We'll guide you through each step.")}</span>
        <span className="onboarding-launcher-link">{L("연동 튜토리얼 시작하기", "Start integration tutorial")}</span>
      </button>
      <button type="button" className="onboarding-launcher-close" aria-label={L("연동 튜토리얼 박스 닫기", "Dismiss the tutorial box")} onClick={() => { setLauncherHidden(true); setStep("reopen-guide"); }}><Ic name="close" size={16} /></button>
    </aside>, document.body) : null}
  </TourContext.Provider>;
}

function TourWelcome({ begin, stop, snooze, snoozeFailed }: { begin: () => void; stop: () => void; snooze: () => void; snoozeFailed: boolean }) {
  const L = useL();
  return <Modal labelledBy="gitlab-tour-welcome-title" size="narrow" className="onboarding-welcome" onClose={stop}>
    <div className="onboarding-welcome-top">
      <span className="onboarding-welcome-mark"><BrandMark size={36} /></span>
      <button type="button" className="icon-btn" aria-label={L("환영 안내 닫기", "Close welcome")} onClick={stop}><Ic name="close" size={18} /></button>
    </div>
    <p className="onboarding-welcome-label">{L("첫 서비스 연동 안내", "Your first service connection")}</p>
    <h2 id="gitlab-tour-welcome-title">{L("CreMore에 오신 것을 환영해요", "Welcome to CreMore")}</h2>
    <p className="onboarding-welcome-copy">{L("GitLab 연동으로 첫 연결을 시작해 볼까요? 메뉴 선택부터 토큰 입력까지 차근차근 안내해 드릴게요.", "Let's start by connecting GitLab. We'll guide you through finding the right menu and entering your token.")}</p>
    <p className="onboarding-welcome-note">{L("안내는 언제든 건너뛰고 다시 시작할 수 있어요.", "You can skip the guide and restart it whenever you need.")}</p>
    {snoozeFailed ? <p className="onboarding-snooze-error" role="alert">{L("숨김 설정을 저장하지 못했어요. 브라우저 저장소 설정을 확인하거나 ‘나중에 하기’를 눌러주세요.", "Couldn't save this preference. Check your browser storage settings or select Do this later.")}</p> : null}
    <div className="onboarding-welcome-actions">
      <button type="button" className="onboarding-snooze" onClick={snooze}>{L("하루 동안 보지 않기", "Don't show for 24 hours")}</button>
      <button type="button" className="ghost-btn" onClick={stop}>{L("나중에 하기", "Do this later")}</button>
      <button type="button" className="primary-btn" data-autofocus="" onClick={begin}>{L("튜토리얼 시작하기", "Start tutorial")}</button>
    </div>
  </Modal>;
}

type Bounds = { left: number; top: number; right: number; bottom: number; width: number; height: number };
const clamp = (value: number, min: number, max: number) => Math.max(min, Math.min(value, max));
const boundsOf = (node: HTMLElement): Bounds => {
  const r = node.getBoundingClientRect(), width = document.documentElement.clientWidth, height = innerHeight;
  let left = clamp(r.left - 7, 0, width), top = clamp(r.top - 7, 0, height);
  let right = clamp(r.right + 7, 0, width), bottom = clamp(r.bottom + 7, 0, height);
  // Highlight only the portion visible inside a scrolling menu or form.
  for (let parent = node.parentElement; parent && parent !== document.body; parent = parent.parentElement) {
    const style = getComputedStyle(parent), clip = parent.getBoundingClientRect();
    if (/auto|scroll|hidden|clip/.test(style.overflowX)) { left = Math.max(left, clip.left); right = Math.min(right, clip.right); }
    if (/auto|scroll|hidden|clip/.test(style.overflowY)) { top = Math.max(top, clip.top); bottom = Math.min(bottom, clip.bottom); }
  }
  // An off-screen target leaves a fully shaded viewport, not an inverted hole.
  if (right <= left || bottom <= top) return { left: 0, top: 0, right: 0, bottom: 0, width, height };
  return { left, top, right, bottom, width, height };
};
const visible = (node: HTMLElement | null): node is HTMLElement => Boolean(node?.isConnected && node.getClientRects().length && getComputedStyle(node).visibility !== "hidden");
function scrollContainer(node: HTMLElement): HTMLElement | null {
  for (let parent = node.parentElement; parent && parent !== document.body; parent = parent.parentElement) {
    if (parent.scrollHeight > parent.clientHeight + 1 && /auto|scroll/.test(getComputedStyle(parent).overflowY)) return parent;
  }
  return null;
}

function TourOverlay({ step, activate, stop }: { step: Step; activate: (next: Step) => void; stop: () => void }) {
  const L = useL(), items = definitions(L), item = items[step], index = ORDER.findIndex(value => value === step), reminder = step === "reopen-guide";
  const [phase, setPhase] = useState<Phase>("waiting");
  const [bounds, setBounds] = useState<Bounds | null>(null);
  const [missing, setMissing] = useState(false);
  const [canConfirm, setCanConfirm] = useState(false);
  const [actionDisabled, setActionDisabled] = useState(true);
  const [actionBusy, setActionBusy] = useState(false);
  const [placement, setPlacement] = useState({ left: 12, top: 12, width: 376, maxHeight: 500 });
  const coach = useRef<HTMLElement>(null), target = useRef<HTMLElement | null>(null);
  const phaseRef = useRef(phase); phaseRef.current = phase;
  const next = useCallback(() => { if (step === "reopen-guide") { stop(); return; } const nextStep = ORDER[ORDER.indexOf(step) + 1]; if (nextStep) activate(nextStep); else stop(); }, [step, activate, stop]);

  useEffect(() => {
    let cancelled = false, begun = false, timer = 0, scrollTimer = 0, sweepTimer = 0, frame = 0;
    const reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;
    setPhase("waiting"); setMissing(false); setBounds(null); target.current = null;
    const missingTimer = window.setTimeout(() => { if (!cancelled) setMissing(true); }, 6000);
    const finish = (node: HTMLElement) => {
      if (cancelled || !visible(node)) return;
      const end = boundsOf(node); target.current = node;
      if (reduced) { setBounds(end); setPhase("ready"); return; }
      setBounds({ ...end, left: Math.min(24, end.left), top: Math.min(24, end.top), right: Math.max(end.width - 24, end.right), bottom: Math.max(end.height - 24, end.bottom) });
      setPhase("focusing");
      frame = requestAnimationFrame(() => { frame = requestAnimationFrame(() => {
        if (cancelled) return; setBounds(end);
        sweepTimer = window.setTimeout(() => { if (!cancelled) setPhase("ready"); }, 760);
      }); });
    };
    const find = () => {
      const node = document.querySelector<HTMLElement>(item.target);
      if (!visible(node)) return;
      target.current = node;
      if (begun) return;
      begun = true; clearTimeout(missingTimer); setMissing(false); setPhase("preview");
      if (!node.closest(".modal,.vm")) node.scrollIntoView({ block: "nearest", inline: "nearest", behavior: reduced ? "instant" : "smooth" });
      // Let the destination screen remain clear for one second before the spotlight.
      timer = window.setTimeout(() => {
        if (cancelled) return;
        const current = document.querySelector<HTMLElement>(item.target);
        if (!visible(current)) { begun = false; setPhase("waiting"); find(); return; }
        const body = current.closest(".modal") ? scrollContainer(current) : null;
        if (body) {
          const r = current.getBoundingClientRect(), b = body.getBoundingClientRect();
          const bottom = Math.min(b.bottom, innerHeight - 8) - 16, top = Math.max(b.top, 8) + 16;
          const delta = r.bottom > bottom ? r.bottom - bottom : r.top < top ? r.top - top : 0;
          if (Math.abs(delta) > 1) { body.scrollBy({ top: delta, behavior: reduced ? "instant" : "smooth" }); scrollTimer = window.setTimeout(() => finish(current), reduced ? 0 : 300); return; }
        }
        finish(current);
      }, 1000);
    };
    const watch = new MutationObserver(find);
    watch.observe(document.body, { childList: true, subtree: true }); find();
    return () => { cancelled = true; watch.disconnect(); [timer, scrollTimer, sweepTimer, missingTimer].forEach(clearTimeout); cancelAnimationFrame(frame); };
  }, [step, item.target]);

  // Read booleans from the existing form; never read, copy or persist a token value.
  useEffect(() => {
    const check = () => {
      const form = document.querySelector<HTMLElement>('[data-onboarding-form="gitlab"]');
      const flag = (name: string) => form?.getAttribute(`data-onboarding-${name}`) === "true";
      const node = document.querySelector<HTMLElement>(item.target);
      setActionDisabled(!visible(node) || node.matches(':disabled,[aria-disabled="true"]') || flag("busy"));
      setActionBusy(item.kind === "async" && flag("busy"));
      setCanConfirm(step === "token" ? flag("token-ready") : step === "targets" ? flag("targets-ready") : flag("resources-ready"));
      if (step === "verify" && flag("authenticated") && document.querySelector(anchor("gitlab-targets"))) next();
      if (step === "access" && flag("checked")) next();
    };
    const observer = new MutationObserver(check);
    observer.observe(document.body, { childList: true, attributes: true, subtree: true, attributeFilter: ["data-onboarding-token-ready", "data-onboarding-targets-ready", "data-onboarding-resources-ready", "data-onboarding-authenticated", "data-onboarding-checked", "data-onboarding-busy", "disabled", "aria-disabled"] }); check();
    return () => observer.disconnect();
  }, [step, item.target, item.kind, next]);

  useLayoutEffect(() => {
    if (phase !== "ready" || !target.current || !coach.current) return;
    let frame = 0;
    const place = () => {
      const node = document.querySelector<HTMLElement>(item.target), panel = coach.current;
      if (!visible(node) || !panel) return;
      const w = document.documentElement.clientWidth, h = innerHeight, gap = 20;
      const r = node.getBoundingClientRect();
      const preferred = step === "token" ? 440 : 376, rightSpace = w - r.right - gap - 12, leftSpace = r.left - gap - 12;
      const side = rightSpace >= 240 ? "right" : leftSpace >= 240 ? "left" : null;
      const width = Math.max(0, Math.min(preferred, w - 24, side === "right" ? rightSpace : side === "left" ? leftSpace : preferred));
      const maxHeight = Math.max(0, Math.min(h - 24, Math.max(180, side ? h - 32 : Math.min(440, h * .45))));
      panel.style.width = `${width}px`; panel.style.maxHeight = `${maxHeight}px`;
      const ch = panel.getBoundingClientRect().height;
      let left: number, top: number;
      if (side) { left = side === "right" ? r.right + gap : r.left - gap - width; top = r.top + (r.height - ch) / 2; }
      else if (Math.max(12, r.bottom + gap) + ch <= h - 12) { left = r.left; top = Math.max(12, r.bottom + gap); }
      else if (r.top - ch - gap >= 12) { left = Math.max(12, Math.min(r.left, w - width - 12)); top = r.top - ch - gap; }
      else {
        // 오른쪽 아래 구석: 넓은 대상(토큰 단계의 'GitLab에서 할 일')은 왼쪽부터 읽으니 가운데에 두면 단계 글을 가린다
        left = Math.max(12, w - width - 12); top = h - ch - 12;
        // Only scroll inside the existing modal. Never move or resize its frame.
        const body = node.closest(".modal") ? scrollContainer(node) : null;
        if (body && r.bottom + 12 > top) {
          const delta = r.bottom + 20 - top;
          if (r.top - delta > body.getBoundingClientRect().top + 12) body.scrollBy({ top: delta, behavior: "instant" });
        }
      }
      left = clamp(left, 12, w - width - 12); top = clamp(top, 12, h - ch - 12);
      setPlacement(old => old.left === left && old.top === top && old.width === width && old.maxHeight === maxHeight ? old : { left, top, width, maxHeight });
      setBounds(boundsOf(node));
    };
    const schedule = () => { cancelAnimationFrame(frame); frame = requestAnimationFrame(place); };
    const resize = new ResizeObserver(schedule); resize.observe(coach.current); resize.observe(target.current);
    window.addEventListener("resize", schedule); document.addEventListener("scroll", schedule, true); place();
    return () => { cancelAnimationFrame(frame); resize.disconnect(); window.removeEventListener("resize", schedule); document.removeEventListener("scroll", schedule, true); };
  }, [phase, step, item.target]);

  useEffect(() => {
    if (phase !== "ready") return;
    const node = target.current;
    const focused = node?.matches(FOCUSABLE) ? node : node?.querySelector<HTMLElement>(FOCUSABLE);
    if (!focused) return;
    // Suppress the guide's automatic outline; keyboard interaction restores it.
    focused.setAttribute("data-onboarding-autofocus", "");
    const restore = () => focused.removeAttribute("data-onboarding-autofocus");
    document.addEventListener("keydown", restore, { capture: true, once: true });
    focused.focus({ preventScroll: true });
    return () => { restore(); document.removeEventListener("keydown", restore, true); };
  }, [phase, step]);

  useEffect(() => {
    let advanceTimer = 0;
    const click = (event: MouseEvent) => {
      const node = event.target as HTMLElement;
      if (node.closest("[data-onboarding-coach]")) return;
      if (phaseRef.current !== "ready") { event.preventDefault(); event.stopImmediatePropagation(); return; }
      const current = target.current;
      const ownedMenu = node.closest<HTMLElement>("[data-onboarding-owner]");
      if (!current?.contains(node) && (!ownedMenu || ownedMenu.dataset.onboardingOwner !== current?.dataset.onboarding)) { event.preventDefault(); event.stopImmediatePropagation(); return; }
      if (step === "reopen-guide" || !item.kind) {
        if (advanceTimer) return;
        // A microtask from this capture listener can run before React's onClick.
        // Let the button/link finish its action before advancing the guide.
        advanceTimer = window.setTimeout(() => {
          advanceTimer = 0;
          if (step === "reopen-guide") stop(); else next();
        }, 0);
      }
    };
    const key = (event: KeyboardEvent) => {
      if (event.isComposing) return;
      if (event.key === "Escape") { event.preventDefault(); event.stopImmediatePropagation(); stop(); return; }
      if (phaseRef.current !== "ready" && !missing) { if (event.key.length === 1 || ["Tab", "Enter", "Backspace", "Delete"].includes(event.key)) { event.preventDefault(); event.stopImmediatePropagation(); } return; }
      if (event.key !== "Tab") return;
      const current = target.current;
      const scope = current?.matches(FOCUSABLE) ? [current] : Array.from(current?.querySelectorAll<HTMLElement>(FOCUSABLE) ?? []);
      const menus = Array.from(document.querySelectorAll<HTMLElement>("[data-onboarding-owner]")).filter(el => el.dataset.onboardingOwner === current?.dataset.onboarding);
      const controls = [...menus.flatMap(el => Array.from(el.querySelectorAll<HTMLElement>(FOCUSABLE))), ...Array.from(coach.current?.querySelectorAll<HTMLElement>(FOCUSABLE) ?? [])];
      const list = [...scope, ...controls].filter(el => el.getClientRects().length && !el.closest("[hidden]") && !(el as HTMLButtonElement).disabled);
      if (!list.length) return;
      const at = list.indexOf(document.activeElement as HTMLElement);
      event.preventDefault(); event.stopImmediatePropagation(); list[event.shiftKey ? (at <= 0 ? list.length - 1 : at - 1) : (at + 1) % list.length]?.focus({ preventScroll: true });
    };
    document.addEventListener("click", click, true); document.addEventListener("keydown", key, true);
    return () => { window.clearTimeout(advanceTimer); document.removeEventListener("click", click, true); document.removeEventListener("keydown", key, true); };
  }, [step, item.kind, next, stop, missing]);

  const shown = phase === "ready" || missing;
  const shortcut = () => { const node = document.querySelector<HTMLElement>(item.target); if (phase === "ready" && !actionDisabled && visible(node) && !node.matches(':disabled,[aria-disabled="true"]')) node.click(); };
  const confirm = () => { if (item.kind === "info" || canConfirm) next(); };
  return createPortal(<div className={`onboarding-tour ${phase}`} data-onboarding-tour="gitlab">
    {bounds && <><div className="onboarding-shade" style={{ left: 0, top: 0, width: bounds.width, height: bounds.top }} /><div className="onboarding-shade" style={{ left: 0, top: bounds.top, width: bounds.left, height: Math.max(0, bounds.bottom - bounds.top) }} /><div className="onboarding-shade" style={{ left: bounds.right, top: bounds.top, width: Math.max(0, bounds.width - bounds.right), height: Math.max(0, bounds.bottom - bounds.top) }} /><div className="onboarding-shade" style={{ left: 0, top: bounds.bottom, width: bounds.width, height: Math.max(0, bounds.height - bounds.bottom) }} /></>}
    {phase !== "ready" && <div className="onboarding-transition" />}
    <section ref={coach} className={`onboarding-coach ${shown ? "shown" : ""}`} data-onboarding-coach="" role="dialog" aria-labelledby="gitlab-tour-title" style={placement}>
      <div className="onboarding-head"><span><Ic name="book" size={16} />{L("CreMore에 첫 서비스 연결하기", "Connect your first service to CreMore")}</span><button type="button" aria-label={L("가이드 종료", "Close guide")} onClick={stop}><Ic name="close" size={16} /></button></div>
      <div className="onboarding-content"><div className="onboarding-step" aria-live="polite">{reminder ? L("가이드 다시 열기", "Reopen guide") : <>STEP {String(index + 1).padStart(2, "0")} / {ORDER.length}</>}</div><h2 id="gitlab-tour-title">{item.title}</h2><div className="onboarding-body">{item.body}</div>{missing ? <p className="onboarding-hint" role="status">{L("안내할 화면을 기다리고 있어요. 화면의 오류를 확인하거나 이전 단계로 이동해 주세요. 언제든 가이드를 닫고 직접 진행할 수 있어요.", "Waiting for this screen. Check for an error or return to the previous step. You can close the guide and continue manually.")}</p> : item.kind === "confirm" && !canConfirm ? <p className="onboarding-hint">{step === "token" ? L("토큰을 입력하면 ‘입력 완료’가 활성화돼요.", "Enter a token to enable Done entering.") : L("필수 항목을 선택하면 다음 단계로 진행할 수 있어요.", "Complete the required selections to continue.")}</p> : null}</div>
      {!reminder ? <div className="onboarding-progress"><span style={{ width: `${(index + 1) / ORDER.length * 100}%` }} /></div> : null}
      {/* 왼쪽 "이전", 오른쪽 주 단추(그 단계의 동작 이름) — 같은 크기의 블록 둘. 첫 단계는 주 단추만 */}
      <div className="onboarding-foot">
        {!reminder ? <button type="button" onClick={stop}>{L("나중에 하기", "Do this later")}</button> : null}
        <div className="onboarding-nav">
          {item.previous ? <button type="button" className="ghost-btn" disabled={actionBusy} onClick={() => activate(item.previous!)}>{L("이전", "Back")}</button> : null}
          <button type="button" className="primary-btn" aria-busy={actionBusy}
            disabled={phase !== "ready" || actionBusy || (item.kind === "confirm" ? !canConfirm || actionDisabled : item.kind === "info" ? false : actionDisabled)}
            onClick={item.kind === "confirm" || item.kind === "info" ? confirm : shortcut}>
            <span>{actionBusy ? item.busyButton : item.button}</span>
            {actionBusy ? <span className="spinner" aria-hidden="true" /> : null}
          </button>
        </div>
      </div>
    </section>
  </div>, document.body);
}
