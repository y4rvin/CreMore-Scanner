"use client";

/* 페이지 위에 뜨는 것: 툴팁, 토스트, 메뉴, 모달, 상세 서랍(drawer)
 * 디자인의 마크업(#tip, #toasts .toast, .menu, .scrim .modal, .drawer)을 그대로 쓰고 키보드 처리를 더한다.
 * Escape로 닫고, 화살표로 메뉴 항목을 옮기고, 모달 안에 초점을 가두고, 닫으면 연 요소로 초점을 돌려준다. */

import { createContext, type KeyboardEvent as ReactKeyboardEvent, type PointerEvent as ReactPointerEvent, type ReactNode, type RefObject, useCallback, useContext, useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";

import { DRAWER_WIDTH_STORAGE_KEY } from "@/lib/client-config";
import { Ic, type IconName, Tick } from "@/console/icons";
import { useL } from "@/console/use-language";

/* ---------- 툴팁: data-tip이 있는 모든 요소 ---------- */

/** data-tip 툴팁 하나를 마우스·초점에 맞춰 띄우는 층 (대상 요소와 aria-describedby로 잇는다) */
export function TooltipLayer() {
  const tip = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const el = tip.current;
    if (!el) return;
    let owner: Element | null = null;
    let leaveTimer: ReturnType<typeof setTimeout> | undefined;
    const cancelLeave = () => clearTimeout(leaveTimer);
    const hide = () => {
      cancelLeave();
      el.hidden = true;
      if (owner) {
        const otherIds = (owner.getAttribute("aria-describedby") ?? "").split(/\s+/).filter(id => id && id !== el.id);
        if (otherIds.length) owner.setAttribute("aria-describedby", otherIds.join(" "));
        else owner.removeAttribute("aria-describedby");
        owner = null;
      }
    };
    const show = (target: Element) => {
      const text = target.getAttribute("data-tip");
      if (!text) return;
      hide();
      owner = target;
      target.setAttribute("aria-describedby", [target.getAttribute("aria-describedby"), el.id].filter(Boolean).join(" "));
      el.textContent = text;
      // 대화상자 안의 도움말은 보이는 대화상자 안에 둔다. 테두리나 화면 가장자리에 걸치지 않는다
      const panel = target.closest(".modal, .drawer")?.getBoundingClientRect();
      const viewport = document.documentElement;
      const left = Math.max(8, panel ? panel.left + 12 : 8), right = Math.min(viewport.clientWidth - 8, panel ? panel.right - 12 : viewport.clientWidth - 8);
      const top = Math.max(8, panel ? panel.top + 12 : 8), bottom = Math.min(viewport.clientHeight - 8, panel ? panel.bottom - 12 : viewport.clientHeight - 8);
      el.style.maxWidth = `${Math.max(0, Math.min(320, right - left))}px`;
      el.style.maxHeight = `${Math.max(0, bottom - top)}px`;
      el.style.left = "0px";
      el.style.top = "0px";
      el.hidden = false;
      // 좁은 화면에서 줄이 바뀌어도 도움말이 옆의 토글 버튼들을 가리지 않게 한다
      const r = (target.closest(".ig-toggles") ?? target).getBoundingClientRect(), t = el.getBoundingClientRect();
      let x = r.left + r.width / 2 - t.width / 2, y = r.top - t.height - 8;
      if (y < top) y = r.bottom + 8;
      x = Math.max(left, Math.min(x, right - t.width));
      y = Math.max(top, Math.min(y, bottom - t.height));
      el.style.left = `${x}px`;
      el.style.top = `${y}px`;
    };
    const leave = () => { cancelLeave(); leaveTimer = setTimeout(hide, 120); };
    const over = (event: Event) => {
      if (el.contains(event.target as Node)) { cancelLeave(); return; }
      const target = (event.target as Element | null)?.closest?.("[data-tip]");
      if (target) show(target); else leave();
    };
    // 키보드로 옮긴 초점에만 띄운다. 마우스로 누른 단추도 초점을 받지만, 그때 띄우면 누른 뒤에도 남아 화면을 가린다
    // (마우스에는 mouseover가 이미 띄운다)
    const focus = (event: Event) => {
      const focused = event.target as Element | null;
      const target = focused?.closest?.("[data-tip]");
      if (target && focused?.matches?.(":focus-visible")) show(target);
    };
    const key = (event: KeyboardEvent) => {
      if (!el.hidden && event.key === "Escape" && !event.isComposing) {
        event.preventDefault(); event.stopPropagation();
      }
      hide();
    };
    // 초점이 화면 아래의 입력란을 스크롤해 보여 주면, 그 입력란이 화면에 있는 동안 키보드 도움말이 따라간다
    const scroll = (event: Event) => {
      if (event.target === el) return;
      const r = owner?.getBoundingClientRect();
      if (owner && r && owner.contains(document.activeElement) && r.bottom > 0 && r.top < window.innerHeight) show(owner);
      else hide();
    };
    document.addEventListener("mouseover", over);
    document.addEventListener("mouseout", leave);
    document.addEventListener("focusin", focus);
    document.addEventListener("focusout", hide);
    document.addEventListener("keydown", key, true);
    document.addEventListener("pointerdown", hide);
    window.addEventListener("scroll", scroll, true);
    window.addEventListener("resize", hide);
    window.addEventListener("blur", hide);
    return () => {
      hide();
      document.removeEventListener("mouseover", over);
      document.removeEventListener("mouseout", leave);
      document.removeEventListener("focusin", focus);
      document.removeEventListener("focusout", hide);
      document.removeEventListener("keydown", key, true);
      document.removeEventListener("pointerdown", hide);
      window.removeEventListener("scroll", scroll, true);
      window.removeEventListener("resize", hide);
      window.removeEventListener("blur", hide);
    };
  }, []);
  return <div id="tip" ref={tip} role="tooltip" hidden />;
}

/* ---------- 토스트 ---------- */

type Toast = { id: number; text: string; tone: "ok" | "bad" };
const ToastContext = createContext<(text: string, tone?: "ok" | "bad") => void>(() => {});

/**
 * 토스트를 띄우는 함수를 읽는 hook
 *
 * @returns (text, tone) => void, tone은 ok(기본) 또는 bad
 */
export function useToast() {
  return useContext(ToastContext);
}

/**
 * 토스트 영역: 최근 4개까지 보이고 ok는 3.6초, bad는 6초 뒤에 사라진다
 *
 * @param children 토스트를 띄울 수 있는 하위 화면(useToast는 이 안에서만 동작한다)
 */
export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<Toast[]>([]);
  const next = useRef(0);
  const push = useCallback((text: string, tone: "ok" | "bad" = "ok") => {
    const id = ++next.current;
    setItems(list => [...list.slice(-3), { id, text, tone }]);
    window.setTimeout(() => setItems(list => list.filter(item => item.id !== id)), tone === "bad" ? 6000 : 3600);
  }, []);
  return <ToastContext.Provider value={push}>
    {children}
    <div id="toasts" role="status" aria-live="polite">
      {items.map(item => <div className={item.tone === "bad" ? "toast bad" : "toast"} key={item.id}>
        <Ic name={item.tone === "bad" ? "alert" : "checkCircle"} size={17} /><span>{item.text}</span>
      </div>)}
    </div>
  </ToastContext.Provider>;
}

/* ---------- 메뉴 ---------- */

/** 메뉴를 붙일 위치: 연 요소 아래의 왼쪽(x, y), 연 요소의 위(top)·오른쪽(right), 오른쪽 정렬 여부 */
type MenuAnchor = { x: number; y: number; top: number; right: number; alignRight: boolean };

/**
 * 요소 아래에 메뉴를 붙일 위치
 *
 * @param element 메뉴를 연 요소
 * @returns 요소 바로 아래(6px) 위치, 요소가 화면 가로 55%보다 오른쪽에 있으면 오른쪽 정렬
 */
function anchorOf(element: Element): MenuAnchor {
  const r = element.getBoundingClientRect();
  return { x: r.left, y: r.bottom + 6, top: r.top, right: r.right, alignRight: r.left > window.innerWidth * 0.55 };
}

type FloatingProps = {
  anchor: MenuAnchor; onClose: () => void; label: string; children: ReactNode; restore?: RefObject<HTMLElement | null>;
};

/** 메뉴·팝오버 공통 패널: 화면(또는 소속 모달·서랍) 안에 위치를 맞추고, 바깥을 누르거나 Escape면 닫는다 */
function FloatingPanel({ anchor, onClose, label, children, restore, kind, id }: FloatingProps & { kind: "menu" | "popover"; id: string }) {
  const menu = useRef<HTMLDivElement>(null);
  const owner = restore?.current?.closest(kind === "popover" ? ".modal, .drawer" : ".modal");
  const inModal = owner?.matches(".modal") ?? false;
  useLayoutEffect(() => {
    const el = menu.current;
    if (!el) return;
    // 모달의 backdrop-filter가 fixed 요소의 기준점을 바꾼다. DOM 소속과 키보드 처리를 유지하고 좌표는 뷰포트를 따른다.
    if (inModal) el.showPopover?.();
    const position = () => {
      const W = Math.min(document.documentElement.clientWidth, window.visualViewport?.width ?? window.innerWidth);
      const H = Math.min(document.documentElement.clientHeight, window.visualViewport?.height ?? window.innerHeight);
      if (kind === "popover" && restore?.current) {
        const trigger = restore.current.getBoundingClientRect();
        const owner = restore.current.closest<HTMLElement>(".modal, .drawer");
        const bounds = owner?.getBoundingClientRect();
        const left = Math.max(8, bounds ? bounds.left + 12 : 8);
        const right = Math.min(W - 8, bounds && owner ? bounds.left + owner.clientWidth - 12 : W - 8);
        const bottom = Math.min(H - 8, bounds ? bounds.bottom - 8 : H - 8);
        const top = Math.max(8, bounds ? bounds.top + 8 : 8,
          owner?.querySelector(":scope > .drawer-head")?.getBoundingClientRect().bottom ?? 0);
        const y = trigger.bottom + 6;
        const x = Math.max(left, Math.min(trigger.left, right));
        const width = Math.max(0, Math.min(340, right - x));
        el.style.width = `${width}px`;
        el.style.minWidth = "0px";
        el.style.maxWidth = `${width}px`;
        el.style.maxHeight = `${Math.max(0, Math.min(H * 0.7, bottom - y))}px`;
        el.style.left = `${x}px`;
        el.style.top = `${y}px`;
        // 연 버튼이 스크롤로 사라져도 열린 상태는 유지하되, 내용을 서랍 머리글 위나 소속 창 밖에는
        // 그리지 않는다
        el.style.clipPath = `inset(${Math.max(0, top - y)}px 0 0)`;
        el.style.visibility = y >= bottom - 28 || trigger.bottom <= top ? "hidden" : "visible";
        return;
      }
      el.style.maxWidth = `min(340px, ${Math.max(0, W - 16)}px)`;
      el.style.minWidth = `min(230px, ${Math.max(0, W - 16)}px)`;
      el.style.maxHeight = `min(70vh, ${Math.max(0, H - 16)}px)`;
      const r = el.getBoundingClientRect();
      let x = anchor.alignRight ? anchor.right - r.width : anchor.x;
      let y = anchor.y;
      if (x + r.width > W - 8) x = W - r.width - 8;
      if (y + r.height > H - 8) y = Math.max(8, Math.min(H - r.height - 8, anchor.top - r.height - 6));
      el.style.left = `${Math.max(8, x)}px`;
      el.style.top = `${Math.max(8, y)}px`;
    };
    position();
    const first = el.querySelector<HTMLElement>(".menu-search input, .menu-item:not([aria-disabled='true'])");
    (kind === "menu" ? first : el)?.focus({ preventScroll: true });
    const observer = new ResizeObserver(position);
    observer.observe(el);
    if (kind === "popover") {
      if (restore?.current) observer.observe(restore.current);
      const owner = restore?.current?.closest(".modal, .drawer");
      if (owner) observer.observe(owner);
      window.addEventListener("scroll", position, true);
      window.addEventListener("resize", position);
      window.visualViewport?.addEventListener("resize", position);
    }
    return () => {
      if (inModal) el.hidePopover?.();
      observer.disconnect();
      window.removeEventListener("scroll", position, true);
      window.removeEventListener("resize", position);
      window.visualViewport?.removeEventListener("resize", position);
    };
  }, [anchor, kind, restore, inModal]);
  useEffect(() => {
    if (kind !== "menu") return;
    // 검색 바로가기로 열어도 초점이 본문이나 도움말을 띄운 단추에 남지 않게 한다.
    menu.current?.querySelector<HTMLElement>("[data-autofocus], input:not([disabled]), .menu-item:not([aria-disabled='true'])")?.focus({ preventScroll: true });
  }, [anchor, kind]);
  useEffect(() => {
    const close = () => { onClose(); restore?.current?.focus({ preventScroll: true }); };
    const down = (event: MouseEvent) => {
      if (menu.current && !menu.current.contains(event.target as Node) && !restore?.current?.contains(event.target as Node)) onClose();
    };
    const key = (event: KeyboardEvent) => {
      // 입력기가 조합 중인 글자(검색창에 입력 중인 한국어)를 끝내거나 옮기는 키는 입력기의 몫이다
      if (event.isComposing) return;
      if (event.key === "Escape") { event.preventDefault(); close(); return; }
      if (kind !== "menu") return;
      if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
      const items = Array.from(menu.current?.querySelectorAll<HTMLElement>(":is(.menu-item, [role=menuitem]):not([aria-disabled='true']):not(:disabled)") ?? []);
      if (!items.length) return;
      event.preventDefault();
      const at = items.indexOf(document.activeElement as HTMLElement);
      const next = event.key === "ArrowDown" ? (at + 1) % items.length : at < 0 ? items.length - 1 : (at - 1 + items.length) % items.length;
      items[next].focus();
    };
    const scroll = (event: Event) => {
      if (!menu.current || menu.current.contains(event.target as Node)) return;
      // 누른 버튼을 보이게 한 스크롤 알림이 메뉴가 열린 다음에 도착할 수 있다.
      const trigger = restore?.current?.getBoundingClientRect();
      if (inModal && trigger?.left === anchor.x && trigger.top === anchor.top) return;
      onClose();
    };
    document.addEventListener("mousedown", down);
    document.addEventListener("keydown", key);
    if (kind === "menu") {
      window.addEventListener("scroll", scroll, true);
      window.addEventListener("resize", onClose);
      window.visualViewport?.addEventListener("resize", onClose);
    }
    return () => {
      document.removeEventListener("mousedown", down);
      document.removeEventListener("keydown", key);
      window.removeEventListener("scroll", scroll, true);
      window.removeEventListener("resize", onClose);
      window.visualViewport?.removeEventListener("resize", onClose);
    };
  }, [onClose, restore, kind, inModal, anchor]);
  return createPortal(<div className={kind === "menu" ? "menu" : "menu detail-popover"} id={id} popover={inModal ? "manual" : undefined}
    data-onboarding-owner={restore?.current?.closest<HTMLElement>("[data-onboarding]")?.dataset.onboarding}
    role={kind === "menu" ? "menu" : "dialog"} tabIndex={kind === "popover" ? -1 : undefined} aria-label={label} ref={menu}>{children}</div>,
    owner ?? document.body);
}

/**
 * 연 요소 옆에 뜨는 메뉴 (첫 항목에 초점, 위·아래 화살표로 항목 이동, Escape로 닫기)
 *
 * @param props 메뉴 속성
 * @param props.anchor 메뉴를 붙일 위치 (useMenu().anchor)
 * @param props.onClose 닫을 때 부르는 함수
 * @param props.label 메뉴 이름 (보조 기술용)
 * @param props.restore Escape로 닫은 뒤 초점을 돌려줄 요소 (useMenu().opener)
 */
export function Menu(props: FloatingProps) {
  return <FloatingPanel {...props} kind="menu" id="menu" />;
}

/**
 * 읽기 전용 상세 내용을 연 버튼 바로 아래에 겹쳐 띄움 (주변 입력란은 움직이지 않는다)
 *
 * @param label 버튼 문구이자 팝오버 이름
 */
export function DetailPopover({ label, trigger, children }: { label: string; trigger?: ReactNode; children: ReactNode }) {
  const popover = useMenu();
  const id = useId();
  const open = (element: HTMLButtonElement) => {
    const height = window.visualViewport?.height ?? document.documentElement.clientHeight;
    if (!popover.anchor) {
      const owner = element.closest<HTMLElement>(".modal, .drawer");
      const bounds = owner?.getBoundingClientRect(), trigger = element.getBoundingClientRect();
      const top = Math.max(8, bounds?.top ?? 0, owner?.querySelector(":scope > .drawer-head")?.getBoundingClientRect().bottom ?? 0);
      const bottom = Math.min(height - 8, bounds?.bottom ?? height);
      const room = Math.min(200, Math.max(0, bottom - top) / 2);
      // 자리를 만들 때 모바일에서도 연 버튼이 고정된 서랍 머리글 아래에 남게 한다
      const offset = trigger.top < top ? trigger.top - top - 12
        : trigger.bottom > bottom - room ? trigger.bottom - bottom + room : 0;
      if (offset) (owner ?? window).scrollBy({ top: offset, behavior: "instant" });
    }
    popover.open(element);
  };
  return <>
    <button type="button" className="link-btn record-summary" aria-label={trigger ? label : undefined} aria-haspopup="dialog" aria-expanded={!!popover.anchor}
      aria-controls={popover.anchor ? id : undefined} onClick={event => open(event.currentTarget)}>
      {trigger ?? label}<Ic name="down" size={12} />
    </button>
    {popover.anchor ? <FloatingPanel kind="popover" id={id} anchor={popover.anchor} onClose={popover.close}
      restore={popover.opener} label={label}>{children}</FloatingPanel> : null}
  </>;
}

/**
 * 메뉴 항목 하나
 *
 * @param checked 값이 있으면 체크 상자 항목(menuitemcheckbox)으로 그린다
 * @param disabled 고를 수 없게 한다 (aria-disabled, 화살표 이동에서도 빠진다)
 * @param tip 툴팁 문구
 * @param end 오른쪽 끝에 붙일 내용
 */
export function MenuItem({ icon, children, onSelect, disabled, tip, end, className, checked }: {
  icon?: IconName; children: ReactNode; onSelect?: () => void; disabled?: boolean; tip?: string; end?: ReactNode;
  className?: string; checked?: boolean;
}) {
  return <button type="button" role={checked === undefined ? "menuitem" : "menuitemcheckbox"} aria-checked={checked}
    className={className ? `menu-item ${className}` : "menu-item"} aria-disabled={disabled || undefined} data-tip={tip}
    onClick={() => { if (!disabled) onSelect?.(); }}>
    {checked !== undefined ? <span className={checked ? "check on" : "check"}>{checked ? <Tick /> : null}</span>
      : icon ? <Ic name={icon} size={17} /> : null}
    <span className="mi-text">{children}</span>
    {end ? <span className="end">{end}</span> : null}
  </button>;
}

/** 메뉴 구분선 */
export function MenuSep() { return <div className="menu-sep" role="separator" />; }
/**
 * 메뉴 안의 묶음 제목
 *
 * @param children 묶음 제목 글
 */
export function MenuLabel({ children }: { children: ReactNode }) { return <div className="menu-label">{children}</div>; }

/**
 * 메뉴 하나의 열림 상태와 그 메뉴를 연 요소
 *
 * @returns anchor(열렸으면 위치, 닫혔으면 null), open(요소, 이미 열렸으면 닫는다), close, opener(연 요소)
 */
export function useMenu() {
  const [anchor, setAnchor] = useState<MenuAnchor | null>(null);
  const opener = useRef<HTMLElement | null>(null);
  const open = useCallback((element: HTMLElement) => { opener.current = element; setAnchor(current => current ? null : anchorOf(element)); }, []);
  const close = useCallback(() => setAnchor(null), []);
  return { anchor, open, close, opener };
}

/* ---------- 모달 ---------- */

// <details>의 제목(summary)도 초점을 받으므로 대화상자 안에서 Tab이 거기서 다음으로 넘어간다
const FOCUSABLE = "button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), summary, [tabindex]:not([tabindex='-1'])";

/**
 * 모달 대화상자
 *
 * 열리면 첫 입력란(data-autofocus 우선)에 초점을 두고, Tab은 안에서만 돌고, 닫으면 연 요소로 초점을 돌려준다.
 * 열려 있는 동안 페이지 스크롤을 막는다.
 *
 * @param labelledBy 제목 요소의 id
 * @param size 너비 (wide · narrow)
 * @param dismissable false면 Escape나 바깥 클릭으로 닫지 않는다 (기본 true)
 */
export function Modal({ onClose, labelledBy, size, className, children, dismissable = true }: {
  onClose: () => void; labelledBy: string; size?: "wide" | "narrow"; className?: string; children: ReactNode; dismissable?: boolean;
}) {
  const box = useRef<HTMLDivElement>(null);
  // 키가 들어올 때 최신 onClose·dismissable을 읽는다. 다시 렌더링해도(모달 뒤에서 목록이 주기적으로 갱신) 아래 effect가
  // 다시 돌아 초점을 첫 입력란으로 끌어오면 안 된다
  const latest = useRef({ onClose, dismissable });
  useEffect(() => { latest.current = { onClose, dismissable }; });
  useEffect(() => {
    const previous = document.activeElement as HTMLElement | null;
    const el = box.current;
    const focusFirst = () => {
      const first = el?.querySelector<HTMLElement>("[data-autofocus]") ?? el?.querySelector<HTMLElement>(FOCUSABLE);
      first?.focus({ preventScroll: true });
      return !!first;
    };
    // 조회 중인 모달도 초점은 안에 둔다. 첫 입력이 생기면 한 번만 넘기고 재읽기에는 옮기지 않는다.
    const observer = new MutationObserver(() => { if (focusFirst()) observer.disconnect(); });
    if (!focusFirst()) { el?.focus({ preventScroll: true }); if (el) observer.observe(el, { childList: true, subtree: true }); }
    const key = (event: KeyboardEvent) => {
      // 입력기의 조합(입력란에 입력 중인 한국어)을 끝내는 Escape로는 대화상자를 닫지 않는다
      if (event.key === "Escape" && !event.defaultPrevented && !event.isComposing && !el?.querySelector(".menu") && latest.current.dismissable) { event.preventDefault(); latest.current.onClose(); return; }
      // The onboarding overlay traps focus across its coach and this modal's highlighted control.
      if (event.defaultPrevented || event.key !== "Tab" || !el) return;
      const items = Array.from(el.querySelectorAll<HTMLElement>(FOCUSABLE)).filter(item => item.offsetParent !== null);
      if (!items.length) return;
      const at = items.indexOf(document.activeElement as HTMLElement), last = items.length - 1;
      // 초점이 어느 항목에도 없으면(대화상자 밖으로 빠졌거나 방금 비활성화·제거된 컨트롤) Tab이 안으로 돌아온다.
      // 항목 사이에서는 양 끝에서만 반대쪽으로 돌고, 나머지 이동은 브라우저가 한다
      const next = at < 0 ? (event.shiftKey ? last : 0) : event.shiftKey && at === 0 ? last : !event.shiftKey && at === last ? 0 : -1;
      if (next >= 0) { event.preventDefault(); items[next].focus(); }
    };
    document.addEventListener("keydown", key);
    const overflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    return () => {
      observer.disconnect();
      document.removeEventListener("keydown", key);
      document.body.style.overflow = overflow;
      previous?.focus?.({ preventScroll: true });
    };
  }, []);
  const classes = ["modal", size, className].filter(Boolean).join(" ");
  return createPortal(<div className="scrim" onMouseDown={event => { if (dismissable && event.target === event.currentTarget) onClose(); }}>
    <div className={classes} role="dialog" aria-modal="true" aria-labelledby={labelledBy} ref={box} tabIndex={-1}>{children}</div>
  </div>, document.body);
}

/* ---------- 키보드 ---------- */

/**
 * 입력란 밖 어디서나 "/" 키로 검색을 여는 hook
 *
 * @param open 검색을 여는 함수
 */
export function useSlashKey(open: () => void) {
  const ref = useRef(open);
  ref.current = open;
  useEffect(() => {
    const key = (event: KeyboardEvent) => {
      if (event.key !== "/" || event.metaKey || event.ctrlKey || event.altKey) return;
      const target = event.target as HTMLElement | null;
      if (target && (target.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(target.tagName))) return;
      event.preventDefault();
      ref.current();
    };
    document.addEventListener("keydown", key);
    return () => document.removeEventListener("keydown", key);
  }, []);
}

/* ---------- 상세 서랍 ---------- */

// 글자를 입력하지 않는 input 종류: 여기서 누른 키는 글을 쓰는 중이 아니다
const UNTYPED = new Set(["button", "checkbox", "color", "file", "hidden", "image", "radio", "range", "reset", "submit"]);
/** 글을 쓰는 입력란인지: 텍스트 input, textarea, 편집 가능한 내용 */
const typedInto = (el: HTMLElement) => el.isContentEditable || el.tagName === "TEXTAREA" || (el instanceof HTMLInputElement && !UNTYPED.has(el.type));

/**
 * 상세 서랍(drawer): Escape로 닫고, 고정 머리글 아래로 초점·스크롤 위치를 맞춘다
 *
 * @param label 서랍 이름 (보조 기술용)
 * @param onClose 닫을 때 부르는 함수
 */
export function Drawer({ label, children, onClose }: { label: string; children: ReactNode; onClose: () => void }) {
  const L = useL();
  const panel = useRef<HTMLElement>(null);
  const [width, setWidth] = useState<number | null>(null);
  // 이 기기에서 마지막으로 끌어 정한 너비를 쓰고, 창 크기가 바뀌면 본문 자리를 남기도록 다시 맞춘다
  useEffect(() => {
    const refit = () => setWidth(applyDrawerWidth(savedDrawerWidth()));
    refit();
    window.addEventListener("resize", refit);
    return () => window.removeEventListener("resize", refit);
  }, []);
  /** 왼쪽 끝을 끌면 너비가 따라오고, 놓으면 이 기기에 저장한다 */
  const startResize = (event: ReactPointerEvent<HTMLDivElement>) => {
    if (event.button !== 0) return;
    event.preventDefault();
    const handle = event.currentTarget;
    handle.setPointerCapture(event.pointerId);
    document.body.classList.add("drawer-resizing");
    const move = (next: PointerEvent) => setWidth(applyDrawerWidth(window.innerWidth - next.clientX));
    const end = (last: PointerEvent) => {
      handle.releasePointerCapture(last.pointerId);
      handle.removeEventListener("pointermove", move); handle.removeEventListener("pointerup", end); handle.removeEventListener("pointercancel", end);
      document.body.classList.remove("drawer-resizing");
      saveDrawerWidth(panel.current?.getBoundingClientRect().width ?? null);
    };
    handle.addEventListener("pointermove", move); handle.addEventListener("pointerup", end); handle.addEventListener("pointercancel", end);
  };
  /** 키보드: ←는 넓게, →는 좁게, Home은 기본 너비 */
  const keyResize = (event: ReactKeyboardEvent<HTMLDivElement>) => {
    const now = panel.current?.getBoundingClientRect().width ?? 0;
    const next = event.key === "ArrowLeft" ? now + DRAWER_STEP : event.key === "ArrowRight" ? now - DRAWER_STEP : event.key === "Home" ? null : undefined;
    if (next === undefined) return;
    event.preventDefault();
    setWidth(applyDrawerWidth(next));
    saveDrawerWidth(next === null ? null : panel.current?.getBoundingClientRect().width ?? null);
  };
  const reset = () => { setWidth(applyDrawerWidth(null)); saveDrawerWidth(null); };
  const [host, setHost] = useState<HTMLElement | null>(null);
  useEffect(() => { setHost(document.body); }, []);
  // 키가 들어올 때 최신 onClose를 읽는다. 부모가 다시 렌더링해도(서랍 뒤에서 목록이 주기적으로 갱신) 서랍이 모달의
  // listener 뒤에 다시 구독하면 안 된다
  const close = useRef(onClose);
  useEffect(() => { close.current = onClose; });
  useEffect(() => {
    if (!host) return;
    document.body.classList.add("drawer-open");
    // 초점 없이 열리면(검색 결과처럼 연 컨트롤이 사라진 경우) 서랍이 초점을 받아 Tab과 Escape가 서랍에서 시작한다
    if (!document.activeElement || document.activeElement === document.body) panel.current?.focus({ preventScroll: true });
    const key = (event: KeyboardEvent) => {
      // 위에 뜬 모달이나 메뉴가 이 Escape를 가져갔거나(둘 다 기본 동작을 막는다) 입력기의 조합(입력 중인 한국어)을
      // 끝내는 Escape면 서랍은 그대로 둔다
      if (event.key !== "Escape" || event.defaultPrevented || event.isComposing || document.querySelector(".scrim, .menu")) return;
      // 서랍 밖 입력란의 Escape는 그 입력란의 몫이다(입력 중인 검색어). 서랍은 그대로 둔다. 그 밖의 경우(서랍 안,
      // 서랍을 연 행, 초점 없음)에는 서랍을 닫는다
      const active = document.activeElement as HTMLElement | null;
      if (active && !panel.current?.contains(active) && typedInto(active)) return;
      event.preventDefault();
      close.current();
    };
    document.addEventListener("keydown", key);
    return () => { document.body.classList.remove("drawer-open"); document.removeEventListener("keydown", key); };
  }, [host]);
  // 고정 머리글이 스크롤한 서랍의 윗부분을 가린다. 초점 이동과 스크롤로 보여 줄 때 컨트롤이 머리글 아래에 오게 한다
  useEffect(() => {
    const el = panel.current, head = el?.querySelector<HTMLElement>(":scope > .drawer-head");
    if (!el || !head) return;
    const fit = () => { el.style.scrollPaddingTop = `${head.offsetHeight}px`; };
    fit();
    const observer = new ResizeObserver(fit);
    observer.observe(head);
    return () => observer.disconnect();
  }, [host]);
  return host ? createPortal(<>
    {/* 서랍이 스크롤해도 따라가지 않도록 손잡이는 서랍 밖에 고정해 서랍 왼쪽 끝에 둔다 */}
    <div className="drawer-resize" role="separator" aria-orientation="vertical" tabIndex={0} aria-controls="drawer"
      aria-label={L("상세 창 너비 조절", "Resize the detail panel")} aria-valuenow={width ?? undefined}
      data-tip={L("끌어서 너비 조절 · 두 번 누르면 기본 너비", "Drag to resize · double-click for the default width")}
      onPointerDown={startResize} onKeyDown={keyResize} onDoubleClick={reset} />
    <aside className="drawer" id="drawer" aria-label={label} ref={panel} tabIndex={-1}>{children}</aside>
  </>, host) : null;
}

/** 서랍의 가장 좁은 너비, 서랍 옆에 남길 본문 폭, 키보드 한 번에 바꾸는 너비(px) */
const DRAWER_MIN = 420, DRAWER_ROOM = 320, DRAWER_STEP = 40;

/** 저장한 너비, 없거나 읽을 수 없으면 null(화면 비율에 맞춘 기본 너비) */
function savedDrawerWidth(): number | null {
  try { const value = Number(window.localStorage.getItem(DRAWER_WIDTH_STORAGE_KEY)); return Number.isFinite(value) && value > 0 ? value : null; } catch { return null; }
}

/** 너비를 저장(null이면 지워 기본 너비로) */
function saveDrawerWidth(value: number | null) {
  try { if (value === null) window.localStorage.removeItem(DRAWER_WIDTH_STORAGE_KEY); else window.localStorage.setItem(DRAWER_WIDTH_STORAGE_KEY, String(Math.round(value))); } catch { /* 저장하지 못해도 이번 화면에는 적용된다 */ }
}

/**
 * 서랍 너비를 화면에 맞게 줄여 적용
 *
 * @param value 원하는 너비(px), null이면 기본 너비(--drawer-w의 화면 비율 값)
 * @returns 적용한 너비, 기본 너비면 null
 */
function applyDrawerWidth(value: number | null): number | null {
  if (value === null) { document.body.style.removeProperty("--drawer-w"); return null; }
  const fitted = Math.round(Math.min(Math.max(value, DRAWER_MIN), Math.max(DRAWER_MIN, window.innerWidth - DRAWER_ROOM)));
  document.body.style.setProperty("--drawer-w", `${fitted}px`);
  return fitted;
}
