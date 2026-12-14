"use client";

/* Subversion 커밋 직후 알림 창: 설치에 토큰 하나(모든 SVN 서버 공용). 토큰을 만들면 그 토큰을 넣은 훅 스크립트 둘(Linux·svnserve·Apache,
 * VisualSVN Server)을 이 창에서만 한 번 보이고, 다시 만들면 옛 토큰은 바로 끊긴다. 알림이 없어도 주기 확인은 그대로다 */

import { useState } from "react";
import { type Locale, useLocale } from "@/components/locale";
import { copyText } from "@/console/clipboard";
import { reasonText, send, useApi } from "@/console/data";
import { Modal, useToast } from "@/console/layer";
import { rel, type Say } from "@/console/text";
import { useL } from "@/console/use-language";
import { featureState } from "@/console/views/integrations/copy";
import { Banner, Loading, Seg, StateChip } from "@/console/ui";
import type { IconName } from "@/console/icons";

const SVN_HOOK_PATH = "settings/svn-hook";
type SvnHook = { enabled: boolean; url: string | null; created_at?: string | null; received: number; last_received_at?: string | null };
type Made = SvnHook & { token: string; scripts: { linux: string; visualsvn: string } };

/** 기타 설정 줄의 짧은 상태 */
function svnHookState(hook: SvnHook | undefined, L: Say, locale: Locale) {
  if (!hook) return L("확인 중", "Checking");
  const state = <StateChip tone={hook.enabled ? "ok" : undefined}>{featureState(hook.enabled, L)}</StateChip>;
  if (!hook.enabled) return state;
  return <>{state} · {hook.last_received_at
    ? L(`마지막 알림 ${rel(hook.last_received_at, locale)}`, `Last notice ${rel(hook.last_received_at, locale)}`)
    : L("아직 받은 알림 없음", "No notice yet")}</>;
}

/** 커밋 직후 알림 창(관리자) */
function SvnHookModal({ onClose }: { onClose: () => void }) {
  const L = useL();
  const locale = useLocale();
  const toast = useToast();
  const hook = useApi<SvnHook>(SVN_HOOK_PATH);
  const [made, setMade] = useState<Made | null>(null);
  const [which, setWhich] = useState<"linux" | "visualsvn">("linux");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  // 켜진 알림을 끄거나 토큰을 다시 만들면 모든 SVN 서버의 지금 토큰이 끊겨 한 번 더 묻는다
  const [asking, setAsking] = useState<"DELETE" | "POST" | null>(null);
  const current = made ?? hook.data;
  const act = async (method: "POST" | "DELETE") => {
    setBusy(true); setError(""); setAsking(null);
    try {
      const answer = await send<Made | SvnHook>(SVN_HOOK_PATH, method);
      setMade(method === "POST" ? answer as Made : null);
      hook.reload();
    } catch (reason) { setError(reasonText(reason, L)); }
    finally { setBusy(false); }
  };
  const copy = (text: string, what: string) => void copyText(text).then(() => toast(L(`${what}를 복사했습니다.`, `Copied the ${what}.`)),
    () => toast(L("복사하지 못했습니다. 직접 복사하세요.", "Could not copy. Copy it by hand."), "bad"));
  return <Modal labelledBy="svn-hook-title" onClose={onClose} className="ig-wiz svn-hook">
    <div className="modal-head"><h2 id="svn-hook-title">{L("SVN 커밋 직후 알림", "SVN commit notices")}</h2></div>
    <div className="modal-body ig-wiz-body">
      {!current ? hook.error ? <Banner tone="bad" icon="alert">{reasonText(hook.error, L)}</Banner> : <Loading shape="form" /> : <>
        <p className="ig-feature-note">{L("SVN 서버가 커밋 뒤에 CreMore를 불러 바뀐 파일을 바로 검사하게 합니다. 모든 SVN 서버가 같은 토큰을 씁니다. 알림이 없어도 몇 분마다의 확인은 그대로입니다.",
          "SVN servers call CreMore after each commit so the changed files are scanned right away. Every SVN server uses the same token. Regular checks every few minutes continue without notices.")}</p>
        <p><b>{svnHookState(current, L, locale)}</b>{current.enabled ? L(` · 받은 알림 ${current.received.toLocaleString()}건`, ` · ${current.received.toLocaleString()} received`) : null}</p>
        {current.url === null ? <Banner tone="warn" icon="alert">{L("이 설치에는 알림 받기 주소(HOOK_PUBLIC_HOST)가 없어 SVN 서버가 부를 주소가 없습니다.",
          "This installation has no notification address (HOOK_PUBLIC_HOST), so SVN servers have no address to call.")}</Banner> : null}
        {made ? <section className="ig-section">
          <Banner tone="warn" icon="alert">{L("토큰은 지금 한 번만 보입니다. 아래 스크립트를 저장한 뒤 창을 닫으세요.", "The token is shown only now. Save the script below before closing.")}</Banner>
          <Seg label={L("SVN 서버", "SVN server")} value={which} onChange={setWhich}
            options={[{ id: "linux", label: L("Linux · svnserve · Apache", "Linux · svnserve · Apache") }, { id: "visualsvn", label: "VisualSVN Server" }]} />
          <p className="ig-feature-note">{which === "linux"
            ? L("저장소 폴더의 hooks/post-commit 파일로 저장하고 실행 권한을 줍니다(chmod +x hooks/post-commit). 저장소마다 같은 파일입니다.",
              "Save it as hooks/post-commit in the repository folder and make it executable (chmod +x hooks/post-commit). Every repository uses the same file.")
            : L("VisualSVN Server Manager에서 저장소 › Properties › Hooks › Post-commit hook에 붙여 넣습니다.",
              "In VisualSVN Server Manager, paste it under the repository › Properties › Hooks › Post-commit hook.")}</p>
          <pre className="code-box code-box-scroll mono">{made.scripts[which]}</pre>
          <button type="button" className="ghost-btn" onClick={() => copy(made.scripts[which], L("스크립트", "script"))}>{L("스크립트 복사", "Copy script")}</button>
        </section> : null}
        {/* 다시 만들면 지금 토큰이 끊긴다는 것은 단추 글의 괄호 대신 단추 위 한 줄로 */}
        {current.enabled && !made ? <p className="ig-feature-note">{L("토큰을 다시 만들면 지금 토큰은 끊깁니다. SVN 서버의 스크립트를 새로 받은 것으로 바꾸세요.",
          "Making a new token stops the current one. Replace the script on your SVN servers with the new one.")}</p> : null}
        {error ? <Banner tone="bad" icon="alert">{error}</Banner> : null}
      </>}
    </div>
    {asking ? <div className="modal-foot">
      <span className="subtle small">{asking === "DELETE" ? L("끄면 모든 SVN 서버의 지금 토큰이 끊기고 커밋 직후 알림을 받지 않습니다.", "Turning off ends the current token on every SVN server and stops commit notices.")
        : L("모든 SVN 서버의 지금 토큰이 끊깁니다. 새 스크립트로 바꿀 때까지 알림이 오지 않습니다.", "The current token stops on every SVN server. Notices stop until the new script is in place.")}</span>
      <button type="button" className="ghost-btn" autoFocus disabled={busy} onClick={() => setAsking(null)}>{L("취소", "Cancel")}</button>
      <button type="button" className="danger-btn" disabled={busy} onClick={() => void act(asking)}>{asking === "DELETE" ? L("끄기", "Turn off") : L("이전 토큰을 끊고 새로 만들기", "End the current token and make a new one")}</button>
    </div> : <div className="modal-foot">
      {current?.enabled ? <button type="button" className="ghost-btn" disabled={busy} onClick={() => setAsking("DELETE")}>{L("끄기", "Turn off")}</button> : null}
      <button type="button" className="ghost-btn" onClick={onClose}>{L("닫기", "Close")}</button>
      {current && current.url !== null ? <button type="button" className="primary-btn" disabled={busy} onClick={() => current.enabled ? setAsking("POST") : void act("POST")}>
        {current.enabled ? L("토큰 다시 만들기", "Make a new token") : L("토큰 만들기", "Make a token")}</button> : null}
    </div>}
  </Modal>;
}

/** 기타 설정 줄의 상태(관리자 — 스스로 읽는다) */
function SvnHookState() {
  const L = useL();
  const locale = useLocale();
  return <>{svnHookState(useApi<SvnHook>(SVN_HOOK_PATH).data, L, locale)}</>;
}

/** providers.ts에 등록하는 Subversion의 기타 설정 줄 */
export const SVN_HOOK_SETTING = {
  // SIEM 전송 카드와 같은 webhook 아이콘이라 두 카드가 같은 것처럼 보였다 — 커밋을 뜻하는 git
  icon: "git" as IconName,
  title: (L: Say) => L("SVN 커밋 직후 알림", "SVN commit notices"),
  text: (L: Say) => L("SVN 서버가 커밋 뒤에 알려 바뀐 파일을 바로 검사합니다.", "SVN servers notify CreMore after each commit so changed files are scanned right away."),
  State: SvnHookState,
  Modal: SvnHookModal,
};
