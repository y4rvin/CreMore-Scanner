"use client";
import { POLL_STANDARD_MS } from "@/lib/client-config";

/* 상세 창의 자격증명 하나: 무엇인지, 어디서 찾았는지, 왜 위험한지, 무엇을 할지, 무슨 일이 있었는지.
 * 분류·처리 변경은 탐지 결과 자신의 경로(findings/{id}/…)로 보낸다. */

import { useEffect, useMemo, useRef, useState } from "react";

import { useLocale } from "@/components/locale";
import { api, DashboardAPIError } from "@/lib/dashboard-api";
import { CHECK_BY } from "@/console/checks";
import { copyText } from "@/console/clipboard";
import { reasonText, send, useApi, useSaved } from "@/console/data";
import { Ic } from "@/console/icons";
import { kindLabel } from "@/console/labels";
import { Drawer, Menu, MenuItem, MenuSep, Modal, useMenu, useToast } from "@/console/layer";
import { Logo, serviceName } from "@/console/logos";
import type { ViewId } from "@/console/nav";
import { accessRows, type FindingContext } from "@/console/people";
import { type CredentialRecord, awaitingConfirmation, githubApprovalOnly, isRemoved, issuedSources, lastUseGap, locationCount, recordStatus, type StepId } from "@/console/records";
import { downloadCsv, groupNum, rel } from "@/console/text";
import { useL } from "@/console/use-language";
import { DTabs, RiskTag, type Status, statusLabel } from "@/console/ui";
import { VerificationSummary } from "@/console/views/credentials/cells";
import { RescanModal, rescanPlaces, RuleModal, TextModal } from "@/console/views/credentials/modals";
import { remediationFor, type Rule, rulesFor, usageBasis, usageGap } from "@/console/views/credentials/risk";
import { type Detail, HistoryTab, OverviewTab, RemedTab, RiskTab } from "@/console/views/credentials/tabs";
import { IssuedItemModal } from "@/console/views/credentials/issued";
import { ResponseTag } from "@/console/views/credentials/response";

/** 상세 창의 탭 */
type DTab = "overview" | "risk" | "remed" | "history";
type ModalState =
  | { kind: "comment" } | { kind: "fp" }
  | { kind: "resolve"; revision: number }
  | { kind: "step"; step: StepId; current: string } | { kind: "rule"; rule: Rule } | { kind: "rescan" } | { kind: "forward" }
  | { kind: "issued"; entity: string } | { kind: "classify"; target: "fp" | "ignored" } | null;

type DrawerProps = {
  c: CredentialRecord; typeName: string; name: string; tab: string | null; setTab: (tab: DTab) => void; onClose: () => void;
  go: (view: ViewId, params?: Record<string, string | null | undefined>) => void; records: CredentialRecord[];
};

/**
 * 자격증명 상세 창: 머리(이름·배지·작업 메뉴)와 탭(개요·위험 분석·조치·이력)
 *
 * 목록에서 다른 줄을 눌러도 창(너비·초점·닫기 키)은 그대로 두고 안의 내용만 그 자격증명으로 새로 그린다 — 창째 다시 만들면
 * 창이 사라졌다 다시 생기고 초점이 창으로 옮겨 간다
 *
 * @param typeName 유형 이름
 * @param name 표시 이름
 * @param tab 주소의 탭 값, 모르는 값이면 개요
 * @param go 다른 화면으로 옮기는 함수
 */
export function CredentialDrawer(props: DrawerProps) {
  const L = useL();
  return <Drawer label={L(`${props.name} 상세`, `${props.name} details`)} onClose={props.onClose}>
    <CredentialDetail key={props.c.id} {...props} />
  </Drawer>;
}

/** 자격증명 하나의 상세 내용(자격증명이 바뀌면 상태·메뉴·창이 처음부터) */
function CredentialDetail({ c, typeName, name, tab, setTab, onClose, go }: DrawerProps) {
  const L = useL();
  const locale = useLocale();
  const toast = useToast();
  const saved = useSaved();
  const detail = useApi<Detail>(c.finding_id ? `findings/${c.finding_id}` : null, { every: POLL_STANDARD_MS });
  const rules = useMemo(() => rulesFor(c, L, locale), [c, L, locale]);
  const items = useMemo(() => remediationFor(c, L, locale), [c, L, locale]);
  const canTriage = Boolean(c.finding_id);
  // 발급 목록에만 있는 행(노출·탐지 결과 없음)은 탐지 결과 대신 발급 목록 행에 예외를 둔다
  const canExcept = !c.finding_id && !c.exposed && c.id.startsWith("issued:");
  // 접근 권한 CSV는 기존 위치별 수집 기록을 사용한다.
  const context = useApi<FindingContext>(canTriage ? `findings/${c.finding_id}/context` : null);
  const [modal, setModal] = useState<ModalState>(null);
  const [busy, setBusy] = useState(false);
  const [tagDraft, setTagDraft] = useState("");
  const [editingTag, setEditingTag] = useState(false);
  const tagButton = useRef<HTMLButtonElement>(null);
  const closeTag = () => {
    setTagDraft(""); setEditingTag(false);
    tagButton.current?.focus();
  };
  const sources = issuedSources(c);
  const actionsMenu = useMenu();
  const dtab: DTab = (["overview", "risk", "remed", "history"] as const).find(value => value === tab) ?? "overview";
  const canResolve = dtab === "remed" && awaitingConfirmation(c);
  const resolveLabel = L("조치 완료 처리", "Mark as resolved");
  useEffect(() => {
    if (modal?.kind === "resolve" && !busy && (!canResolve || modal.revision !== c.annotations_revision)) setModal(null);
  }, [modal, busy, canResolve, c.annotations_revision]);
  const top = useRef<HTMLDivElement>(null);
  useEffect(() => { top.current?.closest(".drawer")?.scrollTo({ top: 0 }); }, [dtab, c.id]);

  const act = async (work: () => Promise<unknown>, done?: string, onSuccess?: () => void) => {
    setBusy(true);
    try { await work(); if (done) toast(done); saved(); detail.reload(); onSuccess?.(); }
    catch (error) { toast(reasonText(error, L), "bad"); }
    finally { setBusy(false); }
  };
  const resolveFinding = (revision: number) => act(async () => {
    try {
      await send(`findings/${c.finding_id}/resolve`, "POST", { resolution: "", annotations_revision: revision });
    } catch (error) {
      if (error instanceof DashboardAPIError && error.status === 409) {
        setModal(null);
        saved();
      }
      throw error;
    }
  }, statusLabel("done", L), () => setModal(null));
  const setStatus = (target: Extract<Status, "pending" | "fp" | "ignored">, reasonCode = "", onSuccess?: () => void) => act(async () => {
    const id = c.finding_id!;
    const wf = c.workflow_status ?? "OPEN";
    const closed = ["RESOLVED", "FALSE_POSITIVE", "IGNORED"].includes(wf);
    if (target === "pending") {
      if (wf !== "OPEN" || closed) {
        await send(`findings/${id}/reopen`, "POST", { resolution: "" });
        toast(L("발견을 다시 열었습니다.", "Finding reopened."));
      }
      return;
    }
    await send(`findings/${id}/${target === "fp" ? "false-positive" : "ignore"}`, "POST", { reason_code: reasonCode });
  }, target === "pending" ? undefined : L(`처리 상태를 '${statusLabel(target, L)}'(으)로 바꿨습니다.`, `Status set to '${statusLabel(target, L)}'.`), onSuccess);
  const setException = (reason: string | null, onSuccess?: () => void) => act(async () => {
    if (reason === null) await send("credential-records/exceptions/remove", "POST", { record_id: c.id });
    else await send("credential-records/exceptions", "POST", { record_id: c.id, reason });
  }, reason === null ? L("예외 분류를 해제했습니다.", "Exception classification cleared.")
    : L(`처리 상태를 '${statusLabel("ignored", L)}'(으)로 바꿨습니다.`, `Status set to '${statusLabel("ignored", L)}'.`), onSuccess);
  // 지금 상태의 탐지 결과를 모든 SIEM·웹훅 목적지로 보낸다(finding.forwarded). 감사 기록은 API가 남긴다
  const forward = async () => {
    setBusy(true);
    try {
      const sent = await send<{ destinations: number }>(`findings/${c.finding_id}/forward`, "POST");
      // 목적지가 0곳이면 보낸 것이 없으니 실패 모양(성공 토스트로 지나갔다)
      if (sent.destinations) toast(L(`SIEM 및 웹훅 ${sent.destinations}곳의 전송을 대기열에 등록했습니다.`, `Queued delivery to ${sent.destinations} SIEM and webhook destinations.`));
      else toast(L("보낼 SIEM·웹훅 목적지가 없어 보내지 않았습니다.", "Nothing was sent: no SIEM or webhook destinations are configured."), "bad");
      setModal(null);
      detail.reload();
    } catch (error) { toast(reasonText(error, L), "bad"); }
    finally { setBusy(false); }
  };
  const exportAccess = () => {
    if (!context.data) return;
    downloadCsv(`cremore-access-${c.finding_id}.csv`, accessRows(context.data));
    toast(L("접근 권한 CSV를 내려받았습니다.", "Downloaded the access permissions CSV."));
  };
  const saveTag = (tag: string, remove: boolean, done: string, onSuccess?: () => void) => act(async () => {
    const current = await api<{ revision: number; tags: string[] }>(`findings/${c.finding_id}/annotations`);
    const exists = current.tags.includes(tag);
    if (remove ? !exists : exists) return;
    const tags = remove ? current.tags.filter(value => value !== tag) : [...current.tags, tag];
    await send(`findings/${c.finding_id}/tags`, "PUT", { revision: current.revision, tags });
  }, done, onSuccess);

  const usage = c.last_used ? <span className="use-chip" data-tip={usageBasis(c, L)}><Ic name="activity" size={14} />{L("마지막 사용 ", "Last used ")}{rel(c.last_used.at, locale)}</span>
    : <span className="use-chip" data-tip={usageGap(c, L)}><Ic name="activity" size={14} />{lastUseGap(c, L) ?? (c.issued ? L("사용 기록 없음", "No usage record") : L("사용 기록 미수집", "Usage not collected"))}</span>;
  const tabs = [{ id: "overview" as const, label: L("개요", "Overview") },
    { id: "risk" as const, label: L("위험 분석", "Risk analysis") },
    { id: "remed" as const, label: L("조치", "Remediation"), count: items.length, countTip: L(`조치 가이드 ${items.length}개`, `${items.length} remediation steps`) },
    { id: "history" as const, label: L("이력", "History") }];
  const currentExposures = rescanPlaces(detail.data?.exposures ?? []);
  // 머리 줄의 노출 곳 수: 목록 노출 위치 칸과 같은 셈(지금 노출된 위치)
  const exposedNow = locationCount(c);
  const pendingLocations = locationCount(c, "pending");

  return <>
    <div className="drawer-head credential-head" ref={top}>
      <div className="dh-top">
        <div className="dh-logo"><Logo id={c.provider} size={34} /></div>
        <div className="dh-main">
          <h2 className="dh-title">{name}</h2>
          <div className="dh-badges">
            <span className="tag">{kindLabel(c.kind, L, true)}</span>
            {/* 제목이 유형 이름과 같으면(이름 없는 노출) 같은 꼬리표를 또 달지 않는다 */}
            {typeName !== name ? <span className="tag">{typeName}</span> : null}
            {c.hint ? <span className="tag mono">{c.hint}<button type="button" aria-label={L("식별자 복사", "Copy identifier")} data-tip={L("가린 식별자 복사", "Copy masked identifier")}
              onClick={() => copyText(c.hint ?? "").then(() => toast(L("가린 식별자를 복사했습니다.", "Masked identifier copied.")), () => toast(L("복사하지 못했습니다.", "Could not copy."), "bad"))}><Ic name="copy" size={13} /></button></span> : null}
            {canTriage ? <button type="button" className="link-btn tag-toggle" ref={tagButton} aria-expanded={editingTag}
              onClick={() => { if (editingTag) closeTag(); else setEditingTag(true); }}><Ic name="tag" size={14} />{L("태그 추가", "Add tag")}</button> : null}
          </div>
        </div>
        <div className="dh-actions">
          <ResponseTag c={c} />
          <button type="button" className="icon-btn" aria-label={L("작업", "Actions")} data-tip={L("작업", "Actions")} onClick={event => actionsMenu.open(event.currentTarget)}><Ic name="dots" size={19} /></button>
          <button type="button" className="icon-btn" aria-label={L("상세 닫기", "Close details")} data-tip={L("상세 닫기", "Close details")} onClick={onClose}><Ic name="panelClose" size={19} /></button>
        </div>
      </div>
      {/* 위험도 뒤에 지금 노출된 곳 수(빨강) — 노출이 상세 첫 화면에 보이지 않아 빨간 "활성"이 노출처럼 읽혔다 */}
      <div className="dh-row2"><RiskTag level={githubApprovalOnly(c) ? "info" : c.risk} />
        {exposedNow ? <span className="vchip v-exposed">{L(`노출 ${groupNum(exposedNow)}곳`, exposedNow === 1 ? "Exposed in 1 place" : `Exposed in ${groupNum(exposedNow)} places`)}</span> : null}
        <VerificationSummary c={c} signals={detail.data?.organization_access_signals ?? c.organization_access_signals} compact />{usage}</div>
      {canTriage && (c.tags.length > 0 || editingTag) ? <div className="dh-tags">
        {c.tags.map(tag => <span className="tag" key={tag}>#{tag}<button type="button" aria-label={L(`#${tag} 태그 빼기`, `Remove tag #${tag}`)}
          onClick={() => void saveTag(tag, true, L(`#${tag} 태그를 뺐습니다.`, `Removed tag #${tag}.`))}><Ic name="close" size={12} /></button></span>)}
        {editingTag ? <form className="dh-tag-add" onSubmit={event => {
          event.preventDefault();
          const tag = tagDraft.replace(/^#/, "").trim();
          if (tag && !busy) void saveTag(tag, false, L(`#${tag} 태그를 추가했습니다.`, `Added tag #${tag}.`), closeTag);
        }}>
          <input autoFocus value={tagDraft} onChange={event => setTagDraft(event.target.value)} maxLength={41} disabled={busy}
            onKeyDown={event => { if (event.key === "Escape") { event.stopPropagation(); closeTag(); } }}
            placeholder={L("태그 입력 후 Enter", "Type a tag, press Enter")} aria-label={L("태그 추가", "Add tag")} />
          <button type="button" className="icon-btn" aria-label={L("취소", "Cancel")} onClick={closeTag}><Ic name="close" size={14} /></button>
        </form> : null}
      </div> : null}
      <DTabs value={dtab} items={tabs} onChange={setTab} label={L("상세 탭", "Detail tabs")} />
    </div>
    <div className="drawer-body credential-detail" id="drawer-body">
      {githubApprovalOnly(c) ? <p className="meta">{L("GitHub 조직의 SSO 승인 목록에서만 찾은 토큰입니다. 토큰이 지금 유효한지, 언제 만료되는지는 확인하지 않았습니다.",
        "Found only in a GitHub organization's SSO authorization list. Whether the token is valid now, and when it expires, is not confirmed.")}</p> : null}
      {pendingLocations ? <p className="meta tone-warn">{L(`다른 연동에서 제거 확인 대기 ${groupNum(pendingLocations)}곳 · 확인될 때까지 노출로 둡니다.`, `Awaiting removal confirmation from other connections at ${groupNum(pendingLocations)} locations · still exposed until confirmed.`)}</p> : null}
      {isRemoved(c) ? <p className="meta">{L("모든 노출 위치에서 제거를 확인했습니다.", "Removal was confirmed at every exposed location.")}</p> : null}
      {dtab === "overview" ? <OverviewTab c={c} detail={detail.data} name={name} canLookup
        openIssued={entity => setModal({ kind: "issued", entity })} /> : null}
      {dtab === "risk" ? <RiskTab c={c} rules={rules} detail={detail.data} onRule={rule => setModal({ kind: "rule", rule })} /> : null}
      {dtab === "remed" ? <RemedTab c={c} items={items} name={name} canEdit={canTriage} onComment={(step, current) => setModal({ kind: "step", step, current })} /> : null}
      {dtab === "history" ? <HistoryTab c={c} detail={detail.data} error={detail.error} reload={detail.reload} typeName={typeName} /> : null}
    </div>

    {canResolve ? <div className="remed-finish">
      <span className="remed-progress"><Ic name="checkCircle" size={17} />
        {CHECK_BY["awaiting-confirmation"].title(L)}</span>
      <button type="button" className="primary-btn" aria-haspopup="dialog" disabled={busy}
        onClick={() => setModal({ kind: "resolve", revision: c.annotations_revision })}>{resolveLabel}</button>
    </div> : null}
    {actionsMenu.anchor ? <Menu anchor={actionsMenu.anchor} onClose={actionsMenu.close} restore={actionsMenu.opener} label={L("작업", "Actions")}>
      <MenuItem icon="webhook" disabled={!canTriage || !c.finding_id || busy} tip={c.finding_id ? undefined : L("노출 탐지 결과가 있는 자격증명만 보낼 수 있습니다.", "Only credentials with an exposure finding can be sent.")}
        onSelect={() => { actionsMenu.close(); setModal({ kind: "forward" }); }}>{L("SIEM·웹훅으로 보내기", "Send to SIEM and webhooks")}</MenuItem>
      <MenuItem icon="download" disabled={!context.data?.locations.length} tip={context.data?.locations.length ? undefined : L("내보낼 위치 정보가 없습니다.", "No location information to export.")}
        onSelect={() => { actionsMenu.close(); exportAccess(); }}>{L("접근 권한 내보내기", "Export access permissions")}</MenuItem>
      {canExcept ? <><MenuSep />
        {recordStatus(c) === "ignored"
          ? <MenuItem icon="refresh" disabled={busy} onSelect={() => { actionsMenu.close(); void setException(null); }}>{L("예외 분류 해제", "Clear exception classification")}</MenuItem>
          : <MenuItem icon="minusCircle" disabled={busy} onSelect={() => { actionsMenu.close(); setModal({ kind: "classify", target: "ignored" }); }}>{L("예외로 분류", "Classify as an exception")}</MenuItem>}</>
      : recordStatus(c) ? <><MenuSep />
        <MenuItem icon="minusCircle" disabled={!canTriage || recordStatus(c) === "fp"} onSelect={() => { actionsMenu.close(); setModal({ kind: "classify", target: "fp" }); }}>{L("오탐으로 표시", "Mark as false positive")}</MenuItem>
        <MenuItem icon="minusCircle" disabled={!canTriage || recordStatus(c) === "ignored"} onSelect={() => { actionsMenu.close(); setModal({ kind: "classify", target: "ignored" }); }}>{L("예외로 분류", "Classify as an exception")}</MenuItem>
        {recordStatus(c) === "done" ? <MenuItem icon="refresh" disabled={!canTriage} onSelect={() => { actionsMenu.close(); void setStatus("pending"); }}>{L("다시 열기", "Reopen")}</MenuItem>
          : recordStatus(c) === "fp" || recordStatus(c) === "ignored" ? <MenuItem icon="refresh" disabled={!canTriage} onSelect={() => { actionsMenu.close(); void setStatus("pending"); }}>{L("오탐·예외 분류 해제", "Clear false-positive or exception classification")}</MenuItem> : null}</> : null}
      <MenuSep />
      <MenuItem icon="comment" disabled={!canTriage} onSelect={() => { actionsMenu.close(); setModal({ kind: "comment" }); }}>{L("코멘트 남기기", "Add comment")}</MenuItem>
      {c.exposed ? <><MenuSep /><MenuItem icon="scan" disabled={!canTriage || !currentExposures.length}
        tip={currentExposures.length ? undefined : L("등록된 연동으로 찾은 위치가 없습니다.", "No location was found through a registered integration.")}
        onSelect={() => { actionsMenu.close(); setModal({ kind: "rescan" }); }}>{L("노출 위치 다시 검사", "Rescan the exposed locations")}</MenuItem></> : null}
      {sources.filter(item => item.entity_id).map(item => <MenuItem key={item.entity_id} icon="columns" onSelect={() => { actionsMenu.close(); setModal({ kind: "issued", entity: item.entity_id! }); }}>
        {sources.length === 1 ? L("발급 항목 보기", "View the issued item") : [serviceName(item.provider), item.object_id, item.origin, item.tenant].filter(Boolean).join(" · ")}</MenuItem>)}
    </Menu> : null}

    {modal?.kind === "fp" ? <TextModal title={L("오탐으로 표시", "Mark as false positive")} label={L("판단 사유", "Reason")} initial="" maxLength={500} ok={L("저장", "Save")} subject={name} multi
      onClose={() => setModal(null)} onSave={value => setStatus("fp", value)} /> : null}
    {modal?.kind === "comment" ? <TextModal title={L("코멘트 남기기", "Add comment")} label={L("코멘트", "Comment")} initial="" ok={L("남기기", "Post")} subject={name} multi
      onClose={() => setModal(null)} onSave={async value => {
        await act(() => send(`findings/${c.finding_id}/comments`, "POST", { text: value }), L("코멘트를 남겼습니다.", "Comment posted."), () => setModal(null));
      }} /> : null}
    {modal?.kind === "step" ? <TextModal title={L("코멘트", "Comment")} label={L("조치 코멘트", "Remediation comment")} initial={modal.current} ok={L("저장", "Save")} subject={name} multi
      onClose={() => setModal(null)} onSave={async value => {
        const current = c.steps[modal.step];
        await act(async () => {
          const fresh = await api<{ revision: number }>(`findings/${c.finding_id}/annotations`);
          await send(`findings/${c.finding_id}/remediation/${modal.step}`, "PUT", { revision: fresh.revision, status: current?.status ?? "open", comment: value });
        }, L("조치 코멘트를 저장했습니다.", "Saved the remediation comment."), () => setModal(null));
      }} /> : null}
    {modal?.kind === "rule" ? <RuleModal c={c} rule={modal.rule} name={name} onClose={() => setModal(null)} onGuide={id => {
      setModal(null); setTab("remed");
      window.setTimeout(() => {
        const guide = document.getElementById(`guide-${id}`), panel = document.getElementById("drawer"), head = panel?.querySelector(".drawer-head") as HTMLElement | null;
        if (guide && panel) panel.scrollTo({ top: guide.offsetTop - (head?.offsetHeight ?? 0) - 12, behavior: "smooth" });
      }, 60);
    }} /> : null}
    {modal?.kind === "resolve" && canResolve ? <Modal onClose={() => setModal(null)} labelledBy="resolve-title" size="narrow" dismissable={!busy}>
      <h2 id="resolve-title">{L("이 자격증명의 조치를 완료 처리할까요?", "Mark this credential as resolved?")}</h2>
      <div className="remed-subject"><Logo id={c.provider} size={28} /><span>{name}</span>
        {c.hint ? <span className="mono subtle">{c.hint}</span> : null}</div>
      <div className="modal-foot">
        <button type="button" className="ghost-btn" data-autofocus disabled={busy} onClick={() => setModal(null)}>{L("취소", "Cancel")}</button>
        <button type="button" className="primary-btn" disabled={busy || modal.revision !== c.annotations_revision}
          onClick={() => void resolveFinding(modal.revision)}>{busy ? L("처리 중", "Saving") : resolveLabel}</button>
      </div>
    </Modal> : null}
    {modal?.kind === "forward" ? <Modal onClose={() => setModal(null)} labelledBy="forward-title" size="narrow" dismissable={!busy}>
      <h2 id="forward-title">{L("SIEM·웹훅으로 보내기", "Send to SIEM and webhooks")} <small><span className="clip">{name}</span></small></h2>
      <p className="meta">{L("이 탐지를 지금 상태 그대로 연결된 모든 SIEM·웹훅 목적지에 보냅니다.",
        "Sends this finding as it stands to every connected SIEM and webhook destination.")}</p>
      <div className="pill-wrap"><RiskTag level={c.risk} /><ResponseTag c={c} /></div>
      <div className="modal-foot">
        <button type="button" className="ghost-btn" onClick={() => setModal(null)} disabled={busy}>{L("취소", "Cancel")}</button>
        <button type="button" className="primary-btn" disabled={busy} onClick={() => void forward()}><Ic name="webhook" size={15} />{L("보내기", "Send")}</button>
      </div>
    </Modal> : null}
    {modal?.kind === "classify" ? <TextModal title={modal.target === "fp" ? L("오탐으로 표시", "Mark as false positive") : L("예외로 분류", "Classify as an exception")}
      label={L("분류 사유", "Classification reason")} initial="" ok={L("분류 저장", "Save classification")} multi maxLength={500}
      onClose={() => setModal(null)} onSave={reason => canExcept ? setException(reason, () => setModal(null))
        : setStatus(modal.target, reason, () => setModal(null))} /> : null}
    {modal?.kind === "rescan" && c.finding_id ? <RescanModal findingId={c.finding_id} exposures={detail.data?.exposures ?? []} onClose={() => setModal(null)} onStarted={() => { saved(); }} /> : null}
    {modal?.kind === "issued" ? <IssuedItemModal entityId={modal.entity} onClose={() => setModal(null)} /> : null}
  </>;
}
