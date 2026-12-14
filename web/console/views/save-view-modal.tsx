"use client";

/* 지금 고른 조건을 이름 붙여 저장하는 창(자격증명 목록의 저장된 보기) */
import { useState } from "react";
import { Modal } from "@/console/layer";
import { TextField } from "@/console/ui";
import { useL } from "@/console/use-language";

/** 지금 필터를 보기로 저장하는 창 */
export function SaveViewModal({ initial, onClose, onSave }: { initial: string; onClose: () => void; onSave: (name: string) => void }) {
  const L = useL();
  const [value, setValue] = useState(initial);
  return <Modal onClose={onClose} labelledBy="save-view-title" size="narrow">
    <h2 id="save-view-title">{L("보기로 저장", "Save as view")}</h2>
    <TextField label={L("보기 이름", "View name")} value={value} onChange={setValue} autoFocus maxLength={60} />
    <div className="modal-foot">
      <button type="button" className="ghost-btn" onClick={onClose}>{L("취소", "Cancel")}</button>
      <button type="button" className="primary-btn" disabled={!value.trim()} onClick={() => onSave(value.trim())}>{L("저장", "Save")}</button>
    </div>
  </Modal>;
}
