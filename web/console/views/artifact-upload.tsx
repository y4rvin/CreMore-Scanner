/* 수집·탐지 현황의 배포물 검사 칸: 앱 빌드 파일을 끌어다 놓으면(또는 눌러 고르면) 바로 올리고 검사 결과를 그 자리에 보인다

1. 파일 하나를 본문 그대로 POST scans/artifact?name=&size=로 보낸다(서버가 받기 전에 디스크 여유를 본다)
2. 올리는 동안은 다른 파일을 받지 않는다
3. 결과: 찾은 키 수, 다 읽지 못했으면 그 표시, 같은 파일을 다시 올려 앞 결과를 썼으면 그 표시. 실패하면 서버가 준 사유
*/
import { useId, useState } from "react";
import { failureMessageParts } from "@/components/labels";
import { useLocale } from "@/components/locale";
import { reasonText } from "@/console/data";
import { Ic } from "@/console/icons";
import { cls } from "@/console/ui";
import { useL } from "@/console/use-language";
import { api, DashboardAPIError } from "@/lib/dashboard-api";

type Scanned = { detections: number; complete: boolean; reason?: string | null; reasons: string[]; sha256: string; bytes: number; reused: boolean };
type State = { name: string } & (
  | { status: "uploading" }
  | { status: "failed"; error: unknown }
  | { status: "scanned"; result: Scanned }
);

const LIMIT_SETTINGS: Record<string, string[]> = {
  ARTIFACT_ZIP_INDEX_LIMIT: ["ARTIFACT_MAX_ZIP_ENTRIES", "ARTIFACT_MAX_ZIP_DIRECTORY_BYTES"],
  ARTIFACT_UPLOAD_LIMIT: ["ARTIFACT_MAX_UPLOAD_BYTES"],
  ARTIFACT_UPLOAD_TIMEOUT: ["ARTIFACT_UPLOAD_TIMEOUT_SECONDS"],
  ARTIFACT_UPLOAD_CONCURRENCY_LIMIT: ["ARTIFACT_MAX_CONCURRENT_UPLOADS"],
};

export function ArtifactLimitDetails({ codes }: { codes: string[] }) {
  const L = useL();
  const names = [...new Set(codes.flatMap(code => Object.hasOwn(LIMIT_SETTINGS, code) ? LIMIT_SETTINGS[code] : []))];
  if (!names.length) return null;
  return <details className="artifact-details">
    <summary>{L("상세 정보", "Details")}</summary>
    <div>{names.map(name => <code key={name}>{name}</code>)}</div>
  </details>;
}

/**
 * 배포물 검사 칸(검사 시작 권한이 있는 사람에게만 보인다 — 부르는 쪽이 정한다)
 *
 * @returns 끌어다 놓는 칸 하나
 */
export function ArtifactDrop() {
  const L = useL();
  const locale = useLocale();
  const description = useId();
  const [state, setState] = useState<State | null>(null);
  const [over, setOver] = useState(false);
  const busy = state?.status === "uploading";
  const upload = async (file: File | undefined) => {
    if (!file || busy) return;
    setState({ name: file.name, status: "uploading" });
    try {
      const result = await api<Scanned>(`scans/artifact?name=${encodeURIComponent(file.name)}&size=${file.size}`,
        { method: "POST", body: file, headers: { "Content-Type": "application/octet-stream" } });
      setState({ name: file.name, status: "scanned", result });
    } catch (error) {
      setState({ name: file.name, status: "failed", error });
    }
  };
  const result = state?.status === "scanned" ? state.result : null;
  const failed = state?.status === "failed";
  const pending = result?.reason === "SCAN_SAVE_PENDING";
  const partial = result && !pending && !result.complete;
  const reasons = partial ? [...new Set(result.reasons)] : [];
  const limited = reasons.some(code => code.endsWith("_LIMIT"));
  const title = L("배포물 검사", "Scan a build");
  const choose = L("파일 선택", "Choose file");
  const status = failed ? L("실패", "Failed")
    : pending ? L("결과를 저장하는 중(곧 목록에 보입니다)", "Saving the results (they appear in the list shortly)")
    : partial ? L("일부 검사", "Partial scan")
    : result ? L("검사 완료", "Scan complete") : null;

  const errorCode = failed && state.error instanceof DashboardAPIError ? state.error.message.split(":", 1)[0].trim() : null;
  return <div className={cls("card artifact-drop", over && !busy && "over", busy && "busy")}
    onDragOver={event => { event.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)}
    onDrop={event => { event.preventDefault(); setOver(false); void upload(event.dataTransfer.files[0]); }}>
    <label className="artifact-picker">
      <input className="vh" type="file" aria-label={`${title} ${choose}`} aria-describedby={description} disabled={busy}
        onChange={event => { void upload(event.target.files?.[0]); event.target.value = ""; }} />
      <span className="artifact-icon"><Ic name={busy || pending ? "clock" : "upload"} size={19} /></span>
      <span className="artifact-drop-text" id={description} role="status" aria-atomic="true">
        <span className="artifact-heading">
          <strong>{title}</strong>
          {status && <span className={cls("artifact-state", failed ? "failed" : partial ? "partial" : pending ? "pending" : "done")}>
            <Ic name={failed || partial ? "alert" : pending ? "clock" : "checkCircle"} size={14} />{status}
          </span>}
          {result && <span className="artifact-count">{limited
            ? L(`허용된 범위에서 탐지된 자격증명 ${result.detections}개`, `Credentials detected within the scan limits: ${result.detections}`)
            : L(`탐지된 자격증명 ${result.detections}개`, `Credentials detected: ${result.detections}`)}</span>}
        </span>
        <span className="artifact-file">
          {!state ? L("앱 빌드 파일(APK·IPA·EXE·ZIP)을 끌어다 놓으면 바로 검사합니다.", "Drop an app build (APK, IPA, EXE, ZIP) to scan it now.")
            : busy ? L(`${state.name} 올리고 검사하는 중…`, `Uploading and scanning ${state.name}…`)
            : <bdi>{state.name}</bdi>}
          {result?.reused && <span className="artifact-reuse">{L("앞서 검사한 같은 파일", "Same file as an earlier scan")}</span>}
        </span>
        {failed && <span className="artifact-note">{reasonText(state.error, L)}</span>}
        {reasons.map(code => {
          const { reason, action } = failureMessageParts(code, locale);
          return <span className="artifact-note" key={code}>
            <strong>{reason}</strong>
            {action && <span>{action}</span>}
          </span>;
        })}
      </span>
      <span className="ghost-btn artifact-choose" aria-hidden="true">{choose}</span>
    </label>
    <ArtifactLimitDetails codes={errorCode ? [errorCode] : reasons} />
  </div>;
}
