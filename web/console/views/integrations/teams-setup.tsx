"use client";

import { downloadFile } from "@/console/text";
import { useL } from "@/console/use-language";

/**
 * Teams 연결 준비(인증 확인 전): CreMore가 만든 인증서를 앱 등록에 올리고, 팀에 넣을 Teams 앱 패키지를 Teams 관리 센터에 올린다
 *
 * @param generated 세션이 만든 공개 값(certificate — PEM, app_package — base64 zip)
 */
export function TeamsPreparation({ generated }: { generated?: Record<string, unknown> }) {
  const L = useL();
  const certificate = typeof generated?.certificate === "string" ? generated.certificate : "";
  const appPackage = typeof generated?.app_package === "string" ? generated.app_package : "";
  if (!certificate) return <></>;
  return <section className="ig-section">
    <h3>{L("인증서와 Teams 앱 올리기", "Upload the certificate and the Teams app")}</h3>
    <ol>
      <li>{L("인증서를 내려받아 Microsoft Entra 관리 센터 › Entra ID › App registrations › 그 앱 › Certificates & secrets › Certificates › Upload certificate로 올리세요.",
        "Download the certificate and upload it in the Microsoft Entra admin center under Entra ID › App registrations › that app › Certificates & secrets › Certificates › Upload certificate.")}
        {" "}<button type="button" className="link-btn" onClick={() => downloadFile("cremore-teams.cer", certificate, "application/x-pem-file")}>
          {L("인증서 내려받기", "Download certificate")}</button></li>
      {appPackage ? <li>{L("Teams 앱을 내려받아 Teams 관리 센터 › Teams apps › Manage apps › Upload new app으로 올리고, 검사할 팀에 추가하세요. 모든 팀을 읽게 하려면 대신 앱 등록에 ChannelMessage.Read.All·Channel.ReadBasic.All을 주고 관리자 동의를 누르세요.",
        "Download the Teams app, upload it in the Teams admin center under Teams apps › Manage apps › Upload new app, and add it to the teams to scan. To read every team instead, give the app registration ChannelMessage.Read.All and Channel.ReadBasic.All with admin consent.")}
        {" "}<button type="button" className="link-btn"
          onClick={() => downloadFile("cremore-teams-app.zip", Uint8Array.from(atob(appPackage), ch => ch.charCodeAt(0)), "application/zip")}>
          {L("Teams 앱 내려받기", "Download Teams app")}</button></li> : null}
      <li>{L("아래 '인증 확인'을 누르세요.", "Then choose Check sign-in below.")}</li>
    </ol>
  </section>;
}
