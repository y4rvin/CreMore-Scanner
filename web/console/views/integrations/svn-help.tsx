"use client";

/* Subversion 연결 창: 접힌 도움말 "읽기 전용 계정 만들기"(VisualSVN Server·svnserve·Apache httpd)와 연결 확인이 묻는 확인 칸
 * (평문 http 허락·서버 키 지문·회사 CA·저장소 이름·송신 프록시·KDC·file://의 접근 규칙 계정·다른 로그인 방법) */

import { useL } from "@/console/use-language";
import { AreaField, Check, TextField } from "@/console/ui";
import { FileValueField } from "@/console/views/integrations/fields";
import type { SignInProps } from "@/console/views/integrations/providers";
import { caPem, colonHex, loginOf, schemeOf } from "@/console/views/integrations/svn-rules";

// 바이트로 읽어 PEM이면 그대로, DER(.cer 기본)이면 PEM으로 바꿔 보낸다
const CA_FILE = { accept: ".pem,.crt,.cer,.der", encoding: "base64" as const, max: 16384 };

/**
 * 계정 칸 아래의 확인 칸: 주소가 http면 평문 허락, 연결 확인이 보낸 서버 키 지문·회사 CA를 "맞습니다"·"믿습니다" 한 번으로(그 값을 넣고
 * 바로 다시 확인), 알아챈 것에 따라 저장소 이름·송신 프록시·KDC 칸, https면 다른 로그인 방법(클라이언트 인증서)
 */
export function SvnSignIn({ context, learned, found, disabled, onContext, onLearned, confirm }: SignInProps) {
  const L = useL();
  const scheme = schemeOf(context);
  const login = loginOf(context, learned);
  const text = (name: string) => typeof context[name] === "string" ? context[name] as string : "";
  const plain = text("plain_http") === "yes";
  const fingerprints = found?.ssh_fingerprint ?? [];
  const ca = found?.ca_fingerprint?.[0];
  const certNames = found?.tls_names ?? [];
  return <>
    {scheme === "http" ? <button type="button" className="ig-opt" role="checkbox" aria-checked={plain} disabled={disabled}
      onClick={() => onContext("plain_http", plain ? "" : "yes")}>
      <Check on={plain} /><span className="nm">{L("암호화되지 않은 연결로 읽기", "Read over an unencrypted connection")}
        <span className="ig-opt-sub">{L("암호와 파일 내용이 평문으로 오갑니다", "The password and file contents travel in plain text")}</span></span>
    </button> : null}
    {fingerprints.length ? <div className="svn-confirm" role="group" aria-label={L("SVN 서버의 SSH 키 지문", "SVN server SSH key fingerprint")}>
      <b>{L("SVN 서버의 SSH 키 지문", "SVN server SSH key fingerprint")}</b>
      {fingerprints.map(fingerprint => <div key={fingerprint} className="svn-confirm-row">
        <code className="mono">{fingerprint}</code>
        <button type="button" className="ghost-btn" disabled={disabled} onClick={() => confirm({ ssh_fingerprint: fingerprint })}>{L("맞습니다", "It matches")}</button>
      </div>)}
    </div> : null}
    {ca ? <div className="svn-confirm" role="group" aria-label={L("서버 인증서를 낸 회사 CA", "Company CA that issued the server certificate")}>
      <b>{L("서버 인증서를 낸 회사 CA", "Company CA that issued the server certificate")}</b>
      <dl className="svn-confirm-facts">
        <dt>{L("이름", "Name")}</dt><dd>{found?.ca_name?.[0]}</dd>
        <dt>{L("SHA-256 지문", "SHA-256 fingerprint")}</dt><dd><code className="mono">{colonHex(ca)}</code></dd>
        {found?.ca_until?.[0] ? <><dt>{L("유효 기간", "Valid until")}</dt><dd>{found.ca_until[0]}</dd></> : null}
      </dl>
      <div className="svn-confirm-row">
        <button type="button" className="ghost-btn" disabled={disabled} onClick={() => confirm({ ca_fingerprint: ca })}>{L("이 회사 CA를 믿습니다", "Trust this company CA")}</button>
      </div>
    </div> : null}
    {certNames.length ? <div className="svn-confirm" role="group" aria-label={L("서버 인증서의 이름", "Server certificate names")}>
      <b>{L("서버 인증서의 이름", "Server certificate names")}</b>
      {certNames.map(name => <div key={name} className="svn-confirm-row"><code className="mono">{name}</code></div>)}
    </div> : null}
    {ca || learned.ca_file === "yes" ? <FileValueField name={L("회사 CA 인증서 파일 올리기(.pem·.crt·.cer)", "Upload the company CA certificate (.pem, .crt, .cer)")} spec={CA_FILE}
      value="" disabled={disabled} onChange={bytes => { const pem = bytes ? caPem(bytes) : ""; if (pem) confirm({ ca_pem: pem }); }} /> : null}
    {learned.repositories === "yes" ? <AreaField label={L("저장소 이름(한 줄에 하나)", "Repository names (one per line)")} value={text("repositories")} rows={3}
      className="short" mono placeholder={"game\ntools"} onChange={value => onContext("repositories", value)} /> : null}
    {learned.proxy === "yes" ? <TextField label={L("송신 프록시(호스트:포트)", "Outbound proxy (host:port)")} value={text("proxy")} placeholder="proxy.corp.local:8080"
      hint={L("비우면 설치의 HTTPS_PROXY를 씁니다", "Leave empty to use the installation's HTTPS_PROXY")} disabled={disabled}
      onChange={value => onContext("proxy", value)} /> : null}
    {scheme === "file" ? <TextField label={L("이 계정의 접근 규칙 따르기", "Follow the access rules of this account")} value={text("file_user")}
      placeholder="cremore-reader" hint={L("저장소 svnserve.conf의 authz 규칙 · 비우면 모든 경로", "The repository's svnserve.conf authz rules · empty reads every path")}
      disabled={disabled} onChange={value => onContext("file_user", value)} /> : null}
    {login === "kerberos" && learned.kdc === "yes" ? <TextField label={L("Kerberos KDC 주소", "Kerberos KDC address")} value={text("kdc")} placeholder="dc1.corp.local"
      hint={L("비우면 DNS로 찾습니다", "Leave empty to find it through DNS")} disabled={disabled} onChange={value => onContext("kdc", value)} /> : null}
    {scheme === "https" ? <button type="button" className="link-btn" disabled={disabled}
      onClick={() => onLearned({ ...learned, login: login === "password" ? "client_cert" : "" })}>
      {login === "password" ? L("클라이언트 인증서로 로그인", "Sign in with a client certificate") : L("사용자 이름·암호로 로그인", "Sign in with a user name and password")}
    </button> : null}
  </>;
}

const SVNSERVE = `# conf/passwd
[users]
cremore-reader = <password>

# conf/authz
[/]
cremore-reader = r

# conf/svnserve.conf
[general]
anon-access = none
password-db = passwd
authz-db = authz`;

const APACHE = `AuthType Basic
AuthzSVNAccessFile /etc/svn/authz

# /etc/svn/authz
[/]
cremore-reader = r`;

/** 자격 칸 아래의 "읽기 전용 계정 만들기" */
export function SvnSetupHelp() {
  const L = useL();
  return <details className="ig-fold svn-setup">
    <summary>{L("읽기 전용 계정 만들기", "Create a read-only account")}</summary>
    <section>
      <h4>VisualSVN Server</h4>
      <ol>
        <li><b>Users › Create User</b>{L("로 계정 만들기", " — create the account")}</li>
        <li>{L("저장소 › ", "Repository › ")}<b>Properties › Security</b>{L("에서 ", " — give ")}<b>Read Only</b>{L(" 주기", "")}</li>
        <li>{L("Windows 인증만 쓰는 서버면 ", "Windows authentication only — also turn on ")}<b>{L("기본 인증(Basic)", "basic authentication (Basic)")}</b>{L("도 켜기", "")}</li>
      </ol>
    </section>
    <section><h4>svnserve</h4><pre className="code-box mono">{SVNSERVE}</pre></section>
    <section><h4>Apache httpd</h4><pre className="code-box mono">{APACHE}</pre></section>
  </details>;
}
