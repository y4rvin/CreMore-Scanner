/* 서비스 로고: 브랜드마다 자기 마크를 /logos 아래 파일로 보인다(출처는 public/logos/SOURCES.md).
 * 브랜드가 아닌 것(파일, 올린 파일, S3 호환 저장소)은 선 아이콘으로,
 * 둘 다 없는 ID는 머리글자로 그린다(로고 없는 서비스가 많은 표는 키 아이콘). */

import type { CSSProperties } from "react";

import { useLocale } from "@/components/locale";
import { Ic, type IconName } from "@/console/icons";
import { BRANDS } from "@/console/logo-set";
import type { Say } from "@/console/text";

// ko: 브랜드가 아닌 수집원의 한국어 이름(브랜드 이름은 두 언어에서 같다)
type Mark = { name: string; ko?: string; src?: string; solid?: boolean; glyph?: IconName };

// SaaS·클라우드 공식 원본과 브랜드가 아닌 ID. 원본 출처는 public/logos/SOURCES.md에 기록한다.
const MARKS: Record<string, Mark> = {
  github: { name: "GitHub", src: "/logos/github.svg" },
  aws: { name: "AWS", src: "/logos/aws.png", solid: true },
  s3: { name: "Amazon S3", src: "/logos/s3.svg", solid: true },
  notion: { name: "Notion", src: "/logos/notion.svg" },
  slack: { name: "Slack", src: "/logos/slack.png" },
  // Microsoft 로고·제품 아이콘은 라이선스가 필요해 일반 선 아이콘으로 보인다(public/logos/SOURCES.md)
  teams: { name: "Microsoft Teams", glyph: "comment" },
  // Atlassian 상표 지침이 로고를 공인 파트너·벤더에게만 허락해 일반 Git 선 아이콘으로 보인다(public/logos/SOURCES.md)
  bitbucket: { name: "Bitbucket", glyph: "git" },
  google: { name: "Google", src: "/logos/google.png" },
  gcp: { name: "Google Cloud", src: "/logos/google.png" },
  sendgrid: { name: "SendGrid", src: "/logos/sendgrid.ico" },
  // 이름은 연동 카탈로그와 같게(svn/onboarding_engine.py "Subversion (SVN)"·"Subversion(SVN)")
  svn: { name: "Subversion (SVN)", ko: "Subversion(SVN)", src: "/logos/svn.png", solid: true },
  jenkins: { name: "Jenkins", src: "/logos/jenkins.svg" },
  filesystem: { name: "Files", glyph: "page" },
  database: { name: "Database", glyph: "database" },
  // 특정 회사 제품이 아니라 일반 버킷 그림(Amazon S3·AWS 로고를 쓰면 AWS 제품처럼 보인다)
  // 한국어 화면에서 영어로 보이던 수집원 이름(노출 위치 카드의 "S3-compatible storage")
  s3_compatible: { name: "S3-compatible storage", ko: "S3 호환 저장소", glyph: "bucket" },
  // AWS 계정 연동에서 따로 켜는 서버 안 키 검사의 노출 위치(공식 EC2 아이콘 파일이 없어 서버 선 아이콘)
  ec2: { name: "Amazon EC2 servers", ko: "EC2 서버", glyph: "server" },
  // 콘솔에서 올린 배포물(APK·zip 등) 검사 — Teams(comment)·파일(page)과 가른다(Teams와 같은 말풍선이었다)
  inline: { name: "Uploaded file", ko: "올린 파일", glyph: "upload" },
  generic: { name: "Generic", glyph: "key" },
  // Microsoft 로고·제품 아이콘은 라이선스가 필요해 일반 선 아이콘으로 보인다(public/logos/SOURCES.md)
  entra: { name: "Microsoft Entra ID", glyph: "users" },
  // 탐지 규칙 서비스의 공식 아이콘 중 SVG가 아닌 원본(PNG·ICO·WebP, 출처는 public/logos/SOURCES.md)
  adafruit: { name: "Adafruit", src: "/logos/adafruit.png" },
  asana: { name: "Asana", src: "/logos/asana.ico" },
  assemblyai: { name: "AssemblyAI", src: "/logos/assemblyai.ico" },
  beamer: { name: "Beamer", src: "/logos/beamer.webp" },
  bittrex: { name: "Bittrex", src: "/logos/bittrex.png" },
  braze: { name: "Braze", src: "/logos/braze.ico" },
  clojars: { name: "Clojars", src: "/logos/clojars.png" },
  codecov: { name: "Codecov", src: "/logos/codecov.png" },
  databricks: { name: "Databricks", src: "/logos/databricks.png" },
  datadog: { name: "Datadog", src: "/logos/datadog.ico" },
  deepl: { name: "DeepL", src: "/logos/deepl.ico" },
  droneci: { name: "Drone CI", src: "/logos/droneci.png" },
  dropbox: { name: "Dropbox", src: "/logos/dropbox.ico" },
  duffel: { name: "Duffel", src: "/logos/duffel.png" },
  finnhub: { name: "Finnhub", src: "/logos/finnhub.webp" },
  flyio: { name: "Fly.io", src: "/logos/flyio.png" },
  harness: { name: "Harness", src: "/logos/harness.png" },
  intra42: { name: "42 Intra", src: "/logos/intra42.png" },
  launchdarkly: { name: "LaunchDarkly", src: "/logos/launchdarkly.png" },
  lob: { name: "Lob", src: "/logos/lob.png" },
  mapbox: { name: "Mapbox", src: "/logos/mapbox.png" },
  naver: { name: "NAVER", src: "/logos/naver.png" },
  naver_cloud: { name: "Naver Cloud", src: "/logos/naver_cloud.png" },
  octopus: { name: "Octopus Deploy", src: "/logos/octopus.png" },
  plaid: { name: "Plaid", src: "/logos/plaid.png" },
  replicate: { name: "Replicate", src: "/logos/replicate.png" },
  rubygems: { name: "RubyGems", src: "/logos/rubygems.png" },
  sendbird: { name: "Sendbird", src: "/logos/sendbird.png" },
  sentry: { name: "Sentry", src: "/logos/sentry.ico" },
  shippo: { name: "Shippo", src: "/logos/shippo.png" },
  sidekiq: { name: "Sidekiq", src: "/logos/sidekiq.ico" },
  sonar: { name: "Sonar", src: "/logos/sonar.png" },
  squarespace: { name: "Squarespace", src: "/logos/squarespace.png" },
  sumologic: { name: "Sumo Logic", src: "/logos/sumologic.png" },
  travisci: { name: "Travis CI", src: "/logos/travisci.png" },
  authress: { name: "Authress", src: "/logos/authress.png" },
  baidu: { name: "Baidu", src: "/logos/baidu.ico" },
  cafe24: { name: "Cafe24", src: "/logos/cafe24.ico" },
  freemius: { name: "Freemius", src: "/logos/freemius.png" },
  gitter: { name: "Gitter", src: "/logos/gitter.ico" },
  nhn_cloud: { name: "NHN Cloud", src: "/logos/nhn_cloud.png" },
  portone: { name: "PortOne", src: "/logos/portone.png" },
  readme: { name: "ReadMe", src: "/logos/readme.ico" },
  snyk: { name: "Snyk", src: "/logos/snyk.png" },
  solapi: { name: "SOLAPI", src: "/logos/solapi.ico" },
  tosspayments: { name: "Toss Payments", src: "/logos/tosspayments.png" },
  typeform: { name: "Typeform", src: "/logos/typeform.png" },
};

// API가 같은 서비스에 쓰는 다른 ID
const ALIASES: Record<string, string> = {
  aws_s3: "s3", aws_iam: "aws", aws_cloudtrail: "aws", "github-org": "github",
};

/** logo-set의 BRANDS에 있는 ID면 /logos/<id>.svg 마크, 없으면 null */
function brand(key: string): Mark | null {
  const found = Object.prototype.hasOwnProperty.call(BRANDS, key) ? BRANDS[key] : undefined;
  return found ? { name: found[0], src: `/logos/${key}.svg`, solid: Boolean(found[1]) } : null;
}

/**
 * 서비스 ID의 로고 마크
 *
 * @param id API가 쓰는 서비스 ID(예: "aws_s3"), 대소문자는 보지 않는다
 * @returns 마크(이름·파일·아이콘), 모르는 ID면 null
 */
export function markOf(id: string | undefined | null): Mark | null {
  const key = (id || "").toLowerCase();
  const kind = kindOf(key);
  return ownMark(key) ?? (kind ? ownMark(kind.base) : null);
}

/** ID 자체나 별칭에 붙은 마크(앱·OAuth 클라이언트 ID를 서비스로 잇기 전) */
function ownMark(key: string): Mark | null {
  const alias = ALIASES[key] ?? "";
  return MARKS[key] ?? brand(key) ?? MARKS[alias] ?? brand(alias) ?? null;
}

// 같은 서비스의 앱·OAuth 클라이언트 ID(예: github_oauth_client): 로고는 그 서비스의 것, 이름은 서비스 이름 + 종류
const KINDS: [string, string][] = [["_oauth_client", "OAuth Client"], ["_app_client", "App Client"], ["_app", "App"]];

function kindOf(key: string): { base: string; kind: string } | null {
  const hit = KINDS.find(([suffix]) => key.length > suffix.length && key.endsWith(suffix));
  return hit ? { base: key.slice(0, -hit[0].length), kind: hit[1] } : null;
}

/**
 * 서비스 ID의 이름
 *
 * @param id 서비스 ID
 * @param fallback 마크가 없을 때 쓸 이름
 * @returns 이름, 마크도 fallback도 없으면 ID의 단어마다 첫 글자를 대문자로 바꾼 글
 * @example serviceName("aws_iam") // "AWS"
 */
export function serviceName(id: string | undefined | null, fallback?: string): string {
  const key = (id || "").toLowerCase();
  const kind = kindOf(key);
  return ownMark(key)?.name ?? fallback ?? NAMES[key] ?? (kind ? `${serviceName(kind.base)} ${kind.kind}` : titled(id || ""));
}

/**
 * 노출 위치(수집원)의 이름: 브랜드가 아닌 수집원(S3 호환 저장소·올린 파일)은 화면 언어로, 나머지는 serviceName과 같다
 *
 * @param id 수집원 ID(source_type)
 * @param L 화면 언어 문구 고르기
 * @example placeName("s3_compatible", L) // 한국어 화면 "S3 호환 저장소", 영어 화면 "S3-compatible storage"
 */
export function placeName(id: string | undefined | null, L: Say): string {
  const own = ownMark((id || "").toLowerCase());
  return own?.ko ? L(own.ko, own.name) : serviceName(id);
}

/**
 * 발급 서비스(자격증명의 provider) 이름: 서비스가 아닌 묶음 — 공통 형식(generic)·조직 룰(custom, 조직이 쓴 탐지 룰로 찾은 것) — 은 화면 언어로,
 * 나머지는 serviceName과 같다(대시보드 발급 서비스별 노출률·목록 거르개에 "Custom"이 영어로 보였다)
 *
 * @param id 발급 서비스 ID
 * @param L 화면 언어 문구 고르기
 * @example issuerName("custom", L) // 한국어 화면 "조직 룰", 영어 화면 "Organization rules"
 */
export function issuerName(id: string | undefined | null, L: Say): string {
  return id === "generic" ? L("공통 형식", "Generic formats") : id === "custom" ? L("조직 룰", "Organization rules") : serviceName(id);
}

// 로고 파일이 없어 ID만 있는 서비스의 표시 이름(ID를 단어마다 대문자로만 바꾸면 브랜드 표기와 다른 것)
const NAMES: Record<string, string> = {
  apple_asc: "App Store Connect", github_app: "GitHub App", google_sa: "Google Service Account", ncp: "Naver Cloud", nhn: "NHN Cloud",
  onepassword: "1Password", digitalocean: "DigitalOcean", huggingface: "Hugging Face", launchdarkly: "LaunchDarkly", newrelic: "New Relic",
  planetscale: "PlanetScale", sumologic: "Sumo Logic", travisci: "Travis CI", droneci: "Drone CI", flyio: "Fly.io", rubygems: "RubyGems",
  openshift: "OpenShift", privateai: "Private AI", rapidapi: "RapidAPI", hashicorp: "HashiCorp", hubspot: "HubSpot", jfrog: "JFrog",
  gocardless: "GoCardless", easypost: "EasyPost", freshbooks: "FreshBooks", clickhouse: "ClickHouse", linkedin: "LinkedIn", maxmind: "MaxMind",
  messagebird: "MessageBird", nytimes: "New York Times", pypi: "PyPI", nuget: "NuGet", frameio: "Frame.io", kucoin: "KuCoin", readme: "ReadMe",
  settlemint: "SettleMint",
};

function titled(id: string) {
  return id.split(/[_\-\s]+/).filter(Boolean).map(word => word[0].toUpperCase() + word.slice(1)).join(" ");
}

function initials(label: string) {
  const words = label.split(/[\s_\-.]+/).filter(Boolean);
  const letters = words.length > 1 ? words[0][0] + words[1][0] : (words[0] || "?").slice(0, 2);
  return letters.toUpperCase();
}

/**
 * 서비스 로고: 로고 파일, 선 아이콘, 머리글자 순으로 고른다
 *
 * @param size 한 변 크기(px)
 * @param tip 마우스를 올렸을 때 보일 글, 기본은 서비스 이름
 * @param label 마크가 없을 때 머리글자를 딸 이름
 * @param fallback 마크가 없을 때: 머리글자(기본) 또는 키 아이콘("generic" — 로고 없는 서비스가 많은 표에서 머리글자 칸이 줄마다 되풀이되지 않게)
 */
export function Logo({ id, size = 22, tip, label, fallback = "initials" }: {
  id: string | undefined | null; size?: number; tip?: string; label?: string; fallback?: "initials" | "generic";
}) {
  const locale = useLocale();
  const found = markOf(id);
  const style = { "--s": `${size}px` } as CSSProperties;
  const own = ownMark((id || "").toLowerCase());
  const name = tip ?? (found ? (locale === "ko" && own?.ko) || serviceName(id) : label || titled(id || ""));
  const mark = found?.src || found?.glyph ? found : fallback === "generic" ? MARKS.generic : null;
  if (!mark) return <span className="logo-ph" style={style} data-tip={name} aria-hidden="true">{initials(label || found?.name || titled(id || ""))}</span>;
  if (mark.glyph) return <span className="logo glyph" style={style} data-tip={name}><Ic name={mark.glyph} size={Math.max(13, Math.min(19, Math.round(size * 0.62)))} /></span>;
  return <span className={mark.solid ? "logo solid" : "logo"} style={style} data-tip={name}><img src={mark.src} alt="" /></span>;
}
