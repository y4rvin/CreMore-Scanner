/* 연동 서비스 추가 카드의 메뉴 규칙. 카드의 기능을 켠(또는 보류한) 연결이 있으면 "설정 변경"으로 그 연결을 연다(여럿이면 고르기 메뉴). 없으면 그 기능을 더할 같은 서비스
 * 연결에 기능을 더한다(하나면 바로 그 연결의 기능 창, 여럿이면 고르기 메뉴 — 서비스당 자격을 늘리지 않는다). 계정 기능이 없는 서비스(Subversion
 * — 연결 하나가 서버 하나)는 연결이 하나라도 있으면 카드에 "대상 범위 추가" 단추를 따로 둔다. */

/**
 * 콘텐츠 카드에서 새 연결을 더하는 서비스인가
 *
 * @param accountFeatures 그 서비스의 계정 기능 수
 * @returns 계정 기능이 없으면 true
 */
export const addsContentConnections = (accountFeatures: number) => accountFeatures === 0;

/**
 * 연동 서비스 추가 카드를 누르면 고르기 메뉴를 여는가
 *
 * @param accountFeatures 그 서비스의 계정 기능 수
 * @param own 그 카드의 기능을 켤 수 있는 기존 연결 수
 * @param featured 그 가운데 카드의 기능을 이미 켠(또는 권한이 모자라 보류한) 연결 수
 * @returns 메뉴를 열면 true(아니면 기존 연결 하나를 그 기능을 체크한 채로 열거나 새로 연결한다)
 */
export const cardChooses = (accountFeatures: number, own: number, featured: number) => featured > 0 || own > (addsContentConnections(accountFeatures) ? 0 : 1);
