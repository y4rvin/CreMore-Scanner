/* 플랫폼이 검사하는 콘텐츠 source 유형 목록(플랫폼의 source 순서)
 *
 * 화면마다 목록을 따로 두지 않고 이 한 목록을 읽는다. 규칙 화면은 적용 범위로 보여 주고,
 * 수집 로그는 중지할 수 있는 콘텐츠 검사 실행을 가려낼 때 쓴다.
 * 순수 model도 import할 수 있도록 일부러 순수 데이터로 둔다.
 * 백엔드 cremore/engine/source/source_registry_engine.py의 SOURCE_TYPES와 같아야 하므로
 * source를 더하거나 빼면 같은 변경에서 여기도 고친다.
 */
export const CONTENT_SOURCE_TYPES = ["s3", "github", "notion"] as const;
