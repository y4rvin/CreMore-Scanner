import { THEME_STORAGE_KEY } from "@/lib/client-config";
// 첫 화면을 그리기 전에 <head>에서 인라인으로 실행해, 저장된 테마가 잘못된 색으로 깜박이지 않게 한다.
// Server Component(루트 layout)가 읽으므로 브라우저 전용 hook 없이 순수 설정값만 참조한다.
// 스크립트는 값 끼워 넣기 없는 고정 문자열이다. 저장 키를 바꾸면 아래 두 곳(문자열과 검사)을 함께 바꾼다.

/** 테마 선택을 저장하는 localStorage 키 */
export { THEME_STORAGE_KEY } from "@/lib/client-config";

/** 첫 화면 전에 테마를 정하는 인라인 스크립트: 저장한 선택(light · dark · system)을 따르고, 저장한 값이 없으면 다크 */
export const THEME_INIT_SCRIPT =
  '(function(){var t=null;try{t=localStorage.getItem("cremore.theme.v1");}catch(e){}if(t!=="system")document.documentElement.setAttribute("data-theme",t==="light"?"light":"dark");})();';

if (!THEME_INIT_SCRIPT.includes(`getItem(${JSON.stringify(THEME_STORAGE_KEY)})`)) {
  throw new Error("THEME_INIT_SCRIPT must read THEME_STORAGE_KEY");
}
