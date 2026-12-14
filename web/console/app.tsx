"use client";

/* 콘솔의 화면 목록: 경로 이름별로 그릴 화면 */

import dynamic from "next/dynamic";
import { Console, type ViewTable } from "@/console/shell";
import { Dashboard } from "@/console/views/dashboard";
import { RouteSkeleton } from "@/console/page-skeletons";

// 화면 코드를 받는 동안: 그 화면의 제목과 빈 틀(화면이 첫 데이터를 기다리는 동안과 같은 모양)
const RouteLoading = () => <RouteSkeleton />;

const SetupChecklist = dynamic(() => import("@/console/views/setup-checks").then(module => module.SetupChecklist), { loading: RouteLoading });

const Credentials = dynamic(() => import("@/console/views/credentials/list").then(module => module.Credentials), { loading: RouteLoading });

const VIEWS: ViewTable = {
  audit: dynamic(() => import("@/console/views/audit").then(module => module.Audit), { loading: RouteLoading }),
  dashboard: Dashboard,
  exposed: Credentials,
  inventory: Credentials,
  sources: dynamic(() => import("@/console/views/integrations/page").then(module => module.Integrations), { loading: RouteLoading }),
  metadata: dynamic(() => import("@/console/views/metadata").then(module => module.Metadata), { loading: RouteLoading }),
  operations: dynamic(() => import("@/console/views/operations").then(module => module.Operations), { loading: RouteLoading }),
  rules: dynamic(() => import("@/console/views/rules/page").then(module => module.Rules), { loading: RouteLoading }),
  scans: dynamic(() => import("@/console/views/logs").then(module => module.Logs), { loading: RouteLoading }),
  settings: dynamic(() => import("@/console/views/settings").then(module => module.Settings), { loading: RouteLoading }),
};

/**
 * 콘솔 앱: 화면 목록을 콘솔 셸에 넘긴다
 *
 * @param search 서버가 읽은 주소의 쿼리(첫 그림부터 그 화면의 제목·빈 틀을 그린다)
 */
export function ConsoleApp({ search }: { search?: string }) {
  return <Console views={VIEWS} setup={SetupChecklist} search={search} />;
}
