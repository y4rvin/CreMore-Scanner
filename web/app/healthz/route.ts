/* 웹 서버 상태 확인 주소(/healthz): 웹 프로세스가 응답하는지만 알린다(API 상태는 보지 않는다) */
import { NextResponse } from "next/server";

/** 상태 확인 응답({ status: "ok" }, 캐시 안 함) */
export function GET() {
  return NextResponse.json({ status: "ok" }, { headers: { "Cache-Control": "no-store" } });
}
