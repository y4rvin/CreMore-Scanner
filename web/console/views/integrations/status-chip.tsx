"use client";

/* 연동 화면의 상태 칩: 연결 행과 카탈로그 밖 서비스 줄이 함께 쓴다 */

import type { ReactNode } from "react";

import { Ic } from "@/console/icons";
import { cls } from "@/console/ui";

/**
 * 연동 표의 상태 칩: 설명이 있으면 풍선으로 보이고 작은 i를 붙인다(키보드로도 읽힌다)
 *
 * @param tone 칩 색
 * @param label 상태 이름
 * @param note 상태 설명, 없으면 이름만
 */
export function StatusChip({ tone, label, note }: { tone?: string; label: ReactNode; note?: ReactNode }) {
  const tip = typeof note === "string" ? note : undefined;
  return <span className={cls("igs", tone, note ? "has-tip" : undefined)} data-tip={tip} tabIndex={tip ? 0 : undefined}>
    <span className="dot" />{label}{note ? <Ic name="info" size={13} /> : null}</span>;
}
