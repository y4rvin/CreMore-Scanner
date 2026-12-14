export type ListSort<Key extends string> = { key: Key; dir: "asc" | "desc" };

/** 정렬 기준과 방향이 주어진 순서까지 일치하는지 확인한다. */
export function sameSort<Key extends string>(a: ListSort<Key>[], b: ListSort<Key>[]): boolean {
  return a.length === b.length && a.every((entry, index) => entry.key === b[index].key && entry.dir === b[index].dir);
}

/** 알 수 없는 값을 양쪽 방향에서 맨 뒤에 두고, 나머지 값의 순서만 뒤집는다. */
export function compareListValues(a: string | number | null, b: string | number | null, dir: ListSort<string>["dir"]): number {
  if (a === b) return 0;
  if (a === null) return 1;
  if (b === null) return -1;
  return (a < b ? -1 : 1) * (dir === "asc" ? 1 : -1);
}
