export const DEFAULT_VISIBLE_CONDITIONS = 3;
export const FILTER_CONDITION_THRESHOLD = 20;

export type ConditionSummary = {
  empty: boolean;
  visible: string[];
  remaining: number;
  total: number;
  collapsed: boolean;
};

export function summarizeConditionItems(items: readonly string[], limit = DEFAULT_VISIBLE_CONDITIONS): ConditionSummary {
  const total = items.length;
  const visible = total > limit ? items.slice(0, limit) : [...items];
  const remaining = Math.max(0, total - visible.length);
  return {
    empty: total === 0,
    visible,
    remaining,
    total,
    collapsed: total > limit,
  };
}

export function formatConditionSummary(
  items: readonly string[],
  emptyLabel = '不限',
  limit = DEFAULT_VISIBLE_CONDITIONS,
): string {
  if (items.length === 0) return emptyLabel;
  if (items.length <= limit) return items.join('、');
  return `${items.slice(0, limit).join('、')} 等共 ${items.length} 项`;
}

export function filterConditionItems(items: readonly string[], query: string): string[] {
  const needle = query.trim().toLowerCase();
  if (!needle) return [...items];
  return items.filter(item => item.toLowerCase().includes(needle));
}
