import { useState } from 'react';
import { Button, Input } from 'antd';
import {
  DEFAULT_VISIBLE_CONDITIONS,
  FILTER_CONDITION_THRESHOLD,
  filterConditionItems,
  summarizeConditionItems,
} from './policy-condition-summary-state';

export function PolicyConditionSummary({
  items,
  negated = false,
  negatedPrefix = 'symbol',
  emptyLabel = '不限',
  limit = DEFAULT_VISIBLE_CONDITIONS,
}: {
  items: readonly string[];
  negated?: boolean;
  negatedPrefix?: 'symbol' | 'text';
  emptyLabel?: string;
  limit?: number;
}) {
  const [expanded, setExpanded] = useState(false);
  const [query, setQuery] = useState('');
  const summary = summarizeConditionItems(items, limit);
  const prefix = negated ? (
    negatedPrefix === 'symbol' ? <span className="sy-neg" aria-label="取反">¬</span> : '排除 '
  ) : null;

  if (!summary.collapsed) {
    return <>{prefix}{summary.empty ? emptyLabel : summary.visible.join('、')}</>;
  }

  if (!expanded) {
    return (
      <span className="sy-condition-summary">
        {prefix}
        <span>{summary.visible.join('、')}</span>
        <span className="sy-condition-count">等共 {summary.total} 项</span>
        <Button
          type="link"
          size="small"
          className="sy-condition-toggle"
          onClick={event => {
            event.stopPropagation();
            setExpanded(true);
          }}
        >
          展开
        </Button>
      </span>
    );
  }

  const filtered = filterConditionItems(items, query);
  const trimmed = query.trim();

  return (
    <div
      className="sy-condition-expanded"
      draggable={false}
      onClick={event => event.stopPropagation()}
      onDragStart={event => event.stopPropagation()}
    >
      <div className="sy-condition-expanded-head">
        <span>{prefix}{trimmed ? `匹配 ${filtered.length} / ${summary.total} 项` : `共 ${summary.total} 项`}</span>
        <Button
          type="link"
          size="small"
          className="sy-condition-toggle"
          onClick={event => {
            event.stopPropagation();
            setExpanded(false);
            setQuery('');
          }}
        >
          收起
        </Button>
      </div>
      {summary.total > FILTER_CONDITION_THRESHOLD && (
        <Input
          size="small"
          allowClear
          placeholder="筛选地址或名称"
          aria-label="筛选地址或名称"
          value={query}
          onChange={event => setQuery(event.target.value)}
        />
      )}
      <div className="sy-condition-expanded-list">
        {filtered.length ? filtered.join('、') : '无匹配项'}
      </div>
    </div>
  );
}
