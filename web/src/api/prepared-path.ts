import type { Intent, Rule } from './control';

export type PreparedPathTarget = {
  nodeId?: string;
  subjectId?: string;
  source?: string;
  egressId?: string;
};

export function matchPreparedRules(rules: Rule[], source?: string) {
  if (!source) return [];
  return rules.filter(rule => rule.match.sources?.some(entry => entry.split('/')[0] === source.split('/')[0]));
}

export function routePreparedRules(intent: Intent, target: PreparedPathTarget): Intent {
  const { source, egressId } = target;
  if (!source || !egressId) return intent;
  const matched = matchPreparedRules(intent.rules, source);
  if (!matched.length) return intent;
  let changed = false;
  const rules = intent.rules.map(rule => {
    if (!matched.includes(rule)) return rule;
    if (rule.action.kind === 'route' && rule.action.egress === egressId) return rule;
    changed = true;
    const alternatives = (rule.action.alternatives ?? []).filter(id => id !== egressId);
    return { ...rule, action: { kind: 'route' as const, egress: egressId, ...(alternatives.length ? { alternatives } : {}) } };
  });
  return changed ? { ...intent, rules } : intent;
}

export function preparedEgressApplied(rules: Rule[], target: PreparedPathTarget) {
  const matched = matchPreparedRules(rules, target.source);
  return !!target.egressId && matched.length > 0 &&
    matched.every(rule => rule.action.kind === 'route' && rule.action.egress === target.egressId);
}