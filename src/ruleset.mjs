import { policies, standards } from './standards.mjs';
import { qualityRules } from './quality.mjs';
import { sdkRules } from './sdk.mjs';

// Use the same selection for execution, status and coverage. Upstream packs
// can acquire non-security rules on a future update.
export function selectRules(snapshot, {securityOnly=false}={}) {
  if (typeof securityOnly!=='boolean') throw Error('INVALID_SECURITY_ONLY');
  const candidates=policies(snapshot);
  const rules=securityOnly ? candidates.filter(r=>r.metadata?.category==='security') : candidates;
  const quality=securityOnly ? [] : qualityRules;
  const sourceRules=rules.length-standards.length;
  return {
    rules, quality,
    mode:securityOnly ? 'security-only' : 'all',
    count:rules.length+sdkRules.length+quality.length,
    sourceRules, excludedRules:snapshot.rules.length-sourceRules,
    localPolicyRules:standards.length+sdkRules.length,
    localQualityRules:quality.length,
  };
}
