import {createHash} from 'node:crypto';
import baseline from './baseline.json' with {type:'json'};
import {languages, normalizeLanguage} from './catalog.mjs';
import {publicRules} from './standards.mjs';

// A shared ID does not imply identical rule content. Unmatched IDs can be
// renamed, excluded or incompatible. This comparison never loads new policies.
export function compareCatalog(selection, index = baseline) {
  const local = new Map([...languages].map(language => [language, new Set()]));
  for (const rule of publicRules(selection)) {
    if (rule.metadata?.category !== 'security') continue;
    const digest = createHash('sha256').update(rule.id).digest('hex').slice(0, 24);
    for (const key of rule.languages) local.get(normalizeLanguage(key))?.add(digest);
  }
  const rows = [...local].map(([language, ids]) => {
    const upstreamIds = index.byLanguage[language];
    const upstream = upstreamIds.length;
    const overlap = upstreamIds.filter(id => ids.has(id)).length;
    return {language, upstream, overlap, unmatched:upstream - overlap};
  });
  return {commit:index.commit, languages:rows};
}
