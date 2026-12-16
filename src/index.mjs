import { active } from './updates.mjs';
import { scanSource, validateProjectList } from './source.mjs';
import { attachTrivy, requireLocal } from './trivy.mjs';

// Future host integration is a separate provider. No host reader, network method
// or dynamically loaded project plugin exists in this build.
export const providers=Object.freeze({
  source:Object.freeze({enabled:true,run:scanSource}),
  server:Object.freeze({enabled:false})
});
export function scan(projects,{scope='source',securityOnly=false}={}){
  if (!Object.hasOwn(providers,scope)||!providers[scope].enabled)throw Error('SCOPE_DISABLED');
  const snapshot=active();
  validateProjectList(projects);
  requireLocal(projects.map(p=>p.root));
  const report=providers[scope].run(projects,snapshot,undefined,{securityOnly});
  return attachTrivy(report,projects,snapshot);
}
export {exitStatus} from './source.mjs';
export {renderMarkdown,renderSarif} from './report.mjs';
export {prioritize} from './advisories.mjs';
export {summarizeExternal,renderExternal} from './external.mjs';
export {businessTemplate,evaluateBusiness} from './business.mjs';
