import { active } from './updates.mjs';
import { scanSource } from './source.mjs';

// Future host integration is a separate provider. No host reader, network method
// or dynamically loaded project plugin exists in this build.
export const providers=Object.freeze({
  source:Object.freeze({enabled:true,run:scanSource}),
  server:Object.freeze({enabled:false})
});
export function scan(projects,{scope='source',securityOnly=false}={}){
  if (!Object.hasOwn(providers,scope)||!providers[scope].enabled)throw Error('SCOPE_DISABLED');
  return providers[scope].run(projects,active(),undefined,{securityOnly});
}
export {exitStatus} from './source.mjs';
export {renderMarkdown,renderSarif} from './report.mjs';
export {prioritize} from './advisories.mjs';
export {summarizeExternal,renderExternal} from './external.mjs';
