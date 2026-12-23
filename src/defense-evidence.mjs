import {reviewModel} from './review-model.mjs';
import {renderReviewHtml} from './review-html.mjs';

// Accept only this call's in-memory result. No report paths, saved snapshots of
// findings, raw diagnostics or source snippets enter the active report.
const failures={
  SETUP_REQUIRED:'请先在本机配置离线引擎。',
  SETUP_PATH:'请检查本机引擎的安装位置。',
  MISSING_SNAPSHOT:'缺少本地规则包，请先备齐离线数据。',
  DAMAGED_SNAPSHOT:'本地规则包校验失败，请检查安装。',
  ISOLATION_UNAVAILABLE:'当前环境无法提供离线隔离，已停止检查。',
  TRIVY_INPUT:'项目路径未通过本地检查，请核对目录及权限。',
  PROJECT_TYPE:'清单中的项目类型无效。',
  PROJECT_FEATURES:'清单中的项目功能配置无效。',
  RUNTIME:'未找到完整的 Source Guard 运行环境，请检查工具安装。'
};
const failed=message=>({complete:false,message,projects:[],rows:[]});

export async function currentScan(projects,scan,{onProgress}={}){
  if(!projects.length)return failed('没有可读取的项目，本次未调用引擎。');
  if(typeof scan!=='function')return failed(failures.RUNTIME);
  try{
    const result=await scan(projects,{scope:'source',securityOnly:true,onProgress});
    if(result?.scope!=='source'||result.ruleset?.mode!=='security-only'||
      !Number.isSafeInteger(result.ruleset.count)||result.ruleset.count<1||
      !Array.isArray(result.projects)||result.projects.length!==projects.length||
      projects.some((p,i)=>result.projects[i]?.name!==p.name))
      return failed('本次引擎返回的项目或规则范围不完整，请检查本机工具版本。');
    // Use the same field allowlist, severity order and Chinese guidance as scan.
    const model=reviewModel(result);
    const summaries=model.projects.map(({name,issues,hasTrivy,checked,files,engine,dbDate,stale})=>{
      if(!hasTrivy)issues.push('没有收到本次 Trivy 结果。');
      return {name,complete:!issues.length,issues,checked,files,engine,dbDate,stale};
    });
    const rows=model.rows.filter(r=>!r.quality);
    const out={complete:summaries.every(p=>p.complete),engine:model.engine,version:model.version,
      rules:result.ruleset.count,projects:summaries,rows,hasReviewHtml:true};
    Object.defineProperty(out,'reviewHtml',{value:renderReviewHtml({...model,rows}),enumerable:false});
    return out;
  }catch(error){
    return failed(Object.hasOwn(failures,error?.message)?failures[error.message]:
      '本次检查未完成，请核对本地引擎、规则包和离线隔离环境。');
  }
}
