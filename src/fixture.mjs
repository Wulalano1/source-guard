// Deliberately tiny, non-executable syntax examples. No checkout is used here.
export const examples = {
  'component.tsx': 'function Sample(value: string) {return <div dangerouslySetInnerHTML={{__html:value}} />;}',
  'plain.tsx': 'function Sample(value: string) {return <div>{value}</div>;}',
  'diagnostic.php': '<?php phpinfo();',
  'plain.php': '<?php $example = 1;',
  'duplicates.js':'function example(v){if (v) { return 1; } else { return 1; }}',
  'sample.kt': 'fun example(value: Int) = value + 1',
  'object.ts': 'import Store from "ali-oss";\nconst store = new Store({});\nstore.putACL(objectName, "public-read-write");',
  'plain.object.ts': 'import Store from "ali-oss";\nconst store = new Store({});\nstore.putACL(objectName, "private");',
  'bucket.ts': 'import Store from "ali-oss";\nconst store = new Store({});\nstore.putBucketCORS(bucket, [{allowedOrigin:"*",allowedMethod:"GET"}]);',
  'plain.bucket.ts': 'import Store from "ali-oss";\nconst store = new Store({});\nstore.putBucketCORS(bucket, [{allowedOrigin:"https://test.invalid",allowedMethod:"GET"}]);',
  'cors.js': 'const allow = require("cors");\nallow({origin:true,credentials:true});',
  'plain.cors.js': 'const allow = require("cors");\nallow({origin:["https://test.invalid"],credentials:true});',
  'endpoint.ts': 'import Store from "ali-oss";\nnew Store({endpoint:"http://storage.invalid", secure:true});',
  'plain.endpoint.ts': 'import Store from "ali-oss";\nnew Store({endpoint:"https://storage.invalid"});',
  'session.js': 'const useSession = require("express-session");\nuseSession({cookie:{httpOnly:false,secure:false}});',
  'plain.session.js': 'const useSession = require("express-session");\nuseSession({});\nuseSession({cookie:{httpOnly:true,secure:true}});',
  'transport.php': '<?php curl_setopt($handle, CURLOPT_SSL_VERIFYPEER, false);',
  'plain.transport.php': '<?php curl_setopt($handle, CURLOPT_SSL_VERIFYPEER, true);',
};
// Reviewed results for the tiny fixtures, including one-based editor positions.
// A change in the match location or an unexpected additional hit needs review.
const expected=[
  ['component.tsx','typescript.react.security.audit.react-dangerouslysetinnerhtml.react-dangerouslysetinnerhtml',1,78],
  ['diagnostic.php','php.lang.security.phpinfo-use.phpinfo-use',1,7],
  ['duplicates.js','BUG-IDENTICAL-BRANCHES',1,49],
  ['object.ts','team.OSS-WRITE-ACL',3,26],
  ['bucket.ts','team.OSS-CORS-WILDCARD',3,45],
  ['cors.js','team.CORS-REFLECT-CREDENTIALS',2,15],
  ['endpoint.ts','team.OSS-HTTP-ENDPOINT',2,21],
  ['session.js','team.SESSION-HTTPONLY',2,30],
  ['session.js','team.SESSION-SECURE',2,43],
  ['transport.php','php.lang.security.curl-ssl-verifypeer-off.curl-ssl-verifypeer-off',1,7]
];
export function verifyExamples(rows,{securityOnly=false}={}) {
  const normalize=values=>JSON.stringify(values.map(row=>JSON.stringify(row)).sort());
  const wanted=securityOnly ? expected.filter(([,id])=>!id.startsWith('BUG-')) : expected;
  if(normalize(rows)!==normalize(wanted))throw Error('POLICY_CANARY_FAILED');
}
