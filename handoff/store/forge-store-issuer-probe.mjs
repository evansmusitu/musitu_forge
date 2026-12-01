// Real issuer compatibility probe. Never log assertions, keys, request URLs or environment data.
import {createPublicKey,verify} from 'node:crypto';
const issuer='https://token.actions.githubusercontent.com';
const audience='urn:musitu:forge:store:non-admission-issuer-probe';
const repo='evansmusitu/musitu_forge',repoId='1475546994',ownerId='285482095';
const branch='refs/heads/integration/forge-store-admission-client-20261201';
function require(ok){if(!ok)throw Error('probe_failed');}
function decode(s){require(typeof s==='string'&&/^[A-Za-z0-9_-]+$/.test(s));const b=Buffer.from(s,'base64url');require(b.toString('base64url')===s);return b;}
async function json(url,headers,max){
 const response=await fetch(url,{headers,redirect:'error',credentials:'omit',signal:AbortSignal.timeout(10000)});
 require(response.ok&&response.url===String(url)&&!response.redirected);
 const reader=response.body.getReader();const chunks=[];let n=0;
 try{for(;;){const {done,value}=await reader.read();if(done)break;n+=value.length;require(n<=max);chunks.push(Buffer.from(value));}}finally{reader.releaseLock();}
 return JSON.parse(Buffer.concat(chunks,n).toString('utf8'));
}
async function main(){
 require(process.env.GITHUB_REPOSITORY===repo&&process.env.GITHUB_REF===branch);
 const url=new URL(process.env.ACTIONS_ID_TOKEN_REQUEST_URL);
 require(url.protocol==='https:'&&!url.username&&!url.password&&!url.port&&!url.hash&&url.hostname.endsWith('.actions.githubusercontent.com')&&!url.searchParams.has('audience'));
 url.searchParams.set('audience',audience);
 const req=process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;require(typeof req==='string'&&req.length>0);
 const doc=await json(url,{Authorization:'Bearer '+req,Accept:'application/json'},65536);
 require(typeof doc.value==='string'&&doc.value.length<=32768);
 const parts=doc.value.split('.');require(parts.length===3);
 const header=JSON.parse(decode(parts[0])),payload=JSON.parse(decode(parts[1]));
 require(header.alg==='RS256'&&header.typ==='JWT'&&typeof header.kid==='string');
 require(Object.keys(header).every(k=>['alg','typ','kid','x5t','x5t#S256'].includes(k)));
 const jwks=await json(issuer+'/.well-known/jwks',{Accept:'application/json'},131072);
 require(Array.isArray(jwks.keys)&&jwks.keys.length>0&&jwks.keys.length<=32);
 const ids=new Set();
 for(const k of jwks.keys){require(k.kty==='RSA'&&k.alg==='RS256'&&k.use==='sig'&&typeof k.kid==='string'&&!ids.has(k.kid)&&!['d','p','q','dp','dq','qi','oth'].some(x=>Object.hasOwn(k,x)));ids.add(k.kid);}
 const match=jwks.keys.filter(k=>k.kid===header.kid);require(match.length===1);
 const key=createPublicKey({key:{kty:'RSA',n:match[0].n,e:match[0].e},format:'jwk'});
 require(key.asymmetricKeyType==='rsa'&&key.asymmetricKeyDetails.modulusLength>=2048&&key.asymmetricKeyDetails.modulusLength<=4096&&key.asymmetricKeyDetails.publicExponent===65537n);
 require(verify('RSA-SHA256',Buffer.from(parts[0]+'.'+parts[1]),key,decode(parts[2])));
 const c=payload,t=Math.floor(Date.now()/1000);
 require(c.iss===issuer&&c.aud===audience&&c.repository===repo&&c.repository_id===repoId&&c.repository_owner_id===ownerId);
 require(c.ref===branch&&c.ref_type==='branch'&&c.event_name==='push'&&c.sha===process.env.GITHUB_SHA);
 require(c.workflow_ref===repo+'/.github/workflows/forge-store-issuer-probe.yml@'+branch&&c.workflow_sha===c.sha);
 require(c.environment===undefined&&['true','false'].includes(c.ref_protected));
 require([c.iat,c.nbf,c.exp].every(Number.isSafeInteger)&&c.iat<=t&&c.nbf<=t&&c.exp>t&&c.exp-c.iat<=300);
 require(typeof c.jti==='string'&&/^[A-Za-z0-9_-]{12,200}$/.test(c.jti));
 const legacy='repo:'+repo+':ref:'+branch,immutable='repo:evansmusitu@'+ownerId+'/musitu_forge@'+repoId+':ref:'+branch;
 require(c.sub===legacy||c.sub===immutable);
 console.log(JSON.stringify({signature_verified:true,issuer_audience_match:true,repository_identity_match:true,workflow_commit_match:true,subject_format:c.sub===immutable?'immutable':'legacy',ref_protected_type:typeof c.ref_protected,ref_protected:c.ref_protected,environment_absent:true,max_assertion_lifetime_seconds:c.exp-c.iat,admission_eligible:false}));
 console.log('FORGE_REAL_GITHUB_ISSUER_COMPATIBILITY=PASS; NOT A STORE CREDENTIAL OR ADMISSION');
}
main().catch(()=>{console.error('FORGE_REAL_GITHUB_ISSUER_COMPATIBILITY=DENIED');process.exitCode=1;});
