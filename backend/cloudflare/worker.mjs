import {Failure,reject,readJSON} from "./validation.mjs";
import {PATHS,validateRequest,plans} from "./plans.mjs";
export {GlobalAdmission} from "./admission.mjs";
export const ORIGIN="https://intel.3st.ch";
export default {
    async fetch(request,env={}){
        const origin=request.headers.get("Origin"),headers={"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store","Vary":"Origin","X-Content-Type-Options":"nosniff","Content-Security-Policy":"default-src 'none'; frame-ancestors 'none'"};
        if(origin===ORIGIN)headers['Access-Control-Allow-Origin']=ORIGIN;
        const respond=(status,error)=>new Response(JSON.stringify({schema_version:1,status:"unavailable",records:[],coverage:{state:"unknown"},enrichment:{epss:null,kev:null},error}),{status,headers:status===405?{...headers,Allow:"POST, OPTIONS"}:headers});
        try{
            if(origin!==ORIGIN)reject("origin_denied",403);
            const url=new URL(request.url),action=PATHS[url.pathname];
            if(!Object.hasOwn(PATHS,url.pathname))reject("not_found",404);if(url.search)reject();
            if(request.method==='OPTIONS'){
                if(request.headers.get("Access-Control-Request-Method")!=="POST"||request.headers.get("Access-Control-Request-Headers")?.toLowerCase()!=="content-type")reject("preflight_denied",403);
                return new Response(null,{status:204,headers:{...headers,"Access-Control-Allow-Methods":"POST, OPTIONS","Access-Control-Allow-Headers":"Content-Type"}});
            }
            if(request.method!=="POST")reject("method_not_allowed",405);
            if(!/^application\/json(?:;\s*charset=utf-8)?$/i.test(request.headers.get("Content-Type")??"")||!['identity',null].includes(request.headers.get("Content-Encoding")))reject("unsupported_media_type",415);
            if(request.headers.has("Authorization")||request.headers.has("Cookie"))reject("credentials_not_supported",403);
            const body=validateRequest(await readJSON(request),action);
            if(request.signal?.aborted)reject("cancelled",408);
            // Validate fixed symbolic plans locally. They are never executed.
            plans(body);
            if(env.EMERGENCY_STOP!==false||env.API_ENABLED!==true)return respond(503,"foundation_disabled");
            // A feature flag cannot enable a transport that is absent from this build.
            return respond(503,"provider_adapters_disabled");
        }catch(error){return respond(error instanceof Failure?error.status:503,error instanceof Failure?error.code:"service_unavailable");}
    }
};
