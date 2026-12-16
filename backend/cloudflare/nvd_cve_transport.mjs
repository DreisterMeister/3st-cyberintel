// Private, production-disconnected historical lookup. No default HTTP or key lookup.
import {Failure,keys} from "./validation.mjs";
import {cpeIdentity} from "./plans.mjs";
import {createSelectionEvidence} from "./selection_evidence.mjs";
import {openHistoricalAdmission} from "./admission_rpc.mjs";
import {requestNvdPage} from "./nvd_page_transport.mjs";

const unavailable=(error,extra={})=>({schema_version:1,status:"unavailable",records:[],coverage:"unknown",enrichment:{epss:null,kev:null},error,...extra});

// Private server construction only: native verification and the real admission
// factory cannot be replaced by claims/booleans/functions in lookup requests.
export async function createHistoricalNvdCve(options){
    let verifier,env,transport;
    try{
        keys(options,["secret","env","transport"],["clock"]);
        if(typeof options.transport!=="function"||typeof options.env?.ADMISSION?.idFromName!=="function"||typeof options.env?.ADMISSION?.get!=="function")throw Error();
        transport=options.transport;
        env=Object.freeze({ADMISSION:options.env.ADMISSION,EMERGENCY_STOP:options.env.EMERGENCY_STOP,NVD_ENABLED:options.env.NVD_ENABLED});
        verifier=await createSelectionEvidence({secret:options.secret,...(options.clock!==undefined?{clock:options.clock}:{})});
    }catch{throw new Failure("research_config_unavailable",503);}
    return Object.freeze({async lookup(input,options={}){
        let token,expected,signal;
        try{
            keys(input,["selection_token","cpe","candidate_id"]);keys(options,[],["signal"]);
            signal=options.signal;if(signal!==undefined&&!(signal instanceof AbortSignal))throw Error();
            token=input.selection_token;expected=Object.freeze({cpe:input.cpe,candidate_id:input.candidate_id});
        }catch{return unavailable("invalid_request");}
        if(env.EMERGENCY_STOP!==false||env.NVD_ENABLED!==true)return unavailable("provider_disabled");
        if(signal?.aborted)return unavailable("cancelled");
        let claims;
        try{claims=await verifier.verify(token,expected);if(!cpeIdentity(claims.cpe).confirmable)throw Error();}
        catch{return unavailable("invalid_evidence");}
        if(signal?.aborted)return unavailable("cancelled");
        let session;
        try{session=await openHistoricalAdmission(env,{signal});}catch{return unavailable("admission_unavailable");}
        let result;
        try{
            const request={schema_version:1,action:"cpe",confirmed:true,targets:[{cpe:claims.cpe,selection_token:token}]};
            result=await requestNvdPage(request,"cpe",{transport,admission:session.admission,action:session.action,ticket:session.ticket,signal:session.signal,
                // Recheck after reservation: evidence may expire during RPC waits.
                // An unused charged reservation is never refunded or retried.
                beforeDispatch:()=>verifier.verify(token,expected)});
        }catch{result=unavailable("provider_unavailable");}
        finally{
            // One explicit close, including failures/cancellation. The adapter
            // safely abandons expired sessions and retains uncertain tickets.
            try{
                const closing=performance.now();
                await session.cancel();
                if(performance.now()-closing>=2000)throw Error();
            }catch{result=unavailable("session_unavailable",{accounting:"ambiguous"});}
        }
        if(signal?.aborted)return unavailable("cancelled",{accounting:result.accounting??"closed"});
        return result;
    }});
}
