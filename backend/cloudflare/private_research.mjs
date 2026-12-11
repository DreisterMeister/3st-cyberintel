// Private composition only. Not imported by Worker, upload tools or frontend.
import {Failure,keys} from "./validation.mjs";
import {validateRequest,cpeIdentity} from "./plans.mjs";
import {createSelectionEvidence} from "./selection_evidence.mjs";
import {createHistoricalNvdCve} from "./nvd_cve_transport.mjs";

const unavailable=error=>({schema_version:1,status:"unavailable",records:[],coverage:"unknown",enrichment:{epss:null,kev:null},error});
export async function createPrivateResearch(options){
    let evidence,historical;
    try{
        keys(options,["secret","env","transport"],["clock"]);
        if(!(options.secret instanceof Uint8Array))throw Error();
        // Bind the same private wiring now, never from either request's contents.
        const config={secret:new Uint8Array(options.secret),env:Object.freeze({ADMISSION:options.env?.ADMISSION,EMERGENCY_STOP:options.env?.EMERGENCY_STOP,NVD_ENABLED:options.env?.NVD_ENABLED}),transport:options.transport,...(options.clock!==undefined?{clock:options.clock}:{})};
        evidence=await createSelectionEvidence(config);historical=await createHistoricalNvdCve(config);
    }catch{throw new Failure("research_config_unavailable",503);}
    return Object.freeze({
        async discover(request,options={}){
            let query,signal;
            try{keys(options,[],["signal"]);signal=options.signal;if(signal!==undefined&&!(signal instanceof AbortSignal))throw Error();validateRequest(request,"discover");query=structuredClone(request);}catch{return unavailable("invalid_request");}
            let discovery;
            try{discovery=await evidence.discover(query,{signal});}catch(error){return unavailable(error instanceof Failure?error.code:"discovery_unavailable");}
            const records=[];let evidenceLimited=false;
            for(const candidate of discovery.records){
                if(signal?.aborted)return unavailable("cancelled");
                const identity=cpeIdentity(candidate.cpe);
                const eligibility=candidate.deprecated?"deprecated":!identity.confirmable?"unresolved":query.version&&query.version!==identity.attributes.version.value?"version_mismatch":"eligible";
                let token=null,evidenceStatus=eligibility;
                if(eligibility==="eligible"){
                    // Server authenticates a dictionary name, not user intent.
                    // The context is call-local and never crosses the response boundary.
                    try{token=await evidence.issue(discovery.context,{candidate_id:candidate.id,acknowledgedCpe:candidate.cpe});}
                    catch(error){
                        if(error instanceof Failure&&error.code==="selection_evidence_size_unavailable"){evidenceStatus="payload_size_unavailable";evidenceLimited=true;}
                        else return unavailable("selection_evidence_unavailable");
                    }
                }
                records.push({...candidate,selection_token:token,evidence_status:evidenceStatus,user_confirmed:false});
            }
            if(signal?.aborted)return unavailable("cancelled");
            const result={schema_version:1,status:discovery.status,records,coverage:discovery.coverage,...(evidenceLimited?{evidence_limitations:["candidate_payload_size_unavailable"]}:{}),enrichment:{epss:null,kev:null},evidence_kind:"dictionary_identity_not_user_confirmation",error:null};
            if(new TextEncoder().encode(JSON.stringify(result)).length>524288)return unavailable("response_too_large");
            return result;
        },
        async research(request,options={}){
            let input;
            try{keys(request,["cpe","candidate_id","selection_token","confirmed"]);if(request.confirmed!==true)throw Error();input={cpe:request.cpe,candidate_id:request.candidate_id,selection_token:request.selection_token};}
            catch{return unavailable("invalid_request");}
            // Historical component owns its independent session and reverification.
            return historical.lookup(input,options);
        }
    });
}
