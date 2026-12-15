// Offline candidate contract. This module has no transport or Admission dependency.
import {readNvdPage,readCveIdentity,validateCveAttribution,normalizeCveRecord} from "./plans.mjs";

export function validatePartialCvePage(raw,now=Date.now()){
    const unavailable=()=>({schema_version:1,status:"unavailable",coverage:"unknown",
        records:[],enrichment:{epss:null,kev:null},error:"invalid_response"});
    try{
        const page=readNvdPage(raw,"cve",now,0);
        const seen=new Set();
        const identities=page.vulnerabilities.map(item=>{
            const identity=readCveIdentity(item,seen,now);
            validateCveAttribution(identity.c);
            return identity;
        });
        const records=[];
        const counts={affected_repo_uri_invalid:0,description_unicode_policy:0};
        for(const identity of identities){
            const reasons=new Set();
            const record=normalizeCveRecord(identity,now,reasons);
            if(reasons.size===0)records.push(record);
            for(const reason of reasons)counts[reason]++;
        }
        const received=identities.length,rejected=received-records.length;
        const limitations=[];
        if(page.totalResults>received)limitations.push("provider_pagination");
        if(rejected)limitations.push("local_record_validation");
        const allRejected=rejected>0 && records.length===0;
        let status="available",coverage="bounded_provider_page";
        if(allRejected){status="unavailable";coverage="unknown";}
        else if(limitations.length){status="partial";coverage="partial";}
        else if(!received)status="empty";
        const result={schema_version:1,status,coverage,limitations,records,
            pagination:{start_index:0,returned:received,total_provider_results:page.totalResults},
            record_validation:{accepted:records.length,locally_rejected:rejected,reasons:counts},
            enrichment:{epss:null,kev:null},error:allRejected?"no_usable_records":null};
        if(new TextEncoder().encode(JSON.stringify(result)).length>524288)return unavailable();
        return result;
    }catch{
        // No record or counter survives a fatal validation or internal error.
        return unavailable();
    }
}
