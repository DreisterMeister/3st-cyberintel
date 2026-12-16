// Private NVD 429 policy. Undefined omits retry_after (indefinite quota).
// A missing, malformed or expired single value gets a local 15-minute pause.
const FALLBACK=900,MAX_WAIT=86400;
const MONTHS="Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(" ");
const DAYS="Sunday Monday Tuesday Wednesday Thursday Friday Saturday".split(" ");
const IMF=/^([A-Za-z]{3}), (\d{2}) ([A-Za-z]{3}) (\d{4}) (\d{2}):(\d{2}):(\d{2}) GMT$/;
const RFC850=/^([A-Za-z]{6,9}), (\d{2})-([A-Za-z]{3})-(\d{2}) (\d{2}):(\d{2}):(\d{2}) GMT$/;
const ASCTIME=/^([A-Za-z]{3}) ([A-Za-z]{3}) ( \d|\d{2}) (\d{2}):(\d{2}):(\d{2}) (\d{4})$/;

function httpDate(value,now){
    let parts=IMF.exec(value)??RFC850.exec(value);
    if(!parts){
        const match=ASCTIME.exec(value);
        if(!match)return null;
        const [,weekday,month,day,h,m,s,year]=match;
        parts=[value,weekday,day,month,year,h,m,s];
    }
    const [,weekday,day,month,year,h,m,s]=parts;
    const index=MONTHS.indexOf(month);
    if(index<0||+day<1||+day>31||+h>23||+m>59||+s>59)return null;
    let fullYear=Number(year);
    const obsolete=year.length===2;
    if(obsolete){
        // RFC 9110 §5.6.7: compare the full timestamp at the 50-year pivot.
        const pivot=new Date(now);
        pivot.setUTCFullYear(pivot.getUTCFullYear()+50);
        fullYear+=100*Math.floor(pivot.getUTCFullYear()/100);
        if(Date.UTC(fullYear,index,+day,+h,+m,+s)>pivot.getTime())fullYear-=100;
    }
    if(fullYear<1900)return null;
    const date=new Date(Date.UTC(fullYear,index,+day,+h,+m,+s));
    const expected=DAYS[date.getUTCDay()];
    if(date.getUTCDate()!==+day||weekday!==(obsolete?expected:expected.slice(0,3)))return null;
    return date.getTime();
}

export function nvdRetryAfter(value,now){
    if(value===null)return FALLBACK;
    if(typeof value!=="string")return undefined;
    if(/^\d+$/.test(value)){
        // Convert only significant digits that can fit the supported range.
        const digits=value.replace(/^0+/,"");
        if(digits.length>5)return undefined;
        const seconds=Number(digits);
        return seconds>MAX_WAIT?undefined:Math.max(60,seconds);
    }
    // Fetch may combine repeated fields. Only a single date-like weekday
    // separator is distinguishable from a list of competing header values.
    if(value.includes(",")&&!/^[A-Za-z]{3,9}, [0-9]{1,2}[- ][^,]*$/.test(value))return undefined;
    if(!Number.isSafeInteger(now)||now<0)return undefined;
    const date=httpDate(value,now);
    if(date===null||date<=now)return FALLBACK;
    const seconds=Math.ceil((date-now)/1000);
    return seconds>MAX_WAIT?undefined:Math.max(60,seconds);
}
