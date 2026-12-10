// Existing discovery API delegates to the shared bounded NVD engine.
import {requestNvdPage} from "./nvd_page_transport.mjs";
export function discoverNvdCpe(request,dependencies){return requestNvdPage(request,"discover",dependencies);}
