import { isVerifiedAssistant, VERIFIED_ASSISTANT_HEADER } from "./verifiedAssistant";
import { errorText, reportError } from './sentry';
import { privatePath } from './privateRequest';

function hashIpToBucket(ip: string): number {
    let hash = 0;
    for (let i = 0; i < ip.length; i++) {
        hash = ((hash << 5) - hash) + ip.charCodeAt(i);
        hash = hash & hash;
    }
    return Math.abs(hash) % 2048;
}

// Fraction of responses to body-sample for ES `meta.db_response_time_ms`.
// Per oxjob #194: gives a passive prod sample of true ES service time per
// request, joinable to the rest of the AE row (URL, api_key, status, total time)
// for shape-vs-cost regression. Sampling keeps the body-read cost bounded.
const ES_TOOK_SAMPLE_RATE = 0.10;

// Cap how much of the body we'll read before giving up on finding
// `meta.db_response_time_ms`. Meta lives near the top of every response, so
// 8 KB is plenty (the IPBES-class 200-result responses are MBs; we don't want
// to buffer those just to grab one number).
const ES_TOOK_PEEK_BYTES = 8192;

async function readEsTookFromBody(resp: Response): Promise<number | null> {
    const ct = resp.headers.get('content-type') || '';
    if (!ct.includes('application/json')) return null;
    if (!resp.body) return null;
    try {
        const reader = resp.body.getReader();
        const chunks: Uint8Array[] = [];
        let total = 0;
        while (total < ES_TOOK_PEEK_BYTES) {
            const { done, value } = await reader.read();
            if (done) break;
            chunks.push(value);
            total += value.byteLength;
        }
        try { await reader.cancel(); } catch { /* ignore */ }
        const text = new TextDecoder().decode(
            chunks.length === 1 ? chunks[0] : (() => {
                const merged = new Uint8Array(total);
                let off = 0;
                for (const c of chunks) { merged.set(c, off); off += c.byteLength; }
                return merged;
            })()
        );
        const m = text.match(/"db_response_time_ms"\s*:\s*(\d+)/);
        return m ? parseInt(m[1], 10) : null;
    } catch {
        return null;
    }
}

// The person behind a request's key (oxjob #1725), set once after the key check and logged as blob9 by every call
// site, so a key string the person has since rotated away can still be traced to them (users-api keeps no key history).
// Weak: gone with the request.
const REQUEST_PERSON = new WeakMap<Request, string>();

export function setRequestPerson(req: Request, userId: string | null): void {
    if (userId) REQUEST_PERSON.set(req, userId);
}

// Requests whose rerank the proxy dropped under load (oxjob #2003). The logged URL no longer carries rerank=true, so
// without this flag (double9) a shed request looks exactly like a plain search.
const RERANK_SHED = new WeakSet<Request>();

export function markRerankShed(req: Request): void {
    RERANK_SHED.add(req);
}

// How long the proxy held a request for its turn at the per-second limits (oxjob #4119; connector.ts), logged as double10.
const REQUEST_WAITED = new WeakMap<Request, number>();

export function setRequestWaited(req: Request, ms: number): void {
    REQUEST_WAITED.set(req, ms);
}

export function logAnalytics(params: {
    ctx: ExecutionContext;
    env: { ANALYTICS: AnalyticsEngineDataset; VERIFIED_ASSISTANT_TOKEN?: string };
    apiKey: string | null;
    req: Request;
    url: URL;
    scope: string;
    responseTime: number;
    statusCode: number;
    rateLimit: number;
    rateLimitRemaining: number;
    endpointType?: string;
    creditCost?: number;
    // oxjob #338 Phase 5a: did this request carry a valid UI-provenance token?
    // Trustworthy replacement for the spoofable `mailto=ui@openalex.org` marker
    // when splitting UI vs API traffic. Defaults to false.
    trustedUi?: boolean;
    // A cloned upstream response, passed in only on the sampled fraction. We
    // parse `meta.db_response_time_ms` out of it inside ctx.waitUntil so the
    // body-read never blocks the user response.
    responseForEsTook?: Response | null;
}): void {
    const loggedPath = privatePath(params.req, params.url) ?? params.url.pathname + params.url.search;
    params.ctx.waitUntil(
        (async () => {
            try {
                // Build index key with status code for easy filtering
                let userKey: string;
                if (params.apiKey) {
                    userKey = params.apiKey;
                } else {
                    const ip = params.req.headers.get('CF-Connecting-IP') || 'unknown';
                    const bucket = hashIpToBucket(ip);
                    userKey = `anon_${bucket}`;
                }

                // Include status code in index for filtering. AE drops the whole row when the index is over
                // 96 bytes (long garbage keys on 401s lost ~36K rows/day, oxjob #1685), so shorten the key part.
                const fullKey = `${userKey}_${params.statusCode}`;
                const indexKey = new TextEncoder().encode(fullKey).length <= 96
                    ? fullKey
                    : `${userKey.slice(0, 80).replace(/[^\x20-\x7e]/g, '?')}_${params.statusCode}`;

                // -1 sentinel = not sampled or extraction failed. Real ES took is always >= 0.
                // AE queries: WHERE double6 >= 0 to filter to the sampled subset.
                let esTookMs = -1;
                if (params.responseForEsTook) {
                    const v = await readEsTookFromBody(params.responseForEsTook);
                    if (v !== null) esTookMs = v;
                }

                params.env.ANALYTICS.writeDataPoint({
                    indexes: [indexKey],

                    // Blobs: text data (not for aggregation)
                    blobs: [
                        params.apiKey || '',                                      // blob1: API key (empty for anonymous)
                        params.req.headers.get('CF-Connecting-IP') || 'unknown',  // blob2: IP address
                        loggedPath,                                               // blob3: full URL path (no values for a private request, oxjob #3401)
                        params.req.method,                                         // blob4: HTTP method
                        params.scope,                                              // blob5: scope
                        params.req.headers.get('User-Agent') || '',               // blob6: user agent
                        params.req.headers.get('Referer') || '',                  // blob7: referrer
                        params.endpointType || 'unknown',                         // blob8: endpoint type (singleton, list, text, etc.)
                        REQUEST_PERSON.get(params.req) ?? ''                      // blob9: the key's person (user id; empty for org keys and keyless)
                    ],

                    // Doubles: numeric data (for aggregation/math)
                    doubles: [
                        params.responseTime,        // double1: response time (ms)
                        params.statusCode,          // double2: HTTP status
                        params.rateLimit,           // double3: rate limit (credits)
                        params.rateLimitRemaining,  // double4: credits remaining
                        params.creditCost ?? 1,     // double5: credits consumed for this request
                        esTookMs,                   // double6: ES `meta.db_response_time_ms` (-1 = not sampled / N/A)
                        params.trustedUi ? 1 : 0,   // double7: valid UI-provenance token present (oxjob #338)
                        // double8: Cloudflare-verified AI assistant on its own keyless budget (oxjob #1686).
                        // Derived here from the request rather than passed in, so every call site (429s,
                        // ladder 503s, gate 401s, successes) is tagged without each one remembering to.
                        isVerifiedAssistant(params.apiKey, params.req.headers.get(VERIFIED_ASSISTANT_HEADER),
                            params.env.VERIFIED_ASSISTANT_TOKEN) ? 1 : 0,
                        RERANK_SHED.has(params.req) ? 1 : 0,  // double9: rerank asked, dropped under load (oxjob #2003)
                        REQUEST_WAITED.get(params.req) ?? 0   // double10: ms of double1 spent waiting for its turn (0 = none; oxjob #4119)
                    ]
                });
            } catch (error) {
                // ~36K a day (oxjob #1685); the logged stack carried no message, so log the message text, and send
                // 1 in 100 to Sentry with the byte sizes Analytics Engine limits (index 96 B, blobs 16 KB in total).
                console.error('Analytics write failed:', errorText(error), error);
                const bytes = (s: string) => new TextEncoder().encode(s).length;
                reportError(error, {
                    site: 'analytics_write',
                    sampleRate: 0.01,
                    extra: {
                        index_bytes: bytes(`${params.apiKey || 'anon_0'}_${params.statusCode}`),
                        url_bytes: bytes(loggedPath),
                        user_agent_bytes: bytes(params.req.headers.get('User-Agent') || ''),
                        referer_bytes: bytes(params.req.headers.get('Referer') || ''),
                        status: params.statusCode,
                        endpoint_type: params.endpointType,
                    },
                });
            }
        })()
    );
}

// Exported for use at the logAnalytics call site: decide whether to clone the
// upstream response for body-sampling. Cheap to call; centralised so the
// sample rate lives in one place.
export function shouldSampleEsTook(): boolean {
    return Math.random() < ES_TOOK_SAMPLE_RATE;
}
