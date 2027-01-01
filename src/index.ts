import { isCacheableCountProbe } from './countProbe';
import { authorizationToForward } from './forwardAuth';
import { isAuthorFixesPath, isBilledFixesRequest, authorFixesRequest } from './authorFixes';
import { isCollectionsPath, collectionsRequest, USERS_API_URL } from './collections';
import { Client } from "pg";
import { RateLimiter } from "./rateLimiter";
import { actualCreditCost, originPrice, creditsRemainingForOrigin, settleCredits, profileFixCredits, ORIGIN_COST_HEADER, ORIGIN_REFUND_HEADER, CREDITS_REMAINING_HEADER, GRANDFATHERED_HEADER, WEBSITE_HEADER, RERANK_SHED_HEADER, RERANK_CREDITS_HEADER } from "./creditReconcile";
import { logAnalytics, markRerankShed, setRequestPerson, setRequestWaited, shouldSampleEsTook } from "./analytics";
import { classifyEndpoint, entityFamily, isEntitySearch, countBooleanOperators, countWideOrTerms, WIDE_OR_MAX_TERMS, EndpointClassification, isRerank, bodyAsksRerank, rerankCredits, RERANK_CREDITS, queryTextAllowed, queryTextReserve, queryWriterRequest, REFERENCE_CHECK_CREDITS } from "./endpointClassifier";
import { LONGEST_LIST_MS, referenceCheckMethodRefusal, referenceCheckRequest, referenceCheckCredits, referenceCheckIntervalMs, referenceCheckPaceMessage } from "./referenceCheck";
import { f1Reason, f1Message } from "./f1Validation";
import { checkSearchVolume, searchVolumeMessage } from "./searchVolumeGate";
import { isKeylessCursorPage, KEYLESS_CURSOR_ERROR } from "./cursorGate";
import { syncFieldInParams, requestOqlText, mightNameSyncField, readXQuery, syncFieldInXQuery, oqlSyncMessage, DAILY_SYNC_PLANS } from "./syncGate";
import { semanticSearchKey } from "./semanticGate";
import { firstDollarMessage, firstDollarPaceFor } from "./firstDollar";
import { isChangefilesBrowsePath, isChangefileDownloadPath, isSnapshotCredentialsPath } from "./changefilesPaths";
import { normalizePath, trimTrailingSlashes } from "./paths";
import { mintUiToken, networkOf, verifyUiToken, verifyTurnstile } from "./uiToken";
import { isAnthropicCloudCode, isVerifiedAssistant, VERIFIED_ASSISTANT_HEADER, VERIFIED_ASSISTANT_CREDITS_PER_DAY } from "./verifiedAssistant";
import {
    SearchHealthController, observeSearchHealth, checkAnonSearchBudget, anonSearchCost, checkSemanticBudget, cachedHealthLevel,
    GLOBAL_HEALTH_DO_NAME, SEMANTIC_HEALTH_DO_NAME, PROFILE_HEADER,
} from "./searchHealth";
import { reportError, withErrorReporting, SentryEnv } from "./sentry";
import { isQuerySortPath, querySort } from "./querySort";
import { isPrivateRequest, privatePath, privateRequestOf, unwrapPrivateRequest } from "./privateRequest";
import { isApiRootRequest, apiRootResponse } from "./apiRoot";
import { isApiKeysPath, apiKeysHowResponse, readApiKeysBody, apiKeysFacts, apiKeysRequest, ASK_FOR_A_KEY, UNKNOWN_KEY_MESSAGE, KEY_NOT_ACTIVATED_MESSAGE, API_KEYS_ENFORCED_MESSAGE, API_KEY_ASKS_PER_NETWORK_PER_DAY, API_KEY_ASKS_REFUSED_MESSAGE } from "./apiKeys";
import { wantsKeylessNotice, keylessNoticeFor, metaNoticeTransform } from "./keylessNotice";
import { contactBudgetFor, contactSpent, markContactSpent, contactBudgetMessage, CONTACT_PER_SECOND, CONTACT_DAILY_CREDITS } from "./contactBudget";
import { loadEnforcement, matchEnforcement, enforceBucket, enforceSpent, markEnforceSpent, enforceDailyLimit, enforceMessage } from "./enforcementList";
import { resetMinuteOf, secondsUntilReset, nextResetAt, resetClock } from "./dailyReset";
import { bucketSharesFor, perSecondLimitFor } from "./highRps";
import { CONNECTOR_BOOLEAN, CONNECTOR_HEADER, CONNECTOR_MAX_WAIT_MS, CONNECTOR_PER_SECOND, isConnector, withoutConnectorHeader } from "./connector";
import { booleanSearchLimit, perSecondLimitsBody, RATE_LIMITS_DOCS, SEMANTIC_PER_SECOND, WIDE_OR_PER_SECOND } from "./perSecondLimits";
import { setOriginKey } from "./originKey";
import { originAbortMs, ORIGIN_ABORT_MS, LONG_ORIGIN_ABORT_MS, ORIGIN_WAIT_HEADER } from "./originAbort";
import { gatewayTimeoutBody } from "./gatewayTimeout";

export interface Env extends SentryEnv {
    HYPERDRIVE: Hyperdrive;
    RATE_LIMITER: DurableObjectNamespace;
    SEARCH_HEALTH: DurableObjectNamespace;
    ANALYTICS: AnalyticsEngineDataset;
    OPENALEX_API_URL: string;
    TEXT_API_URL: string;
    SEARCH_API_URL?: string;  // Optional - falls back to OPENALEX_API_URL if not set
    CONTENT_WORKER: Fetcher;  // Service binding to openalex-content-worker
    CV_PARSER?: Fetcher;
    QUERY_WRITER?: Fetcher;   // Service binding to openalex-query-writer: /query/text, plain words to OQL (oxjob #1494)
    QUERY_TEXT_ACCOUNTS?: string; // user/org ids allowed to call /query/text (comma-separated); `*` = every valid key; empty = nobody
    REFERENCE_CHECKER?: Fetcher;   // Service binding to openalex-reference-checker: POST /references/check (oxjob #3401)
    REFERENCE_CHECK_ACCOUNTS?: string; // who may call it, same rules as QUERY_TEXT_ACCOUNTS
    PRIVATE_REQUEST_ACCOUNTS?: string; // who may use POST /private-request, same rules (oxjob #3401; privateRequest.ts)
    HIGH_RPS_ACCOUNTS?: string;   // user/org ids whose keys get a higher per-second cap, `id` or `id:rps` (oxjob #1689; highRps.ts)
    COLLECTION_PROXY_KEY?: string;  // Worker secret, same name and value as on users-api (oxjob #1515)
    AUTHOR_FIXES_URL?: string;   // openalex-author-fixes Heroku app (oxjob #1430)      // Service binding to openalex-cv-parser
    // oxjob #338 Phase 5a — the website token (Turnstile-minted; see uiToken.ts). Both optional:
    // if either is unset the feature is inert (no mint; every request is trustedUi=false,
    // priced and gated like any keyless call). Set as Worker secrets.
    TURNSTILE_SECRET?: string;       // Cloudflare Turnstile secret (siteverify)
    UI_TOKEN_HMAC_SECRET?: string;   // HMAC signing secret for the minted token
    // oxjob #521 WS-3: access key for GET /search-health. The ladder RULES are
    // public (this repo is), but the LIVE state is a free precision oracle for
    // anyone probing the API — so the endpoint 404s unless the caller presents
    // this key (?key= or X-Health-Key). Unset = endpoint disabled entirely.
    SEARCH_HEALTH_KEY?: string;      // Worker secret
    // oxjob #521 WS-3 Phase 1: manual override for the anon-search ladder.
    // GREEN|YELLOW|ORANGE|RED pins the enforcement level; unset = automatic
    // (health-driven). Replaces the retired SHED_ANON_SEARCH code flag —
    // FORCE_HEALTH_STATE=RED is the old armed shed, without a deploy.
    FORCE_HEALTH_STATE?: string;     // plain env var (keep_vars)
    // oxjob #1433: the same override for the semantic ladder (free and anonymous semantic searches).
    FORCE_SEMANTIC_HEALTH_STATE?: string;  // plain env var (keep_vars)
    // oxjob #1740: credits per 5 minutes a new free account spends its first $1 at (firstDollar.ts). Unset = 1,000;
    // "0" = off.
    FIRST_DOLLAR_PACE_CREDITS?: string;  // plain env var (keep_vars)
    // oxjob #521 WS-3 v3.5: Slack incoming-webhook URL for episode alerts
    // (ORANGE/RED engaged, RED escalation, recovered). Unset = alerts inert.
    SLACK_WEBHOOK_URL?: string;      // Worker secret
    // oxjob #1686: the value a Cloudflare Transform Rule puts on X-OpenAlex-Verified-Assistant for
    // Cloudflare-verified AI assistants (see verifiedAssistant.ts). Unset = feature off.
    VERIFIED_ASSISTANT_TOKEN?: string; // Worker secret
    // oxjob #4119: what the Claude connector sends on X-OpenAlex-Connector-Token, so its calls wait their turn instead of
    // getting a per-second 429 (see connector.ts). Unset = feature off.
    CONNECTOR_TOKEN?: string;        // Worker secret
    // oxjob #1692: the private enforcement list (KV key "state") and where its shadow/enforce decisions are counted.
    // Unset = feature off (see enforcementList.ts).
    ENFORCEMENT?: KVNamespace;
    ENFORCE_AE?: AnalyticsEngineDataset;
    // oxjob #1782: shared secret sent as X-OpenAlex-Origin-Key to the three origins above (see originKey.ts).
    // Unset = no header.
    ORIGIN_SHARED_SECRET?: string;   // Worker secret
}

// oxjob #338: minted UI-provenance tokens live 30 min; the GUI re-mints on expiry.
const UI_TOKEN_TTL_SECONDS = 1800;
// Header the GUI attaches the minted token on (mirrors getApiKeyFromRequest's
// header style). Chosen over a query param so it stays out of URL logs/cache
// keys and isn't copy-pasteable from a shared URL the way `mailto` was.
const UI_TOKEN_HEADER = "X-OpenAlex-UI";
// Set to "refresh" on the response when a request carried a token we refused (expired, minted on another
// network, or forged), so the website knows to mint a new one (oxjob #1691).
const UI_TOKEN_STATUS_HEADER = "X-OpenAlex-UI-Token";
// /ui-token mints per IP (oxjob #1691). A NAT'd campus shares one IP, hence the generous daily cap.
const UI_TOKEN_MINTS_PER_IP_PER_DAY = 500;
const UI_TOKEN_MINTS_PER_IP_PER_SECOND = 5;
// Requests whose UI token was refused; the default export adds UI_TOKEN_STATUS_HEADER to their responses.
const uiTokenRefused = new WeakSet<Request>();

type ThrottleScope = 'user' | 'org';

interface ApiKeyAuth {
    valid: boolean;
    error?: string;
    maxPerDay?: number;
    maxCreditsPerDay?: number;
    isGrandfathered?: boolean;
    onetimeCreditsBalance?: number;
    onetimeCreditsExpiresAt?: string;
    plan?: string | null;
    rateThrottled?: boolean;
    throttleScope?: ThrottleScope | null;
    userId?: string | null;
    orgId?: string | null;
    // A key an AI agent asked for, not yet activated by its person (oxjob #1697; api_keys_view.activation_pending).
    activationPending?: boolean;
    // The key whose daily bucket this key spends from, when not its own: an agent's key shares its account key's
    // day, so one person gets one free day (oxjob #1697/#1692; api_keys_view.budget_key).
    budgetKey?: string | null;
    // When the key's account was made (ms; api_keys_view.account_created, users-api migration 119): a free account made
    // after the first-$1 pace went live spends its first $1 slowly (oxjob #1740; firstDollar.ts). Null for org keys.
    accountCreated?: number | null;
    cacheRefreshed?: boolean;
}

/**
 * The daily credits bucket a valid key spends from: `credits:<this>` (oxjob #1725). Every key of one person shares one:
 * the current key, a retired key still in its grace window, and every key an AI agent asked for. So rotating a key buys
 * no fresh day. Org keys (no person) and a lookup that
 * failed open keep the old naming: the account key's bucket for an agent key (budgetKey), else the key's own. An org on
 * a contracted daily budget gets budgetKey `org:<id>` from users-api (migration 132, oxjob #2471): all its keys, one day.
 */
export function creditsBucketFor(apiKey: string, budgetKey: string | null, userId: string | null): string {
    return userId ? `user:${userId}` : (budgetKey || apiKey);
}

// In-memory cache for API key validation
const API_KEY_CACHE = new Map<string, ApiKeyAuth & { cachedAt: number }>();
const CACHE_TTL = 60000; // 60 seconds

// Pay→usable race recovery (oxjob #409). When a request would be 429'd because both
// the daily and prepaid pools look empty, we re-read the balance fresh from the DB
// once and retry — this catches the case where the user just bought prepaid credit
// but this isolate's cache still holds the pre-purchase balance. To stop a genuinely
// out-of-credits client from hammering the DB on every blocked request, we re-check
// at most once per key per TOPUP_RECHECK_TTL.
const TOPUP_RECHECK_TTL = 10000; // 10 seconds
const LAST_TOPUP_RECHECK = new Map<string, number>();

// oxjob #166. Distinct from the 'throttled' plan value (max_per_day=0).
const THROTTLE_MESSAGE = "Your access is temporarily throttled while we investigate unsustainable usage patterns. Please contact support@openalex.org for details.";

// ANON-SEARCH LADDER (oxjob #521 WS-3 Phase 1) — the health-gated anon class
// bucket that replaced the emergency SHED_ANON_SEARCH flag (retired 2026-07-02;
// it 503'd ALL keyless non-GUI works search while armed, 07-01→07-02). Keyless,
// non-GUI /works search now draws from ONE shared token bucket whose rate
// follows live search health (searchHealth.ts): GREEN = no limit (and no DO
// call on the healthy fast path), YELLOW = 60/s, ORANGE = 20/s, RED = off.
// Manual override: set the FORCE_HEALTH_STATE env var (RED = the old armed
// shed, no deploy needed). Enforcement lives below at the old shed site.

// Conversion: 1 credit = $0.0001 (10,000 credits = $1)
const CREDIT_TO_USD = 0.0001;

function creditsToUsd(credits: number): number {
    return Math.round(credits * CREDIT_TO_USD * 10000) / 10000; // 4 decimal places
}

export { RateLimiter };
export { SearchHealthController };

const handler = {
    async fetch(req: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
        const startTime = Date.now();

        if (req.method === "OPTIONS") {
            return new Response(null, {
                status: 204,
                headers: getCorsHeaders()
            });
        }

        // Author fixes (oxjob #1430): its own app and its own auth. A PATCH (apply or revert, staff only) goes straight
        // there, uncharged, before the method gate; GETs and POSTs are priced and settled below (oxjob #2055).
        if (env.AUTHOR_FIXES_URL && isAuthorFixesPath(new URL(req.url).pathname) && !isBilledFixesRequest(new URL(req.url).pathname, req.method)) {
            const r = await fetch(await authorFixesRequest(req, env.AUTHOR_FIXES_URL));
            return addCorsHeaders(new Response(r.body, { status: r.status, headers: r.headers }));
        }

        // Collections (oxjob #1515): users-api serves them, with its own auth and access
        // checks, no credits. Before the method gate because they use PATCH and DELETE.
        if (isCollectionsPath(new URL(req.url).pathname)) {
            try {
                const r = await fetch(await collectionsRequest(req, USERS_API_URL, env.COLLECTION_PROXY_KEY));
                return addCorsHeaders(new Response(r.body, { status: r.status, headers: r.headers }));
            } catch {
                return json(502, { error: "Bad Gateway", code: "unavailable", message: "Collections are unavailable right now. Try again in a minute." });
            }
        }

        // Keys an AI agent asks for (oxjob #1697; see apiKeys.ts): free, before every budget gate.
        if (isApiKeysPath(new URL(req.url).pathname)) {
            return addCorsHeaders(await apiKeysRoute(req, env, ctx, startTime));
        }

        // Only a POST checks references (oxjob #3401): any other method is answered here, free, before the key check.
        const wrongMethod = referenceCheckMethodRefusal(req);
        if (wrongMethod) return addCorsHeaders(wrongMethod);

        if (req.method !== "GET" && req.method !== "HEAD" && req.method !== "POST") {
            return addCorsHeaders(new Response("Method Not Allowed", { status: 405 }));
        }

        const url = new URL(req.url);
        // One value per query parameter, read once, before anything prices, gates or forwards the request (oxjob #1762).
        lastValuePerParam(url);

        // robots.txt for every hostname this proxy serves (api.openalex.org,
        // content.openalex.org). Sits before API-key validation so compliant
        // crawlers get a real 200 text/plain answer and are billed nothing —
        // it used to fall through to the API 404 and cost a credit (oxjob #701).
        if (url.pathname === "/robots.txt") {
            return addCorsHeaders(new Response("User-agent: *\nAllow: /\n", {
                headers: { "Content-Type": "text/plain; charset=utf-8" }
            }));
        }

        // Route /cv-parse/* to CV parser worker (before API key validation —
        // CV parse uses user JWT auth, not OpenAlex API keys)
        if (env.CV_PARSER && /^\/cv-parse(\/|$)/i.test(url.pathname)) {
            const cvPath = url.pathname.replace(/^\/cv-parse/, '') || '/';
            const cvUrl = new URL(req.url);
            cvUrl.pathname = cvPath;
            const cvResponse = await env.CV_PARSER.fetch(withoutConnectorHeader(new Request(cvUrl, req)));
            return addCorsHeaders(new Response(cvResponse.body, {
                status: cvResponse.status,
                headers: cvResponse.headers,
            }));
        }

        // UI-provenance token mint (oxjob #338 Phase 5a). The GUI POSTs a
        // Cloudflare Turnstile solve; we verify it server-side and mint a
        // short-TTL HMAC token the GUI then sends back on the X-OpenAlex-UI
        // header. No API key needed (anonymous SPA), so it sits before API-key
        // validation, like /cv-parse. This endpoint ONLY issues a provenance
        // marker — it grants no quota or access, so a failed/absent mint just
        // means the GUI's later requests are tagged untrusted, never blocked.
        // The path with no leading or trailing slashes, lowercased: worked out once (in linear time, see paths.ts) and
        // reused for every route test below.
        const normalizedPath = normalizePath(url.pathname);
        if (normalizedPath === 'ui-token') {
            if (req.method !== 'POST') {
                return json(405, { error: "Method Not Allowed", message: "POST a Turnstile token to /ui-token" });
            }
            if (!env.TURNSTILE_SECRET || !env.UI_TOKEN_HMAC_SECRET) {
                // Feature not provisioned yet — say so plainly; the GUI treats a
                // non-200 here as "no UI token this session" and carries on.
                return json(503, { error: "UI token minting not configured" });
            }
            let turnstileResponse: string | null = null;
            try {
                const body = await req.json() as { turnstileResponse?: string; "cf-turnstile-response"?: string };
                turnstileResponse = body.turnstileResponse || body["cf-turnstile-response"] || null;
            } catch { /* fall through to the missing-token branch */ }

            const mintIp = req.headers.get("CF-Connecting-IP");
            // Mints per IP are capped (oxjob #1691): a browser mints about once per visit; a script minting
            // hundreds is not the website. Over the cap the website just goes without a token (no perks).
            // Checked before siteverify so a flood never reaches Cloudflare's API. Fails open on DO errors.
            try {
                const mintLimiter = env.RATE_LIMITER.get(env.RATE_LIMITER.idFromName(`uimint:${mintIp || "anon"}`));
                const mintCheck = await mintLimiter.fetch("http://internal/check", {
                    method: "POST",
                    body: JSON.stringify({ dailyLimit: UI_TOKEN_MINTS_PER_IP_PER_DAY, perSecondLimit: UI_TOKEN_MINTS_PER_IP_PER_SECOND, credits: 1 }),
                }).then(r => r.json() as Promise<{ success: boolean; retryAfter?: number }>);
                if (!mintCheck.success) {
                    const tooMany = json(429, { error: "Too many UI token requests from this IP" });
                    tooMany.headers.set("Retry-After", String(Math.ceil(mintCheck.retryAfter ?? 3600)));
                    return tooMany;
                }
            } catch (error) {
                reportError(error, { site: "ui_token_mint_limit" });
            }
            const ts = await verifyTurnstile(turnstileResponse, env.TURNSTILE_SECRET, mintIp);
            if (!ts.success) {
                return json(403, { error: "Turnstile verification failed", errorCodes: ts.errorCodes });
            }
            const token = await mintUiToken(env.UI_TOKEN_HMAC_SECRET, Date.now(), UI_TOKEN_TTL_SECONDS, mintIp);
            return json(200, { token, expiresIn: UI_TOKEN_TTL_SECONDS });
        }

        // oxjob #521 WS-3 Phase 0: read-only view of the search-health monitor
        // (observe-only — it enforces nothing; see searchHealth.ts). Key-gated:
        // the live state is a feedback oracle an abuser could watch while
        // pushing load. The static rules are public (this repo is), but the
        // real-time state needn't be free. 404 on miss/unset so the endpoint
        // doesn't advertise itself.
        if (normalizedPath === 'search-health' && req.method === 'GET') {
            const presented = url.searchParams.get('key') || req.headers.get('X-Health-Key');
            if (!env.SEARCH_HEALTH_KEY || presented !== env.SEARCH_HEALTH_KEY) {
                return json(404, { error: "Not found" });
            }
            try {
                // ?ladder=semantic shows the semantic ladder (oxjob #1433); the default is the works-search one.
                const semanticLadder = url.searchParams.get('ladder') === 'semantic';
                const stub = env.SEARCH_HEALTH.get(env.SEARCH_HEALTH.idFromName(
                    semanticLadder ? SEMANTIC_HEALTH_DO_NAME : GLOBAL_HEALTH_DO_NAME));
                const profileHeaders: Record<string, string> = semanticLadder ? { [PROFILE_HEADER]: 'semantic' } : {};
                if (url.searchParams.has('test-slack')) {
                    const testResp = await stub.fetch('http://internal/test-slack', { method: 'POST', headers: profileHeaders });
                    return json(testResp.status, await testResp.json());
                }
                const stateResp = await stub.fetch('http://internal/state', { headers: profileHeaders });
                return json(stateResp.status, await stateResp.json());
            } catch {
                return json(503, { error: "search-health monitor unavailable" });
            }
        }

        // ─────────────────────────────────────────────────────────────────────
        // GUI FRONT-PAGE AUTOCOMPLETE COMBO — ad-hoc, NON-REST, GUI-only.
        //
        // This deliberately breaks REST: it addresses no OpenAlex resource. It
        // exists to optimize exactly ONE interaction — the autocomplete dropdown
        // under the big search box on the openalex.org front page (basic search).
        // That dropdown needs four suggestion lists at once (author names,
        // institution names, keyword concepts, work titles). The GUI used to
        // fetch them as FOUR parallel requests per keystroke-pause. Anonymous
        // clients are capped at 10 req/s (perSecondLimit, below), so a fast
        // typist's bursts (4 calls × a few pauses/sec) tripped that cap — and
        // because the SPA renders any logged-out 429 as the daily-credit modal,
        // it popped a scary "you've hit today's free limit" dialog mid-typing,
        // even though NO credits were spent (it was the per-second throttle).
        //
        // Collapsing the four into ONE request per pause keeps the dropdown well
        // under 10 req/s. We fan out to origin server-side and merge. It's free
        // (0 credits) and sits BEFORE the rate limiter, like /ui-token: a single
        // client request that can't trip the per-second cap.
        //
        // "GUI-only" is intent, not enforcement — any caller may hit it, which is
        // fine: it does no more than four already-public, already-free calls,
        // bundled. Keep it dumb and cheap. If you ever want a general, RESTful
        // multi-entity autocomplete, design that separately — this is a pragmatic
        // hack for one specific UI, not that.
        // ─────────────────────────────────────────────────────────────────────
        if (normalizedPath === 'gui/autocomplete') {
            if (req.method !== 'GET') {
                return json(405, { error: "Method Not Allowed", message: "GET /gui/autocomplete?q=..." });
            }
            const q = (url.searchParams.get('q') || '').trim();
            if (!q) {
                return json(200, { authors: [], institutions: [], keywords: [], works: [] });
            }
            // Works titles are only wanted once the query is a few words long
            // (the GUI passes works=0 for short queries) — skip that upstream call.
            const includeWorks = url.searchParams.get('works') !== '0';

            const searchOrigin = trimTrailingSlashes(env.SEARCH_API_URL || env.OPENALEX_API_URL);
            const apiOrigin = trimTrailingSlashes(env.OPENALEX_API_URL);
            const eq = encodeURIComponent(q);
            const SELECT = 'id,display_name,works_count';
            const MAILTO = 'mailto=ui@openalex.org';

            // Each source fails soft to [] so one slow/broken upstream can't blank
            // the whole dropdown. author/institution use the light entity-search
            // shape (per_page≤10 + select) the GUI already sent; keyword/work use
            // the /autocomplete/* endpoints.
            const sub = async (u: string): Promise<unknown[]> => {
                try {
                    const headers = new Headers({ "User-Agent": "OpenAlex-Proxy/1.0", "Accept": "application/json" });
                    setOriginKey(headers, env, u);
                    headers.set(ORIGIN_WAIT_HEADER, String(ORIGIN_ABORT_MS));
                    const r = await fetch(u, { headers, signal: AbortSignal.timeout(ORIGIN_ABORT_MS) });
                    if (!r.ok) return [];
                    const j = await r.json() as { results?: unknown[] };
                    return Array.isArray(j.results) ? j.results : [];
                } catch { return []; }
            };

            const [authors, institutions, keywords, works] = await Promise.all([
                sub(`${searchOrigin}/authors?search=${eq}&per_page=10&select=${SELECT}&${MAILTO}`),
                sub(`${searchOrigin}/institutions?search=${eq}&per_page=10&select=${SELECT}&${MAILTO}`),
                sub(`${apiOrigin}/autocomplete/keywords?q=${eq}&${MAILTO}`),
                includeWorks
                    ? sub(`${apiOrigin}/autocomplete/works?q=${eq}&${MAILTO}`)
                    : Promise.resolve([] as unknown[]),
            ]);

            return json(200, { authors, institutions, keywords, works });
        }

        // Is this request carrying a valid website token, minted on this request's network? It tags
        // analytics (double7) and earns the website's perks (see uiToken.ts); it never blocks a request.
        const uiTokenHeader = req.headers.get(UI_TOKEN_HEADER);
        const uiTokenVerify = await verifyUiToken(
            uiTokenHeader,
            env.UI_TOKEN_HMAC_SECRET,
            Date.now(),
            req.headers.get("CF-Connecting-IP"),
        );
        const trustedUi = uiTokenVerify.valid;
        if (uiTokenHeader && !trustedUi && uiTokenVerify.reason !== "no_secret") uiTokenRefused.add(req);

        // The website's "is this a search or a question?" (oxjob #1660; querySort.ts): answered here, before the key check
        // and every budget and limit, so it can't cost the person anything or refuse their search.
        if (isQuerySortPath(normalizedPath)) {
            const sorted = await querySort(req, trustedUi, env);
            logAnalytics({
                ctx, env, apiKey: null, req, url: new URL('/query/sort', url), scope: sorted.scope,  // no query string: it may hold a key or the text
                responseTime: Date.now() - startTime,
                statusCode: sorted.status, rateLimit: 0, rateLimitRemaining: 0,
                endpointType: 'query_sort', creditCost: 0, trustedUi,
            });
            const res = json(sorted.status, sorted.body);
            if (sorted.status === 405) res.headers.set("Allow", "POST");
            return res;
        }

        let apiKey = getApiKeyFromRequest(req, url);
        let hasValidApiKey = false;

        // Changefiles browsing: tolerate placeholder keys (e.g., "YOUR_API_KEY")
        // without a 401 so users can browse available files without a real key.
        // Path matching lives in changefilesPaths.ts (shared with the classifier
        // and download gate so they can't drift — zd#8865).
        const isChangefilesBrowse = isChangefilesBrowsePath(url.pathname);
        // TODO Feb 13, 2026: Change these to 100 to require API key for normal usage.
        // 2026-01-26: Reduced from 100K to 10K during API slowdown incident to shift capacity to API key holders.
        // 2026-06-20: Reduced 10K→1K (keyless $1.00→$0.10/day) — restores Alice's never-shipped
        // intended keyless budget; makes a key a real 10× edge. Shaves ~52% of keyless ES load
        // with ~2-user real-GUI collateral (oxjob #479 blast-radius read). With list=1 credit,
        // keyless users can make 1K list requests/day without an API key.
        // 2026-10-14: Cloudflare-verified AI assistants (claude.ai, ChatGPT, Mistral, Perplexity fetching for a
        // person) get 5M ($500) a day per IP in a bucket of their own (oxjob #1686; see verifiedAssistant.ts).
        const verifiedAssistant = isVerifiedAssistant(apiKey, req.headers.get(VERIFIED_ASSISTANT_HEADER), env.VERIFIED_ASSISTANT_TOKEN);
        let maxPerDay = verifiedAssistant ? VERIFIED_ASSISTANT_CREDITS_PER_DAY : 1000;  // Default daily rate limit for unauthenticated users
        let maxCreditsPerDay = maxPerDay;  // Default credits for unauthenticated users (1:1)
        let isGrandfathered = false;  // Unauthenticated users are not grandfathered

        let onetimeCreditsBalance = 0;
        let onetimeCreditsExpiresAt: string | undefined;
        let userPlan: string | null = null;
        // The key's account (a user id, or an org id for org keys); read by the /query/text feature flag (oxjob #1494)
        // and the per-second cap override (oxjob #1689).
        let keyAccountIds: string[] = [];
        // True when the auth (and thus the prepaid balance below) came from the
        // per-isolate API_KEY_CACHE rather than a fresh DB read. Used by the
        // pay→usable race recovery on the 429 path (oxjob #409).
        let usedCachedAuth = false;
        let activationPending = false;  // oxjob #1697
        let creditsBucket: string | null = null;  // a valid key's daily bucket, `credits:<this>` (creditsBucketFor)
        let keyUserId: string | null = null;  // the key's person (null for org keys, and when the lookup failed open)
        let keyOrgId: string | null = null;  // the key's organization, when it has one
        let accountCreated: number | null = null;  // when the key's account was made (oxjob #1740)

        // POST /private-request (oxjob #3401) is for the accounts in PRIVATE_REQUEST_ACCOUNTS. Anyone else's POST goes through
        // as it came, so it gets what any unknown path gets.
        const privateRequest = privateRequestOf(req);
        if (privateRequest && !apiKey) return handler.fetch(privateRequest.original, env, ctx);

        if (apiKey) {
            const authResult = await checkApiKey(apiKey, env);
            if (!authResult.valid) {
                // Changefiles browse paths (/changefiles, /changefiles/{date})
                // tolerate placeholder/invalid keys (e.g. "YOUR_API_KEY") so anyone
                // can list available files — fall through and treat the request as
                // anonymous. For every other path, an invalid key is a hard 401.
                if (!isChangefilesBrowse) {
                    // Log invalid API key attempts for security monitoring
                    console.warn("Invalid API key attempt", {
                        invalidKey: apiKey,
                        ip: req.headers.get("CF-Connecting-IP"),
                        path: privatePath(req, url) ?? url.pathname,
                        error: authResult.error,
                        userAgent: req.headers.get("User-Agent")
                    });

                    const errorResponse = json(401, {
                        error: "Invalid or missing API key",
                        message: authResult.error || "Provide a valid API key"
                    });

                    // Log 401 error
                    logAnalytics({
                        ctx,
                        env,
                        apiKey,
                        req,
                        url,
                        scope: 'credits',
                        responseTime: Date.now() - startTime,
                        statusCode: 401,
                        rateLimit: 0,
                        rateLimitRemaining: 0
                    });

                    return errorResponse;
                }
                // Anonymous from here on, as the comment above says: metered on the caller's own IP or network and under
                // every keyless gate (enforcement list, contact budget). The key string used to stay in apiKey and name
                // the credits bucket, so `?api_key=<someone's IP or /64>` spent that network's keyless budget (oxjob #1762).
                apiKey = null;
            } else {
                // Valid key — honor the account's limits, plan, and balance on
                // EVERY path, including changefiles browse. Previously browse paths
                // skipped this block entirely (`apiKey && !isChangefilesBrowse`),
                // silently dropping authenticated users to the anonymous limit on
                // /changefiles and /changefiles/{date} (zd#8865).
                hasValidApiKey = true;
                maxPerDay = authResult.maxPerDay ?? 100000;
                maxCreditsPerDay = authResult.maxCreditsPerDay ?? maxPerDay;
                isGrandfathered = authResult.isGrandfathered || false;
                onetimeCreditsBalance = authResult.onetimeCreditsBalance ?? 0;
                onetimeCreditsExpiresAt = authResult.onetimeCreditsExpiresAt;
                userPlan = authResult.plan ?? null;
                keyAccountIds = [authResult.userId, authResult.orgId].filter((x): x is string => Boolean(x));
                if (privateRequest) {
                    if (!queryTextAllowed(env.PRIVATE_REQUEST_ACCOUNTS, keyAccountIds)) return handler.fetch(privateRequest.original, env, ctx);
                    if (privateRequest.problem) return json(400, { error: "Invalid request body", message: privateRequest.problem });
                }
                activationPending = authResult.activationPending === true;
                keyUserId = authResult.userId ?? null;
                keyOrgId = authResult.orgId ?? null;
                accountCreated = authResult.accountCreated ?? null;
                creditsBucket = creditsBucketFor(apiKey, authResult.budgetKey ?? null, keyUserId);
                setRequestPerson(req, keyUserId);
                // cacheRefreshed === true means we just read the DB; false/undefined
                // means this balance came from the (≤60s, per-isolate) cache.
                usedCachedAuth = authResult.cacheRefreshed !== true;

                // Throttled accounts get a 1 req/sec gate via a separate DO namespace
                // ('throttle:user|org:{id}'), so org throttles share one bucket across
                // all org keys.
                if (authResult.rateThrottled) {
                    const throttleId = authResult.throttleScope === 'org'
                        ? `throttle:org:${authResult.orgId}`
                        : `throttle:user:${authResult.userId}`;
                    try {
                        const throttleLimiter = env.RATE_LIMITER.get(env.RATE_LIMITER.idFromName(throttleId));
                        const throttleCheck = await throttleLimiter.fetch("http://internal/check-throttle", {
                            method: "POST",
                            body: JSON.stringify({})
                        }).then(res => res.json() as Promise<{ success: boolean; retryAfter?: number }>);

                        if (!throttleCheck.success) {
                            const retryAfter = Math.ceil(throttleCheck.retryAfter || 1);
                            const errorResponse = new Response(JSON.stringify({
                                error: "Rate limit exceeded",
                                message: THROTTLE_MESSAGE,
                                retryAfter
                            }), {
                                status: 429,
                                headers: {
                                    "Content-Type": "application/json",
                                    "Retry-After": retryAfter.toString(),
                                    ...Object.fromEntries(getCorsHeaders())
                                }
                            });

                            logAnalytics({
                                ctx, env, apiKey, req, url,
                                scope: 'throttle',
                                responseTime: Date.now() - startTime,
                                statusCode: 429,
                                rateLimit: 1,
                                rateLimitRemaining: 0
                            });

                            return errorResponse;
                        }
                    } catch (error) {
                        // Fail-open: if the throttle DO call errors, let the request through
                        // and rely on the credits bucket. Avoids breaking traffic on infra hiccups.
                        console.error("Rate-throttle DO error:", error);
                        reportError(error, { site: "rate_throttle_do" });
                    }
                }

                // Trigger writeback of consumed one-time credits on cache refresh (non-blocking)
                // from the bucket the charges land in, billed to the person (one balance per person, any of their keys).
                // An org key with a monthly pool writes back even once the pool reads 0 (users-api migration 132, oxjob
                // #2471): spend let through by isolates still holding the older balance is billed this month, not left in
                // the bucket for the next month's first writeback.
                const orgPool = Boolean(authResult.orgId && !keyUserId && onetimeCreditsExpiresAt);
                if (authResult.cacheRefreshed && (onetimeCreditsBalance > 0 || orgPool)) {
                    const wbRateLimitKey = `credits:${creditsBucket}`;
                    ctx.waitUntil(
                        writebackOnetimeCredits(env, apiKey, keyUserId, authResult.orgId ?? null, wbRateLimitKey, maxCreditsPerDay, onetimeCreditsBalance)
                    );
                }
            }
        }

        // The API root, served here: free, never refused for budget (oxjob #1686; see apiRoot.ts). After the key
        // check, so a bad key on "/" still gets its 401 (people test their key there); before every gate and charge.
        if (isApiRootRequest(url, req.method)) {
            logAnalytics({
                ctx, env, apiKey, req, url, scope: 'root',
                responseTime: Date.now() - startTime,
                statusCode: 200, rateLimit: 0, rateLimitRemaining: 0,
                endpointType: 'list', creditCost: 0, trustedUi,
            });
            return addCorsHeaders(apiRootResponse(req.method));
        }

        // Two key states (oxjob #1697, Jason 2026-10-15): a key an AI agent asked for works only once its person has
        // clicked the emailed activation link. Until then it is refused here, with the way out, before any budget.
        if (activationPending) {
            logAnalytics({
                ctx, env, apiKey, req, url, scope: 'not_activated',
                responseTime: Date.now() - startTime,
                statusCode: 403, rateLimit: 0, rateLimitRemaining: 0, creditCost: 0,
            });
            return json(403, { error: "Forbidden", code: "key_not_activated", message: KEY_NOT_ACTIVATED_MESSAGE });
        }

        // A plan gate is a 403, like the changefile and snapshot gates below: 429 means "slow down", so clients
        // (pyalex, our own retry advice, the export worker) retried a refusal no wait can lift (oxjob #1850).
        const protectedParamCheck = checkProtectedParams(url, hasValidApiKey, userPlan);
        if (!protectedParamCheck.valid) {
            const errorResponse = json(403, {
                error: "Plan upgrade required",
                message: protectedParamCheck.error
            });

            // Log 403 plan-restriction error
            logAnalytics({
                ctx,
                env,
                apiKey,
                req,
                url,
                scope: 'main',
                responseTime: Date.now() - startTime,
                statusCode: 403,
                rateLimit: 0,
                rateLimitRemaining: 0
            });

            return errorResponse;
        }

        // Keyless cursor paging past the first page needs a free key (oxjob #1682; see src/cursorGate.ts).
        // Gated before the rate limiter, so a refused page burns no credits and never reaches ES.
        if (isKeylessCursorPage(url, hasValidApiKey, trustedUi)) {
            const errorResponse = json(401, KEYLESS_CURSOR_ERROR);
            logAnalytics({
                ctx,
                env,
                apiKey,
                req,
                url,
                scope: 'main',
                responseTime: Date.now() - startTime,
                statusCode: 401,
                rateLimit: 0,
                rateLimitRemaining: 0,
            });
            return errorResponse;
        }

        // Search-text VOLUME gate (oxjob #340). Reject free-tier requests whose
        // `search=` value is pathologically long (pasted abstracts / LLM-agent
        // prompts / the 2026-05-05 "ray" essay-OR shape) — intrinsic ES `took`
        // is driven by scored-text volume, not Boolean count. Exempts paid plans
        // + the unforgeable #338 trustedUi token; keys ONLY on the search value
        // length (filter-pipe OR-of-IDs is cheap and untouched). Gated here,
        // before the rate limiter, so a rejected request burns no credits and
        // never reaches ES. See src/searchVolumeGate.ts.
        if (req.method !== "POST") {
            const volume = checkSearchVolume(url, {
                hasValidApiKey,
                plan: userPlan,
                trustedUi,
                paidPlans: ENTERPRISE_PLANS,
            });
            if (volume.gated) {
                const errorResponse = new Response(JSON.stringify({
                    error: "Search query too long",
                    error_source: "openalex-api-proxy",
                    message: searchVolumeMessage(volume.length),
                }), {
                    status: 400,
                    headers: {
                        "Content-Type": "application/json",
                        "x-openalex-edge-reject": "search_volume",
                        ...Object.fromEntries(getCorsHeaders()),
                    },
                });
                logAnalytics({
                    ctx, env, apiKey, req, url, scope: 'main',
                    responseTime: Date.now() - startTime,
                    statusCode: 400, rateLimit: 0, rateLimitRemaining: 0,
                });
                return errorResponse;
            }
        }

        // Requests for the content worker: content.openalex.org/X goes to it as /X, and so does api.openalex.org/content/X
        // (any case: the same test routes it below). Decided once, here, so the daily-sync gates below judge the very path
        // the content branch forwards; they used to judge only the raw path, so /content/changefiles/<date>/<file>
        // reached the download with no key (oxjob #1762).
        const isContentRequest = url.hostname === 'content.openalex.org' || /^\/content(\/|$)/i.test(url.pathname);
        const contentPath = url.hostname === 'content.openalex.org' ? url.pathname : url.pathname.replace(/^\/content/i, '');
        const dailySyncGatedPaths = isContentRequest ? [url.pathname, contentPath] : [url.pathname];

        // Changefile downloads are daily sync: a valid API key on a plan in ENTERPRISE_PLANS.
        // Gated here (before the rate limiter) so rejected requests don't consume credits.
        if (dailySyncGatedPaths.some(isChangefileDownloadPath)) {
            if (!hasValidApiKey) {
                return json(401, {
                    error: "API key required",
                    message: `Changefile downloads need an API key; they are ${DAILY_SYNC_PLANS}`
                });
            }
            if (!userPlan || !ENTERPRISE_PLANS.has(userPlan)) {
                return json(403, {
                    error: "Plan upgrade required",
                    message: `Changefile downloads are ${DAILY_SYNC_PLANS}`
                });
            }
        }

        // Daily-snapshot credentials are daily sync: a valid API key on a plan in ENTERPRISE_PLANS.
        // Gated here (before the rate limiter) so rejected requests don't consume credits.
        if (dailySyncGatedPaths.some(isSnapshotCredentialsPath)) {
            if (!hasValidApiKey) {
                return json(401, {
                    error: "API key required",
                    message: `Daily snapshot credentials need an API key; they are ${DAILY_SYNC_PLANS}`
                });
            }
            if (!userPlan || !ENTERPRISE_PLANS.has(userPlan)) {
                return json(403, {
                    error: "Plan upgrade required",
                    message: `Daily snapshot access is ${DAILY_SYNC_PLANS}`
                });
            }
        }

        // Handle /rate-limit endpoint
        if (normalizedPath === 'rate-limit') {
            // Support ?fresh=1 to bypass cache (used after purchase redirect)
            if (apiKey && url.searchParams.get('fresh') === '1') {
                API_KEY_CACHE.delete(apiKey);
                const freshAuth = await checkApiKey(apiKey, env);
                if (freshAuth.valid) {
                    onetimeCreditsBalance = freshAuth.onetimeCreditsBalance ?? 0;
                    onetimeCreditsExpiresAt = freshAuth.onetimeCreditsExpiresAt;
                }
            }
            const perSecond = perSecondLimitsBody(perSecondLimitFor(maxCreditsPerDay, keyAccountIds, env.HIGH_RPS_ACCOUNTS),
                userPlan !== null && ENTERPRISE_PLANS.has(userPlan), hasValidApiKey);
            return await handleRateLimitEndpoint(req, env, apiKey, hasValidApiKey, maxCreditsPerDay, isGrandfathered, onetimeCreditsBalance, onetimeCreditsExpiresAt, creditsBucket, perSecond);
        }

        // rerank (oxjob #1521): `rerank=true` in the URL, or `"rerank": true` in a POST body (the
        // OQL door). It adds RERANK_CREDITS to the request's price. While the search-health ladder
        // is at YELLOW or above it is dropped instead, so rerank never adds load to a struggling
        // cluster; the request then runs in its normal order at the normal price.
        let rerankAsked = isRerank(url.searchParams);
        let rewrittenPostBody: string | null = null;
        // The POST body, parsed once: for rerank here and for the sync-field gate (oxjob #1689) below. A non-empty body
        // must be a JSON object in UTF-8, or it is refused here, uncharged. It used to be forwarded as is with nothing
        // priced or gated, yet the origin's get_json also reads UTF-16/32 JSON and NaN, so such a body could carry an
        // unpriced rerank or an unchecked sync filter (oxjob #1762). The origin's POST routes take only JSON objects.
        let postBody: unknown = null;
        if (req.method === "POST") {
            const text = await req.clone().text();
            if (text.trim() !== "") {
                try { postBody = JSON.parse(text); } catch { /* refused just below */ }
                if (!postBody || typeof postBody !== "object" || Array.isArray(postBody)) {
                    logAnalytics({
                        ctx, env, apiKey, req, url, scope: 'main',
                        responseTime: Date.now() - startTime,
                        statusCode: 400, rateLimit: 0, rateLimitRemaining: 0,
                    });
                    return json(400, {
                        error: "Invalid request body",
                        message: 'A POST body must be a JSON object in UTF-8, such as ' + (normalizedPath === 'references/check'
                            ? '{"references": ["Piwowar H, et al. The state of OA. PeerJ 2018;6:e4375."]}.'
                            : '{"oql": "works where year is 2025"}.'),
                    });
                }
            }
        }
        // A shed is told to the origin (RERANK_SHED_HEADER), which answers meta.reranked false with rerank_reason
        // "search_busy", and logged (analytics double9), so it no longer looks like rerank was never asked (oxjob #2003).
        let rerankShed = false;
        if (bodyAsksRerank(postBody)) rerankAsked = true;
        if (rerankAsked && cachedHealthLevel(env) >= 1) {
            url.searchParams.delete('rerank');
            if (bodyAsksRerank(postBody)) {
                const parsed = postBody as Record<string, unknown>;
                delete parsed.rerank;
                rewrittenPostBody = JSON.stringify(parsed);
            }
            rerankAsked = false;
            rerankShed = true;
            markRerankShed(req);
        }

        // Sync filters through OQL/OQO (oxjob #1689; see syncGate.ts): armed for a caller without a paid plan whose
        // OQL/OQO could name one, and checked once the origin answers, against the engine's own translation.
        const oqlText = requestOqlText(url.searchParams, postBody);
        const syncGateArmed = oqlText !== null && mightNameSyncField(oqlText)
            && !(userPlan !== null && ENTERPRISE_PLANS.has(userPlan));

        // Only the website token says a request came from openalex.org; an Origin or Referer is forgeable
        // and stopped counting on 2026-10-15 (oxjobs #1691, #1692).
        // Classify endpoint and determine credit cost
        const classification = classifyEndpoint(url.pathname, url.searchParams, { websiteFacet: trustedUi, method: req.method });
        // Grandfathered users get search at 1 credit instead of 10; rerank adds RERANK_CREDITS for everyone
        const creditCost = ((isGrandfathered && classification.type === 'search') ? 1 : classification.creditCost)
            + rerankCredits(classification.type, rerankAsked);

        // /query/text runs a model on our account, so it needs the caller's own key (no shared anonymous pool),
        // checked before anything is held (oxjob #1494).
        if (classification.type === 'query_text' && !hasValidApiKey) {
            return json(401, {
                error: "API key required",
                message: "Writing a query from plain words uses a language model and needs your own API key. Get one free at https://openalex.org/users, then send it as an \"Authorization: Bearer YOUR_KEY\" header.",
            });
        }
        // Gate: /query/text answers the accounts listed in QUERY_TEXT_ACCOUNTS (user or org ids, comma-separated; `*` =
        // every valid key, since 2026-10-20); anyone else gets a free 403.
        if (classification.type === 'query_text' && !queryTextAllowed(env.QUERY_TEXT_ACCOUNTS, keyAccountIds)) {
            return json(403, {
                error: "Not available yet",
                message: "Writing queries from plain words is in testing and not open yet. Nothing was charged.",
            });
        }

        // The same two gates for POST /references/check (oxjob #3401), the only method that gets this far.
        if (classification.type === 'reference_check') {
            if (!hasValidApiKey) {
                return json(401, {
                    error: "API key required",
                    message: "Checking references needs your own API key. Get one free at https://openalex.org/users, then send it as an \"Authorization: Bearer YOUR_KEY\" header.",
                });
            }
            if (!queryTextAllowed(env.REFERENCE_CHECK_ACCOUNTS, keyAccountIds)) {
                return json(403, {
                    error: "Not available",
                    message: "The reference check isn't available right now. Nothing was charged.",
                });
            }
            // It runs title searches for the caller, so it stops while search is struggling: ORANGE or RED, which last at
            // least five minutes (searchHealth.ts).
            if (cachedHealthLevel(env) >= 2) {
                logAnalytics({
                    ctx, env, apiKey, req, url, scope: 'reference_check',
                    responseTime: Date.now() - startTime,
                    statusCode: 503, rateLimit: 0, rateLimitRemaining: 0,
                    endpointType: classification.type, creditCost: 0,
                });
                const resp = json(503, {
                    error: "Service unavailable",
                    message: "OpenAlex search is under heavy load, so references can't be checked right now. Nothing was charged. Try again in a few minutes.",
                    reason: "search_overloaded",
                });
                resp.headers.set("Retry-After", "300");
                return resp;
            }
        }

        // ANON-SEARCH LADDER enforcement (oxjob #521 WS-3 Phase 1; see the
        // comment at the top of the file and searchHealth.ts). Website traffic (trustedUi)
        // is carved out, and so are verified AI assistants (oxjob #1686): each of their searches is a
        // person asking claude.ai or ChatGPT, and they already spend a budget of their own (about
        // 0.5% of what the ladder sheds on a bad day, so the carve-out costs the cluster nothing).
        // Not code run in Anthropic's cloud, which has the same budget but reached 25% of ES time on
        // 23 Dec 2026: it is rationed in a pool of its own, at the same rates.
        // Scope: /works search only — the recurring saturation driver. Search on
        // other entities (/authors, /sources, …) is not gated by the ladder.
        // Runs BEFORE the credits DO, so rejected requests are edge-cheap and
        // never charged. Untouched: keyed clients, the GUI, autocomplete (cheap
        // 'list'), singleton/list, semantic (already 1/s capped).
        // Any spelling of /works (/entities/works, /v2/works) is a works search (oxjob #1886).
        const cloudCode = verifiedAssistant && isAnthropicCloudCode(req.headers.get("CF-Connecting-IP"), req.headers.get("User-Agent"));
        if (!apiKey && !trustedUi && (!verifiedAssistant || cloudCode) && classification.type === 'search' && entityFamily(normalizedPath)?.family === "works") {
            const verdict = await checkAnonSearchBudget(env, ctx, cloudCode ? 'cloud-code' : 'keyless', anonSearchCost(url));
            if (!verdict.ok) {
                const statusCode = verdict.statusCode ?? 503;
                const retryAfter = verdict.retryAfter ?? 60;
                logAnalytics({
                    ctx, env, apiKey, req, url,
                    scope: 'anon-search-ladder',
                    responseTime: Date.now() - startTime,
                    statusCode,
                    rateLimit: maxCreditsPerDay,
                    rateLimitRemaining: 0,
                    endpointType: classification.type,
                    creditCost: 0,
                    trustedUi
                });
                const body = statusCode === 503 ? {
                    error: "Search temporarily unavailable",
                    message: "Anonymous search is paused while the search cluster recovers from heavy load. " +
                        "Please retry shortly, or use a free API key for uninterrupted access: https://openalex.org/rest-api.",
                } : {
                    error: "Rate limit exceeded",
                    message: "Anonymous search is temporarily rate-limited while the search cluster is under elevated load. " +
                        `Please retry in ${retryAfter}s, or use a free API key for uninterrupted access: https://openalex.org/rest-api.`,
                    retryAfter,
                };
                const resp = json(statusCode, body);
                const headers = new Headers(resp.headers);
                headers.set("Retry-After", String(retryAfter));
                return new Response(resp.body, { status: statusCode, headers });
            }
        }

        // Use unified credits-based rate limiting
        const scope = "credits";
        const ip = req.headers.get("CF-Connecting-IP");
        // A verified assistant's budget is its own (oxjob #1686): it never spends, or is blocked by, the
        // ordinary keyless budget of the IP it shares.
        // Ordinary keyless budgets are per network, not per address (oxjob #1692): an IPv6 /64 belongs to
        // one household or device and holds 2^64 addresses, so per address it bought a fresh budget per
        // request (14 Oct: 1,123 /64s took 3.33M credits over 39K addresses). IPv4 stays per address.
        // A key spends from its person's bucket (creditsBucketFor; oxjobs #1697, #1725): one day per person, whichever
        // of their keys they use and however often they rotate it.
        // creditsBucket is set only for a key that validated (an invalid one on a changefiles listing was cleared above).
        const identifier = creditsBucket || (verifiedAssistant ? ip : networkOf(ip) ?? ip) || "anon";
        const rateLimitKey = verifiedAssistant ? `${scope}:verified-assistant:${identifier}` : `${scope}:${identifier}`;
        // This budget's own reset time of day (oxjob #3584; dailyReset.ts), from its unsplit name.
        const resetMinute = resetMinuteOf(rateLimitKey);

        // oxjob #521 follow-up: tiered per-second cap. Free/anonymous clients burst
        // far above sustainable rates during saved-search batches (peaks of 100-700/s
        // observed in the 2026-06-27 incidents); paid plans get more headroom. 50/s
        // still exceeds every paid plan's daily budget, so it only smooths burst
        // spikes, never caps daily throughput. Thresholds mirror the daily credit
        // ceilings: paid (>10k) 50/s, free-registered (10k) 30/s, anon (default 1k)
        // and throttled plans (max=0) 10/s. 2026-07-01: anon dropped 30→10/s — anon
        // is the dominant diffuse load during search-saturation incidents; the 10/s
        // per-IP cap reins in the heavy-hitter anon IPs without touching keyed clients.
        // 2026-10-14: verified AI assistants (5M a day, oxjob #1686) land on 50/s through the same rule.
        // 2026-10-15: keys of accounts listed in HIGH_RPS_ACCOUNTS get their own cap instead, default 500/s: the
        // website's server-rendering key (oxjob #1689; see highRps.ts).
        const tierPerSecond = perSecondLimitFor(maxCreditsPerDay, keyAccountIds, env.HIGH_RPS_ACCOUNTS);
        // The Claude connector, calling with a person's own key (oxjob #4119; connector.ts): higher per-second limits in
        // a lane of its own, and a call over them waits here for its turn.
        const connector = hasValidApiKey && !trustedUi && isConnector(req.headers.get(CONNECTOR_HEADER), env.CONNECTOR_TOKEN);
        const perSecondLimit = connector ? Math.max(tierPerSecond, CONNECTOR_PER_SECOND) : tierPerSecond;
        let waitedMs = 0;
        const connectorTurn = () => connector ? { lane: 'connector', maxWaitMs: Math.max(0, CONNECTOR_MAX_WAIT_MS - waitedMs) } : {};
        const waitForTurn = async (waitMs: number | undefined) => {
            if (!waitMs) return;
            const from = Date.now();
            await new Promise((resolve) => setTimeout(resolve, Math.ceil(waitMs)));
            waitedMs += Date.now() - from;
            setRequestWaited(req, waitedMs);
        };
        // A cap past one object's pace spreads the key over several, each with its share of the cap and the day
        // (bucketSharesFor; oxjob #2039). Only HIGH_RPS_ACCOUNTS caps are that high, so only our own service keys spread:
        // their headers show one share, /rate-limit reads the unspread bucket, and the per-key semantic and boolean gates
        // run per share. Never a key with prepaid credit: its writeback claims from the one object.
        const shares = onetimeCreditsBalance > 0 ? 1 : bucketSharesFor(perSecondLimit);
        const limit = Math.floor(maxCreditsPerDay / shares);

        // Check rate limit using Durable Object
        const id = env.RATE_LIMITER.idFromName(shares > 1 ? `${rateLimitKey}#${Math.floor(Math.random() * shares)}` : rateLimitKey);
        const limiter = env.RATE_LIMITER.get(id);

        // The private enforcement list (oxjob #1692; see enforcementList.ts). Keyless entries match keyless traffic;
        // free_keys entries (oxjob #1725) match free keys by account, so free accounts run as one client share one
        // free day and one semantic search a second. Paid plans, prepaid balances, org keys, the website and verified
        // assistants are never matched. In shadow it records what an entry would refuse (ENFORCE_AE), changing nothing.
        const freeAccount = keyUserId && !trustedUi && !verifiedAssistant
            && isFreeSemanticCaller(hasValidApiKey, userPlan, onetimeCreditsBalance, isGrandfathered, maxCreditsPerDay) ? keyUserId : null;
        // The same free accounts, if made after the pace went live, spend their first $1 slowly (oxjob #1740).
        const firstDollarPace = firstDollarPaceFor(Boolean(freeAccount) && !connector, accountCreated, env.FIRST_DOLLAR_PACE_CREDITS);
        const enforceHit = ((!apiKey && !trustedUi && !verifiedAssistant) || freeAccount)
            ? await matchEnforcement(await loadEnforcement(env.ENFORCEMENT, Date.now()),
                apiKeysFacts(req, url.searchParams.get("mailto"), refererHostOf(req.headers.get("Referer"))), Date.now(), freeAccount)
            : null;
        let enforceSettled = false;  // logged once per request, refuse or pass
        const enforceDecision = (refuse: boolean, semanticRetryAfter?: number): Response | null => {
            enforceSettled = true;
            const why = !refuse ? null : semanticRetryAfter !== undefined ? "semantic" : enforceHit!.entry.action === "block" ? "block" : "budget";
            try {
                env.ENFORCE_AE?.writeDataPoint({
                    indexes: [enforceHit!.entry.id],
                    blobs: [enforceHit!.entry.id, enforceHit!.entry.action, enforceHit!.mode, classification.type,
                            why === "semantic" ? "refuse_semantic" : why ? "refuse" : "pass"],
                    doubles: [creditCost],
                });
            } catch { /* analytics never blocks */ }
            if (!why || enforceHit!.mode !== "enforce") return null;
            const status = why === "block" ? 403 : 429;
            logAnalytics({
                ctx, env, apiKey, req, url, scope: 'enforce',
                responseTime: Date.now() - startTime,
                statusCode: status,
                rateLimit: 0, rateLimitRemaining: 0, endpointType: classification.type, creditCost: 0,
            });
            const enforceMinute = resetMinuteOf(enforceBucket(enforceHit!));
            const resp = json(status, { error: status === 403 ? "Forbidden" : "Rate limit exceeded",
                message: enforceMessage(enforceHit!.entry, why, resetClock(enforceMinute)) });
            if (status === 429) resp.headers.set("Retry-After", String(semanticRetryAfter ?? secondsUntilReset(enforceMinute, Date.now())));
            return resp;
        };
        // A block, or a shared budget already spent today, refuses here: before the semantic ladder and every other gate,
        // so a client the list refuses takes no one else's token (#1433's note, 17 Oct).
        if (enforceHit && (enforceHit.entry.action === "block" || enforceSpent(enforceBucket(enforceHit), Date.now()))) {
            const refusal = enforceDecision(true);
            if (refusal) return refusal;
        }
        // A free-key group shares one semantic search a second (not asked once its keys are refused anyway).
        if (enforceHit?.entry.applies_to === "free_keys" && enforceHit.entry.action === "shared_budget"
            && classification.type === 'semantic' && !enforceSpent(enforceBucket(enforceHit), Date.now())) {
            try {
                const verdict = await env.RATE_LIMITER.get(env.RATE_LIMITER.idFromName(enforceBucket(enforceHit))).fetch("http://internal/check-semantic", {
                    method: "POST",
                    body: JSON.stringify({ search: semanticSearchKey(url) }),
                }).then(r => r.json() as Promise<{ success: boolean; retryAfter?: number }>);
                if (!verdict.success) {
                    const refusal = enforceDecision(true, Math.ceil(verdict.retryAfter || 1));
                    if (refusal) return refusal;
                }
            } catch (error) {
                reportError(error, { site: "enforce_semantic_do" });
            }
        }

        // SEMANTIC LADDER (oxjob #1433, Jason's yes 2026-10-17; searchHealth.ts). While semantic search is unhealthy,
        // free and anonymous semantic searches share one small budget, so a burst of free traffic can't take the vector
        // cluster down for everyone (13 and 15 Oct: one client on 8 free accounts, ≈ 80% timeouts for 4 h each).
        // Paid keys (a plan, prepaid credit, grandfathered, or more than a free key's day) and the website are never
        // rationed. At GREEN this costs nothing (cached state, no DO call). Runs before the per-key gate and the credits
        // check, so a refusal is edge-cheap and never charged.
        if (classification.type === 'semantic' && !trustedUi && isFreeSemanticCaller(hasValidApiKey, userPlan,
                onetimeCreditsBalance, isGrandfathered, maxCreditsPerDay)) {
            const verdict = await checkSemanticBudget(env, ctx);
            if (!verdict.ok) {
                const statusCode = verdict.statusCode ?? 503;
                const retryAfter = verdict.retryAfter ?? 30;
                logAnalytics({
                    ctx, env, apiKey, req, url,
                    scope: 'semantic-ladder',
                    responseTime: Date.now() - startTime,
                    statusCode,
                    rateLimit: limit,
                    rateLimitRemaining: 0,
                    endpointType: classification.type,
                    creditCost: 0,
                    trustedUi
                });
                const resp = json(statusCode, {
                    error: statusCode === 503 ? "Semantic search temporarily unavailable" : "Rate limit exceeded",
                    message: "Semantic search is under heavy load, so free and anonymous semantic searches are " +
                        `${statusCode === 503 ? "paused" : "rationed"} while it recovers. Please retry in ${retryAfter}s. ` +
                        "Nothing was charged. Paid plans are not rationed: https://openalex.org/pricing",
                    retryAfter,
                });
                const headers = new Headers(resp.headers);
                headers.set("Retry-After", String(retryAfter));
                return new Response(resp.body, { status: statusCode, headers });
            }
        }

        // One semantic search a second per client; a refetch of the same search
        // (another page size or page) within that second passes (semanticGate.ts).
        if (classification.type === 'semantic') {
            try {
                const semanticCheck = await limiter.fetch("http://internal/check-semantic", {
                    method: "POST",
                    body: JSON.stringify({ dailyLimit: limit, search: semanticSearchKey(url), ...connectorTurn() })
                }).then(res => res.json() as Promise<{ success: boolean; retryAfter?: number; waitMs?: number }>);

                if (!semanticCheck.success) {
                    const retryAfter = Math.ceil(semanticCheck.retryAfter || 1);
                    const errorResponse = new Response(JSON.stringify({
                        error: "Rate limit exceeded",
                        message: `Semantic search is limited to ${SEMANTIC_PER_SECOND} search per second. Please wait ${retryAfter}s and try again. ` +
                            `Your daily budget is not affected. Limits: ${RATE_LIMITS_DOCS}`,
                        reason: "semantic_search",
                        perSecondLimit: SEMANTIC_PER_SECOND,
                        retryAfter
                    }), {
                        status: 429,
                        headers: {
                            "Content-Type": "application/json",
                            "Retry-After": retryAfter.toString(),
                            ...Object.fromEntries(getCorsHeaders())
                        }
                    });

                    logAnalytics({
                        ctx, env, apiKey, req, url, scope,
                        responseTime: Date.now() - startTime,
                        statusCode: 429,
                        rateLimit: limit,
                        rateLimitRemaining: 0,
                        endpointType: classification.type,
                        creditCost
                    });

                    return errorResponse;
                }
                await waitForTurn(semanticCheck.waitMs);
            } catch (error) {
                // Fail-open: if DO call fails, allow the request through
                console.error("Semantic rate limit check error:", error);
                reportError(error, { site: "semantic_rate_limit_do" });
            }
        }

        // oxjob #521: throttle broad boolean searches (>5 OR/AND/NOT operators)
        // per client. These are the bursty, ES-thread-saturating queries;
        // the limit binds on the handful of high-rate senders, not interactive users.
        // Lowered from >10 to >5 (2026-06-27): the 6-10-operator cohort (cardiovascular/
        // systematic-review monitors) was slipping under the old threshold and saturating
        // the search thread pool. Interactive queries rarely exceed 5 operators.
        // 2026-07-16: valid-key clients lifted to 5 req/s; anonymous stays at 1 req/s.
        // 2026-07-24 (oxjob #677): paid plans lifted to 25 req/s — on the post-#469
        // cluster these queries mean ~150-330ms took (not seconds), and 5 req/s was
        // rejecting real production traffic from premium customers (zd#22825 and
        // two others). Worst-case single-client burst at 25 req/s
        // ≈ 4-8 concurrent mean-cost searches; the 5s ES timeout + 9s abort backstop
        // remain the pathological-query defense.
        const booleanOperators = classification.type === 'search'
            ? countBooleanOperators(url.searchParams) : 0;
        if (booleanOperators > 5) {
            const hasPaidPlan = userPlan !== null && ENTERPRISE_PLANS.has(userPlan);
            const tier = booleanSearchLimit(hasPaidPlan, hasValidApiKey);
            const connectorRate = Math.max(CONNECTOR_BOOLEAN.perSecond, tier.gateRate);  // never under the plan's own
            const { gateRate, rate: booleanRate } = connector ? { gateRate: connectorRate, rate: connectorRate } : tier;
            try {
                const booleanCheck = await limiter.fetch("http://internal/check-boolean", {
                    method: "POST",
                    body: JSON.stringify({ dailyLimit: limit, intervalMs: 1000 / gateRate, ...(connector && { burst: CONNECTOR_BOOLEAN.burst }), ...connectorTurn() })
                }).then(res => res.json() as Promise<{ success: boolean; retryAfter?: number; waitMs?: number }>);

                if (!booleanCheck.success) {
                    const retryAfter = Math.ceil(booleanCheck.retryAfter || 1);
                    const keyHint = hasPaidPlan || connector
                        ? ""
                        : hasValidApiKey
                            ? ` Member+ and Partner plans get ${booleanSearchLimit(true, true).rate} a second (https://openalex.org/pricing).`
                            : ` A free API key gets ${booleanSearchLimit(false, true).rate} a second (https://openalex.org/rest-api); Member+ and Partner plans get ${booleanSearchLimit(true, true).rate}.`;
                    const errorResponse = new Response(JSON.stringify({
                        error: "Rate limit exceeded",
                        message: `Your query uses ${booleanOperators} boolean operators (OR/AND/NOT). ` +
                            `Broad boolean searches are heavy for our search cluster, so searches with more ` +
                            `than 5 operators are limited to ${booleanRate} a second for this key.${keyHint} ` +
                            `Please wait ${retryAfter}s and retry, send these searches one at a time, or narrow the query ` +
                            `(fewer OR/AND/NOT terms). Your daily budget is not affected. Limits: ${RATE_LIMITS_DOCS}`,
                        reason: "broad_boolean_query",
                        perSecondLimit: booleanRate,
                        booleanOperators,
                        retryAfter
                    }), {
                        status: 429,
                        headers: {
                            "Content-Type": "application/json",
                            "Retry-After": retryAfter.toString(),
                            ...Object.fromEntries(getCorsHeaders())
                        }
                    });

                    logAnalytics({
                        ctx, env, apiKey, req, url, scope,
                        responseTime: Date.now() - startTime,
                        statusCode: 429,
                        rateLimit: limit,
                        rateLimitRemaining: 0,
                        endpointType: classification.type,
                        creditCost
                    });

                    return errorResponse;
                }
                await waitForTurn(booleanCheck.waitMs);
            } catch (error) {
                // Fail-open: if DO call fails, allow the request through
                console.error("Boolean rate limit check error:", error);
                reportError(error, { site: "boolean_rate_limit_do" });
            }
        }

        // oxjob #876 (2026-09-14): throttle filter OR-lists with >10 distinct terms on a
        // wide field (topics/concepts) to 1 req/s per client, every tier. One prepaid key
        // sweeping /works with 100-term topics.id filters (2-5s ES took each, ~7 req/s)
        // saturated every search thread on the cluster; it was a keyed list call, so
        // the boolean throttle, search pricing and the anon ladder all missed it.
        // Cost scales with distinct wide terms, not clause count — identifier OR-lists
        // (doi, openalex ids) are exempt by construction. Flat 1 req/s because at
        // ~144 thread-seconds per request even 2 req/s is a quarter of the cluster.
        const wideOr = countWideOrTerms(url.searchParams);
        if (wideOr.count > WIDE_OR_MAX_TERMS) {
            try {
                const wideOrCheck = await limiter.fetch("http://internal/check-wide-or", {
                    method: "POST",
                    body: JSON.stringify({ intervalMs: 1000, ...connectorTurn() })
                }).then(res => res.json() as Promise<{ success: boolean; retryAfter?: number; waitMs?: number }>);

                if (!wideOrCheck.success) {
                    const retryAfter = Math.ceil(wideOrCheck.retryAfter || 1);
                    const errorResponse = new Response(JSON.stringify({
                        error: "Rate limit exceeded",
                        message: `Your filter ORs ${wideOr.count} values on ${wideOr.field}. ` +
                            `Each ${wideOr.field} value matches a large share of the index, so OR-lists longer ` +
                            `than ${WIDE_OR_MAX_TERMS} terms are limited to ${WIDE_OR_PER_SECOND} request per second per client. ` +
                            `Please wait ${retryAfter}s and retry, or split the list into requests of at most ` +
                            `${WIDE_OR_MAX_TERMS} ${wideOr.field} values each. Your daily budget is not affected. ` +
                            `Limits: ${RATE_LIMITS_DOCS}`,
                        reason: "wide_or_filter",
                        perSecondLimit: WIDE_OR_PER_SECOND,
                        field: wideOr.field,
                        orTerms: wideOr.count,
                        retryAfter
                    }), {
                        status: 429,
                        headers: {
                            "Content-Type": "application/json",
                            "Retry-After": retryAfter.toString(),
                            ...Object.fromEntries(getCorsHeaders())
                        }
                    });

                    logAnalytics({
                        ctx, env, apiKey, req, url, scope: 'wide_or', // blob5 — so these 429s are countable in AE
                        responseTime: Date.now() - startTime,
                        statusCode: 429,
                        rateLimit: limit,
                        rateLimitRemaining: 0,
                        endpointType: classification.type,
                        creditCost
                    });

                    return errorResponse;
                }
                await waitForTurn(wideOrCheck.waitMs);
            } catch (error) {
                // Fail-open: if DO call fails, allow the request through
                console.error("Wide OR rate limit check error:", error);
                reportError(error, { site: "wide_or_rate_limit_do" });
            }
        }

        // Pace the reference check per account (oxjob #3401; see REFERENCES_PER_SECOND in referenceCheck.ts).
        if (classification.type === 'reference_check') {
            try {
                const paceCheck = await limiter.fetch("http://internal/check-references", {
                    method: "POST",
                    body: JSON.stringify({ intervalMs: referenceCheckIntervalMs(postBody) })
                }).then(res => res.json() as Promise<{ success: boolean; retryAfter?: number }>);

                if (!paceCheck.success) {
                    const retryAfter = Math.ceil(paceCheck.retryAfter || 1);
                    logAnalytics({
                        ctx, env, apiKey, req, url, scope: 'reference_check', // blob5 — so these 429s are countable in AE
                        responseTime: Date.now() - startTime,
                        statusCode: 429,
                        rateLimit: limit,
                        rateLimitRemaining: 0,
                        endpointType: classification.type,
                        creditCost: 0
                    });
                    const resp = json(429, {
                        error: "Rate limit exceeded",
                        message: referenceCheckPaceMessage(retryAfter),
                        reason: "reference_check",
                        retryAfter
                    });
                    resp.headers.set("Retry-After", retryAfter.toString());
                    return resp;
                }
            } catch (error) {
                // Fail-open: if DO call fails, allow the request through
                console.error("Reference check pace error:", error);
                reportError(error, { site: "reference_check_pace_do" });
            }
        }

        // A keyless contact address (mailto=) shares one budget across every IP that sends it (oxjob #1692; see
        // contactBudget.ts). An address whose day is spent is refused here, before any DO call or IP charge.
        const contact = await contactBudgetFor(url.searchParams, { apiKey, trustedUi, verifiedAssistant });
        const contactRefusal = (status: number, retryAfter: number, message: string) => {
            logAnalytics({
                ctx, env, apiKey, req, url, scope: 'contact',
                responseTime: Date.now() - startTime,
                statusCode: status,
                rateLimit: contact!.dailyLimit,
                rateLimitRemaining: 0,
                endpointType: classification.type,
                creditCost: 0,
            });
            const resp = json(status, { error: "Rate limit exceeded", message, retryAfter });
            resp.headers.set("Retry-After", String(Math.ceil(retryAfter)));
            return resp;
        };
        const contactMinute = contact ? resetMinuteOf(contact.bucket) : 0;
        if (contact && contactSpent(contact.bucket, Date.now())) {
            return contactRefusal(429, secondsUntilReset(contactMinute, Date.now()), contactBudgetMessage(resetClock(contactMinute)));
        }

        let rateLimitResult: {
            success: boolean;
            retryAfter?: number;
            remaining?: number;
            onetimeRemaining?: number;
            limitType?: 'per_second' | 'daily' | 'first_dollar' | 'reserve';
            creditsUsed?: number;
            creditsRequired?: number;
            fromOnetime?: boolean;
            waitMs?: number;
        };

        // Built at call time: the top-up recheck below reruns it with the fresh prepaid balance (and a person who just
        // bought credit is no longer paced).
        // The keys of an org on a contracted daily budget share one bucket (budget_key org:<id>, users-api migration 132) but
        // each keeps its own per-second limit inside it (oxjob #2471). A person's keys share theirs, as before.
        const orgRateKey = creditsBucket?.startsWith('org:') ? apiKey : undefined;
        const rateKey = !connector ? orgRateKey : orgRateKey ? `connector:${orgRateKey}` : 'connector';
        const reserve = classification.type === 'query_text' ? queryTextReserve(limit) : undefined;  // oxjob #1660
        const checkBody = () => JSON.stringify({
            dailyLimit: limit, perSecondLimit: Math.ceil(perSecondLimit / shares), credits: creditCost, onetimeBalance: onetimeCreditsBalance,
            firstDollarPace: onetimeCreditsBalance > 0 ? 0 : firstDollarPace, rateKey, resetMinute, minBalance: reserve, ...connectorTurn(),
        });
        try {
            rateLimitResult = await limiter.fetch("http://internal/check", { method: "POST", body: checkBody() }).then(res => res.json());
        } catch (error) {
            // If DO fails, allow the request through but log the error
            console.error("Rate limiter DO error:", error);
            reportError(error, { site: "rate_limiter_do" });
            rateLimitResult = { success: true, remaining: limit, creditsUsed: creditCost, onetimeRemaining: onetimeCreditsBalance };
        }

        // Pay→usable race recovery (oxjob #409). A daily-pool-exhausted 429 with a
        // cached balance might be wrong: the user may have just bought prepaid credit
        // that this isolate's API_KEY_CACHE hasn't picked up yet (TTL ≤60s, per-isolate).
        // Re-read the balance fresh from the DB once and retry the check. Safe because
        // the failed /check above hit the "both pools exhausted" or reserve branch, which return
        // before consuming anything — so the retry can't double-charge. Throttled per
        // key so a genuinely-empty client can't hammer the DB on every blocked request.
        if (!rateLimitResult.success
            && (rateLimitResult.limitType === 'daily' || rateLimitResult.limitType === 'reserve')
            && apiKey
            && usedCachedAuth) {
            const lastRecheck = LAST_TOPUP_RECHECK.get(apiKey) ?? 0;
            if (Date.now() - lastRecheck >= TOPUP_RECHECK_TTL) {
                LAST_TOPUP_RECHECK.set(apiKey, Date.now());
                // Opportunistic cap so the throttle map can't grow unbounded per isolate.
                if (LAST_TOPUP_RECHECK.size > 10000) LAST_TOPUP_RECHECK.clear();
                API_KEY_CACHE.delete(apiKey);
                const freshAuth = await checkApiKey(apiKey, env);
                const freshOnetime = freshAuth.valid ? (freshAuth.onetimeCreditsBalance ?? 0) : onetimeCreditsBalance;
                if (freshAuth.valid && freshOnetime > onetimeCreditsBalance) {
                    onetimeCreditsBalance = freshOnetime;
                    onetimeCreditsExpiresAt = freshAuth.onetimeCreditsExpiresAt;
                    try {
                        rateLimitResult = await limiter.fetch("http://internal/check", { method: "POST", body: checkBody() })
                            .then(res => res.json());
                    } catch (error) {
                        console.error("Rate limiter DO error (post-topup recheck):", error);
                        reportError(error, { site: "rate_limiter_do_topup_recheck" });
                    }
                }
            }
        }

        // Handle rate limit exceeded
        if (!rateLimitResult.success) {
            const isPerSecond = rateLimitResult.limitType === 'per_second';
            const costUsd = creditsToUsd(creditCost);
            const dailyRemainingUsd = creditsToUsd(rateLimitResult.remaining ?? 0);
            const prepaidRemainingUsd = creditsToUsd(rateLimitResult.onetimeRemaining ?? 0);

            let message: string;
            if (isPerSecond) {
                message = `Rate limit exceeded: this key can send ${perSecondLimit} requests per second. Your daily budget is not ` +
                    `affected ($${dailyRemainingUsd} left today). Retry after ${Math.ceil(rateLimitResult.retryAfter || 1)}s. Limits: ${RATE_LIMITS_DOCS}`;
            } else if (rateLimitResult.limitType === 'first_dollar') {
                message = firstDollarMessage(creditsToUsd(firstDollarPace), rateLimitResult.retryAfter ?? 1);
            } else if (rateLimitResult.limitType === 'reserve') {
                const daily = rateLimitResult.remaining ?? 0, prepaid = rateLimitResult.onetimeRemaining ?? 0;
                message = `Questions in plain words need at least $${creditsToUsd(reserve!).toFixed(reserve! % 100 ? 4 : 2)} of budget left. You have $${creditsToUsd(daily + prepaid)} left` +
                    // one search costs 10 credits, all from one of the two
                    `${Math.max(daily, prepaid) >= 10 ? ", which still covers ordinary searches on the website, in the API and in Claude" : ""}. ` +
                    `${limit > 0 ? `Your daily budget refills at ${resetClock(resetMinute)}. ` : ""}To ask more now, add funds at https://openalex.org/pricing`;
            } else if (!apiKey) {
                // Anonymous: the exhausted budget is the free per-IP one, shared by
                // everyone behind the same NAT (an office, a campus). Say so, and say
                // the way out is the caller's OWN key — most people who hit this
                // already have one and just didn't send it (oxjob #1245: a GUI
                // "View in API" tab opened without a key while the user's battery
                // icon showed 95% left).
                message = `Insufficient budget. This request has no API key, so it counts against the free daily budget shared by everyone on your network's IP address, and that budget is used up ($${dailyRemainingUsd} remaining; resets at ${resetClock(resetMinute)}). Use your own key instead: add ?api_key=YOUR_KEY to the URL, or send it as an "Authorization: Bearer YOUR_KEY" header. Keys are free and have their own budget: https://help.openalex.org/api/authentication/ ${ASK_FOR_A_KEY}`;
            } else if (classification.type === 'query_text') {
                message = `Insufficient budget. Writing a query from plain words costs what the language model costs (usually $0.02-0.05) and needs some budget left; you have $${dailyRemainingUsd} daily budget and $${prepaidRemainingUsd} prepaid balance remaining. Daily budget resets at ${resetClock(resetMinute)}. Add funds at https://openalex.org/pricing`;
            } else if (classification.type === 'reference_check') {
                message = `Insufficient budget. Checking references needs some budget left; you have $${dailyRemainingUsd} daily budget and $${prepaidRemainingUsd} prepaid balance remaining. Daily budget resets at ${resetClock(resetMinute)}. Add funds at https://openalex.org/pricing`;
            } else if (onetimeCreditsBalance > 0) {
                message = `Insufficient budget. This request costs $${costUsd} but you have $${dailyRemainingUsd} daily budget and $${prepaidRemainingUsd} prepaid balance remaining. Daily budget resets at ${resetClock(resetMinute)}. Add funds at https://openalex.org/pricing`;
            } else {
                message = `Insufficient budget. This request costs $${costUsd} but you only have $${dailyRemainingUsd} remaining. Resets at ${resetClock(resetMinute)}. Need more? Add funds at https://openalex.org/pricing`;
            }

            const errorResponse = new Response(JSON.stringify({
                error: "Rate limit exceeded",
                message,
                reason: isPerSecond ? "requests_per_second"
                    : rateLimitResult.limitType === 'first_dollar' ? "first_dollar"
                    : rateLimitResult.limitType === 'reserve' ? "question_reserve" : "daily_budget",
                ...(isPerSecond ? { perSecondLimit } : {}),
                retryAfter: rateLimitResult.retryAfter,
                // New USD fields
                costUsd,
                dailyRemainingUsd,
                prepaidRemainingUsd,
                // Legacy credit fields (kept for backward compat during transition)
                creditsRequired: creditCost,
                creditsRemaining: rateLimitResult.remaining,
                onetimeCreditsRemaining: rateLimitResult.onetimeRemaining ?? 0
            }), {
                status: 429,
                headers: {
                    "Content-Type": "application/json",
                    "Retry-After": Math.ceil(rateLimitResult.retryAfter || 1).toString(),
                    // New USD headers
                    "X-RateLimit-Limit-USD": creditsToUsd(limit).toString(),
                    "X-RateLimit-Remaining-USD": dailyRemainingUsd.toString(),
                    "X-RateLimit-Prepaid-Remaining-USD": prepaidRemainingUsd.toString(),
                    "X-RateLimit-Cost-Required-USD": costUsd.toString(),
                    // Legacy headers (kept for backward compat during transition)
                    "X-RateLimit-Limit": limit.toString(),
                    "X-RateLimit-Remaining": (rateLimitResult.remaining ?? 0).toString(),
                    "X-RateLimit-Onetime-Remaining": (rateLimitResult.onetimeRemaining ?? 0).toString(),
                    "X-RateLimit-Credits-Required": creditCost.toString(),
                    "X-RateLimit-Reset": secondsUntilReset(resetMinute, Date.now()).toString(),
                    ...Object.fromEntries(getCorsHeaders())
                }
            });

            // Log 429 error
            logAnalytics({
                ctx,
                env,
                apiKey,
                req,
                url,
                scope: rateLimitResult.limitType === 'first_dollar' ? 'first-dollar' : scope,  // oxjob #1740
                responseTime: Date.now() - startTime,
                statusCode: 429,
                rateLimit: limit,
                rateLimitRemaining: rateLimitResult.remaining ?? 0,
                endpointType: classification.type,
                creditCost
            });

            return errorResponse;
        }

        await waitForTurn(rateLimitResult.waitMs);

        // Errors are free (oxjob #863): a refusal made at the edge after /check gives the up-front charge back, as the
        // origin's errors, the 504 and the sync-field refusal do. The F1 and URL-length 400s and the content-key 401 used
        // to keep it, so `&limit=1` was charged without the origin ever being asked (oxjob #1762).
        const refundCharge = () => settleCredits(limiter, {
            charged: creditCost, actual: 0, dailyLimit: limit, onetimeBalance: onetimeCreditsBalance,
            remaining: rateLimitResult.remaining ?? 0, onetimeRemaining: rateLimitResult.onetimeRemaining ?? 0, resetMinute,
        });

        // The IP's budget allowed it; now the contact address's shared one (fails open, like the IP check).
        if (contact) {
            try {
                const verdict = await env.RATE_LIMITER.get(env.RATE_LIMITER.idFromName(contact.bucket)).fetch("http://internal/check", {
                    method: "POST",
                    body: JSON.stringify({ dailyLimit: contact.dailyLimit, perSecondLimit: CONTACT_PER_SECOND, credits: creditCost, resetMinute: contactMinute }),
                }).then(r => r.json() as Promise<{ success: boolean; retryAfter?: number; limitType?: string }>);
                if (!verdict.success) {
                    if (verdict.limitType === 'per_second') {
                        return contactRefusal(429, verdict.retryAfter ?? 1,
                            `Rate limit exceeded: keyless requests naming this mailto address share ${CONTACT_PER_SECOND} requests per second across every network that sends them. Please slow down, or use a free API key: https://help.openalex.org/api/authentication/`);
                    }
                    markContactSpent(contact.bucket, Date.now());
                    return contactRefusal(429, secondsUntilReset(contactMinute, Date.now()), contactBudgetMessage(resetClock(contactMinute)));
                }
            } catch (error) {
                reportError(error, { site: "contact_budget_do" });
            }
        }

        // An enforcement-list shared budget (shadow counts in its own bucket, so shadow numbers are real numbers).
        // A free request (0 credits) passes without asking the budget's object (oxjob #1831): its answer to a 0-credit
        // /check is always yes (it refuses only when fewer credits remain than asked, and its per-second answer is not a
        // refusal here). Every keyless IP of an entry shares that ONE object, so a bulk run of free lookups behind one
        // entry sent it every request until it answered "overloaded", and each such error was a free pass anyway. The
        // spent mark checked above still refuses free requests once this isolate has seen the day spent, as before.
        if (enforceHit && !enforceSettled && creditCost === 0) {
            enforceDecision(false);  // records the pass the object would have given, and settles the request
        }
        if (enforceHit && !enforceSettled) {
            const bucket = enforceBucket(enforceHit);
            try {
                const verdict = await env.RATE_LIMITER.get(env.RATE_LIMITER.idFromName(bucket)).fetch("http://internal/check", {
                    method: "POST",
                    body: JSON.stringify({ dailyLimit: enforceDailyLimit(enforceHit.entry), perSecondLimit: 1000, credits: creditCost,
                        resetMinute: resetMinuteOf(bucket) }),
                }).then(r => r.json() as Promise<{ success: boolean; limitType?: string }>);
                const refuse = !verdict.success && verdict.limitType !== 'per_second';
                if (refuse) markEnforceSpent(bucket, Date.now());
                const refusal = enforceDecision(refuse);
                if (refusal) return refusal;
            } catch (error) {
                reportError(error, { site: "enforce_budget_do" });
            }
        }

        // Route content.openalex.org/* OR /content/* to content worker (isContentRequest, decided above the plan gates)
        // /query/text goes to the query writer Worker, through this same block: one entry credit at /check, then
        // settled to the X-Credits-Cost it reports (oxjob #1494).
        const isQueryText = classification.type === 'query_text';
        // /references/check goes to the reference checker Worker the same way (oxjob #3401; see referenceCheck.ts).
        const isReferenceCheck = classification.type === 'reference_check';
        // The Profile Doctor (oxjob #2055) also answers through this block: 0 credits at /check, then settled in either
        // direction to what the app says (holds for new fixes, the rest of a hold back once a fix is priced).
        const isProfileFix = classification.type === 'profile_fix';

        if (isContentRequest || isQueryText || isReferenceCheck || isProfileFix) {
            let contentResponse: Response;
            if (isProfileFix) {
                if (!env.AUTHOR_FIXES_URL) {
                    contentResponse = new Response(JSON.stringify({ error: "The Profile Doctor isn't available on this server." }),
                        { status: 503, headers: { "Content-Type": "application/json" } });
                } else {
                    try {
                        contentResponse = await fetch(await authorFixesRequest(req, env.AUTHOR_FIXES_URL, {
                            authorization: authorizationToForward(req.headers.get("Authorization"), apiKey, hasValidApiKey),
                            creditsRemaining: creditsRemainingForOrigin(rateLimitResult.remaining, rateLimitResult.onetimeRemaining),
                            env,
                        }));
                    } catch (error) {
                        console.error("Profile Doctor call failed:", error);
                        reportError(error, { site: "author_fixes" });
                        contentResponse = new Response(JSON.stringify({ error: "The Profile Doctor didn't answer; nothing was charged. Try again in a moment." }),
                            { status: 502, headers: { "Content-Type": "application/json" } });
                    }
                }
            } else if (isQueryText) {
                if (!env.QUERY_WRITER) {
                    contentResponse = new Response(JSON.stringify({ error: "Writing queries from plain words isn't available on this server yet." }),
                        { status: 503, headers: { "Content-Type": "application/json", "X-Credits-Cost": "0" } });
                } else {
                    try {
                        contentResponse = await env.QUERY_WRITER.fetch(withoutConnectorHeader(queryWriterRequest(url, req, keyUserId, keyOrgId)));
                    } catch (error) {
                        console.error("Query writer call failed:", error);
                        reportError(error, { site: "query_writer" });
                        contentResponse = new Response(JSON.stringify({ error: "The query writer failed; nothing was charged. Try again in a moment." }),
                            { status: 502, headers: { "Content-Type": "application/json", "X-Credits-Cost": "0" } });
                    }
                }
            } else if (isReferenceCheck) {
                if (!env.REFERENCE_CHECKER) {
                    contentResponse = new Response(JSON.stringify({ error: "Checking references isn't available on this server yet." }),
                        { status: 503, headers: { "Content-Type": "application/json" } });
                } else {
                    const running = (forMs: number) => limiter
                        .fetch("http://internal/references-running", { method: "POST", body: JSON.stringify({ forMs }) })
                        .catch((error) => reportError(error, { site: "references_running_do" }));
                    try {
                        await running(LONGEST_LIST_MS);
                        const answered = env.REFERENCE_CHECKER.fetch(referenceCheckRequest(url, req, {
                            userId: keyUserId, orgId: keyOrgId,
                            // The entry credit comes back in the settle, so it is still the caller's to spend.
                            creditsRemaining: creditCost + creditsRemainingForOrigin(rateLimitResult.remaining, rateLimitResult.onetimeRemaining),
                        }));
                        // Kept going when the caller hangs up, which would otherwise leave the account's next list held.
                        const ended = () => running(0);
                        ctx.waitUntil(answered.then(ended, ended));
                        contentResponse = await answered;
                    } catch (error) {
                        console.error("Reference checker call failed:", error);
                        reportError(error, { site: "reference_checker" });
                        contentResponse = new Response(JSON.stringify({ error: "The reference check failed; nothing was charged. Try again in a moment." }),
                            { status: 502, headers: { "Content-Type": "application/json" } });
                    }
                }
            } else {
            // contentPath (above the plan gates): content.openalex.org/works/X → /works/X, api.openalex.org/content/X → /X

            // Content downloads require an API key (but allow root docs endpoint)
            const isContentDownload = /^\/works\//i.test(contentPath);
            if (isContentDownload && !hasValidApiKey) {
                await refundCharge();
                return json(401, {
                    error: "API key required",
                    message: "Content downloads require an API key. Get one free at https://openalex.org/users"
                });
            }

            const contentUrl = new URL(url);
            contentUrl.pathname = contentPath;
            const contentReq = withoutConnectorHeader(new Request(contentUrl, req));

            contentResponse = await env.CONTENT_WORKER.fetch(contentReq);
            }

            // Query text and the reference check settle in both directions to their Worker's price (settleCredits: /charge past the entry
            // credit, /refund below it; errors are free). An overrun past the caller's balance lands on the daily
            // counter, never on prepaid: we absorb it (Jason, 2026-10-11, oxjob #1494).
            // Content: check if the worker returned a different credit cost (e.g., 1 for 404) and refund.
            // The worker can lower the price, never raise it past what was charged: it prices a HEAD at 100 too, which
            // the proxy charges 0 (oxjob #1886), and the headers must say what was charged.
            const actualCostHeader = contentResponse.headers.get(ORIGIN_COST_HEADER);
            const actualCost = isProfileFix
                ? profileFixCredits(contentResponse.status, actualCostHeader, contentResponse.headers.get(ORIGIN_REFUND_HEADER))
                : isQueryText
                ? actualCreditCost(contentResponse.status, creditCost, actualCostHeader)
                : isReferenceCheck
                ? referenceCheckCredits(contentResponse.status, creditCost, actualCostHeader)
                : Math.min(creditCost, originPrice(actualCostHeader, creditCost));
            let adjustedRemaining = rateLimitResult.remaining ?? 0;

            // Refund credits if actual cost < charged cost
            let adjustedOnetimeRemaining = rateLimitResult.onetimeRemaining ?? 0;
            if (isQueryText || isReferenceCheck || isProfileFix) {
                ({ remaining: adjustedRemaining, onetimeRemaining: adjustedOnetimeRemaining } = await settleCredits(limiter, {
                    charged: creditCost, actual: actualCost, dailyLimit: limit, onetimeBalance: onetimeCreditsBalance,
                    remaining: adjustedRemaining, onetimeRemaining: adjustedOnetimeRemaining, fix: isProfileFix, resetMinute,
                }));
            } else if (actualCost < creditCost) {
                const refundAmount = creditCost - actualCost;
                try {
                    const refundResult = await limiter.fetch("http://internal/refund", {
                        method: "POST",
                        body: JSON.stringify({ dailyLimit: limit, credits: refundAmount, onetimeBalance: onetimeCreditsBalance, resetMinute })
                    }).then(res => res.json() as Promise<{ remaining: number; onetimeRemaining: number }>);
                    adjustedRemaining = refundResult.remaining;
                    adjustedOnetimeRemaining = refundResult.onetimeRemaining;
                } catch (error) {
                    console.error("Failed to refund credits:", error);
                    reportError(error, { site: "refund_credits" });
                }
            }

            // Add rate limit headers to the response
            const newHeaders = new Headers(contentResponse.headers);
            newHeaders.delete("X-Credits-Cost"); // Remove internal headers
            newHeaders.delete(ORIGIN_REFUND_HEADER);
            // New USD headers
            newHeaders.set("X-RateLimit-Limit-USD", creditsToUsd(limit).toString());
            newHeaders.set("X-RateLimit-Remaining-USD", creditsToUsd(adjustedRemaining).toString());
            newHeaders.set("X-RateLimit-Prepaid-Remaining-USD", creditsToUsd(adjustedOnetimeRemaining).toString());
            newHeaders.set("X-RateLimit-Cost-USD", creditsToUsd(actualCost).toString());
            // Legacy headers (kept for backward compat during transition)
            newHeaders.set("X-RateLimit-Limit", limit.toString());
            newHeaders.set("X-RateLimit-Remaining", adjustedRemaining.toString());
            newHeaders.set("X-RateLimit-Onetime-Remaining", adjustedOnetimeRemaining.toString());
            newHeaders.set("X-RateLimit-Credits-Used", actualCost.toString());
            newHeaders.set("X-RateLimit-Reset", secondsUntilReset(resetMinute, Date.now()).toString());

            const finalResponse = addCorsHeaders(new Response(contentResponse.body, {
                status: contentResponse.status,
                statusText: contentResponse.statusText,
                headers: newHeaders
            }));

            // Log analytics with actual cost
            logAnalytics({
                ctx,
                env,
                apiKey,
                req,
                url,
                scope,
                responseTime: Date.now() - startTime,
                statusCode: contentResponse.status,
                rateLimit: limit,
                rateLimitRemaining: adjustedRemaining,
                endpointType: classification.type,
                creditCost: actualCost,
                trustedUi
            });

            return finalResponse;
        }

        const targetApiUrl = getTargetApiUrl(url, env);

        const forwardPath = getForwardPath(url, targetApiUrl, env);

        const openalexUrl = new URL(targetApiUrl + forwardPath);

        url.searchParams.forEach((value, key) => {
            openalexUrl.searchParams.set(key, value);
        });

        // F1 edge fast-fail (oxjob #194). Reject two high-volume client-bug
        // shapes that are guaranteed `APIQueryParamsError` 400s at the
        // elastic-api origin — `limit=` typo and raw-comma filter values — so
        // they return the same 400 ~175ms sooner without burning a gunicorn
        // worker. See src/f1Validation.ts for the rules + the SUBSET INVARIANT
        // (edge may only reject what origin would also reject). The 400 is
        // self-identifying (error_source + x-openalex-edge-reject header) so a
        // debugger sees it never reached Heroku. POST skipped (filter may be in
        // body, not the query string), matching the request-line guard below.
        if (req.method !== "POST") {
            const reason = f1Reason(openalexUrl);
            if (reason) {
                console.warn(`F1 edge reject: ${reason} ${privatePath(req, url) ?? url.pathname}`); // searchable in Better Stack (#1883)
                await refundCharge();
                return new Response(JSON.stringify({
                    error: "Invalid request rejected at the API edge",
                    error_source: "openalex-api-proxy",
                    message: f1Message(reason)
                }), {
                    status: 400,
                    headers: {
                        "Content-Type": "application/json",
                        "x-openalex-edge-reject": `f1:${reason}`,
                        ...Object.fromEntries(getCorsHeaders())
                    }
                });
            }
        }

        // Guard the HTTP request-line length. The origin runs gunicorn with
        // `--limit-request-line 8190` (its max finite value — raised from the
        // 4094 default in oxjob #373 to give OQL/long `search=` queries more
        // headroom). A longer request line is rejected with a raw HTML "400 Bad
        // Request: Request Line is too large" (and, in a transition band,
        // surfaces here as a confusing 500). Long Boolean `search=` queries and
        // long OQL `?oql=` queries hit this. Return one clear, actionable JSON
        // error instead of the raw HTML / 500. (oxjob #191.3, #373)
        // POST requests carry the query in the body, not the request line — skip
        // (OQL callers over the cap should re-submit via `POST /` with {oql}).
        if (req.method !== "POST") {
            const MAX_REQUEST_LINE_BYTES = 8190; // gunicorn --limit-request-line (max finite)
            const requestLine = `${req.method} ${openalexUrl.pathname}${openalexUrl.search} HTTP/1.1`;
            const requestLineBytes = new TextEncoder().encode(requestLine).length;
            if (requestLineBytes > MAX_REQUEST_LINE_BYTES) {
                // OQL-specific diagnostic when the over-limit query is `?oql=`:
                // the OQL execute route accepts the same query via a POST body,
                // which has no request-line cap.
                const isOql = openalexUrl.searchParams.has("oql");
                // Name the parameter that fills most of the line (a long filter
                // list is not a long 'search'). Counted as forwarded, like the line.
                let longestParam = "";
                let longestParamBytes = 0;
                openalexUrl.searchParams.forEach((value, key) => {
                    const bytes = new URLSearchParams({ [key]: value }).toString().length;
                    if (bytes > longestParamBytes) {
                        longestParam = key;
                        longestParamBytes = bytes;
                    }
                });
                const mostly = longestParamBytes * 2 > requestLineBytes ? `, mostly the '${longestParam}' value` : "";
                const message = isOql
                    ? `Your OQL query URL is ${requestLineBytes} bytes, over the ${MAX_REQUEST_LINE_BYTES}-byte limit for URLs (roughly 8 KB). This query is too long to share as a URL — submit it via POST to / with a JSON body {"oql": "..."}, which has no length limit.`
                    : `Your request URL is ${requestLineBytes} bytes, over the ${MAX_REQUEST_LINE_BYTES}-byte limit (roughly 8 KB${mostly}). Send the query as OQL in a POST body, which has no length limit, or split a large Boolean query into smaller chunks and combine the returned IDs client-side. See https://help.openalex.org/api/searching/#large-boolean-queries`;
                const errorResponse = new Response(JSON.stringify({
                    error: isOql ? "OQL query too long for URL" : "Request URL too long",
                    message
                }), {
                    status: 400,
                    headers: {
                        "Content-Type": "application/json",
                        ...Object.fromEntries(getCorsHeaders())
                    }
                });
                await refundCharge();
                return errorResponse;
            }
        }

        // For POST requests, we need to clone the request to preserve the body
        const proxyHeaders = new Headers({
            "User-Agent": "OpenAlex-Proxy/1.0",
            "Accept": req.headers.get("Accept") || "application/json",
            "Accept-Encoding": req.headers.get("Accept-Encoding") || "",
            "X-Cost-USD": creditsToUsd(creditCost).toString(),
            // What the caller has left after the up-front charge, so an origin pricing a
            // query from its plan can refuse one that won't fit before running it (oxjob #1533)
            [CREDITS_REMAINING_HEADER]: creditsRemainingForOrigin(rateLimitResult.remaining, rateLimitResult.onetimeRemaining).toString()
        });
        if (isGrandfathered) proxyHeaders.set(GRANDFATHERED_HEADER, "1");
        if (trustedUi) proxyHeaders.set(WEBSITE_HEADER, "1");
        if (rerankShed) proxyHeaders.set(RERANK_SHED_HEADER, "search_busy");
        const rerankCharged = rerankCredits(classification.type, rerankAsked);
        if (rerankCharged > 0) proxyHeaders.set(RERANK_CREDITS_HEADER, rerankCharged.toString());  // oxjob #2034

        // Only add Content-Type for POST requests
        if (req.method === "POST") {
            proxyHeaders.set("Content-Type", req.headers.get("Content-Type") || "application/json");
        }

        // Forward the caller's key so elastic-api can relay it to users-api for
        // collection resolution (oxjob #228 QA-040), whether it came as a Bearer
        // header or as ?api_key= (#283, oxjob #1505). Proxy has already validated
        // the key above; users-api re-validates by lookup.
        const forwardedAuth = authorizationToForward(
            req.headers.get("Authorization"), apiKey, hasValidApiKey);
        if (forwardedAuth) {
            proxyHeaders.set("Authorization", forwardedAuth);
        }
        setOriginKey(proxyHeaders, env, openalexUrl);

        const proxyReq = new Request(openalexUrl.toString(), {
            method: req.method,
            headers: proxyHeaders,
            body: req.method === "POST" ? (rewrittenPostBody ?? await req.clone().arrayBuffer()) : undefined
        });

        // Edge-cache the changefiles listing for 1h. /changefiles and
        // /changefiles/{date} are 0-credit discovery endpoints whose contents
        // change ~daily; caching at the edge absorbs any hammering before it
        // reaches the origin — this, not rate limiting, is what protects them now
        // that they're unlimited (zd#8865). cf.cacheTtl pins a 1h edge TTL
        // regardless of the origin's own Cache-Control (which is 4h); cacheEverything
        // caches the JSON body. The cache is keyed on the full request URL, so each
        // api_key gets its own entry — important because the listing body embeds the
        // caller's api_key in the returned download URLs, so entries must NOT be
        // shared across keys. Downloads (/changefiles/{date}/{file}) are not browse
        // paths and are never cached here.
        //
        // oxjob #521: on the normal API path, backstop the origin (which runs the 5s ES
        // query) with a 9s AbortController — set above the ES 5s soft timeout (+ API
        // overhead) so ES returns its partial first; the abort only fires on a true hang,
        // and closing the connection also cancels the upstream search on disconnect. The
        // edge-cached changefiles listing skips the signal (it must not hit the 504 path).
        const isChangefilesListing = req.method === "GET" && isChangefilesBrowse;

        // 2026-08-24 incident: /entities, /properties and /meta/entities are static
        // OQL schema metadata served by elastic-api with NO Cache-Control. Measured
        // during the incident: byte-identical across callers (no Vary, no Set-Cookie,
        // same bytes with and without Authorization), but slow — /properties is 228 KB
        // and took ~8s, /entities ~12s. The GUI fetches all three per page load, so
        // they were ~16% of api.openalex.org traffic, each holding a dyno worker for
        // seconds and starving the pool: a no-op request to `/` was taking 5.7s.
        //
        // Edge-cache them so the origin serves one per PoP per hour instead of one per
        // page load. Two details that matter:
        //   - cacheKey drops the query string. The GUI appends `mailto=`, and the
        //     response doesn't vary by caller, so without this every mailto variant
        //     would be its own entry and the hit rate would collapse.
        //   - like the changefiles listing, this skips the 9s abort (it uses 25s
        //     instead). On a cold miss a saturated origin needs longer than 9s, and a
        //     504 populates nothing — the cache would never fill and never help.
        const metadataPath = trimTrailingSlashes(url.pathname).toLowerCase();
        const isStaticMetadata = req.method === "GET"
            && (metadataPath === '/entities' || metadataPath === '/properties' || metadataPath === '/meta/entities');

        // These are public schema documents; an inbound Authorization header would
        // make Cloudflare treat the response as private and skip the cache entirely.
        // Safe to drop: the payload is identical with and without it (verified).
        if (isStaticMetadata) {
            proxyHeaders.delete("Authorization");
        }

        // 2026-08-24 incident: the GUI's corpus-count probe, and the single largest
        // consumer of Elasticsearch CPU on the platform. `/works?per-page=1&select=id`
        // asks for ONE id, but the response carries meta.count, and an unfiltered count
        // makes ES tally all ~322M works on every call. Measured in Analytics Engine:
        // 826ms of ES time per request, 10.16M ms/hour — roughly 40% of ALL ES CPU,
        // from this one query shape.
        //
        // Caching rather than rate limiting is deliberate. The load is diffuse (every
        // front-page visitor; the heaviest single IP was 0.17% of sampled anon rows),
        // so a per-client cap can't reduce the aggregate without breaking the UI for
        // individuals — and the SPA renders a logged-out 429 as the daily-credit modal,
        // so throttling would show "you've hit today's free limit" to users who spent
        // nothing. The response is identical for every caller, so caching removes the
        // load outright and still returns the right answer. 5 min of staleness on a
        // 322M counter is immaterial.
        //
        // Narrow by construction: per-page=1 + select=id is a count probe, never a real
        // data fetch. Restricted to unauthenticated callers so private-label resolution
        // (which elastic-api derives from a forwarded Authorization header) can never
        // vary a cached body — that also covers 100% of the observed load, which is
        // entirely anonymous. Only mailto is dropped from the cache key; filter, corpus
        // and data-version all stay, so distinct probes never collide.
        //
        // Probes that name a collection (`col_…`) are never cached: their count depends
        // on the collection's members and on whether it's shared by link (oxjob #646).
        // A shed rerank's answer says so (oxjob #2003), so it must not be cached for plain probes of the same URL.
        const isCountProbe = !rerankShed && isCacheableCountProbe(
            url, req.method, !!apiKey, !!req.headers.get("Authorization"),
        );

        let countProbeCacheKey = '';
        if (isCountProbe) {
            const keyParams = new URLSearchParams();
            for (const [k, v] of [...url.searchParams.entries()].sort()) {
                if (k === 'mailto') continue;
                keyParams.append(k, v);
            }
            const qs = keyParams.toString();
            countProbeCacheKey = `${url.origin}${url.pathname}${qs ? '?' + qs : ''}`;
        }

        // 2026-08-24: briefly cut to 6000 during the incident on the theory that aborting
        // sooner would free origin capacity. Reverted — the premise was wrong. Heroku +
        // gunicorn do not abandon in-flight work when the client disconnects, so a shorter
        // abort here does NOT release the dyno worker or the ES query; that request runs on
        // until it completes or Heroku's router kills it at H12 (30s), which is why the
        // origin's p99 sat at exactly 30s while the proxy was capping itself at 6s. The
        // only effect of the shorter value was failing users sooner, so it is not worth the
        // collateral. Reclaiming origin capacity has to happen at the origin (gunicorn
        // --timeout, a server-side ES timeout) or by removing load (see the caches below).
        //
        // NB: the "cancels the upstream search on disconnect" claim in the oxjob #521 note
        // above is unverified for this stack and is what led the 6s change astray. Treat it
        // as an open question, not an established behaviour, before relying on it again.
        // OQL calls wait 12 s, past the engine's own 11 s deadline (oxjob #1598; originAbort.ts)
        const abortMs = originAbortMs(oqlText);

        // Built as an if/else rather than a nested ternary: four cases is past the point
        // where a chained `?:` is reviewable, and this path runs on every proxied request.
        let fetchInit: RequestInit;
        if (isChangefilesListing) {
            fetchInit = { cf: { cacheTtl: 3600, cacheEverything: true } };
        } else if (isStaticMetadata) {
            fetchInit = {
                cf: { cacheTtl: 3600, cacheEverything: true, cacheKey: `${url.origin}${metadataPath}` },
                signal: AbortSignal.timeout(LONG_ORIGIN_ABORT_MS)
            };
        } else if (isCountProbe) {
            // Same 25s reasoning as the metadata paths: at 9s a cold miss 504s against a
            // saturated origin and the cache never populates, so the fix would do nothing.
            fetchInit = {
                cf: { cacheTtl: 300, cacheEverything: true, cacheKey: countProbeCacheKey },
                signal: AbortSignal.timeout(LONG_ORIGIN_ABORT_MS)
            };
        } else {
            proxyReq.headers.set(ORIGIN_WAIT_HEADER, String(abortMs));
            fetchInit = { signal: AbortSignal.timeout(abortMs) };
        }

        let response: Response;
        try {
            response = await fetch(
                isStaticMetadata
                    ? new Request(openalexUrl.toString(), { method: req.method, headers: proxyHeaders })
                    : proxyReq,
                fetchInit
            );
        } catch (error) {
            if (error instanceof Error && (error.name === 'TimeoutError' || error.name === 'AbortError')) {
                // Refund the credits charged at /check — the caller got no result.
                try {
                    await limiter.fetch("http://internal/refund", {
                        method: "POST",
                        body: JSON.stringify({ dailyLimit: limit, credits: creditCost, onetimeBalance: onetimeCreditsBalance, resetMinute })
                    });
                } catch (refundError) {
                    console.error("Failed to refund credits after gateway timeout:", refundError);
                    reportError(refundError, { site: "refund_credits_gateway_timeout" });
                }
                logAnalytics({
                    ctx, env, apiKey, req, url, scope,
                    responseTime: Date.now() - startTime,
                    statusCode: 504,
                    rateLimit: limit,
                    rateLimitRemaining: rateLimitResult.remaining ?? 0,
                    endpointType: classification.type,
                    creditCost
                });
                // oxjob #521 WS-3 Phase 0 (observe-only): a proxy-side 504 is an
                // origin hang — exactly the health signal the monitor exists for.
                observeSearchHealth(env, ctx, {
                    endpointType: classification.type,
                    ms: Date.now() - startTime - waitedMs,  // held by us, not slow
                    status: 504,
                    anon: !apiKey
                });
                // Worded by request type and which clock fired: a record lookup isn't a broad search (oxjob #2003)
                const timeoutMs = (isStaticMetadata || isCountProbe) ? LONG_ORIGIN_ABORT_MS : abortMs;
                return addCorsHeaders(new Response(JSON.stringify(
                    gatewayTimeoutBody(classification.type, timeoutMs, oqlText !== null)
                ), {
                    status: 504,
                    headers: { "Content-Type": "application/json", ...Object.fromEntries(getCorsHeaders()) }
                }));
            }
            throw error;
        }

        // Sync filters through OQL/OQO are a paid feature too (oxjob #1689; see syncGate.ts). checkProtectedParams
        // refuses them in a classic URL before any charge; OQL's date axes (#407, June 2026) assumed the engine enforced
        // the plan, which it didn't. So an armed request's answer is read as far as meta.x_query (the engine's own
        // translation: its classic URL and OQO) and refused with the same 403 when that names a sync field. The origin
        // has run the query by then, so the up-front charge is refunded: refusals are free, like every error (#863).
        if (syncGateArmed && response.status === 200 && response.body
            && (response.headers.get("Content-Type") || "").includes("application/json")) {
            const syncField = syncFieldInXQuery(await readXQuery(response.clone().body!));
            if (syncField) {
                response.body?.cancel().catch(() => {});
                await refundCharge();
                logAnalytics({
                    ctx, env, apiKey, req, url, scope: 'main',
                    responseTime: Date.now() - startTime,
                    statusCode: 403, rateLimit: 0, rateLimitRemaining: 0,
                    endpointType: classification.type, creditCost: 0, trustedUi,
                });
                return json(403, { error: "Plan upgrade required", message: oqlSyncMessage(syncField) });
            }
        }

        // Sampled clone for analytics body-read (oxjob #194). Must be taken
        // BEFORE response.body is consumed by the streamed `new Response(...)`
        // below — once a body stream is used, it can't be cloned. The clone
        // tees the body into two independent streams; user stream is unaffected.
        const sampledResponseForAnalytics = shouldSampleEsTook() ? response.clone() : null;

        // Settle what /check charged up front against what the request actually cost,
        // and report the settled balance in the headers so a client watching
        // X-RateLimit-Remaining sees the real number. Error responses are free (oxjob
        // #863): a 4xx/5xx gets the charge back, as on the content and 504 paths. A
        // query the origin priced from its plan (X-Credits-Cost, oxjob #1530) costs that
        // price, refunded or charged the difference either way (oxjob #1533).
        const actualCost = actualCreditCost(response.status, creditCost, response.headers.get(ORIGIN_COST_HEADER));
        const { remaining: adjustedRemaining, onetimeRemaining: adjustedOnetimeRemaining } = await settleCredits(limiter, {
            charged: creditCost,
            actual: actualCost,
            dailyLimit: limit,
            onetimeBalance: onetimeCreditsBalance,
            remaining: rateLimitResult.remaining ?? 0,
            onetimeRemaining: rateLimitResult.onetimeRemaining ?? 0,
            resetMinute,
        });

        // Return response with rate limit headers
        const newHeaders = new Headers(response.headers);
        newHeaders.delete(ORIGIN_COST_HEADER); // internal: the client sees X-RateLimit-Credits-Used
        // New USD headers
        newHeaders.set("X-RateLimit-Limit-USD", creditsToUsd(limit).toString());
        newHeaders.set("X-RateLimit-Remaining-USD", creditsToUsd(adjustedRemaining).toString());
        newHeaders.set("X-RateLimit-Prepaid-Remaining-USD", creditsToUsd(adjustedOnetimeRemaining).toString());
        newHeaders.set("X-RateLimit-Cost-USD", creditsToUsd(actualCost).toString());
        // Legacy headers (kept for backward compat during transition)
        newHeaders.set("X-RateLimit-Limit", limit.toString());
        newHeaders.set("X-RateLimit-Remaining", adjustedRemaining.toString());
        newHeaders.set("X-RateLimit-Onetime-Remaining", adjustedOnetimeRemaining.toString());
        newHeaders.set("X-RateLimit-Credits-Used", actualCost.toString());
        newHeaders.set("X-RateLimit-Reset", secondsUntilReset(resetMinute, Date.now()).toString());

        // Surface the 1h listing TTL to clients/downstream too, overriding the
        // origin's 4h Cache-Control (zd#8865).
        if (isChangefilesListing) {
            newHeaders.set("Cache-Control", "public, max-age=3600");
        }

        // An edge-cached count probe leaves Cloudflare with max-age=14400, errors too: a browser that asked for a page
        // before it existed replayed the 404 for 4 hours (oxjob #3262). Browsers keep no error; the edge's 5 min stays.
        if (isCountProbe && !response.ok) {
            newHeaders.set("Cache-Control", "no-store");
        }

        // Drop Content-Length from HEAD responses on the API path (oxjob #848).
        // The origin answers a HEAD by running the query and discarding the body,
        // so the length it reports describes *that* execution. List/search bodies
        // embed meta.db_response_time_ms (ES `took`), whose digit count moves
        // between runs, so the next GET is routinely 1-2 bytes off — two GETs of
        // the same URL disagree with each other too. Clients that treat the URL as
        // a file (DuckDB httpfs `read_json`, some crawlers) HEAD for a size, then
        // assert the GET matches it, and fail: zd#23471 / GH OpenAlex#14.
        //
        // We can't honour that contract anyway — the API ignores Range and returns
        // 200 + the whole body — so promising a length is the bug, not the drift.
        // Omitting it makes those clients fall back to a plain full download (the
        // `SET force_download=true` workaround, but automatic). Verified under
        // workerd against a mock origin that reproduces the drift: DuckDB went
        // 33/40 -> 40/40 passing, and origin GETs per read_json fell ~4x (the
        // failing path silently retries the GET several times before erroring).
        // Scoped to HEAD on this path only; the content API (early-returned
        // above) serves static R2 objects where a promised length is real.
        if (req.method === "HEAD") {
            newHeaders.delete("Content-Length");
        }

        // A keyless 200 JSON answer carries meta.notice about keys (oxjob #1686; see keylessNotice.ts). Spliced into
        // the stream, so the length changes: drop Content-Length.
        let responseBody = response.body;
        if (responseBody && wantsKeylessNotice({
            method: req.method, endpointType: classification.type, status: response.status, headers: response.headers,
            apiKey, trustedUi, verifiedAssistant,
        })) {
            responseBody = responseBody.pipeThrough(metaNoticeTransform(keylessNoticeFor(url.searchParams, creditsToUsd(limit))));
            newHeaders.delete("Content-Length");
        }

        const finalResponse = addCorsHeaders(new Response(responseBody, {
            status: response.status,
            statusText: response.statusText,
            headers: newHeaders
        }));

        // Log analytics for successful requests
        logAnalytics({
            ctx,
            env,
            apiKey,
            req,
            url,
            scope,
            responseTime: Date.now() - startTime,
            statusCode: response.status,
            rateLimit: limit,
            rateLimitRemaining: adjustedRemaining,
            endpointType: classification.type,
            creditCost: actualCost,
            trustedUi,
            responseForEsTook: sampledResponseForAnalytics
        });

        // oxjob #521 WS-3 Phase 0 (observe-only): sampled search latency/status
        // feeds the SearchHealthController state machine; singleton/list feed
        // the collateral-damage signal. Fire-and-forget — never blocks the user.
        observeSearchHealth(env, ctx, {
            endpointType: classification.type,
            ms: Date.now() - startTime - waitedMs,  // held by us, not slow
            status: response.status,
            anon: !apiKey
        });

        return finalResponse;
    }
} satisfies ExportedHandler<Env>;

// Sentry (oxjob #1685): reports an exception that escapes the handler, then rethrows it unchanged.
export default {
    fetch(req: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
        return withErrorReporting({ env, waitUntil: (p) => ctx.waitUntil(p), request: req }, "fetch",
            async () => {
                // `request` above stays the POST, so Sentry's path for a private request is /private-request (oxjob #3401).
                const unwrapped = await unwrapPrivateRequest(req);
                const res = await handler.fetch(unwrapped, env, ctx).catch((error) => {
                    // A runtime error's message can quote the URL it failed on.
                    throw isPrivateRequest(unwrapped) ? new Error(`Private request failed (${error?.name})`) : error;
                });
                if (!uiTokenRefused.has(unwrapped)) return res;
                const out = new Response(res.body, res);  // origin responses have immutable headers
                out.headers.set(UI_TOKEN_STATUS_HEADER, "refresh");
                return out;
            });
    },
} satisfies ExportedHandler<Env>;


/**
 * Collapse every repeated query parameter to its last value, in place (oxjob #1762). The last value is what the origin
 * has always run (the forwarder copies the query with searchParams.set), while URLSearchParams.get() reads the first,
 * so `?per_page=1&select=id,display_name,works_count&per_page=100&select=id,title` was priced and gated as the free
 * autocomplete shape and run as a 100-row search. With one value per key, the price, the rerank surcharge, every gate,
 * the key lookup and every forwarder read the query the origin runs. A URL without repeats is left byte for byte.
 */
export function lastValuePerParam(url: URL): void {
    const last = new Map<string, string>();  // first-seen key order, last value
    let count = 0;
    for (const [key, value] of url.searchParams) {
        last.set(key, value);
        count++;
    }
    if (last.size === count) return;
    url.search = new URLSearchParams([...last]).toString();
}

// `url` is the handler's canonical URL (lastValuePerParam), so a repeated api_key names the key the origin receives.
function getApiKeyFromRequest(req: Request, url: URL): string | null {
    const authHeader = req.headers.get("Authorization");
    if (authHeader) {
        const parts = authHeader.split(' ');
        if (parts.length === 2 && parts[0].toLowerCase() === 'bearer') {
            return parts[1];
        }
    }

    return (
        url.searchParams.get("api_key") ||
        url.searchParams.get("api-key") ||
        req.headers.get("api_key") ||
        req.headers.get("api-key") ||
        null
    );
}

// What an API key can look like: printable ASCII, no spaces (users-api issues 22 letters and digits). Anything else
// is an unknown key, decided before the database: a byte Postgres refuses (a NUL from ?api_key=%00x) made the lookup
// throw, and the catch below then failed open as a valid 100K-credit key (oxjob #1762).
const API_KEY_SHAPE = /^[\x21-\x7E]{1,256}$/;

async function checkApiKey(apiKey: string, env: Env): Promise<ApiKeyAuth> {
    if (!apiKey) return { valid: false };
    if (!API_KEY_SHAPE.test(apiKey)) return { valid: false, error: UNKNOWN_KEY_MESSAGE };

    // Check cache first
    const cached = API_KEY_CACHE.get(apiKey);
    const now = Date.now();

    if (cached && (now - cached.cachedAt) < CACHE_TTL) {
        // Every field the lookup stored (a field-by-field copy here once dropped each new one on cache hits, #1740).
        const { cachedAt: _cachedAt, ...auth } = cached;
        return {
            ...auth,
            cacheRefreshed: false
        };
    }

    // Cache miss — query Postgres via Hyperdrive
    let client: Client | null = null;

    try {
        client = new Client({ connectionString: env.HYPERDRIVE.connectionString });
        await client.connect();

        // SELECT *, not a column list: activation_pending (oxjob #1697, users-api migration 106) is read when the view
        // has it, and a Worker deployed before the migration keeps working (a named missing column would throw, and
        // this lookup fails open).
        const queryResult = await client.query("SELECT * FROM api_keys_view WHERE api_key = $1", [apiKey]);

        if (queryResult.rows.length === 0) {
            await client.end();
            const result = { valid: false, error: UNKNOWN_KEY_MESSAGE };
            API_KEY_CACHE.set(apiKey, { ...result, cachedAt: now });
            return result;
        }

        const row = queryResult.rows[0];

        // API key exists - consider it valid
        const result: ApiKeyAuth = {
            valid: true,
            maxPerDay: row.max_per_day as number,
            maxCreditsPerDay: row.max_credits_per_day as number,
            isGrandfathered: row.is_grandfathered as boolean,
            onetimeCreditsBalance: (row.onetime_credits_balance as number) ?? 0,
            onetimeCreditsExpiresAt: row.onetime_credits_expires_at ? String(row.onetime_credits_expires_at) : undefined,
            plan: (row.plan as string) ?? null,
            rateThrottled: Boolean(row.rate_throttled),
            throttleScope: (row.throttle_scope as ThrottleScope | null) ?? null,
            userId: (row.user_id as string) ?? null,
            orgId: (row.org_id as string) ?? null,
            activationPending: row.activation_pending === true,
            budgetKey: typeof row.budget_key === "string" && row.budget_key ? row.budget_key : null,
            accountCreated: row.account_created ? new Date(row.account_created as string | Date).getTime() : null,
            cacheRefreshed: true
        };

        await client.end();
        API_KEY_CACHE.set(apiKey, { ...result, cachedAt: now });
        return result;

    } catch (error) {
        // Fail-open: on DB errors, allow request with default rate limit
        console.error("Error checking API key via Hyperdrive:", error);
        reportError(error, { site: "api_key_check_hyperdrive" });
        if (client) {
            try { await client.end(); } catch { /* ignore */ }
        }
        // ...except a data exception (SQLSTATE class 22): the database answered and refused the value bound for this
        // key, so the request chose the error and it is an unknown key, not an outage (oxjob #1762). Every other
        // failure (no SQLSTATE, connection, auth, resources, Hyperdrive) still fails open, as before.
        if (isDataException(error)) return { valid: false, error: UNKNOWN_KEY_MESSAGE };
        return { valid: true, maxPerDay: 100000, maxCreditsPerDay: 100000, isGrandfathered: false, onetimeCreditsBalance: 0, plan: null, rateThrottled: false, throttleScope: null, userId: null, orgId: null };
    }
}

/** A Postgres error in SQLSTATE class 22 (data exception: e.g. 22021, a byte the encoding refuses). */
export function isDataException(error: unknown): boolean {
    const code = (error as { code?: unknown } | null)?.code;
    return typeof code === "string" && /^22[0-9A-Z]{3}$/.test(code);
}

/**
 * The statement that bills `consumed` prepaid credits. A person's keys bill the person, by id when the key has one (oxjob
 * #1725: a retired key's api_key is no longer on the users row, so a write by key string matched nothing and its prepaid
 * spend was never billed). An org key's prepaid balance is its org's monthly pool (users-api migration 132, oxjob #2471):
 * spend_org_monthly_pool adds the spend to this month's count, or starts the count again in a new month.
 */
export function prepaidWriteback(consumed: number, apiKey: string, userId: string | null, orgId: string | null): [string, unknown[]] {
    if (!userId && orgId) return ["SELECT spend_org_monthly_pool($1, $2)", [orgId, consumed]];
    return [
        `UPDATE users SET onetime_credits_balance = GREATEST(0, onetime_credits_balance - $1) WHERE ${userId ? "id" : "api_key"} = $2`,
        [consumed, userId ?? apiKey],
    ];
}

/**
 * Write back consumed one-time credits to the DB and sync with the DO.
 * Called in waitUntil() to not block requests.
 */
async function writebackOnetimeCredits(
    env: Env,
    apiKey: string,
    userId: string | null,
    orgId: string | null,
    rateLimitKey: string,
    dailyLimit: number,
    onetimeBalance: number
): Promise<void> {
    try {
        // Atomically claim consumed credits from the DO.
        // This reads the consumed count AND resets it to 0 in one serialized call,
        // preventing concurrent writebacks from reading the same value.
        const id = env.RATE_LIMITER.idFromName(rateLimitKey);
        const limiter = env.RATE_LIMITER.get(id);

        const claimResult = await limiter.fetch("http://internal/begin-writeback", {
            method: "POST",
            body: JSON.stringify({ dailyLimit, onetimeBalance })
        }).then(res => res.json() as Promise<{ consumed: number }>);

        const consumed = claimResult.consumed ?? 0;
        if (consumed <= 0) return;

        // Write consumed credits to DB. The connect is inside the try (oxjob #2471): a connection that fails after the claim
        // above restores the claimed credits too, instead of dropping them unbilled.
        const client = new Client({ connectionString: env.HYPERDRIVE.connectionString });

        try {
            await client.connect();
            const [sql, params] = prepaidWriteback(consumed, apiKey, userId, orgId);
            await client.query(sql, params);
        } catch (dbError) {
            try { await client.end(); } catch { /* ignore */ }
            // DB write failed — restore consumed credits to the DO so they aren't lost.
            // /begin-writeback already reset consumed to 0, so we must re-add.
            console.error("DB writeback failed, restoring credits to DO:", dbError);
            try {
                await limiter.fetch("http://internal/restore-consumed", {
                    method: "POST",
                    body: JSON.stringify({ dailyLimit, consumedWriteback: consumed, onetimeBalance })
                });
            } catch (restoreError) {
                // Best effort, but if it fails those credits are never billed.
                reportError(restoreError, { site: "onetime_writeback_restore", extra: { consumed } });
            }
            throw dbError; // reported by the catch below
        }

        await client.end();

        // Update the in-memory cache so subsequent requests (within the 60s TTL)
        // see the correct post-writeback balance. Without this, the stale cache
        // feeds the old (higher) balance to the DO, allowing overspend.
        const cached = API_KEY_CACHE.get(apiKey);
        if (cached && cached.onetimeCreditsBalance !== undefined) {
            cached.onetimeCreditsBalance = Math.max(0, cached.onetimeCreditsBalance - consumed);
        }

        console.log(`Writeback: ${consumed} onetime credits for key ${maskApiKey(apiKey)}`);
    } catch (error) {
        console.error("Onetime credits writeback error:", error);
        reportError(error, { site: "onetime_writeback" });
    }
}

function getCorsHeaders(): Headers {
    const headers = new Headers();
    headers.set("Access-Control-Allow-Origin", "*");
    headers.set("Access-Control-Allow-Methods", "GET, HEAD, POST, PATCH, DELETE, OPTIONS");
    headers.set("Access-Control-Allow-Headers", "Accept, Accept-Language, Accept-Encoding, Authorization, Content-Type, X-OpenAlex-UI, X-Impersonate-User");
    headers.set("Access-Control-Expose-Headers", "Cache-Control, X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Onetime-Remaining, X-RateLimit-Credits-Used, X-RateLimit-Credits-Required, X-RateLimit-Reset, X-RateLimit-Limit-USD, X-RateLimit-Remaining-USD, X-RateLimit-Prepaid-Remaining-USD, X-RateLimit-Cost-USD, X-RateLimit-Cost-Required-USD, Retry-After, Location, Content-Disposition, X-OpenAlex-UI-Token");
    return headers;
}

function addCorsHeaders(response: Response): Response {
    const newHeaders = new Headers(response.headers);
    const corsHeaders = getCorsHeaders();
    corsHeaders.forEach((value, key) => {
        newHeaders.set(key, value);
    });
    return new Response(response.body, {
        status: response.status,
        statusText: response.statusText,
        headers: newHeaders
    });
}

function getTargetApiUrl(url: URL, env: Env): string {
    const pathname = url.pathname;
    const normalizedPath = normalizePath(pathname);

    // Route /text/* to TEXT_API_URL
    if (/^text\/?/.test(normalizedPath)) {
        return env.TEXT_API_URL;
    }

    // A search on an entity list runs on the search origin, by the same definition of a search the price uses (oxjob
    // #1886). Autocomplete-shaped searches and website facets go there too: they are searches, priced lower.
    if (env.SEARCH_API_URL && isEntitySearch(pathname, url.searchParams)) {
        return env.SEARCH_API_URL;
    }

    return env.OPENALEX_API_URL;
}

function getForwardPath(url: URL, targetApiUrl: string, env: Env): string {
    const pathname = url.pathname;
    if (/^\/text\/?/i.test(pathname) && targetApiUrl === env.TEXT_API_URL) {
        return pathname;
    }

    return pathname;
}

// Enterprise-tier plans: gated access to date filters, changefile downloads, etc.
// Keep in sync with plans.py in openalex-users-api. 'member-plus' is the
// Member+ org plan (users-api migration 074, 2026-08-20) that replaced
// premium-1M for ~49 orgs; omitting it here locked them out of date filters,
// changefiles and snapshot credentials.
const ENTERPRISE_PLANS = new Set([
    'premium-1M', 'premium-2M', 'premium-5M', 'premium-10M',
    'institutional', 'institutional-1M', 'institutional-2M',
    'member-plus',
    'partner',
]);

// Who the semantic ladder rations (oxjob #1433): anonymous callers and free keys. A key is paid when it has a plan
// (other than 'throttled'), prepaid credit, a grandfathered allowance, or more than a free key's daily credits.
export function isFreeSemanticCaller(hasValidApiKey: boolean, plan: string | null, onetimeCreditsBalance: number,
                                     isGrandfathered: boolean, maxCreditsPerDay: number): boolean {
    if (!hasValidApiKey) return true;
    if (plan && plan !== 'throttled') return false;
    if (onetimeCreditsBalance > 0 || isGrandfathered) return false;
    return maxCreditsPerDay <= CONTACT_DAILY_CREDITS;
}

// Sync filters (filter or sort by updated/created date) are paid; the rule is shared with the OQL/OQO gate (syncGate.ts).
function checkProtectedParams(url: URL, hasValidApiKey: boolean, plan: string | null): { valid: boolean; error?: string } {
    if (plan !== null && ENTERPRISE_PLANS.has(plan)) return { valid: true };
    const hit = syncFieldInParams(url.searchParams);
    if (!hit) return { valid: true };
    return {
        valid: false,
        error: hit.kind === 'filter'
            ? `The "${hit.clause}" filter is ${DAILY_SYNC_PLANS}`
            : `Sorting by "${hit.clause}" is ${DAILY_SYNC_PLANS}`
    };
}

/** api.openalex.org/api-keys (oxjob #1697): GET explains, POST asks users-api for a key after the enforcement list. */
async function apiKeysRoute(req: Request, env: Env, ctx: ExecutionContext, startTime: number): Promise<Response> {
    const url = new URL(req.url);
    const log = (statusCode: number) => logAnalytics({
        ctx, env, apiKey: null, req, url, scope: 'api_keys',
        responseTime: Date.now() - startTime, statusCode, rateLimit: 0, rateLimitRemaining: 0, creditCost: 0,
    });
    if (req.method === "GET" || req.method === "HEAD") {
        log(200);
        return apiKeysHowResponse(req.method);
    }
    if (req.method !== "POST") {
        const resp = json(405, { error: "Method Not Allowed", code: "method_not_allowed", message: "POST a JSON body {\"email\": ...} to ask for a key; GET this URL for how." });
        resp.headers.set("Allow", "GET, HEAD, POST");
        return resp;
    }
    const body = await readApiKeysBody(req);
    if (!body) {
        log(413);
        return json(413, { error: "Payload Too Large", code: "body_too_large", message: "Send a small JSON body: {\"email\": \"your user's email address\"}." });
    }

    // oxjob #1692's enforcement list: a client whose keyless traffic it refuses can't mint keys by API either; the
    // website's sign-up (Turnstile) stays open to its people. Any enforce-mode match refuses, a shared_budget entry
    // too (on purpose: a pool sharing one keyless budget mustn't mint a key per member). Shadow records, passes.
    const hit = await matchEnforcement(await loadEnforcement(env.ENFORCEMENT, Date.now()),
        apiKeysFacts(req, body.email, refererHostOf(req.headers.get("Referer"))), Date.now());
    if (hit) {
        const refuse = hit.mode === "enforce";
        try {
            env.ENFORCE_AE?.writeDataPoint({
                indexes: [hit.entry.id],
                blobs: [hit.entry.id, hit.entry.action, hit.mode, "api_keys", refuse ? "refuse" : "pass"],
                doubles: [0],
            });
        } catch { /* analytics never blocks */ }
        if (refuse) {
            log(403);
            return json(403, { error: "Forbidden", code: "enforced", message: API_KEYS_ENFORCED_MESSAGE });
        }
    }

    // Attempts per network (IPv6 by /64), before users-api's database sees them: users-api's own caps count only
    // accounts created, so a flood of refused requests would otherwise all reach it (oxjob #1692). Fails open.
    const ip = req.headers.get("CF-Connecting-IP");
    try {
        const capped = env.RATE_LIMITER.get(env.RATE_LIMITER.idFromName(`apikeys:${networkOf(ip) ?? ip ?? "anon"}`));
        const check = await capped.fetch("http://internal/check", {
            method: "POST",
            body: JSON.stringify({ dailyLimit: API_KEY_ASKS_PER_NETWORK_PER_DAY, perSecondLimit: 1, credits: 1 }),
        }).then(r => r.json() as Promise<{ success: boolean; retryAfter?: number }>);
        if (!check.success) {
            log(429);
            const tooMany = json(429, { error: "Too Many Requests", code: "rate_limit_network", message: API_KEY_ASKS_REFUSED_MESSAGE });
            tooMany.headers.set("Retry-After", String(Math.ceil(check.retryAfter ?? 3600)));
            return tooMany;
        }
    } catch (error) {
        reportError(error, { site: "api_keys_ask_limit" });
    }

    try {
        const r = await fetch(await apiKeysRequest(req, body.text, env.COLLECTION_PROXY_KEY));
        log(r.status);
        const headers = new Headers(r.headers);
        headers.set("Cache-Control", "no-store");  // the answer carries a key
        return new Response(r.body, { status: r.status, headers });
    } catch {
        log(502);
        return json(502, { error: "Bad Gateway", code: "unavailable", message: "Keys can't be requested right now. Try again in a minute, or sign up at https://openalex.org/signup." });
    }
}

function refererHostOf(referer: string | null): string | null {
    if (!referer) return null;
    try { return new URL(referer).hostname.toLowerCase(); } catch { return null; }
}

function json(status: number, data: unknown): Response {
    const headers = new Headers({
        "Content-Type": "application/json",
        "Cache-Control": "no-store"
    });
    const corsHeaders = getCorsHeaders();
    corsHeaders.forEach((value, key) => {
        headers.set(key, value);
    });
    return new Response(JSON.stringify(data), { status, headers });
}

function maskApiKey(apiKey: string): string {
    if (apiKey.length <= 6) return '***';
    return apiKey.slice(0, 3) + '...' + apiKey.slice(-3);
}

const RATE_LIMIT_LOOKUP_RETRY_SECONDS = 5;

// The 503 body /rate-limit sends when it can't read the usage counter (oxjob #1548).
function rateLimitLookupFailedBody() {
    return {
        error: "Usage lookup failed",
        message: "We couldn't read your usage just now, so this response doesn't report your remaining allowance. " +
            `Please retry in ${RATE_LIMIT_LOOKUP_RETRY_SECONDS} seconds; checking /rate-limit is free.`,
        reason: "usage_lookup_failed",
        retryAfter: RATE_LIMIT_LOOKUP_RETRY_SECONDS,
    };
}

async function handleRateLimitEndpoint(
    req: Request,
    env: Env,
    apiKey: string | null,
    hasValidApiKey: boolean,
    maxCreditsPerDay: number,
    isGrandfathered: boolean = false,
    onetimeCreditsBalance: number = 0,
    onetimeCreditsExpiresAt?: string,
    bucket: string | null = null,
    perSecond: ReturnType<typeof perSecondLimitsBody> | null = null
): Promise<Response> {
    // Require a valid API key
    if (!hasValidApiKey || !apiKey) {
        return json(401, {
            error: "Authentication required",
            message: "You must provide a valid API key to check rate limit status"
        });
    }

    // Query the rate limiter DO for current status (without incrementing): the bucket the key spends from, its
    // person's (creditsBucketFor; oxjobs #1697, #1725).
    const rateLimitKey = `credits:${bucket || apiKey}`;
    const resetMinute = resetMinuteOf(rateLimitKey);
    const id = env.RATE_LIMITER.idFromName(rateLimitKey);
    const limiter = env.RATE_LIMITER.get(id);

    // A failed usage lookup is reported as a failure (oxjob #1548). It used to answer 200 with zero used and the full
    // daily allowance, a body no client could tell from a real reading, so a pre-flight check could be told it had a
    // full day when the real state was unknown. The billed path still fails open (index.ts "Rate limiter DO error");
    // this endpoint only reads, so it says it couldn't.
    let dailyUsed: number;
    let dailyRemaining: number;
    let onetimeRemaining: number;
    try {
        const res = await limiter.fetch("http://internal/status", {
            method: "POST",
            body: JSON.stringify({ dailyLimit: maxCreditsPerDay, onetimeBalance: onetimeCreditsBalance, resetMinute })
        });
        if (!res.ok) throw new Error(`rate limiter /status answered ${res.status}`);
        const status = await res.json() as {
            daily?: { used?: number; remaining?: number };
            onetime?: { remaining?: number };
            used?: number;
            remaining?: number;
        };
        const used = status.daily?.used ?? status.used;
        const remaining = status.daily?.remaining ?? status.remaining;
        if (typeof used !== "number" || typeof remaining !== "number") {
            throw new Error("rate limiter /status answered without daily usage");
        }
        dailyUsed = used;
        dailyRemaining = remaining;
        onetimeRemaining = status.onetime?.remaining ?? 0;
    } catch (error) {
        console.error("Rate limiter status error:", error);
        reportError(error, { site: "rate_limiter_status" });
        const resp = json(503, rateLimitLookupFailedBody());
        resp.headers.set("Retry-After", String(RATE_LIMIT_LOOKUP_RETRY_SECONDS));
        return resp;
    }
    const now = Date.now();
    const searchCreditCost = isGrandfathered ? 1 : 10;
    const rerankSearchCreditCost = searchCreditCost + RERANK_CREDITS;  // rerank=true, oxjob #1521

    return json(200, {
        api_key: maskApiKey(apiKey),
        is_grandfathered: isGrandfathered,
        rate_limit: {
            // New USD fields
            daily_budget_usd: creditsToUsd(maxCreditsPerDay),
            daily_used_usd: creditsToUsd(dailyUsed),
            daily_remaining_usd: creditsToUsd(dailyRemaining),
            prepaid_balance_usd: creditsToUsd(onetimeCreditsBalance),
            prepaid_remaining_usd: creditsToUsd(onetimeRemaining),
            prepaid_expires_at: onetimeCreditsExpiresAt || null,
            resets_at: new Date(nextResetAt(resetMinute, now)).toISOString(),
            resets_in_seconds: secondsUntilReset(resetMinute, now),
            per_second_limits: perSecond,
            endpoint_costs_usd: {
                singleton: 0,
                list: creditsToUsd(1),
                search: creditsToUsd(searchCreditCost),
                search_rerank: creditsToUsd(rerankSearchCreditCost),
                rerank_extra: creditsToUsd(RERANK_CREDITS),
                content: creditsToUsd(100),
                semantic: creditsToUsd(10),
                text: creditsToUsd(100),
                reference_check_per_reference: creditsToUsd(REFERENCE_CHECK_CREDITS)
            },
            // Legacy credit fields (kept for backward compat during transition)
            credits_limit: maxCreditsPerDay,
            credits_used: dailyUsed,
            credits_remaining: dailyRemaining,
            onetime_credits_balance: onetimeCreditsBalance,
            onetime_credits_remaining: onetimeRemaining,
            onetime_credits_expires_at: onetimeCreditsExpiresAt || null,
            credit_costs: {
                singleton: 0,
                list: 1,
                search: searchCreditCost,
                search_rerank: rerankSearchCreditCost,
                rerank_extra: RERANK_CREDITS,
                content: 100,
                semantic: 10,
                text: 100,
                reference_check_per_reference: REFERENCE_CHECK_CREDITS
            }
        }
    });
}
