// POST /query/sort (oxjob #1660): is what someone typed in the website's one search box a search, a question or a
// how-to? The query writer answers {"route": "search" | "ask" | "help"}. The website runs the ordinary search at once
// and calls this beside it, so it is for the website only, free, and off every budget and per-second limit of the
// person; past its own cap, or when anything fails, the answer is "search".
import { networkOf } from "./uiToken";
import { smallBody } from "./privateRequest";
import { reportError } from "./sentry";

/** Calls a network may make: a minute's worth at once, refilled one a second, and this many a UTC day. */
export const SORTS_PER_MINUTE = 60;
export const SORTS_PER_DAY = 1000;
/** All networks together, a UTC day: about five times the searches typed on the site (Dec 2026), and about $4. */
export const ALL_SORTS_PER_DAY = 50_000;
const ALL_SORTS_PER_SECOND = 100;
/** The query writer gives its model 2 s; this is for a writer that doesn't answer at all. */
export const SORT_WAIT_MS = 3000;

const ROUTES = ["search", "ask", "help"];
const SEARCH = { route: "search" };

export interface SortAnswer {
    status: number;
    body: Record<string, unknown>;
    scope: 'query_sort' | 'query_sort_limit';  // as logged: _limit when the cap answered
}

export const isQuerySortPath = (normalizedPath: string): boolean => normalizedPath === 'query/sort';

/** The body's "text", or "" when there is none (the writer answers 400). */
function readText(body: string): string {
    try {
        const { text } = JSON.parse(body) ?? {};
        return typeof text === "string" ? text : "";
    } catch {
        return "";
    }
}

/** What went wrong, for Sentry: a fixed name, never the error itself, which could quote what the person typed. */
const reportTrouble = (site: string, error: unknown) =>
    reportError(new Error(`${site}: ${error instanceof Error ? error.name : "unknown"}`), { site });

/**
 * Counted on an object of its own, so nothing here touches a budget. Fails closed, unlike the other per-network caps:
 * the calls behind it cost us money, and "search" is always a good answer. A minute's worth may come at once, so a
 * network's first minute can reach about twice SORTS_PER_MINUTE.
 */
async function withinCap(ip: string | null, limiters: DurableObjectNamespace): Promise<boolean> {
    try {
        const own = `sort:${networkOf(ip) ?? ip ?? "anon"}`;
        const ask = (path: string, body: object, counter = own) => limiters.get(limiters.idFromName(counter))
            .fetch(`http://internal/${path}`, { method: "POST", body: JSON.stringify(body) })
            .then(r => r.json() as Promise<{ success: boolean }>);
        // /check-boolean is the limiter's plain "one per interval, with a burst" gate; on this object it times sorts.
        const minute = await ask('check-boolean', { intervalMs: 60_000 / SORTS_PER_MINUTE, burst: SORTS_PER_MINUTE });
        if (!minute.success) return false;
        const day = await ask('check', { dailyLimit: SORTS_PER_DAY, perSecondLimit: SORTS_PER_MINUTE, credits: 1 });
        if (!day.success) return false;
        // last, so a network past its own cap can't use up everyone's
        return (await ask('check', { dailyLimit: ALL_SORTS_PER_DAY, perSecondLimit: ALL_SORTS_PER_SECOND, credits: 1 }, 'sort:all')).success;
    } catch (error) {
        reportTrouble("query_sort_limit", error);
        return false;
    }
}

/** Never throws. The writer gets the text alone: no other field of the body, no key, address or header of the person's. */
export async function querySort(req: Request, trustedUi: boolean,
    env: { RATE_LIMITER: DurableObjectNamespace; QUERY_WRITER?: Fetcher }): Promise<SortAnswer> {
    const answer = (status: number, body: Record<string, unknown>): SortAnswer => ({ status, body, scope: 'query_sort' });
    if (req.method !== "POST") {
        return answer(405, { error: "Method Not Allowed", message: 'POST {"text": "..."} to /query/sort.' });
    }
    if (!trustedUi) {
        return answer(403, { error: "Forbidden", message: "This endpoint is only for the search box on openalex.org. To search, use /works?search=..." });
    }
    if (!await withinCap(req.headers.get("CF-Connecting-IP"), env.RATE_LIMITER)) {
        return { status: 200, body: SEARCH, scope: 'query_sort_limit' };
    }
    try {
        const body = await smallBody(req);
        if (body === null || !env.QUERY_WRITER) return answer(200, SEARCH);
        const text = readText(body);
        const res = await env.QUERY_WRITER.fetch("https://api.openalex.org/query/sort", {
            method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ text }), signal: AbortSignal.timeout(SORT_WAIT_MS),
        });
        const said = await res.json() as { route?: string; error?: string };
        if (res.status === 400) return answer(400, { error: "Invalid request body", message: said.error });
        return answer(200, res.ok && ROUTES.includes(said.route ?? "") ? { route: said.route } : SEARCH);
    } catch (error) {
        reportTrouble("query_sort", error);
        return answer(200, SEARCH);
    }
}
