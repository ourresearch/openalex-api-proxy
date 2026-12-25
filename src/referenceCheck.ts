// POST /references/check (oxjob #3401): a list of references checked against OpenAlex by the openalex-reference-checker
// Worker (built from openalex-mcp-server, reachable only through this proxy). Let in for one credit, then settled to the
// X-Credits-Cost it reports, like /query/text.
import { QUERY_WRITER_USER_HEADER, QUERY_WRITER_ORG_HEADER } from "./endpointClassifier";
import { CREDITS_REMAINING_HEADER, actualCreditCost } from "./creditReconcile";
import { normalizePath } from "./paths";
import { RATE_LIMITS_DOCS } from "./perSecondLimits";

/**
 * References one account may have checked per second, one list at a time. All callers share the checker's service key, and
 * a call settles only after it answers: lists side by side would crowd the others out and overspend the balance.
 */
export const REFERENCES_PER_SECOND = 20;
/** A running list stops holding the account's next one after this long, should its end never be reported. */
export const LONGEST_LIST_MS = 90_000;
/** Retry-After while a list is running: nobody knows when it ends. */
export const RUNNING_RETRY_SECONDS = 5;
/** The checker's own limit on one call. */
const MAX_REFERENCES = 100;

/** The 405 for any method but POST on /references/check; null for every other request. */
export function referenceCheckMethodRefusal(req: Request): Response | null {
    if (req.method === "POST" || normalizePath(new URL(req.url).pathname) !== "references/check") return null;
    return new Response(JSON.stringify({
        error: "Method Not Allowed",
        message: 'Send a POST to /references/check, with a JSON body such as {"references": ["Piwowar H, et al. The state of OA. PeerJ 2018;6:e4375."]}.',
    }), { status: 405, headers: { "Content-Type": "application/json", Allow: "POST" } });
}

/** How long a call holds the account's next one, from its POST body's list of references. */
export function referenceCheckIntervalMs(postBody: unknown): number {
    const refs = (postBody as { references?: unknown } | null)?.references;
    const count = Array.isArray(refs) ? Math.min(MAX_REFERENCES, Math.max(1, refs.length)) : 1;
    return count * 1000 / REFERENCES_PER_SECOND;
}

export function referenceCheckPaceMessage(retryAfter: number): string {
    return `References are checked one list at a time per account, at up to ${REFERENCES_PER_SECOND} a second. Please wait ` +
        `${retryAfter}s and try again, and send up to ${MAX_REFERENCES} references in one call rather than many small calls. ` +
        `Nothing was charged. Limits: ${RATE_LIMITS_DOCS}`;
}

/**
 * The request the reference checker gets: the caller's body, the key's account ids, and what the caller can
 * spend. Everything else the caller sent is dropped, so its key (a header or a URL parameter) never leaves the proxy: the
 * checker's own searches run on our service key, or the caller would pay for them twice.
 */
export function referenceCheckRequest(
    url: URL | string, req: Request,
    caller: { userId: string | null; orgId: string | null; creditsRemaining: number },
): Request {
    const target = new URL(url);
    target.pathname = "/references/check";
    target.search = "";
    const forwarded = new Request(target, req);
    for (const name of [...forwarded.headers.keys()]) {
        if (name !== "content-type") forwarded.headers.delete(name);
    }
    if (caller.userId) forwarded.headers.set(QUERY_WRITER_USER_HEADER, caller.userId);
    if (caller.orgId) forwarded.headers.set(QUERY_WRITER_ORG_HEADER, caller.orgId);
    forwarded.headers.set(CREDITS_REMAINING_HEADER, String(caller.creditsRemaining));
    return forwarded;
}

/** Credits owed for the checker's answer: its price on a 2xx, nothing on anything else. */
export function referenceCheckCredits(status: number, charged: number, cost: string | null): number {
    return status >= 200 && status < 300 ? actualCreditCost(status, charged, cost) : 0;
}
