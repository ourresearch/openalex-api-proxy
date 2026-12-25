// POST /references/check (oxjob #3401): a list of references checked against OpenAlex by the openalex-reference-checker
// Worker (built from openalex-mcp-server, reachable only through this proxy). Let in for one credit, then settled to the
// X-Credits-Cost it reports, like /query/text.
import { QUERY_WRITER_USER_HEADER, QUERY_WRITER_ORG_HEADER } from "./endpointClassifier";
import { CREDITS_REMAINING_HEADER, actualCreditCost } from "./creditReconcile";

/**
 * The request the reference checker gets: the caller's method and body, the key's account ids, and what the caller can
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
