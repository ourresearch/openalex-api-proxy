// Plan pricing (oxjob #1533). The limiter charges a fixed price at /check, before the
// origin runs. A pipeline-language query (oxjob #1530) is priced by the API from its
// query plan (10 credits a listed search, 1 a lookup) and says so in `X-Credits-Cost`,
// so once the origin answers the proxy settles the difference in either direction:
// /refund when the plan cost less than the up-front charge, /charge when it cost more.

import { billableCreditCost } from "./endpointClassifier";
import { reportError } from "./sentry";

/** The origin's actual price for a request, in credits; internal, never sent to clients. */
export const ORIGIN_COST_HEADER = "X-Credits-Cost";

/** Credits the origin gives back on a request (oxjob #2055: a priced Profile Doctor fix returns the rest of its hold); internal. */
export const ORIGIN_REFUND_HEADER = "X-Credits-Refund";

/**
 * Credits a Profile Doctor response settles on the caller (oxjob #2055): what it charges (X-Credits-Cost: holds for new fixes,
 * overruns) less what it gives back (X-Credits-Refund). Negative = a refund. Errors settle nothing (errors are free, oxjob #863;
 * the app settles only on success). A missing or malformed header counts as 0, so a bad value can neither charge nor refund.
 */
export function profileFixCredits(status: number, cost: string | null, refund: string | null): number {
    if (status >= 400) return 0;
    return originPrice(cost, 0) - originPrice(refund, 0);
}

/** What the caller has left after the up-front charge (daily + prepaid), sent to the origin so it
 *  can refuse a plan it can't pay for before running it. */
export const CREDITS_REMAINING_HEADER = "X-Credits-Remaining";

/**
 * Credits actually owed once the origin has answered. Errors are free (oxjob #863); a
 * success carrying `X-Credits-Cost` costs that; anything else costs what /check charged.
 * A malformed header is ignored, so a bad origin value can't zero a bill or inflate one.
 */
export function actualCreditCost(status: number, charged: number, originCost: string | null): number {
    return billableCreditCost(status, originPrice(originCost, charged));
}

/** The price an `X-Credits-Cost` header states, or `charged` when it is missing or malformed. */
export function originPrice(originCost: string | null, charged: number): number {
    const raw = originCost?.trim() ?? "";
    const n = Number(raw);
    return raw !== "" && Number.isInteger(n) && n >= 0 ? n : charged;
}

/** Sent as "1" for a grandfathered key, whose searches cost 1 credit instead of 10, so an origin
 *  that prices OQL like the URL API can price their searches the same way. */
export const GRANDFATHERED_HEADER = "X-Credits-Grandfathered";

/** Sent as "1" when the request came from the openalex.org website (UI token or Origin/Referer), so the
 *  origin can price a website facet (a group by on a search) at 1 credit instead of 10 (Jason, 2026-10-03). */
export const WEBSITE_HEADER = "X-Credits-Website";

/** Sent as "search_busy" when the proxy dropped the request's rerank because search is under heavy load (search-health
 *  YELLOW or worse), so the origin answers meta.reranked false with a reason instead of no rerank field at all
 *  (oxjob #2003). Like the headers above it is set only here; a caller's copy is never forwarded. */
export const RERANK_SHED_HEADER = "X-Rerank-Shed";

/** The rerank surcharge, in credits, inside the up-front price (X-Cost-USD); sent only when one was charged. The
 *  surcharge is owed only when the answer says meta.reranked true, so on a page past the reranked top 100, or when the
 *  model didn't answer, the origin prices the request without it in X-Credits-Cost and the settle below refunds it, as
 *  the OQL door always has (oxjob #2034). Set only here; a caller's copy is never forwarded. */
export const RERANK_CREDITS_HEADER = "X-Credits-Rerank";

export function creditsRemainingForOrigin(remaining?: number, onetimeRemaining?: number): number {
    return Math.max(0, remaining ?? 0) + Math.max(0, onetimeRemaining ?? 0);
}

/**
 * How the limiter's /charge splits an extra charge: the daily pool first, then the
 * prepaid one-time pool. The origin has already answered, so there's no limit test;
 * whatever fits in neither pool (only in a race, since the origin refuses plans that
 * don't fit X-Credits-Remaining) goes on the daily counter, which then reads as spent
 * until the budget's daily reset. Prepaid balance is never driven below zero.
 */
export function splitCharge(credits: number, dailyRemaining: number, onetimeAvailable: number): { daily: number; onetime: number } {
    const fromDaily = Math.min(credits, Math.max(0, dailyRemaining));
    const onetime = Math.min(credits - fromDaily, Math.max(0, onetimeAvailable));
    return { daily: credits - onetime, onetime };
}

interface Limiter {
    fetch(input: string, init?: RequestInit): Promise<Response>;
}

/**
 * Settle the difference between what /check charged and what the request actually cost,
 * and return the balances to report. Fails open (logs, keeps the /check balances), the
 * same way the refund paths always have.
 */
export async function settleCredits(
    limiter: Limiter,
    opts: { charged: number; actual: number; dailyLimit: number; onetimeBalance: number; remaining: number; onetimeRemaining: number;
            fix?: boolean,     // a Profile Doctor settlement: its refunds return prepaid credits even after a writeback (rateLimiter /refund)
            resetMinute?: number },  // the budget's reset minute (oxjob #3584; dailyReset.ts)
): Promise<{ remaining: number; onetimeRemaining: number }> {
    const { charged, actual, dailyLimit, onetimeBalance, fix, resetMinute } = opts;
    const unchanged = { remaining: opts.remaining, onetimeRemaining: opts.onetimeRemaining };
    const delta = actual - charged;
    if (delta === 0) return unchanged;
    const path = delta < 0 ? "/refund" : "/charge";
    try {
        const result = await limiter.fetch(`http://internal${path}`, {
            method: "POST",
            body: JSON.stringify({ dailyLimit, credits: Math.abs(delta), onetimeBalance, resetMinute, ...(fix ? { fix: true } : {}) })
        }).then(res => res.json() as Promise<{ remaining: number; onetimeRemaining: number }>);
        return { remaining: result.remaining, onetimeRemaining: result.onetimeRemaining };
    } catch (error) {
        console.error(`Failed to settle credits (${path}):`, error);
        reportError(error, { site: "settle_credits", extra: { path } });
        return unchanged;
    }
}
