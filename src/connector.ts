// Calls from our Claude connector wait their turn instead of getting a 429 (oxjob #4119).
//
// The connector (openalex-mcp-server) calls the API with each person's own key. An assistant sends many searches in the
// same second, and the per-second limits refused all but the first few. For these calls the proxy holds a request until
// its turn, up to CONNECTOR_MAX_WAIT_MS (turns.ts), with its own per-second limits, counted apart from the same
// person's website and script calls. The daily budget is the person's, as for any call; a new account's first-$1 pace
// (firstDollar.ts) doesn't apply.
//
// The connector sends the Worker secret CONNECTOR_TOKEN on CONNECTOR_HEADER. Secret unset = feature off. It counts only
// beside a valid API key, and never goes on to an origin or another Worker (withoutConnectorHeader).

import { timingSafeEqual } from "./uiToken";

// "Token" in the name makes Cloudflare hide the value in invocation logs.
export const CONNECTOR_HEADER = "X-OpenAlex-Connector-Token";
export const CONNECTOR_PER_SECOND = 100;  // all requests
export const CONNECTOR_BOOLEAN = { perSecond: 10, burst: 10 };  // searches with more than 5 AND/OR/NOT
export const CONNECTOR_MAX_WAIT_MS = 10_000;  // for the whole request, all gates together

export function isConnector(presented: string | null, secret: string | undefined): boolean {
    return !!secret && !!presented && timingSafeEqual(presented, secret);
}

/** Drops the token from a request about to be forwarded with the caller's own headers. */
export function withoutConnectorHeader(forwarded: Request): Request {
    forwarded.headers.delete(CONNECTOR_HEADER);
    return forwarded;
}
