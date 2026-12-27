// Semantic search: one search per second per client (Kyle's report, 2026-10-16).
//
// The gate counts SEARCHES, not requests. openalex.org refetches the same search
// within a second when the results view settles (list at 10 rows, then table at 50),
// so a strict one-request-a-second gate turned one click into a 429 ("only one
// allowed per second"). A request for the search already let through this second
// (same path, semantic text and filter; page, per_page and sort may differ) passes,
// up to SAME_SEARCH_REPEATS times, and does not restart the clock. A different
// search still waits out the second.
//
// The Claude connector's searches queue for the next second instead of being refused (oxjob #4119; turns.ts).

import { takeTurn, Turn, TurnState } from "./turns";

export const SEMANTIC_INTERVAL_MS = 1000;
export const SAME_SEARCH_REPEATS = 3;

export interface SemanticGateState extends TurnState {
    lastTime: number;     // when the last search let through runs: now, or its future slot (0 = never)
    lastSearch: string;   // that search's key
    repeats: number;      // same-search requests let through since then
}

export function newSemanticGateState(): SemanticGateState {
    return { tat: 0, lastTime: 0, lastSearch: "", repeats: 0 };
}

// What makes two requests "the same search": the path, the semantic text (case and
// spacing folded) and the filter. Everything else is paging or presentation.
export function semanticSearchKey(url: URL): string {
    const text = (url.searchParams.get("search.semantic") || "").trim().replace(/\s+/g, " ").toLowerCase();
    const filter = url.searchParams.get("filter") || "";
    return `${url.pathname.toLowerCase()}|${text}|${filter}`;
}

// Mutates `state` when the request is let through.
export function checkSemanticGate(
    state: SemanticGateState,
    now: number,
    search: string,
    burst = 1,
    maxWaitMs = 0,
): Turn {
    if (now < state.tat && search && search === state.lastSearch && state.repeats < SAME_SEARCH_REPEATS) {
        state.repeats++;
        return { success: true, waitMs: Math.max(0, state.lastTime - now) };  // no sooner than the search it repeats
    }
    const turn = takeTurn(state, now, SEMANTIC_INTERVAL_MS, burst, maxWaitMs);
    if (turn.success) {
        state.lastTime = now + turn.waitMs;
        state.lastSearch = search;
        state.repeats = 0;
    }
    return turn;
}
