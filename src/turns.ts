// Taking turns at a per-second gate (oxjob #4119).
//
// A gate lets one call through per interval. An AI assistant sends many searches in the same instant, so refusing all
// but the first loses most of them; a caller allowed to wait is given the next free slot instead and told how long to
// hold (the Worker sleeps, never the Durable Object). This is GCRA: the whole queue is one number, `tat`, when the next
// call is due. With no burst and no waiting it is the plain rule: a call sooner than the interval is refused.

export interface TurnState {
    tat: number;  // theoretical arrival time of the next call, ms (0 = never used)
}

export type Turn = { success: true; waitMs: number } | { success: false; retryAfter: number };

/** Takes the next slot if it comes within `maxWaitMs`; a refusal leaves `state` unchanged. */
export function takeTurn(state: TurnState, now: number, intervalMs: number, burst = 1, maxWaitMs = 0): Turn {
    const at = Math.max(now, state.tat - (burst - 1) * intervalMs);
    if (at - now > maxWaitMs) return { success: false, retryAfter: (at - now) / 1000 };
    state.tat = Math.max(now, state.tat) + intervalMs;
    return { success: true, waitMs: at - now };
}
