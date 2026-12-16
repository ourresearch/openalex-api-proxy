// Staggered daily resets (oxjob #3584, Casey 2026-12-16). Every daily budget resets once a day at its own minute,
// spread evenly over 24 h, instead of every budget at 00:00 UTC: there the callers who ran out the day before all came
// back in the same hour, 55-59% of the 18:00 CT surge the search cluster is sized for (#2855 S119).
//
// A budget's minute is a hash of its RateLimiter name (credits:user:<id>, credits:<ip>, ...), so all of a person's
// keys, which share one budget, share one time. users-api's limit notice computes the same hash (limit_notice.py).
//
// A budget's day is labelled with the UTC date of (now - shift), shift being its minute read as -12 h to +12 h from
// midnight, and its count starts again only when that label moves past the stored date. A count stored before the
// switch, dated by the UTC day, so belongs to the caller's new day that holds 12:00 UTC: each caller's day running at
// the switch ends at their new time nearest that midnight, 12 to 36 h after it began, once.

export const MINUTES_PER_DAY = 1440;
const DAY_MS = 86_400_000;

/** FNV-1a (32-bit) over the name's UTF-8 bytes, mod 1,440: the budget's reset minute after 00:00 UTC. */
export function resetMinuteOf(bucket: string): number {
    let h = 0x811c9dc5;
    for (const b of new TextEncoder().encode(bucket)) h = Math.imul(h ^ b, 0x01000193);
    return (h >>> 0) % MINUTES_PER_DAY;
}

function shiftMs(minute: number): number {
    return (minute <= MINUTES_PER_DAY / 2 ? minute : minute - MINUTES_PER_DAY) * 60_000;
}

/** The budget day `nowMs` falls in, as YYYY-MM-DD. Minute 0 gives the UTC date, as before the stagger. */
export function budgetDay(minute: number, nowMs: number): string {
    return new Date(nowMs - shiftMs(minute)).toISOString().slice(0, 10);
}

/** When the budget day `day` ends: the moment the label moves past it. */
export function dayEndsAt(minute: number, day: string): number {
    return Date.parse(`${day}T00:00:00Z`) + DAY_MS + shiftMs(minute);
}

export function secondsUntilReset(minute: number, nowMs: number): number {
    return Math.ceil((dayEndsAt(minute, budgetDay(minute, nowMs)) - nowMs) / 1000);
}

export function nextResetAt(minute: number, nowMs: number): number {
    return dayEndsAt(minute, budgetDay(minute, nowMs));
}

/** "14:37 UTC" */
export function resetClock(minute: number): string {
    const hh = String(Math.floor(minute / 60)).padStart(2, "0");
    const mm = String(minute % 60).padStart(2, "0");
    return `${hh}:${mm} UTC`;
}
