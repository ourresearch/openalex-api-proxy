import { splitCharge } from "./creditReconcile";
import { reportError, withErrorReporting, Invocation, SentryEnv } from './sentry';
import { checkSemanticGate, newSemanticGateState, SemanticGateState } from "./semanticGate";
import { takeTurn, TurnState } from "./turns";
import { checkFirstDollar, FirstDollarState, FIRST_DOLLAR_CREDITS } from "./firstDollar";
import { budgetDay, dayEndsAt } from "./dailyReset";
import { RUNNING_RETRY_SECONDS } from "./referenceCheck";

interface TokenBucket {
    tokens: number;
    lastRefill: number;
}

interface DailyCounter {
    count: number;
    date: string;
    lastPersisted: number;
    dirty: boolean;
}

interface OnetimeCounter {
    consumed: number;
    // Prepaid credits that Profile Doctor charges took and its refunds may still return (oxjob #2055; see /refund). Rides in the
    // 'onetime' value as `fix`, like `fd` in 'counter'.
    fix: number;
    lastPersisted: number;
    dirty: boolean;
}

const PERSIST_INTERVAL_MS = 10000; // 10 seconds

// Paths that never read the daily count, so never start a new day: the per-second gates and the prepaid writeback. The
// rest are told the budget's reset minute (oxjob #3584; dailyReset.ts) and roll the day by it.
const NO_DAY_PATHS = new Set(['/check-semantic', '/check-throttle', '/check-boolean', '/check-wide-or', '/check-references', '/references-running',
    '/begin-writeback', '/restore-consumed', '/sync']);

const newTurnState = (): TurnState => ({ tat: 0 });

/** The gate state of one lane, made on first use. */
function laneState<S>(gates: Map<string, S>, lane: string, make: () => S): S {
    let gate = gates.get(lane);
    if (!gate) gates.set(lane, gate = make());
    return gate;
}

export class RateLimiter implements DurableObject {
    // Per-second tokens (memory only): one per key when the caller names one (rateKey: the keys of an org that share
    // one daily bucket keep their own per-second limit, oxjob #2471), else one for the whole object ('').
    private perSecondBuckets = new Map<string, TokenBucket>();
    private dailyCounter: DailyCounter | null = null;
    private onetimeCounter: OnetimeCounter | null = null;
    // A new free account's first $1 (oxjob #1740; firstDollar.ts). `spent` rides in the 'counter' value as `fd` (no extra
    // storage key, read or write); tokens start full (the refill caps them at the pace).
    private firstDollar: FirstDollarState = { spent: 0, tokens: Infinity, lastRefill: 0 };
    private firstDollarPace = 0;  // the pace the last /check applied; /charge's settle-ups count against it too
    // The three per-second gates below, each per `lane` ('' or 'connector', oxjob #4119): a queue of the Claude
    // connector's calls never holds up or refuses the same person's other calls, or the other way round.
    private semanticGates = new Map<string, SemanticGateState>(); // one semantic search a second (semanticGate.ts)
    private booleanGates = new Map<string, TurnState>(); // oxjob #521/#677: rate limit for >5-operator boolean searches
    private wideOrGates = new Map<string, TurnState>(); // oxjob #876: rate limit for >10-term OR lists on wide filter fields
    private lastThrottleTime: number = 0; // oxjob #166: admin rate-throttle
    private referencesBusyUntil: number = 0; // oxjob #3401: when the next list of references may start (referenceCheck.ts)
    private referencesRunningUntil: number = 0; // and until when the one before it may still be running

    constructor(private readonly state: DurableObjectState, private readonly env: SentryEnv = {}) {
        this.state.blockConcurrencyWhile(async () => {
            await this.loadFromStorage();
        });
    }

    private async loadFromStorage(): Promise<void> {
        try {
            const stored = await this.state.storage.get<{ count: number; date: string; fd?: number }>('counter');
            this.firstDollar.spent = stored?.fd ?? 0;  // never resets at midnight
            // Kept as stored: the first request that reads the count rolls the day, by the minute it carries.
            this.dailyCounter = {
                count: stored?.count ?? 0,
                date: stored?.date ?? '',
                lastPersisted: Date.now(),
                dirty: false
            };
        } catch (error) {
            // Rethrown, so blockConcurrencyWhile resets the object and the next request reads again. Starting at 0 here
            // gave the caller its day back once the next write overwrote the stored count (oxjob #2039).
            reportError(error, { site: 'rate_limiter_load_counter', inv: this.sentryInvocation() });
            throw error;
        }

        try {
            const storedOnetime = await this.state.storage.get<{ consumed: number; fix?: number }>('onetime');
            this.onetimeCounter = {
                consumed: storedOnetime?.consumed ?? 0,
                fix: storedOnetime?.fix ?? 0,
                lastPersisted: Date.now(),
                dirty: false
            };
        } catch (error) {
            // Likewise: 0 here dropped the prepaid spend not yet written back.
            reportError(error, { site: 'rate_limiter_load_onetime', inv: this.sentryInvocation() });
            throw error;
        }
    }

    // The stored 'counter' value. `fd` (first-dollar spend) appears only for paced accounts.
    private counterValue(): { count: number; date: string; fd?: number } {
        const { count, date } = this.dailyCounter!;
        return this.firstDollar.spent > 0 ? { count, date, fd: this.firstDollar.spent } : { count, date };
    }

    // The stored 'onetime' value. `fix` appears only while Profile Doctor holds can still come back.
    private onetimeValue(): { consumed: number; fix?: number } {
        const { consumed, fix } = this.onetimeCounter!;
        return fix > 0 ? { consumed, fix } : { consumed };
    }

    private async persist(): Promise<void> {
        const writes: Array<{ key: string; value: unknown; counter: { dirty: boolean; lastPersisted: number } }> = [];

        if (this.dailyCounter?.dirty) {
            writes.push({
                key: 'counter',
                value: this.counterValue(),
                counter: this.dailyCounter
            });
        }

        if (this.onetimeCounter?.dirty) {
            writes.push({
                key: 'onetime',
                value: this.onetimeValue(),
                counter: this.onetimeCounter
            });
        }

        if (writes.length === 0) return;

        // Snapshot values before write
        const snapshots = writes.map(w => ({ key: w.key, value: JSON.stringify(w.value) }));

        const entries: Record<string, unknown> = {};
        for (const w of writes) {
            entries[w.key] = w.value;
        }
        await this.state.storage.put(entries);

        // Mark clean only if values haven't changed during the write
        let needsReschedule = false;
        for (let i = 0; i < writes.length; i++) {
            if (JSON.stringify(writes[i].value) === snapshots[i].value) {
                writes[i].counter.dirty = false;
                writes[i].counter.lastPersisted = Date.now();
            } else {
                needsReschedule = true;
            }
        }

        if (needsReschedule) {
            await this.state.storage.setAlarm(Date.now() + PERSIST_INTERVAL_MS);
        }
    }

    // Settle writes (/refund, /charge) persist at once: a DO eviction before the next
    // /check would otherwise lose them, and prepaid credits are real money.
    private async persistDailyNow(): Promise<void> {
        await this.state.storage.put('counter', this.counterValue());
        this.dailyCounter!.dirty = false;
        this.dailyCounter!.lastPersisted = Date.now();
    }

    private async persistOnetimeNow(): Promise<void> {
        await this.state.storage.put('onetime', this.onetimeValue());
        this.onetimeCounter!.dirty = false;
        this.onetimeCounter!.lastPersisted = Date.now();
    }

    async fetch(request: Request): Promise<Response> {
        const url = new URL(request.url);
        const body = await request.json<{
            dailyLimit: number;
            perSecondLimit?: number;
            credits?: number;
            onetimeBalance?: number;
            consumedWriteback?: number;
            intervalMs?: number;
            forMs?: number;
            search?: string;
            rateKey?: string;          // whose per-second tokens to spend, when not the whole object's (oxjob #2471)
            firstDollarPace?: number;  // credits per 5 minutes while a new free account spends its first $1 (oxjob #1740)
            fix?: boolean;             // a Profile Doctor settlement (oxjob #2055): see /refund
            maxWaitMs?: number;        // hold a call up to this long for its turn instead of refusing it (oxjob #4119)
            burst?: number;            // calls a gate lets through at once before spacing them (default 1)
            lane?: string;             // whose gate state to use (default '')
            minBalance?: number;       // /check: refuse unless daily plus prepaid holds this much; only `credits` is charged (oxjob #1660)
            resetMinute?: number;      // the budget's reset minute after 00:00 UTC (oxjob #3584); absent = midnight UTC
        }>();
        const { dailyLimit, perSecondLimit, credits = 1, onetimeBalance = 0, maxWaitMs = 0, burst = 1, lane = '' } = body;

        const now = Date.now();
        const resetMinute = body.resetMinute ?? 0;
        const today = budgetDay(resetMinute, now);

        // Day rollover, forward only: an older label (a call without the minute while the switch deploys, or a count
        // the UTC day dated later than the budget's own day) never resets a count.
        if (!NO_DAY_PATHS.has(url.pathname) && today > this.dailyCounter!.date) {
            if (this.dailyCounter!.dirty) {
                await this.persist();
            }
            this.dailyCounter = {
                count: 0,
                date: today,
                lastPersisted: now,
                dirty: false
            };
        }

        // One semantic search a second per client (in-memory only). Counts searches,
        // not requests: a refetch of the same search within the second passes.
        if (url.pathname === '/check-semantic') {
            const gate = laneState(this.semanticGates, lane, newSemanticGateState);
            return Response.json(checkSemanticGate(gate, now, body.search ?? '', burst, maxWaitMs));
        }

        // Mirrors /check-semantic: in-memory 1 req/s gate, no daily side-effects.
        // DO is keyed by 'throttle:user|org:{id}' (oxjob #166).
        if (url.pathname === '/check-throttle') {
            const THROTTLE_INTERVAL_MS = 1000;
            const elapsed = now - this.lastThrottleTime;
            if (this.lastThrottleTime > 0 && elapsed < THROTTLE_INTERVAL_MS) {
                const retryAfter = (THROTTLE_INTERVAL_MS - elapsed) / 1000;
                return Response.json({ success: false, retryAfter });
            }
            this.lastThrottleTime = now;
            return Response.json({ success: true });
        }

        // oxjob #521: per-client rate limit for very broad boolean searches
        // (>5 OR/AND/NOT operators). In-memory only, same shape as /check-semantic.
        // Caller sets intervalMs per tier: 40ms (25/s) for paid plans (#677),
        // 200ms (5/s) for other valid-key clients, 1000ms (1/s) for anonymous.
        if (url.pathname === '/check-boolean') {
            return Response.json(takeTurn(laneState(this.booleanGates, lane, newTurnState), now, body.intervalMs ?? 1000, burst, maxWaitMs));
        }

        // oxjob #876: 1 req/s for filter OR-lists with >10 distinct terms on a wide
        // field (topics/concepts). Same shape as /check-boolean, separate timer so
        // the two throttles don't share a clock.
        if (url.pathname === '/check-wide-or') {
            return Response.json(takeTurn(laneState(this.wideOrGates, lane, newTurnState), now, body.intervalMs ?? 1000, burst, maxWaitMs));
        }

        // oxjob #3401: paces POST /references/check. Unlike the gates above, the call let in sets how long the next one
        // waits: a list of 100 holds it for 5 s, one reference for 50 ms.
        if (url.pathname === '/check-references') {
            const paced = Math.max(0, this.referencesBusyUntil - now) / 1000;
            const running = now < this.referencesRunningUntil;
            if (paced || running) {
                return Response.json({ success: false, retryAfter: Math.max(paced, running ? RUNNING_RETRY_SECONDS : 0) });
            }
            this.referencesBusyUntil = now + (body.intervalMs ?? 1000);
            return Response.json({ success: true });
        }

        // A list starts (forMs: the longest it can take) or ends (0).
        if (url.pathname === '/references-running') {
            this.referencesRunningUntil = now + (body.forMs ?? 0);
            return Response.json({ success: true });
        }

        // Status endpoint - returns current usage without incrementing
        if (url.pathname === '/status') {
            const onetimeConsumed = this.onetimeCounter!.consumed;
            const onetimeRemaining = Math.max(0, onetimeBalance - onetimeConsumed);
            return Response.json({
                daily: {
                    used: this.dailyCounter!.count,
                    remaining: Math.max(0, dailyLimit - this.dailyCounter!.count)
                },
                onetime: {
                    consumed: onetimeConsumed,
                    remaining: onetimeRemaining,
                    balance: onetimeBalance
                },
                // Legacy fields for backward compatibility
                used: this.dailyCounter!.count,
                remaining: Math.max(0, dailyLimit - this.dailyCounter!.count)
            });
        }

        // Atomic writeback: read consumed AND reset to 0 in one serialized call.
        // This prevents concurrent writebacks from reading the same consumed value.
        if (url.pathname === '/begin-writeback') {
            const consumed = this.onetimeCounter!.consumed;
            if (consumed <= 0) return Response.json({ consumed: 0 });
            // Atomically claim: reset consumed, preserving 0 for concurrent callers
            this.onetimeCounter!.consumed = 0;
            // Persist immediately so DO eviction doesn't revert to stale value
            await this.state.storage.put('onetime', this.onetimeValue());
            this.onetimeCounter!.dirty = false;
            this.onetimeCounter!.lastPersisted = Date.now();
            return Response.json({ consumed });
        }

        // Restore consumed credits to the DO after a failed DB writeback.
        // This re-adds credits that /begin-writeback claimed but couldn't write to DB.
        if (url.pathname === '/restore-consumed') {
            const restoreAmount = body.consumedWriteback ?? 0;
            if (restoreAmount > 0 && this.onetimeCounter) {
                this.onetimeCounter.consumed += restoreAmount;
                await this.state.storage.put('onetime', this.onetimeValue());
                this.onetimeCounter.dirty = false;
                this.onetimeCounter.lastPersisted = Date.now();
            }
            return Response.json({ consumed: this.onetimeCounter!.consumed });
        }

        // Sync endpoint - called after writeback to DB to reconcile consumed counter
        // DEPRECATED: prefer /begin-writeback for atomic claim-and-reset
        if (url.pathname === '/sync') {
            const consumedWriteback = body.consumedWriteback ?? 0;
            if (consumedWriteback > 0 && this.onetimeCounter) {
                // Subtract what was written back, preserving any credits consumed during the sync window
                this.onetimeCounter.consumed = Math.max(0, this.onetimeCounter.consumed - consumedWriteback);
                // Persist immediately so DO eviction doesn't revert to stale consumed value
                await this.state.storage.put('onetime', this.onetimeValue());
                this.onetimeCounter.dirty = false;
                this.onetimeCounter.lastPersisted = Date.now();
            }
            return Response.json({
                onetimeConsumed: this.onetimeCounter!.consumed,
            });
        }

        // A Profile Doctor refund (oxjob #2055) comes 10-30 minutes after its hold, by when the prepaid part has almost always been
        // written back to users-api (the auth cache refreshes every 60 s, and /begin-writeback resets consumed to 0), so the refund
        // below would find nothing to give back and a prepaid customer would lose it. Here the prepaid part goes back first, and may
        // take consumed below 0: a credit the next spend uses first (/begin-writeback leaves it alone). Only what fix charges took from
        // prepaid (`fix`) can return there, so a hold paid from the daily pool never turns into prepaid credit; the rest returns to
        // today's daily pool, which may go below 0 for the day (daily credits back as daily credits).
        if (url.pathname === '/refund' && body.fix) {
            const toOnetime = Math.min(credits, Math.max(0, this.onetimeCounter!.fix));
            if (toOnetime > 0) {
                this.onetimeCounter!.consumed -= toOnetime;
                this.onetimeCounter!.fix -= toOnetime;
                await this.persistOnetimeNow();
            }
            if (credits - toOnetime > 0) {
                this.dailyCounter!.count -= credits - toOnetime;
                await this.persistDailyNow();
            }
            return Response.json({
                refunded: credits,
                remaining: Math.max(0, dailyLimit - this.dailyCounter!.count),
                onetimeRemaining: Math.max(0, onetimeBalance - this.onetimeCounter!.consumed)
            });
        }

        // Refund endpoint - returns credits (daily first, matching charge order)
        if (url.pathname === '/refund') {
            let refundRemaining = credits;

            // Refund to daily pool first (matches charge order: daily is charged first)
            if (refundRemaining > 0) {
                const dailyRefund = Math.min(refundRemaining, this.dailyCounter!.count);
                if (dailyRefund > 0) {
                    this.dailyCounter!.count -= dailyRefund;
                    await this.persistDailyNow();
                    refundRemaining -= dailyRefund;
                }
            }

            // Refund remainder to one-time pool
            if (this.onetimeCounter && this.onetimeCounter.consumed > 0 && refundRemaining > 0) {
                const onetimeRefund = Math.min(refundRemaining, this.onetimeCounter.consumed);
                if (onetimeRefund > 0) {
                    this.onetimeCounter.consumed -= onetimeRefund;
                    await this.persistOnetimeNow();
                }
            }

            const onetimeRemaining = Math.max(0, onetimeBalance - this.onetimeCounter!.consumed);
            return Response.json({
                refunded: credits,
                remaining: Math.max(0, dailyLimit - this.dailyCounter!.count),
                onetimeRemaining
            });
        }

        // Charge endpoint - the mirror of /refund (oxjob #1533): a query priced from its plan
        // can cost more than /check charged up front. Daily pool first, then one-time; no
        // limit test, since the origin has already answered (see splitCharge).
        if (url.pathname === '/charge') {
            const onetimeAvailable = Math.max(0, onetimeBalance - this.onetimeCounter!.consumed);
            const split = splitCharge(credits, dailyLimit - this.dailyCounter!.count, onetimeAvailable);

            if (this.firstDollarPace > 0 && this.firstDollar.spent < FIRST_DOLLAR_CREDITS) {
                this.firstDollar.spent += credits;   // a query priced after it ran (oxjob #1740): its bucket goes into debt
                this.firstDollar.tokens -= credits;
            }
            if (split.daily > 0) {
                this.dailyCounter!.count += split.daily;
                await this.persistDailyNow();
            }
            if (split.onetime > 0) {
                this.onetimeCounter!.consumed += split.onetime;
                if (body.fix) this.onetimeCounter!.fix += split.onetime;   // what a Profile Doctor refund may return to prepaid
                await this.persistOnetimeNow();
            }

            return Response.json({
                charged: credits,
                remaining: Math.max(0, dailyLimit - this.dailyCounter!.count),
                onetimeRemaining: Math.max(0, onetimeBalance - this.onetimeCounter!.consumed)
            });
        }

        // --- 1. Per-Second Limit (Memory Only) ---
        const rateKey = body.rateKey ?? '';
        let perSecondBucket = this.perSecondBuckets.get(rateKey);
        if (!perSecondBucket) {
            perSecondBucket = { tokens: perSecondLimit!, lastRefill: now };
            this.perSecondBuckets.set(rateKey, perSecondBucket);
        }

        const elapsedSeconds = (now - perSecondBucket.lastRefill) / 1000;
        if (elapsedSeconds > 0) {
            perSecondBucket.tokens = Math.min(
                perSecondLimit!,
                perSecondBucket.tokens + (elapsedSeconds * perSecondLimit!)
            );
            perSecondBucket.lastRefill = now;
        }

        // Short of a token, a caller that may wait goes on if one refills in time; taking it below puts the bucket in
        // debt, which is the queue (oxjob #4119).
        const retryAfter = Math.max(0, (1 - perSecondBucket.tokens) / perSecondLimit!);
        if (retryAfter * 1000 > maxWaitMs) {
            return Response.json({
                success: false,
                remaining: Math.max(0, dailyLimit - this.dailyCounter!.count),
                onetimeRemaining: Math.max(0, onetimeBalance - this.onetimeCounter!.consumed),
                retryAfter,
                limitType: 'per_second'
            });
        }

        // --- 2. A new free account's first $1 (oxjob #1740) ---
        // Refunded requests stay counted (spent and bucket): the pace still bounds the rate, so failing on purpose can
        // only lift it as slowly as spending would.
        const pace = body.firstDollarPace ?? 0;
        const paced = pace > 0 && this.firstDollar.spent < FIRST_DOLLAR_CREDITS;
        this.firstDollarPace = paced ? pace : 0;
        if (paced) {
            const verdict = checkFirstDollar(this.firstDollar, pace, credits, now);
            if (!verdict.ok) {
                return Response.json({
                    success: false,
                    remaining: Math.max(0, dailyLimit - this.dailyCounter!.count),
                    onetimeRemaining: Math.max(0, onetimeBalance - this.onetimeCounter!.consumed),
                    retryAfter: verdict.retryAfter,
                    limitType: 'first_dollar'
                });
            }
        }

        // --- 3. Dual-Pool Draw-Down ---
        const dailyRemaining = dailyLimit - this.dailyCounter!.count;
        const onetimeAvailable = Math.max(0, onetimeBalance - this.onetimeCounter!.consumed);
        let fromOnetime = false;

        // The call would fit, but must leave a reserve (oxjob #1660). Nothing is charged.
        if ((dailyRemaining >= credits || onetimeAvailable >= credits)
            && Math.max(0, dailyRemaining) + onetimeAvailable < (body.minBalance ?? 0)) {
            return Response.json({
                success: false,
                remaining: Math.max(0, dailyRemaining),
                onetimeRemaining: onetimeAvailable,
                retryAfter: Math.ceil((dayEndsAt(resetMinute, this.dailyCounter!.date) - now) / 1000),
                limitType: 'reserve'
            });
        }

        if (dailyRemaining >= credits) {
            // Daily pool has enough — use daily
            this.dailyCounter!.count += credits;
        } else if (onetimeAvailable >= credits) {
            // Daily exhausted, use one-time pool
            this.onetimeCounter!.consumed += credits;
            // Persist immediately — prepaid credits are real money.
            // The old dirty-flag + alarm pattern was dead code (dirty already true
            // when the alarm check ran), so onetime consumption was never persisted
            // via alarm. DO eviction = lost consumption = free API calls.
            await this.state.storage.put('onetime', this.onetimeValue());
            this.onetimeCounter!.dirty = false;
            this.onetimeCounter!.lastPersisted = Date.now();
            fromOnetime = true;
        } else {
            // Both pools exhausted: wait until this count's day ends
            return Response.json({
                success: false,
                remaining: Math.max(0, dailyRemaining),
                onetimeRemaining: onetimeAvailable,
                retryAfter: Math.ceil((dayEndsAt(resetMinute, this.dailyCounter!.date) - now) / 1000),
                limitType: 'daily',
                creditsRequired: credits
            });
        }

        // Decrement per-second token
        perSecondBucket.tokens -= 1;

        if (paced) {  // paced accounts draw from the daily pool, so the counter write below carries `fd`
            this.firstDollar.spent += credits;
            this.firstDollar.tokens -= credits;
        }

        // --- 4. Persistence Strategy ---
        // Mark daily dirty and schedule alarm if needed
        if (!fromOnetime && !this.dailyCounter!.dirty) {
            this.dailyCounter!.dirty = true;
            await this.state.storage.setAlarm(Date.now() + PERSIST_INTERVAL_MS);
        }

        // Onetime counter is now persisted immediately in the consumption path above.
        // No alarm scheduling needed for onetime.

        // Write-behind: if the daily counter hasn't been saved this window, save now. Only the
        // daily counter is written behind (onetime persists immediately above); taking the min
        // with onetime.lastPersisted, which never moves for keys without prepaid credits, made
        // every request write storage once the object was 10 s old (oxjob #1698).
        if (now - this.dailyCounter!.lastPersisted >= PERSIST_INTERVAL_MS) {
            this.persist();
        }

        const newDailyRemaining = Math.max(0, dailyLimit - this.dailyCounter!.count);
        const newOnetimeRemaining = Math.max(0, onetimeBalance - this.onetimeCounter!.consumed);

        return Response.json({
            success: true,
            remaining: newDailyRemaining,
            onetimeRemaining: newOnetimeRemaining,
            creditsUsed: credits,
            fromOnetime,
            waitMs: retryAfter * 1000
        });
    }

    async alarm(): Promise<void> {
        return withErrorReporting(this.sentryInvocation(), 'rate_limiter_alarm', () => this.persist());
    }

    private sentryInvocation(): Invocation {
        return { env: this.env, waitUntil: (p) => this.state.waitUntil(p) };
    }
}
