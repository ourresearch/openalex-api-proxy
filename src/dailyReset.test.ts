// Staggered daily resets (oxjob #3584): each budget resets at its own minute of the day.
import { describe, it, expect, vi, afterEach } from 'vitest';
import { budgetDay, dayEndsAt, resetClock, resetMinuteOf, secondsUntilReset, MINUTES_PER_DAY } from './dailyReset';
import { RateLimiter } from './rateLimiter';
import { fakeState, runWorker, HARNESS_IP } from './testHarness';
import { contactSpent, markContactSpent, _resetContactSpent } from './contactBudget';

vi.mock('pg', () => ({
    Client: class {
        async connect() { throw new Error('no database in tests'); }
        async end() {}
    },
}));

const at = (iso: string) => Date.parse(iso);

afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); _resetContactSpent(); });

describe('reset minute', () => {
    it('is fixed per budget name and the same as users-api computes (FNV-1a mod 1,440)', () => {
        expect(resetMinuteOf('')).toBe(0x811c9dc5 % MINUTES_PER_DAY);
        expect(resetMinuteOf('credits:user:user-abc')).toBe(resetMinuteOf('credits:user:user-abc'));
        expect(resetMinuteOf('credits:user:user-abc')).toBe(14);   // limit_notice.py's test pins the same value
    });

    it('spreads budgets evenly over the 24 hours', () => {
        const perHour = new Array(24).fill(0);
        for (let i = 0; i < 48_000; i++) perHour[Math.floor(resetMinuteOf(`credits:10.${i >> 16}.${(i >> 8) & 255}.${i & 255}`) / 60)]++;
        for (const n of perHour) expect(Math.abs(n - 2000)).toBeLessThan(200);
    });

    it('is midnight UTC for an org that counts calendar days, and unchanged for every other org (oxjob #2471)', () => {
        expect(resetMinuteOf('credits:org:org-QHStMM2wcJno')).toBe(0);
        expect(resetMinuteOf('credits:org:org-Pool')).toBe(638);
        expect(resetMinuteOf('credits:org:org-Day')).toBe(42);
    });

    it('reads as a time of day', () => {
        expect(resetClock(0)).toBe('00:00 UTC');
        expect(resetClock(877)).toBe('14:37 UTC');
        expect(resetClock(1439)).toBe('23:59 UTC');
    });
});

describe('budget day and reset time', () => {
    it('minute 0 is midnight UTC, as before', () => {
        expect(budgetDay(0, at('2026-12-16T23:59:59Z'))).toBe('2026-12-16');
        expect(budgetDay(0, at('2026-12-17T00:00:00Z'))).toBe('2026-12-17');
        expect(dayEndsAt(0, '2026-12-16')).toBe(at('2026-12-17T00:00:00Z'));
    });

    it('a morning minute (up to 12:00) labels the day that started at it', () => {
        expect(budgetDay(720, at('2026-12-16T11:59:59Z'))).toBe('2026-12-15');
        expect(budgetDay(720, at('2026-12-16T12:00:00Z'))).toBe('2026-12-16');
        expect(dayEndsAt(720, '2026-12-16')).toBe(at('2026-12-17T12:00:00Z'));
    });

    it('an afternoon minute (after 12:00) labels the day that ends at it', () => {
        expect(budgetDay(721, at('2026-12-16T12:00:59Z'))).toBe('2026-12-16');
        expect(budgetDay(721, at('2026-12-16T12:01:00Z'))).toBe('2026-12-17');
        expect(budgetDay(1439, at('2026-12-16T23:59:00Z'))).toBe('2026-12-17');
        expect(dayEndsAt(1439, '2026-12-17')).toBe(at('2026-12-17T23:59:00Z'));
    });

    it('counts down to the next reset, a full day right at it', () => {
        expect(secondsUntilReset(877, at('2026-12-16T14:36:30Z'))).toBe(30);
        expect(secondsUntilReset(877, at('2026-12-16T14:37:00Z'))).toBe(86_400);
        expect(secondsUntilReset(60, at('2026-12-31T23:30:00Z'))).toBe(5_400);   // across a month and year end
    });
});

// A counter written before the switch is dated by the UTC day. It belongs to the caller's new day that holds 12:00
// UTC: so it ends at their new time nearest midnight, and nobody gets a second budget early or waits a whole day more.
describe('switch-over: a count stored by the UTC day', () => {
    async function limiterAt(nowIso: string, counter: { count: number; date: string }) {
        vi.useFakeTimers({ toFake: ['Date'] });
        vi.setSystemTime(at(nowIso));
        const state = fakeState({ counter });
        const limiter = new RateLimiter(state as any);
        await Promise.resolve();
        const call = async (path: string, body: Record<string, unknown>) =>
            (await limiter.fetch(new Request(`http://internal${path}`, { method: 'POST', body: JSON.stringify(body) }))).json() as
                Promise<{ success?: boolean; remaining: number; retryAfter?: number; limitType?: string; daily?: { used: number } }>;
        return { call, state };
    }
    const spentToday = { count: 1000, date: '2026-12-16' };
    const check = (resetMinute?: number) => ({ dailyLimit: 1000, perSecondLimit: 10, credits: 1, resetMinute });

    it('a 01:00 reset keeps today\'s count until 01:00 tomorrow (a 25 h day, once)', async () => {
        const { call } = await limiterAt('2026-12-16T20:00:00Z', spentToday);
        const r = await call('/check', check(60));
        expect(r).toMatchObject({ success: false, limitType: 'daily', retryAfter: 5 * 3600 });
    });

    it('a 21:00 reset keeps today\'s count until 21:00 today (a 21 h day)', async () => {
        const { call } = await limiterAt('2026-12-16T20:00:00Z', spentToday);
        expect(await call('/check', check(1260))).toMatchObject({ success: false, retryAfter: 3600 });
    });

    it('a 15:00 reset that already passed starts the new day at once', async () => {
        const { call } = await limiterAt('2026-12-16T20:00:00Z', spentToday);
        expect(await call('/check', check(900))).toMatchObject({ success: true, remaining: 999 });
    });

    it('a call without the minute never takes a count back to an earlier day', async () => {
        const { call } = await limiterAt('2026-12-16T20:00:00Z', { count: 1000, date: '2026-12-17' });  // dated by minute 900
        expect(await call('/check', check())).toMatchObject({ success: false, limitType: 'daily' });
        expect((await call('/status', { dailyLimit: 1000 })).daily!.used).toBe(1000);
    });

    it('the per-second gates never start a new day', async () => {
        const { call, state } = await limiterAt('2026-12-16T20:00:00Z', { count: 400, date: '2026-12-15' });
        await call('/check-semantic', { search: 'x' });
        await call('/check-boolean', { intervalMs: 1000 });
        await call('/check-references', { intervalMs: 5000 });
        expect((await call('/status', { dailyLimit: 1000, resetMinute: 1260 })).daily!.used).toBe(0);   // /status does
        expect(state.store.get('counter')).toEqual({ count: 400, date: '2026-12-15' });                 // nothing written
    });

    it('the new day starts at the minute, then holds for 24 h', async () => {
        const { call } = await limiterAt('2026-12-16T20:00:00Z', spentToday);
        vi.setSystemTime(at('2026-12-17T00:59:59Z'));
        expect(await call('/check', check(60))).toMatchObject({ success: false, retryAfter: 1 });
        vi.setSystemTime(at('2026-12-17T01:00:00Z'));
        expect(await call('/check', check(60))).toMatchObject({ success: true, remaining: 999 });
        vi.setSystemTime(at('2026-12-18T00:59:59Z'));
        expect(await call('/check', check(60))).toMatchObject({ success: true, remaining: 998 });
        vi.setSystemTime(at('2026-12-18T01:00:00Z'));
        expect(await call('/check', check(60))).toMatchObject({ success: true, remaining: 999 });
    });
});

describe('what callers are told', () => {
    const BUCKET = `credits:${HARNESS_IP}`;
    const minute = resetMinuteOf(BUCKET);

    it('X-RateLimit-Reset counts to the caller\'s own reset; two callers differ', async () => {
        const a = await runWorker('/works?filter=type:article');
        const reset = Number(a.res.headers.get('X-RateLimit-Reset'));
        expect(Math.abs(reset - secondsUntilReset(minute, Date.now()))).toBeLessThanOrEqual(1);
        const others = new Set<number>();
        for (const ip of ['198.51.100.1', '198.51.100.2', '198.51.100.3', '198.51.100.4']) {
            others.add(Number((await runWorker('/works?filter=type:article', { ip })).res.headers.get('X-RateLimit-Reset')));
        }
        expect(others.size).toBeGreaterThan(1);
    });

    it('a daily-budget 429 names the time and counts down to it in Retry-After, retryAfter and X-RateLimit-Reset', async () => {
        const now = Date.now();
        const spent = { [BUCKET]: { counter: { count: 1000, date: budgetDay(minute, now) } } };
        const { res } = await runWorker('/works?filter=type:article', { buckets: spent });
        expect(res.status).toBe(429);
        const body = await res.json() as { reason: string; retryAfter: number; message: string };
        const left = secondsUntilReset(minute, Date.now());
        expect(body.reason).toBe('daily_budget');
        expect(Math.abs(body.retryAfter - left)).toBeLessThanOrEqual(1);
        expect(Math.abs(Number(res.headers.get('Retry-After')) - left)).toBeLessThanOrEqual(1);
        expect(Math.abs(Number(res.headers.get('X-RateLimit-Reset')) - left)).toBeLessThanOrEqual(1);
        expect(body.message).toContain(`resets at ${resetClock(minute)}`);
        expect(body.message).not.toContain('midnight');
    });

    it('a shared mailto budget stays refused in the isolate until its own reset', () => {
        const bucket = 'credits:contact:abc';
        const now = at('2026-12-16T20:00:00Z');
        markContactSpent(bucket, now);
        const ends = dayEndsAt(resetMinuteOf(bucket), budgetDay(resetMinuteOf(bucket), now));
        expect(contactSpent(bucket, ends - 1)).toBe(true);
        expect(contactSpent(bucket, ends)).toBe(false);
    });
});
