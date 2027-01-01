// A question in plain words (/query/text) stops while a little budget is left, so the same person's ordinary searches
// still work (oxjob #1660).
import { describe, it, expect, vi, afterEach } from 'vitest';
import { queryTextReserve } from './endpointClassifier';
import { runWorker, today } from './testHarness';

// Key = '<daily limit>-<prepaid>[-<prepaid after a top-up>]'; the last is what a second lookup of the key reads.
const db = vi.hoisted(() => ({ lookups: new Map<string, number>() }));
vi.mock('pg', () => ({
    Client: class {
        async connect() {}
        async query(_sql: string, params: string[]) {
            const [limit, prepaid, topped] = String(params[0]).split('-').map(Number);
            const n = (db.lookups.get(params[0]) ?? 0) + 1;
            db.lookups.set(params[0], n);
            return { rows: [{ max_per_day: limit, max_credits_per_day: limit, is_grandfathered: false, plan: null,
                onetime_credits_balance: n > 1 && topped ? topped : prepaid, onetime_credits_expires_at: '2099-01-01T00:00:00',
                rate_throttled: false, throttle_scope: null, user_id: `user-${params[0]}`, org_id: null }] };
        }
        async end() {}
    },
}));

afterEach(() => { vi.unstubAllGlobals(); });

async function call(path: string, key: string, used: number, limiters = new Map()) {
    const bucket = `credits:user:user-${key}`;
    const writer = vi.fn(async () => new Response('{}', { headers: { 'X-Credits-Cost': '300' } }));
    const { res } = await runWorker(path, {
        headers: { Authorization: `Bearer ${key}` }, limiters,
        buckets: { [bucket]: { counter: { count: used, date: today(bucket) } } },
        env: { HYPERDRIVE: { connectionString: 'postgres://test' }, QUERY_TEXT_ACCOUNTS: '*', QUERY_WRITER: { fetch: writer } },
    });
    const limiter = limiters.get(bucket);
    return { res, asked: writer.mock.calls.length, limiters, body: await res.json() as any,
        spent: [limiter.dailyCounter.count, limiter.onetimeCounter.consumed] };
}
const ask = (key: string, used: number, limiters?: Map<string, any>) => call('/query/text/kelp', key, used, limiters);

describe('the question reserve', () => {
    it.each([[8999, 'above'], [9000, 'at']])('lets a question in with %i of 10,000 used (%s the reserve), settled as before', async (used) => {
        const r = await ask('10000-0', used);
        expect([r.res.status, r.asked, r.spent]).toEqual([200, 1, [used + 300, 0]]);
    });

    it('refuses just below it, charging nothing, and a search at the same balance still runs', async () => {
        const r = await ask('10000-0', 9001);
        expect([r.res.status, r.asked, r.spent]).toEqual([429, 0, [9001, 0]]);
        expect(r.body.reason).toBe('question_reserve');
        const search = await call('/works?search=kelp', '10000-0', 9001, r.limiters);
        expect([search.res.status, search.spent]).toEqual([200, [9011, 0]]);
    });

    it('says what is left, when it refills and where to add funds', async () => {
        const { res, body } = await ask('10000-0', 9600);
        expect(body).toMatchObject({ error: 'Rate limit exceeded', reason: 'question_reserve', dailyRemainingUsd: 0.04, creditsRemaining: 400 });
        expect(body.message).toMatch(/^Questions in plain words need at least \$0\.10 of budget left\. You have \$0\.04 left, which still covers ordinary searches on the website, in the API and in Claude\. Your daily budget refills at \d\d:\d\d UTC\. To ask more now, add funds at https:\/\/openalex\.org\/pricing$/);
        expect(Math.abs(body.retryAfter - Number(res.headers.get('X-RateLimit-Reset')))).toBeLessThanOrEqual(1);
        expect((await ask('10000-0', 9995)).body.message).not.toContain('covers ordinary searches');
    });

    it('counts prepaid: daily plus prepaid at the reserve is enough, one credit less is not', async () => {
        expect((await ask('10000-600', 9600)).res.status).toBe(200);
        // (the header, not the counter: the writeback may already have moved the prepaid spend to the database)
        const prepaidOnly = await ask('10000-5000', 10000);
        expect([prepaidOnly.res.status, prepaidOnly.res.headers.get('X-RateLimit-Onetime-Remaining')]).toEqual([200, '4700']);
        const short = await ask('10000-599', 9600);
        expect([short.body.reason, short.spent]).toEqual(['question_reserve', [9600, 0]]);
    });

    it('reads the balance again before refusing, so funds just added count', async () => {
        const limiters = new Map();
        expect((await ask('10000-0-5000', 9000, limiters)).res.status).toBe(200);  // caches the key with no prepaid
        expect((await ask('10000-0-5000', 9000, limiters)).res.status).toBe(200);  // 700 left, then the top-up is seen
    });

    it('is half the day for a small daily limit', async () => {
        expect([0, 1000, 1999, 2000, 10000].map(queryTextReserve)).toEqual([1000, 500, 999, 1000, 1000]);
        expect((await ask('1000-0', 500)).res.status).toBe(200);
        const { body } = await ask('1000-0', 501);
        expect(body.reason).toBe('question_reserve');
        expect(body.message).toContain('at least $0.05 of budget left');
    });

    it('keeps the whole reserve for an account with prepaid only, and promises it no daily refill', async () => {
        expect((await ask('0-1000', 0)).res.status).toBe(200);
        const { body, spent } = await ask('0-999', 0);
        expect([body.reason, spent]).toEqual(['question_reserve', [0, 0]]);
        expect(body.message).not.toContain('refills');
    });

    it('promises searches only when one of the two budgets can pay for one', async () => {
        expect((await ask('10000-5', 9995)).body.message).not.toContain('covers ordinary searches');
        expect((await ask('10000-10', 9995)).body.message).toContain('covers ordinary searches');
    });

    it('with nothing left it is still the daily budget', async () => {
        const { body } = await ask('10000-0', 10000);
        expect(body.reason).toBe('daily_budget');
        expect(body.message).toMatch(/^Insufficient budget\. Writing a query from plain words/);
    });
});
