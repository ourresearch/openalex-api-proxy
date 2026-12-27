import { describe, it, expect, vi, afterEach, beforeEach } from 'vitest';
import { CONNECTOR_HEADER, isConnector } from './connector';
import { FIRST_DOLLAR_SINCE } from './firstDollar';
import { RateLimiter } from './rateLimiter';
import { fakeState, runWorker, RunOptions, HARNESS_IP } from './testHarness';

// oxjob #4119: the Claude connector's calls wait their turn at the per-second limits instead of getting a 429.

const rows: Record<string, Record<string, unknown>> = {
    'free-key': { user_id: 'user-free' },
    'new-key': { user_id: 'user-new', account_created: new Date(FIRST_DOLLAR_SINCE + 86_400_000).toISOString() },
    'paid-key': { user_id: 'user-paid', plan: 'premium-1M', max_per_day: 100_000, max_credits_per_day: 100_000 },
    'org-key': { org_id: 'org-Acme', budget_key: 'org:org-Acme', max_per_day: 100_000, max_credits_per_day: 100_000 },
};
vi.mock('pg', () => ({
    Client: class {
        async connect() {}
        async query(_sql: string, [key]: string[]) {
            const r = rows[key];
            return { rows: r ? [{ user_id: null, org_id: null, plan: null, max_per_day: 10_000, max_credits_per_day: 10_000,
                is_grandfathered: false, onetime_credits_balance: 0, onetime_credits_expires_at: null, rate_throttled: false,
                throttle_scope: null, budget_key: null, account_created: null, ...r }] : [] };
        }
        async end() {}
    },
}));

const TOKEN = 'test-connector-token-0123456789abcdef';
const CONNECTOR: Record<string, string> = { [CONNECTOR_HEADER]: TOKEN };
const ENV = { HYPERDRIVE: { connectionString: 'postgres://test' }, CONNECTOR_TOKEN: TOKEN };
const BOOLEAN = '/works?search=' + encodeURIComponent('a OR b OR c OR d OR e OR f OR g');
const FREE_BUCKET = 'credits:user:user-free';
const DOUBLE10_WAITED = 9;
const bearer = (key: string) => ({ Authorization: `Bearer ${key}` });

const ticks = async () => { for (let i = 0; i < 30; i++) await new Promise((r) => setImmediate(r)); };
/** Runs the fake clock 10 ms at a time until `work` is done. */
async function settle<T>(work: Promise<T>): Promise<T> {
    let done = false;
    work.then(() => { done = true; }, () => { done = true; });
    for (;;) {
        await ticks();
        if (done) return work;
        await vi.advanceTimersByTimeAsync(10);
    }
}
async function limitersFor(...buckets: string[]) {
    const limiters = new Map(buckets.map((b) => [b, new RateLimiter(fakeState() as any)]));
    await ticks();
    return limiters;
}
/** `n` calls in the same instant. */
const together = (n: number, path: string | ((i: number) => string), opts: RunOptions) =>
    settle(Promise.all(Array.from({ length: n }, (_, i) =>
        runWorker(typeof path === 'string' ? path : path(i), { ...opts, env: { ...ENV, ...opts.env } }))));
const statuses = (runs: { res: Response }[]) => runs.map((r) => r.res.status);
const count = (runs: { res: Response }[], status: number) => statuses(runs).filter((s) => s === status).length;

beforeEach(() => { vi.useFakeTimers({ toFake: ['Date', 'setTimeout', 'clearTimeout'], now: new Date('2026-12-27T21:00:00Z') }); });
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });

describe('isConnector', () => {
    it('is true only for the exact secret, and never while it is unset', () => {
        expect(isConnector(TOKEN, TOKEN)).toBe(true);
        for (const wrong of [null, '', 'yes', TOKEN + 'x', TOKEN.slice(1)]) expect(isConnector(wrong, TOKEN)).toBe(false);
        expect(isConnector(TOKEN, undefined)).toBe(false);
        expect(isConnector('', '')).toBe(false);
    });
});

describe('the RateLimiter object', () => {
    async function newLimiter() {
        const limiter = new RateLimiter(fakeState() as any);
        await ticks();
        return async (path: string, body: Record<string, unknown>) => (await limiter.fetch(new Request(`http://internal${path}`, {
            method: 'POST', body: JSON.stringify(body),
        }))).json() as Promise<Record<string, unknown>>;
    }
    const lane = { lane: 'connector', maxWaitMs: 10_000 };

    it.each(['/check-semantic', '/check-boolean', '/check-wide-or'])('%s keeps each lane its own clock', async (path) => {
        const call = await newLimiter();
        for (let i = 0; i < 5; i++) expect(await call(path, { ...lane, search: `q${i}` })).toEqual({ success: true, waitMs: i * 1000 });
        expect(await call(path, { search: 'a' })).toMatchObject({ success: true });
        expect(await call(path, { search: 'b' })).toEqual({ success: false, retryAfter: 1 });
        expect(await call(path, { ...lane, search: 'q5' })).toEqual({ success: true, waitMs: 5000 });
    });

    it('a repeat of a semantic search still waiting waits for the same slot, and takes none', async () => {
        const call = await newLimiter();
        await call('/check-semantic', { ...lane, search: 'a' });
        expect(await call('/check-semantic', { ...lane, search: 'b' })).toEqual({ success: true, waitMs: 1000 });
        expect(await call('/check-semantic', { ...lane, search: 'b' })).toEqual({ success: true, waitMs: 1000 });
        expect(await call('/check-semantic', { ...lane, search: 'c' })).toEqual({ success: true, waitMs: 2000 });
    });

    it('/check queues past the per-second tokens, and a budget refusal takes none', async () => {
        const call = await newLimiter();
        const check = (o = {}) => call('/check', { dailyLimit: 100, perSecondLimit: 10, credits: 1, rateKey: 'connector', maxWaitMs: 1000, ...o });
        for (let i = 0; i < 10; i++) expect(await check()).toMatchObject({ success: true, waitMs: 0 });
        expect((await check()).waitMs).toBeCloseTo(100);
        expect(await check({ credits: 1000 })).toMatchObject({ success: false, limitType: 'daily' });
        for (let i = 2; i <= 10; i++) expect((await check()).waitMs).toBeCloseTo(i * 100);
        expect(await check()).toMatchObject({ success: false, limitType: 'per_second', remaining: 80 });
        expect(await check({ maxWaitMs: undefined })).toMatchObject({ success: false, limitType: 'per_second' });
        expect(await check({ rateKey: undefined, maxWaitMs: undefined })).toMatchObject({ success: true, waitMs: 0 });
    });
});

describe('20 long Boolean searches in the same instant', () => {
    it('are mostly refused without the header, or with a wrong one', async () => {
        for (const extra of [{}, { [CONNECTOR_HEADER]: 'wrong' }] as Record<string, string>[]) {
            const runs = await together(20, BOOLEAN, { headers: { ...bearer('free-key'), ...extra }, limiters: await limitersFor(FREE_BUCKET) });
            expect([count(runs, 200), count(runs, 429)]).toEqual([1, 19]);
            expect(runs.flatMap((r) => r.checks)).toEqual([{ bucket: FREE_BUCKET, dailyLimit: 10_000, perSecondLimit: 30 }]);
        }
    });

    it('all answer with it, spaced after the first 10, and leave the same key\'s other calls alone', async () => {
        const limiters = await limitersFor(FREE_BUCKET);
        const runs = await together(20, BOOLEAN, { headers: { ...bearer('free-key'), ...CONNECTOR }, limiters });
        expect(count(runs, 200)).toBe(20);
        const waits = runs.map((r) => r.rows[0].doubles[DOUBLE10_WAITED]).sort((a, b) => a - b);
        expect(waits).toEqual([...Array(10).fill(0), ...Array.from({ length: 10 }, (_, i) => (i + 1) * 100)]);
        expect(runs[0].checks).toEqual([{ bucket: FREE_BUCKET, dailyLimit: 10_000, perSecondLimit: 100, rateKey: 'connector' }]);
        expect(statuses(await together(1, BOOLEAN, { headers: bearer('free-key'), limiters }))).toEqual([200]);
    });

    it('a paid plan keeps its own faster spacing', async () => {
        const runs = await together(20, BOOLEAN, { headers: { ...bearer('paid-key'), ...CONNECTOR }, limiters: await limitersFor('credits:user:user-paid') });
        expect(count(runs, 200)).toBe(20);
        const longest = Math.max(...runs.map((r) => r.rows[0].doubles[DOUBLE10_WAITED]));
        expect(longest).toBe(400);   // 10 at once, then one every 40 ms
    });

    it('keyless, the token changes nothing', async () => {
        const send = async (headers: Record<string, string>) =>
            together(20, BOOLEAN, { headers, limiters: await limitersFor(`credits:${HARNESS_IP}`) });
        const seen = (runs: Awaited<ReturnType<typeof send>>) => [statuses(runs), runs.map((r) => r.checks)];
        const tokened = await send(CONNECTOR);
        expect(count(tokened, 429)).toBe(19);
        expect(seen(tokened)).toEqual(seen(await send({})));
    });

    it('past a 10 s wait is refused with its own limit', async () => {
        const runs = await together(111, BOOLEAN, { headers: { ...bearer('free-key'), ...CONNECTOR }, limiters: await limitersFor(FREE_BUCKET) });
        expect([count(runs, 200), count(runs, 429)]).toEqual([110, 1]);
        const body = await runs.find((r) => r.res.status === 429)!.res.json() as Record<string, unknown>;
        expect(body).toMatchObject({ reason: 'broad_boolean_query', perSecondLimit: 10 });
        expect(body.message).toContain('limited to 10 a second');
        expect(body.message).not.toContain('plans get');
    }, 30_000);
});

describe('other connector calls', () => {
    it('semantic searches and wide OR filters run one a second, in turn', async () => {
        const wide = '/works?filter=topics.id:' + Array.from({ length: 11 }, (_, i) => `T${10001 + i}`).join('|');
        for (const path of [(i: number) => `/works?search.semantic=q${i}`, wide]) {
            const runs = await together(3, path, { headers: { ...bearer('free-key'), ...CONNECTOR }, limiters: await limitersFor(FREE_BUCKET) });
            expect(statuses(runs)).toEqual([200, 200, 200]);
            expect(runs.map((r) => r.rows[0].doubles[DOUBLE10_WAITED]).sort((a, b) => a - b)).toEqual([0, 1000, 2000]);
        }
    });

    it('a new account is not held to its first-$1 pace', async () => {
        const env = { FIRST_DOLLAR_PACE_CREDITS: '50' };   // 5 searches
        const send = async (headers: Record<string, string>) => together(8, '/works?search=kelp',
            { headers: { ...bearer('new-key'), ...headers }, env, limiters: await limitersFor('credits:user:user-new') });
        expect(count(await send({}), 429)).toBe(3);
        expect(count(await send(CONNECTOR), 200)).toBe(8);
    });

    it("each key of an org with a shared day keeps its own per-second bucket", async () => {
        const [run] = await together(1, '/works/W1', { headers: { ...bearer('org-key'), ...CONNECTOR } });
        expect(run.checks[0]).toMatchObject({ bucket: 'credits:org:org-Acme', perSecondLimit: 100, rateKey: 'connector:org-key' });
    });

    it('the wait is not counted as search being slow', async () => {
        vi.spyOn(Math, 'random').mockReturnValue(0);   // observe every search
        const observed: { ms: number; status: number }[] = [];
        const SEARCH_HEALTH = { idFromName: (n: string) => n, get: () => ({ fetch: async (_u: string, init: RequestInit) => {
            observed.push(JSON.parse(String(init.body)));
            return Response.json({ state: 'GREEN' });
        } }) };
        const slow = (fail: boolean) => async () => {
            await new Promise((r) => setTimeout(r, 300));
            if (fail) throw new DOMException('timed out', 'TimeoutError');
            return Response.json({ meta: {} });
        };
        for (const fail of [false, true]) {
            observed.length = 0;
            const runs = await together(20, BOOLEAN, { headers: { ...bearer('free-key'), ...CONNECTOR }, env: { SEARCH_HEALTH },
                fetch: slow(fail), limiters: await limitersFor(FREE_BUCKET) });
            expect(observed).toHaveLength(20);
            expect(observed.every((o) => o.ms === 300 && o.status === (fail ? 504 : 200))).toBe(true);
            expect(Math.max(...runs.map((r) => r.rows[0].doubles[0]))).toBe(1300);   // double1 stays the total
        }
    });

    it('the token never leaves the proxy', async () => {
        const sent: Headers[] = [];
        const worker = { fetch: async (r: Request) => { sent.push(r.headers); return Response.json({}); } };
        const env = { CONTENT_WORKER: worker, QUERY_WRITER: worker, CV_PARSER: worker, REFERENCE_CHECKER: worker,
            QUERY_TEXT_ACCOUNTS: '*', REFERENCE_CHECK_ACCOUNTS: '*', AUTHOR_FIXES_URL: 'https://fixes.test' };
        const fetch = async (u: string | Request, init?: RequestInit) => {
            sent.push(new Request(u, init).headers);
            return Response.json({ meta: {} });
        };
        const post = { method: 'POST', body: '{"references": ["a"]}' };
        const calls: [string, RunOptions][] = [['/works/W1', {}], ['/content/works/W1.pdf', {}], ['/query/text/coral', {}], ['/cv-parse/x', {}],
            ['/references/check', post], ['/collections/col_1', {}], ['/fixes', {}], ['/api-keys', { method: 'POST', body: '{"email": "a@example.org"}' }]];
        for (const [path, opts] of calls) {
            const before = sent.length;
            const [{ rows: logged }] = await together(1, path, { ...opts, env, fetch: fetch as any, headers: { ...bearer('free-key'), ...CONNECTOR } });
            expect(sent.length, path).toBeGreaterThan(before);
            expect(JSON.stringify(logged), path).not.toContain(TOKEN);
        }
        for (const headers of sent) expect([...headers.values()].join(' ')).not.toContain(TOKEN);
    });
});
