// POST /references/check (oxjob #3401): who gets in, what the reference checker is sent, and what the caller pays.
import { describe, it, expect, vi, afterEach } from 'vitest';
import { classifyEndpoint, REFERENCE_CHECK_ENTRY_CREDITS } from './endpointClassifier';
import { referenceCheckCredits, referenceCheckIntervalMs } from './referenceCheck';
import { RateLimiter } from './rateLimiter';
import { fakeState, runWorker, today } from './testHarness';

vi.mock('pg', () => ({
    Client: class {
        async connect() {}
        async query(_sql: string, [key]: string[]) {
            const base = { max_per_day: 10000, max_credits_per_day: 10000, is_grandfathered: false,
                onetime_credits_balance: 0, plan: null, rate_throttled: false, throttle_scope: null };
            if (key === 'USERKEY1') return { rows: [{ ...base, user_id: 'user-asker', org_id: null }] };
            if (key === 'PREPAID1') return { rows: [{ ...base, onetime_credits_balance: 500, user_id: 'user-prepaid', org_id: null }] };
            if (key === 'ORGKEY1') return { rows: [{ ...base, user_id: null, org_id: 'org-asker' }] };
            return { rows: [] };
        }
        async end() {}
    },
}));

const HD = { HYPERDRIVE: { connectionString: 'postgres://test' } };
const BODY = '{"references":["Piwowar H, et al. The state of OA. PeerJ 2018;6:e4375."]}';
const PATH = '/references/check';

const answers = (status = 200, cost: string | null = '10') => async () =>
    new Response('{"meta":{}}', { status, headers: cost === null ? {} : { 'X-Credits-Cost': cost } });

async function check(opts: {
    path?: string; key?: string | null; method?: string; body?: string; accounts?: string;
    checker?: (r: Request) => Promise<Response>; headers?: Record<string, string>; health?: string;
    buckets?: Record<string, Record<string, unknown>>; limiters?: Map<string, any>; bound?: boolean;
} = {}) {
    const seen: Request[] = [];
    const checker = opts.checker ?? answers();
    const method = opts.method ?? 'POST';
    const key = opts.key === undefined ? 'USERKEY1' : opts.key;
    const run = await runWorker(opts.path ?? PATH, {
        method,
        body: method === 'POST' ? opts.body ?? BODY : undefined,
        headers: { 'Content-Type': 'application/json', ...(key ? { Authorization: `Bearer ${key}` } : {}), ...opts.headers },
        env: {
            ...HD, REFERENCE_CHECK_ACCOUNTS: opts.accounts ?? '*',
            ...(opts.health ? { FORCE_HEALTH_STATE: opts.health } : {}),
            ...(opts.bound === false ? {} : { REFERENCE_CHECKER: { fetch: async (r: Request) => { seen.push(r); return checker(r); } } }),
        },
        buckets: opts.buckets, limiters: opts.limiters,
    });
    return { ...run, seen };
}
const used = (r: Response) => r.headers.get('X-RateLimit-Credits-Used');
const left = (r: Response) => r.headers.get('X-RateLimit-Remaining');
const spent = (account: string, count: number) =>
    ({ [`credits:user:${account}`]: { counter: { count, date: today(`credits:user:${account}`) } } });

/** Freeze the clock (not timers, which the harness awaits); returns a function that moves it on. */
function clock() {
    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() });
    return (ms: number) => vi.setSystemTime(Date.now() + ms);
}
const list = (n: number) => JSON.stringify({ references: Array(n).fill('Piwowar H, et al. The state of OA.') });

afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });

describe('classification', () => {
    const classify = (path: string, method?: string) => classifyEndpoint(path, new URLSearchParams(), { method });

    it.each([PATH, '/references/check/', '/References/CHECK'])('POST %s enters at one credit', (path) => {
        expect(classify(path, 'POST')).toEqual({ type: 'reference_check', creditCost: REFERENCE_CHECK_ENTRY_CREDITS });
        expect(REFERENCE_CHECK_ENTRY_CREDITS).toBe(1);
    });

    it.each(['GET', 'HEAD', 'PUT', 'PATCH', 'DELETE'])('%s is free', (method) => {
        expect(classify(PATH, method)).toEqual({ type: 'reference_check', creditCost: 0 });
    });

    it('leaves everything near it as it was', () => {
        for (const path of ['/references', '/references/checks', '/references/check/x']) {
            expect(classify(path, 'POST')).toEqual({ type: 'list', creditCost: 1 });
        }
        for (const method of ['GET', 'POST']) {
            expect(classify('/works/W2741809807/references', method)).toEqual({ type: 'singleton', creditCost: 0 });
            expect(classify('/query/text', method)).toEqual({ type: 'query_text', creditCost: 1 });
        }
    });
});

describe('who gets in', () => {
    it('no key: a free 401 that names the reference check', async () => {
        const { res, seen, checks } = await check({ key: null });
        expect(res.status).toBe(401);
        expect((await res.json() as any).message).toMatch(/^Checking references needs your own API key/);
        expect([seen, checks]).toEqual([[], []]);
    });

    it.each(['', 'user-other,org-other'])('a key not in the allowlist (%j): a free 403', async (accounts) => {
        const { res, seen, checks } = await check({ accounts });
        expect(res.status).toBe(403);
        expect((await res.json() as any).message).toBe("The reference check isn't available right now. Nothing was charged.");
        expect([seen, checks]).toEqual([[], []]);
    });

    it.each([['USERKEY1', 'user-asker'], ['ORGKEY1', 'x, org-asker'], ['USERKEY1', '*']])('%s gets in with %j', async (key, accounts) => {
        const { res } = await check({ key, accounts });
        expect(res.status).toBe(200);
    });

    it.each(['GET', 'HEAD', 'PUT', 'PATCH', 'DELETE'])('%s: a free 405 from the proxy, with or without a key', async (method) => {
        for (const key of [null, 'USERKEY1']) {
            for (const path of [PATH, '/References/Check/']) {
                const { res, seen, checks } = await check({ method, key, path, accounts: '' });
                expect([res.status, res.headers.get('Allow'), res.headers.get('Access-Control-Allow-Origin')]).toEqual([405, 'POST', '*']);
                if (method !== 'HEAD') expect(await res.json()).toEqual({ error: 'Method Not Allowed', message: expect.stringContaining('POST') });
                expect([seen, checks]).toEqual([[], []]);
            }
        }
        expect((await check({ method, path: '/references' })).res.headers.get('Allow')).toBeNull();
    });

    it('OPTIONS is answered like on every other path', async () => {
        const [here, elsewhere] = [await check({ method: 'OPTIONS' }), await check({ method: 'OPTIONS', path: '/works' })];
        expect([here.res.status, [...here.res.headers]]).toEqual([204, [...elsewhere.res.headers]]);
        expect(here.seen).toEqual([]);
    });

    it.each(['ORANGE', 'RED'])('search health at %s: a free 503 before the Worker or any hold', async (health) => {
        const { res, seen, checks } = await check({ health });
        expect(res.status).toBe(503);
        expect(res.headers.get('Retry-After')).toBe('300');
        expect((await res.json() as any).reason).toBe('search_overloaded');
        expect([seen, checks]).toEqual([[], []]);
    });

    it.each(['GREEN', 'YELLOW'])('search health at %s lets it through', async (health) => {
        expect((await check({ health })).res.status).toBe(200);
    });

    it('a key without access learns nothing from search health', async () => {
        expect((await check({ health: 'RED', accounts: '' })).res.status).toBe(403);
    });

    it('a spent budget: 429 before the Worker', async () => {
        const { res, seen } = await check({ buckets: spent('user-asker', 10000) });
        expect(res.status).toBe(429);
        expect((await res.json() as any).message).toMatch(/Checking references needs some budget left/);
        expect(seen).toEqual([]);
    });
});

describe('what the reference checker is sent', () => {
    it('the body, the account and the real balance; never the key or a forged header', async () => {
        const { seen } = await check({
            path: '/References/Check/?api_key=USERKEY1&api-key=USERKEY1&mailto=a@b.org',
            headers: {
                'api_key': 'USERKEY1', 'api-key': 'USERKEY1', Cookie: 'k=USERKEY1',
                'X-OpenAlex-User-Id': 'user-forged', 'X-OpenAlex-Org-Id': 'org-forged', 'X-Credits-Remaining': '999999',
            },
        });
        expect(seen[0].method).toBe('POST');
        expect(seen[0].url).toBe('https://api.openalex.org/references/check');
        expect(Object.fromEntries(seen[0].headers)).toEqual({
            'content-type': 'application/json', 'x-openalex-user-id': 'user-asker', 'x-credits-remaining': '10000',
        });
        expect(await seen[0].text()).toBe(BODY);
    });

    it("an organization's key is named by its organization", async () => {
        const { seen } = await check({ key: 'ORGKEY1' });
        expect(seen[0].headers.get('X-OpenAlex-Org-Id')).toBe('org-asker');
        expect(seen[0].headers.get('X-OpenAlex-User-Id')).toBeNull();
    });

    it('the balance is daily plus prepaid, the held credit included', async () => {
        const daily = await check({ buckets: spent('user-asker', 9990) });
        expect(daily.seen[0].headers.get('X-Credits-Remaining')).toBe('10');
        const prepaid = await check({ key: 'PREPAID1', buckets: spent('user-prepaid', 9990) });
        expect(prepaid.seen[0].headers.get('X-Credits-Remaining')).toBe('510');
        const onlyPrepaid = await check({ key: 'PREPAID1', buckets: spent('user-prepaid', 10000) });
        expect(onlyPrepaid.seen[0].headers.get('X-Credits-Remaining')).toBe('500');
    });
});

describe('what the caller pays', () => {
    it.each([['70', '9930'], ['0', '10000'], ['1', '9999']])('a 200 costing %s: headers and the analytics row say so', async (cost, remaining) => {
        const { res, rows } = await check({ checker: answers(200, cost) });
        expect([used(res), left(res)]).toEqual([cost, remaining]);
        expect(res.headers.get('X-RateLimit-Cost-USD')).toBe(String(Number(cost) / 10000));
        expect(res.headers.get('X-Credits-Cost')).toBeNull();
        expect(rows).toHaveLength(1);
        expect(rows[0].blobs[7]).toBe('reference_check');
        expect(rows[0].doubles[4]).toBe(Number(cost));
    });

    it.each([302, 400, 413, 429, 500, 503])('a %i is free, whatever cost it names', async (status) => {
        const { res, rows } = await check({ checker: answers(status, '70') });
        expect(res.status).toBe(status);
        expect([used(res), left(res)]).toEqual(['0', '10000']);
        expect(rows[0].doubles[4]).toBe(0);
        expect(referenceCheckCredits(status, 1, '70')).toBe(0);
    });

    it('a checker that throws is a free 502; one not bound is a free 503', async () => {
        vi.spyOn(console, 'error').mockImplementation(() => {});
        const threw = await check({ checker: async () => { throw new Error('boom'); } });
        expect([threw.res.status, used(threw.res), left(threw.res)]).toEqual([502, '0', '10000']);
        const unbound = await check({ bound: false });
        expect([unbound.res.status, used(unbound.res), left(unbound.res)]).toEqual([503, '0', '10000']);
    });

    // The pace lets a second list in while a slow first one is still running, and each sees the balance before the other
    // settles, so together they can pass it, as on /query/text.
    it('a list sent while another runs is refused, so two never spend the same balance', async () => {
        const advance = clock();
        const limiters = new Map();
        const buckets = spent('user-asker', 9000);
        let second: Awaited<ReturnType<typeof check>> | undefined;
        const told: (string | null)[] = [];
        const first = await check({ limiters, buckets, body: list(100), checker: async (r) => {
            told.push(r.headers.get('X-Credits-Remaining'));
            advance(10_000);
            second = await check({ limiters, buckets, body: list(100) });
            return answers(200, '1000')();
        } });
        expect([first.res.status, second!.res.status, second!.seen]).toEqual([200, 429, []]);
        expect(told).toEqual(['1000']);
        expect(limiters.get('credits:user:user-asker').dailyCounter.count).toBe(10000);
        const { res } = await check({ limiters });
        expect(res.status).toBe(429);
        expect((await res.json() as any).reason).toBe('daily_budget');
    });
});

it('/rate-limit lists the price per reference', async () => {
    const { res } = await runWorker('/rate-limit', { headers: { Authorization: 'Bearer USERKEY1' }, env: HD });
    const { rate_limit } = await res.json() as any;
    expect([rate_limit.endpoint_costs_usd.reference_check_per_reference, rate_limit.credit_costs.reference_check_per_reference]).toEqual([0.001, 10]);
});

describe('the pace: about 20 references a second per account', () => {
    it.each([[1, 50], [20, 1000], [100, 5000], [5000, 5000], [0, 50]])('a list of %i holds the next call for %i ms', (n, ms) => {
        expect(referenceCheckIntervalMs({ references: Array(n).fill('x') })).toBe(ms);
    });

    it('anything but a list counts as one reference', () => {
        for (const body of [null, {}, { references: 'x'.repeat(500) }]) expect(referenceCheckIntervalMs(body)).toBe(50);
    });

    it('right after a list of 100: a free 429, before the Worker and the hold; let in once the 5 s are up', async () => {
        const advance = clock();
        const limiters = new Map();
        expect((await check({ limiters, body: list(100) })).res.status).toBe(200);
        const { res, seen, checks, rows } = await check({ limiters });
        expect(res.status).toBe(429);
        expect(res.headers.get('Retry-After')).toBe('5');
        expect(await res.json()).toEqual({
            error: 'Rate limit exceeded', reason: 'reference_check', retryAfter: 5,
            message: 'References are checked one list at a time per account, at up to 20 a second. Please wait 5s and try again, ' +
                'and send up to 100 references in one call rather than many small calls. Nothing was charged. ' +
                'Limits: https://help.openalex.org/api/authentication/#rate-limits',
        });
        expect([seen, checks]).toEqual([[], []]);
        expect([rows[0].blobs[4], rows[0].doubles[1], rows[0].doubles[4]]).toEqual(['reference_check', 429, 0]);
        advance(4999);
        expect((await check({ limiters })).res.status).toBe(429);
        advance(1);  // refused calls did not restart the clock
        expect((await check({ limiters })).res.status).toBe(200);
    });

    it('one reference holds the next call for only 50 ms', async () => {
        const advance = clock();
        const limiters = new Map();
        await check({ limiters });
        advance(49);
        const early = (await check({ limiters })).res;
        expect([early.status, early.headers.get('Retry-After')]).toEqual([429, '1']);
        advance(1);
        expect((await check({ limiters })).res.status).toBe(200);
    });

    it('one list at a time: a second is a free 429 while the first runs, however long, and is let in when it ends', async () => {
        const advance = clock();
        const limiters = new Map();
        let finish = (_: Response) => {};
        const first = check({ limiters, body: list(100), checker: () => new Promise<Response>((done) => { finish = done; }) });
        await vi.waitFor(() => expect(limiters.get('credits:user:user-asker').referencesRunningUntil).toBeGreaterThan(0));
        advance(30_000);
        const { res, seen, checks } = await check({ limiters });
        expect([res.status, res.headers.get('Retry-After'), seen, checks]).toEqual([429, '5', [], []]);
        expect((await check({ limiters, key: 'ORGKEY1' })).res.status).toBe(200);
        finish(await answers(200, '1000')());
        expect(used((await first).res)).toBe('1000');
        expect((await check({ limiters })).res.status).toBe(200);
    });

    it('a list that fails lets the next one in; one whose end never comes, after 90 s', async () => {
        vi.spyOn(console, 'error').mockImplementation(() => {});
        const advance = clock();
        const limiters = new Map();
        expect((await check({ limiters, checker: async () => { throw new Error('boom'); } })).res.status).toBe(502);
        advance(50);
        expect((await check({ limiters })).res.status).toBe(200);
        advance(50);
        void check({ limiters, checker: () => new Promise<Response>(() => {}) });
        await vi.waitFor(() => expect(limiters.get('credits:user:user-asker').referencesRunningUntil).toBeGreaterThan(Date.now()));
        advance(85_000);
        expect((await check({ limiters })).res.status).toBe(429);
        advance(5_000);
        expect((await check({ limiters })).res.status).toBe(200);
    });

    it('a call refused for its balance or its body holds nothing', async () => {
        const advance = clock();
        const limiters = new Map();
        const buckets = spent('user-asker', 10000);
        expect((await check({ limiters, buckets })).res.status).toBe(429);
        advance(50);
        const again = await check({ limiters, buckets });
        expect((await again.res.json() as any).reason).toBe('daily_budget');
    });

    it('another account is not held', async () => {
        clock();
        const limiters = new Map();
        await check({ limiters, body: list(100) });
        expect((await check({ limiters, key: 'ORGKEY1' })).res.status).toBe(200);
    });

    it('keeps a clock of its own', async () => {
        clock();
        const limiter = new RateLimiter(fakeState() as any);
        const call = async (path: string, intervalMs: number) => (await (await limiter.fetch(new Request(`http://internal${path}`, {
            method: 'POST', body: JSON.stringify({ intervalMs }),
        }))).json() as { success: boolean }).success;
        expect(await call('/check-references', 5000)).toBe(true);
        expect(await call('/check-boolean', 1000)).toBe(true);
        expect(await call('/check-wide-or', 1000)).toBe(true);
        expect(await call('/check-boolean', 1000)).toBe(false);
        expect(await call('/check-references', 5000)).toBe(false);
    });

    it('fails open when the gate errors', async () => {
        vi.spyOn(console, 'error').mockImplementation(() => {});
        const limiters = new Map();
        await check({ limiters });
        const limiter = limiters.get('credits:user:user-asker');
        const real = limiter.fetch.bind(limiter);
        limiter.fetch = async (r: Request) => {
            if (r.url.endsWith('/check-references')) throw new Error('boom');
            return real(r);
        };
        expect((await check({ limiters })).res.status).toBe(200);
    });
});

describe('a POST body that is not a JSON object', () => {
    it.each([
        ['/References/Check/', '{"references": ["Piwowar H, et al. The state of OA. PeerJ 2018;6:e4375."]}'],
        ['/', '{"oql": "works where year is 2025"}'],
        ['/works', '{"oql": "works where year is 2025"}'],
    ])('POST %s is refused with an example of its own', async (path, example) => {
        const { res, seen } = await check({ path, body: '["x"]' });
        expect(res.status).toBe(400);
        expect(await res.json()).toEqual({
            error: 'Invalid request body', message: `A POST body must be a JSON object in UTF-8, such as ${example}.`,
        });
        expect(seen).toEqual([]);
    });
});

describe('its neighbours still go where they went', () => {
    it('/query/text reaches the query writer, /works/{id}/references the API', async () => {
        const writer = vi.fn(async (_r: Request) => new Response('{}', { status: 200, headers: { 'X-Credits-Cost': '300' } }));
        const checker = vi.fn();
        const env = { ...HD, QUERY_TEXT_ACCOUNTS: '*', REFERENCE_CHECK_ACCOUNTS: '*', QUERY_WRITER: { fetch: writer }, REFERENCE_CHECKER: { fetch: checker } };
        const headers = { Authorization: 'Bearer USERKEY1' };
        const text = await runWorker('/query/text/kelp', { headers, env });
        expect(used(text.res)).toBe('300');
        expect(writer.mock.calls[0][0].headers.get('Authorization')).toBe('Bearer USERKEY1');
        const refs = await runWorker('/works/W2741809807/references', { headers, env });
        expect([refs.res.status, used(refs.res)]).toEqual([200, '0']);
        expect(checker).not.toHaveBeenCalled();
    });
});
