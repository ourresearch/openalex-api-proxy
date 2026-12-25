// POST /references/check (oxjob #3401): who gets in, what the reference checker is sent, and what the caller pays.
import { describe, it, expect, vi, afterEach } from 'vitest';
import { classifyEndpoint, REFERENCE_CHECK_ENTRY_CREDITS } from './endpointClassifier';
import { referenceCheckCredits } from './referenceCheck';
import { runWorker, today } from './testHarness';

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
    checker?: (r: Request) => Promise<Response>; headers?: Record<string, string>;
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

afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });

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
        expect((await res.json() as any).message).toBe('The reference check is in testing and not open yet. Nothing was charged.');
        expect([seen, checks]).toEqual([[], []]);
    });

    it.each([['USERKEY1', 'user-asker'], ['ORGKEY1', 'x, org-asker'], ['USERKEY1', '*']])('%s gets in with %j', async (key, accounts) => {
        const { res } = await check({ key, accounts });
        expect(res.status).toBe(200);
    });

    it.each([null, 'USERKEY1'])("GET (key %s) gets the Worker's 405, free, even while the allowlist is empty", async (key) => {
        const { res, seen } = await check({ method: 'GET', key, accounts: '', checker: answers(405, '0') });
        expect(res.status).toBe(405);
        expect(seen[0].method).toBe('GET');
        expect(used(res)).toBe('0');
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

    // As on /query/text: each call sees the balance before the others settle, so together they can pass it.
    it('parallel calls can overspend; the next call is refused until the reset', async () => {
        const limiters = new Map();
        const buckets = spent('user-asker', 9000);
        await check({ limiters, buckets, method: 'GET', checker: answers(405, '0') });  // load the bucket
        let release = () => {};
        const bothIn = new Promise<void>((r) => { release = r; });
        let inside = 0;
        const told: (string | null)[] = [];
        const checker = async (r: Request) => {
            told.push(r.headers.get('X-Credits-Remaining'));
            if (++inside === 2) release();
            await bothIn;
            return answers(200, '1000')();
        };
        const both = await Promise.all([check({ limiters, checker }), check({ limiters, checker })]);
        expect(both.map((b) => b.res.status)).toEqual([200, 200]);
        expect(told).toEqual(['1000', '999']);
        expect(limiters.get('credits:user:user-asker').dailyCounter.count).toBe(11000);
        expect((await check({ limiters })).res.status).toBe(429);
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
