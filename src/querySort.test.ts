// POST /query/sort (oxjob #1660): for the website only, free, on a cap of its own, and "search" whenever it can't say.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { mintUiToken } from './uiToken';
import { ALL_SORTS_PER_DAY, querySort, SORTS_PER_DAY, SORTS_PER_MINUTE } from './querySort';
import { withErrorReporting } from './sentry';
import { runWorker, RunOptions, today, DOUBLE7_TRUSTED_UI, HARNESS_IP, HARNESS_UI_SECRET } from './testHarness';
import type { RateLimiter } from './rateLimiter';

const lookups = vi.hoisted(() => ({ count: 0 }));
vi.mock('pg', () => ({
    Client: class {
        async connect() { lookups.count++; }
        async query() {
            return { rows: [{ max_per_day: 10000, max_credits_per_day: 10000, is_grandfathered: false, onetime_credits_balance: 0,
                plan: null, rate_throttled: false, throttle_scope: null, user_id: 'user-asker', org_id: null }] };
        }
        async end() {}
    },
}));

const TEXT = 'zebrafish papers since 2020';
const BUCKET = `sort:${HARNESS_IP}`;
const token = (ip = HARNESS_IP) => mintUiToken(HARNESS_UI_SECRET, Date.now(), 1800, ip);
const says = (body: string, status = 200) => vi.fn(async (_url: any, _init?: any) => new Response(body, { status }));

async function sort(opts: RunOptions & { writer?: any; path?: string } = {}) {
    const writer = opts.writer ?? says('{"route":"ask"}');
    const out = await runWorker(opts.path ?? '/query/sort', {
        method: 'POST', body: JSON.stringify({ text: TEXT }), ...opts,
        headers: { 'X-OpenAlex-UI': await token(), ...opts.headers },
        env: { QUERY_WRITER: { fetch: writer }, HYPERDRIVE: { connectionString: 'postgres://test' }, ...opts.env },
    });
    return { ...out, writer, body: await out.res.json() as any };
}

afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });

describe('who may ask', () => {
    it.each(['search', 'ask', 'help'])('the website gets the writer\'s route: %s', async (route) => {
        const { res, body } = await sort({ writer: says(JSON.stringify({ route, extra: 1 })) });
        expect(res.status).toBe(200);
        expect(body).toEqual({ route });
        expect(res.headers.get('Access-Control-Allow-Origin')).toBe('*');
        expect(res.headers.get('Cache-Control')).toBe('no-store');
    });

    it('no token, a forged one, or one from another network: 403, and the writer is never called', async () => {
        for (const bad of ['', await mintUiToken('attacker', Date.now(), 1800, HARNESS_IP), await token('198.51.100.9')]) {
            const { res, body, writer, checks } = await sort({ headers: { 'X-OpenAlex-UI': bad, Authorization: 'Bearer USERKEY' } });
            expect(res.status).toBe(403);
            expect(body.message).toMatch(/only for the search box/);
            expect(res.headers.get('X-OpenAlex-UI-Token')).toBe(bad ? 'refresh' : null);
            expect(writer).not.toHaveBeenCalled();
            expect(checks).toEqual([]);
        }
    });

    it('only POST', async () => {
        const { res, writer } = await sort({ method: 'GET', body: undefined });
        expect(res.status).toBe(405);
        expect(res.headers.get('Allow')).toBe('POST');
        expect(writer).not.toHaveBeenCalled();
    });

    it('a trailing slash and capitals are the same path', async () => {
        expect((await sort({ path: '/Query/Sort/' })).body).toEqual({ route: 'ask' });
    });
});

describe('free, and off the person\'s budget', () => {
    it.each([['signed out', {}], ['signed in', { Authorization: 'Bearer USERKEY' }]])('%s: only its own counter moves', async (_who, headers) => {
        lookups.count = 0;
        const limiters = new Map<string, RateLimiter>();
        const { res, checks, rows } = await sort({ headers: headers as Record<string, string>, limiters });
        expect(res.status).toBe(200);
        expect([...limiters.keys()]).toEqual([BUCKET, 'sort:all']);
        expect(checks.map((c) => c.bucket)).toEqual([BUCKET, 'sort:all']);
        expect(rows[0].doubles[4]).toBe(0);  // credits
        expect(lookups.count).toBe(0);
    });

    it('works when the person\'s budget is spent, and sixty sorts leave their next search alone', async () => {
        const spent = { [`credits:${HARNESS_IP}`]: { counter: { count: 1000, date: today(`credits:${HARNESS_IP}`) } } };
        expect((await sort({ buckets: spent })).body).toEqual({ route: 'ask' });
        const limiters = new Map<string, RateLimiter>();
        for (let i = 0; i < 60; i++) await sort({ limiters });
        const search = await runWorker('/works?search=coral', { limiters });
        expect(search.res.status).toBe(200);
        expect(search.res.headers.get('X-RateLimit-Remaining')).toBe('990');
    });
});

describe('the cap per network', () => {
    it('past 60 at once: "search", with no call to the writer; one more a second later', async () => {
        vi.useFakeTimers({ toFake: ['Date'] });
        const limiters = new Map<string, RateLimiter>();
        const writer = says('{"route":"ask"}');
        for (let i = 0; i < SORTS_PER_MINUTE; i++) expect((await sort({ limiters, writer })).body).toEqual({ route: 'ask' });
        const over = await sort({ limiters, writer });
        expect(over.res.status).toBe(200);
        expect(over.body).toEqual({ route: 'search' });
        expect(over.rows[0].blobs[4]).toBe('query_sort_limit');
        expect(writer).toHaveBeenCalledTimes(SORTS_PER_MINUTE);
        const other = '198.51.100.9';
        expect((await sort({ limiters, ip: other, headers: { 'X-OpenAlex-UI': await token(other) } })).body).toEqual({ route: 'ask' });
        vi.setSystemTime(Date.now() + 1000);
        expect((await sort({ limiters, writer })).body).toEqual({ route: 'ask' });
        expect((await sort({ limiters, writer })).body).toEqual({ route: 'search' });
    });

    it('past 1,000 a day: "search"', async () => {
        const at = (count: number) => ({ [BUCKET]: { counter: { count, date: today() } } });
        expect((await sort({ buckets: at(SORTS_PER_DAY - 1) })).body).toEqual({ route: 'ask' });
        const over = await sort({ buckets: at(SORTS_PER_DAY) });
        expect(over.res.status).toBe(200);
        expect(over.body).toEqual({ route: 'search' });
        expect(over.writer).not.toHaveBeenCalled();
    });

    it('all networks share a day of their own, which a network past its cap can\'t use up', async () => {
        const full = { 'sort:all': { counter: { count: ALL_SORTS_PER_DAY, date: today() } } };
        const over = await sort({ buckets: full });
        expect(over.body).toEqual({ route: 'search' });
        expect(over.writer).not.toHaveBeenCalled();
        const limiters = new Map<string, RateLimiter>();
        await sort({ limiters, buckets: { [BUCKET]: { counter: { count: SORTS_PER_DAY, date: today() } } } });
        expect([...limiters.keys()]).toEqual([BUCKET]);
    });

    it('an IPv6 household is one network', async () => {
        const ip = '2001:db8:1:2:aaaa::1';
        const { checks } = await sort({ ip, headers: { 'X-OpenAlex-UI': await token(ip) } });
        expect(checks[0].bucket).toBe('sort:2001:db8:1:2::/64');
    });

    it('a limiter that fails is a search, and no paid call', async () => {
        const RATE_LIMITER = { idFromName: (n: string) => n, get: () => ({ fetch: async () => { throw new Error('down'); } }) };
        const { body, writer } = await sort({ env: { RATE_LIMITER } });
        expect(body).toEqual({ route: 'search' });
        expect(writer).not.toHaveBeenCalled();
    });
});

describe('never fails loudly', () => {
    it.each<[string, any]>([
        ['throws', vi.fn(async () => { throw new Error('down'); })],
        ['answers 500', says('{"error":"x"}', 500)],
        ['answers 404: a writer from before this route', says('{"error":"Not found. Use /query/text."}', 404)],
        ['answers no JSON', says('<html>')],
        ['answers null', says('null')],
        ['names an unknown route', says('{"route":"data"}')],
    ])('the writer %s', async (_what, writer) => {
        const { res, body } = await sort({ writer });
        expect(res.status).toBe(200);
        expect(body).toEqual({ route: 'search' });
    });

    it('no writer bound', async () => {
        expect((await sort({ env: { QUERY_WRITER: undefined } })).body).toEqual({ route: 'search' });
    });

    it('a body over 16 KB is a search, and never reaches the writer', async () => {
        const { body, writer } = await sort({ body: JSON.stringify({ text: 'x'.repeat(20_000) }) });
        expect(body).toEqual({ route: 'search' });
        expect(writer).not.toHaveBeenCalled();
    });

    it('empty text is the writer\'s 400', async () => {
        const { res, body } = await sort({ writer: says('{"error":"Say something."}', 400) });
        expect(res.status).toBe(400);
        expect(body.message).toBe('Say something.');
    });
});

describe('privacy', () => {
    it('the writer gets the text and nothing else of the body, or about the person', async () => {
        const { writer } = await sort({ body: JSON.stringify({ text: TEXT, api_key: 'KEYSECRET', page: 'x' }), path: '/query/sort?api_key=KEYSECRET', headers: { Authorization: 'Bearer KEYSECRET', 'X-OpenAlex-User-Id': 'user-x' } });
        const [url, init] = writer.mock.calls[0];
        expect(url).toBe('https://api.openalex.org/query/sort');
        expect(init.body).toBe(JSON.stringify({ text: TEXT }));
        expect(init.headers).toEqual({ 'Content-Type': 'application/json' });
    });

    it('tells Sentry what kind of trouble it was, never the error, which could quote the text', async () => {
        const sent: string[] = [], pending: Promise<unknown>[] = [];
        vi.stubGlobal('fetch', async (_u: string, init: any) => {
            sent.push(typeof init.body === 'string' ? init.body : new TextDecoder().decode(init.body));
            return new Response('{}');
        });
        const limiter = { fetch: async () => new Response('{"success":true}') };
        const env = {
            SENTRY_DSN: 'https://abc@o1.ingest.us.sentry.io/2', RATE_LIMITER: { idFromName: (n: string) => n, get: () => limiter },
            QUERY_WRITER: { fetch: async () => { throw new TypeError(TEXT); } },
        } as any;
        const request = new Request('https://api.openalex.org/query/sort', { method: 'POST', body: JSON.stringify({ text: TEXT }) });
        const out = await withErrorReporting({ env, waitUntil: (p) => pending.push(p), request }, 'fetch', () => querySort(request, true, env));
        await Promise.all(pending);
        expect(out.body).toEqual({ route: 'search' });
        expect(sent.join('\n')).toContain('query_sort: TypeError');
        expect(sent.join('\n')).not.toMatch(/zebrafish/);
    });

    it('logs one row as query_sort, with neither the text nor the key in it or on the console', async () => {
        const spies = (['log', 'info', 'warn', 'error'] as const).map((m) => vi.spyOn(console, m).mockImplementation(() => {}));
        const ok = await sort({ path: '/query/sort?text=zebrafish&api_key=KEYSECRET', headers: { Authorization: 'Bearer KEYSECRET' } });
        const failed = await sort({ writer: vi.fn(async () => { throw new Error(TEXT); }) });
        const refused = await sort({ headers: { 'X-OpenAlex-UI': '' } });
        for (const { rows } of [ok, failed, refused]) {
            expect(rows).toHaveLength(1);
            expect(rows[0].blobs[2]).toBe('/query/sort');
            expect(rows[0].blobs[4]).toBe('query_sort');
            expect(rows[0].blobs[7]).toBe('query_sort');
            expect(JSON.stringify(rows[0])).not.toMatch(/zebrafish|KEYSECRET/);
        }
        expect([ok, failed, refused].map(({ rows }) => rows[0].doubles[1])).toEqual([200, 200, 403]);
        expect([ok, failed, refused].map(({ rows }) => rows[0].doubles[DOUBLE7_TRUSTED_UI])).toEqual([1, 1, 0]);
        for (const s of spies) expect(s).not.toHaveBeenCalled();
    });
});

describe('every other path is as before', () => {
    it('/query/text still needs a key, then reaches the writer with it, priced', async () => {
        const ui = { 'X-OpenAlex-UI': await token() };
        const env = { QUERY_TEXT_ACCOUNTS: '*', HYPERDRIVE: { connectionString: 'postgres://test' } };
        const writer = vi.fn(async (_r: Request) => new Response('{}', { headers: { 'X-Credits-Cost': '300' } }));
        const options = { headers: ui, env: { ...env, QUERY_WRITER: { fetch: writer } } };
        expect((await runWorker('/query/text/sort', options)).res.status).toBe(401);
        const { res, rows } = await runWorker('/query/text/sort', { ...options, headers: { ...ui, Authorization: 'Bearer USERKEY' } });
        expect(res.status).toBe(200);
        expect(writer.mock.calls[0][0].headers.get('Authorization')).toBe('Bearer USERKEY');
        expect(rows[0].blobs[7]).toBe('query_text');
        expect(rows[0].doubles[4]).toBe(300);
    });

    it.each(['/query', '/query/sorted', '/query/sort/kelp', '/query/oql/works'])('%s goes to the API, uncapped', async (path) => {
        const { res, rows, writer, checks } = await sort({ path });
        expect(res.status).toBe(200);
        expect(rows[0].blobs[7]).toBe('list');
        expect(writer).not.toHaveBeenCalled();
        expect(checks.some((c) => c.bucket.startsWith('sort:'))).toBe(false);
    });
});
