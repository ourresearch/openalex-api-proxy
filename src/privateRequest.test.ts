// POST /private-request (oxjob #3401): it runs as the GET in its body, for our accounts only, and logs none of it.
import { describe, it, expect, vi, afterEach } from 'vitest';
import { MAX_PRIVATE_BODY_BYTES, unwrapPrivateRequest, privateRequestOf } from './privateRequest';
import { runWorker } from './testHarness';

vi.mock('pg', () => ({
    Client: class {
        async connect() {}
        async query(_sql: string, [key]: string[]) {
            const base = { max_per_day: 10000, max_credits_per_day: 10000, is_grandfathered: false,
                onetime_credits_balance: 0, plan: null, rate_throttled: false, throttle_scope: null };
            if (key === 'CHECKER1') return { rows: [{ ...base, user_id: 'user-checker', org_id: null }] };
            if (key === 'OTHER1') return { rows: [{ ...base, user_id: 'user-other', org_id: null }] };
            if (key === 'THROTTLED1') return { rows: [{ ...base, user_id: 'user-slow', org_id: null, rate_throttled: true, throttle_scope: 'user' }] };
            return { rows: [] };
        }
        async end() {}
    },
}));

const SEARCH = '/works?filter=title.search:secret%20draft%20words,publication_year:2025&per_page=5&select=id';
const LOOKUP = '/works/https://doi.org/10.1000/secret?select=id';
const NOT_ALLOWED = [['another account', 'OTHER1'], ['a throttled one', 'THROTTLED1'], ['no key', null], ['an unknown key', 'NOPE1']] as const;

type Origin = (url: string, init?: RequestInit) => Promise<Response>;
async function run(path: string, opts: { method?: string; body?: string; key?: string | null; accounts?: string; origin?: Origin } = {}) {
    const sent: { method: string; url: string; headers: Record<string, string>; body: string }[] = [];
    const key = opts.key === undefined ? 'CHECKER1' : opts.key;
    const result = await runWorker(path, {
        method: opts.method, body: opts.body,
        headers: { ...(opts.body ? { 'Content-Type': 'application/json' } : {}), ...(key ? { Authorization: `Bearer ${key}` } : {}) },
        env: { HYPERDRIVE: { connectionString: 'postgres://test' }, PRIVATE_REQUEST_ACCOUNTS: opts.accounts ?? 'user-checker' },
        fetch: async (input, init) => {
            const r = input as unknown as Request;
            sent.push({ method: r.method, url: r.url, headers: Object.fromEntries(r.headers), body: await r.clone().text() });
            if (opts.origin) return opts.origin(r.url, init);
            return r.method === 'POST' ? new Response('{"error": "Method Not Allowed"}', { status: 405 }) : new Response('{"meta":{}}');
        },
    });
    return { ...result, sent, text: await result.res.text() };
}
const wrapped = (path: unknown, opts: Parameters<typeof run>[1] = {}) =>
    run('/private-request', { ...opts, method: 'POST', body: JSON.stringify({ path }) });
const headersOf = (res: Response) => Object.fromEntries([...res.headers].filter(([k]) => k !== 'x-ratelimit-reset'));

afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });

describe('an allowed account', () => {
    it.each([[SEARCH, '10'], [LOOKUP, '0']])('%s: the same origin request, charge and headers as the plain GET', async (path, cost) => {
        const [plain, hidden] = [await run(path), await wrapped(path)];
        expect(hidden.sent).toEqual(plain.sent);
        expect(hidden.sent[0].method).toBe('GET');
        expect(hidden.checks).toEqual(plain.checks);
        expect([hidden.res.status, hidden.text, headersOf(hidden.res)]).toEqual([plain.res.status, plain.text, headersOf(plain.res)]);
        expect(hidden.res.headers.get('X-RateLimit-Credits-Used')).toBe(cost);
        expect(hidden.rows[0].doubles[4]).toBe(plain.rows[0].doubles[4]);
    });

    it.each([[SEARCH, '/works?filter=&per_page=&select='], [LOOKUP, '/works/*'], ['/works', '/works']])('%s is logged as %s', async (path, logged) => {
        const { rows } = await wrapped(path);
        expect(rows).toHaveLength(1);
        expect(rows[0].blobs[2]).toBe(logged);
        expect(JSON.stringify(rows)).not.toMatch(/secret|draft|2025|10\.1000/);
        expect((await run(path)).rows[0].blobs[2]).toBe(path);  // the plain GET is logged whole, as ever
    });

    it.each(['', JSON.stringify({ path: SEARCH }).slice(1), 'null', '[]', '{}', '{"path": 5}', '{"path": "/authors"}', '{"path": "/worksheet"}',
        '{"path": "works"}', JSON.stringify({ path: `/works?search=${'x'.repeat(MAX_PRIVATE_BODY_BYTES)}` })])('a free 400 for the body %.40s', async (body) => {
        const { res, text, sent, checks } = await run('/private-request', { method: 'POST', body });
        expect(res.status).toBe(400);
        expect(JSON.parse(text)).toEqual({ error: 'Invalid request body', message: expect.any(String) });
        expect([sent, checks]).toEqual([[], []]);
    });
});

describe('the path cannot leave /works on this host', () => {
    it.each(['//evil.com/works', '/works@evil.com', '/works:x@evil.com/', '/works\\@evil.com', 'https://evil.com/works', '@evil.com/works', '.evil.com/works',
        '/works/../authors', '/works/%2e%2e/authors', '/works/..//evil.com/works', '/works/..\\..\\\\evil.com'])('%s is refused', async (path) => {
        const { res, sent } = await wrapped(path);
        expect([res.status, sent]).toEqual([400, []]);
    });

    it.each(['/works//evil.com/x', '/works/@evil.com', '/works?x=@evil.com', '/works/https://evil.com/works'])('%s stays here', async (path) => {
        const req = await unwrapPrivateRequest(new Request('https://api.openalex.org/private-request', { method: 'POST', body: JSON.stringify({ path }) }));
        expect(privateRequestOf(req)?.problem).toBeUndefined();
        expect(req.url).toBe(`https://api.openalex.org${path}`);
    });
});

describe('anyone else gets what an unknown path gets', () => {
    it.each(NOT_ALLOWED)('%s', async (_who, key) => {
        vi.spyOn(console, 'warn').mockImplementation(() => {});
        for (const body of [JSON.stringify({ path: SEARCH }), '{"path": 5}', 'not json']) {
            const [unknown, here] = [await run('/no-such-path', { method: 'POST', body, key }), await run('/private-request', { method: 'POST', body, key })];
            expect([here.res.status, here.text, headersOf(here.res)]).toEqual([unknown.res.status, unknown.text, headersOf(unknown.res)]);
            expect(here.checks).toEqual(unknown.checks);
            expect(here.sent).toEqual(unknown.sent.map((s) => ({ ...s, url: s.url.replace('no-such-path', 'private-request') })));
        }
    });

    it('an empty list is nobody, and a GET is an unknown path to everybody', async () => {
        const { res, sent } = await wrapped(SEARCH, { accounts: '' });
        expect([res.status, res.headers.get('X-RateLimit-Credits-Used'), sent[0].method]).toEqual([405, '0', 'POST']);
        expect((await run('/private-request')).sent[0].url).toBe('https://origin.test/private-request');
    });
});

describe('the console never sees the path', () => {
    const quiet = () => (['log', 'warn', 'error'] as const).map((m) => vi.spyOn(console, m).mockImplementation(() => {}));
    const written = (spies: ReturnType<typeof quiet>) => JSON.stringify(spies.flatMap((s) => s.mock.calls));

    it('an unknown key', async () => {
        const spies = quiet();
        const { rows } = await wrapped(LOOKUP, { key: 'NOPE1' });
        expect(written(spies)).toContain('/works/*');
        expect(written(spies) + JSON.stringify(rows)).not.toContain('secret');
    });

    it('a request refused at the edge', async () => {
        const spies = quiet();
        const { res } = await wrapped(`${LOOKUP}&limit=1`);
        expect(res.status).toBe(400);
        expect(written(spies)).toContain('F1 edge reject: limit_param /works/*');
        expect(written(spies)).not.toContain('secret');
    });

    it('an error that names the URL', async () => {
        const origin: Origin = async (url) => { throw new TypeError(`cannot load ${url}`); };
        await expect(wrapped(LOOKUP, { origin })).rejects.toThrow(/^Private request failed \(TypeError\)$/);
        await expect(run(LOOKUP, { origin })).rejects.toThrow(/secret/);
    });
});

it('a body that says it is too big is refused unread', async () => {
    const post = new Request('https://api.openalex.org/private-request', { method: 'POST', body: '{"path": "/works"}', headers: { 'Content-Length': String(MAX_PRIVATE_BODY_BYTES + 1) } });
    const clone = vi.spyOn(post, 'clone');
    expect(privateRequestOf(await unwrapPrivateRequest(post))?.problem).toMatch(/over/);
    expect(clone).not.toHaveBeenCalled();
});

it('a body that says nothing of its size is read only as far as the limit', async () => {
    let sent = 0;
    const endless = new ReadableStream({ pull(c) { sent += 1024; c.enqueue(new Uint8Array(1024).fill(32)); } });
    const post = new Request('https://api.openalex.org/private-request', { method: 'POST', body: endless, duplex: 'half' } as RequestInit);
    expect(privateRequestOf(await unwrapPrivateRequest(post))?.problem).toMatch(/over/);
    expect(sent).toBeLessThan(2 * MAX_PRIVATE_BODY_BYTES);
    const split = new ReadableStream({ start(c) { const b = new TextEncoder().encode('{"path": "/works?filter=title.search:é"}'); c.enqueue(b.slice(0, 38)); c.enqueue(b.slice(38)); c.close(); } });
    const fine = await unwrapPrivateRequest(new Request('https://api.openalex.org/private-request', { method: 'POST', body: split, duplex: 'half' } as RequestInit));
    expect(decodeURIComponent(fine.url)).toBe('https://api.openalex.org/works?filter=title.search:é');
});
