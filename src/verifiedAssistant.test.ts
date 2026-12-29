import { describe, it, expect, vi, afterEach } from 'vitest';
import { mintUiToken } from './uiToken';
import { isAnthropicCloudCode, isVerifiedAssistant, VERIFIED_ASSISTANT_HEADER } from './verifiedAssistant';
import { SearchHealthController, resetHealthCachesForTests } from './searchHealth';
import { fakeState, runWorker as run, today, DOUBLE7_TRUSTED_UI, HARNESS_ASSISTANT_TOKEN as TOKEN, HARNESS_IP as IP,
    HARNESS_UI_SECRET as UI_SECRET } from './testHarness';

// A keyed request looks its key up in Postgres. There is no database here, so checkApiKey fails open to a
// valid key at 100,000 credits a day, which is all the keyed test needs.
vi.mock('pg', () => ({
    Client: class {
        async connect() { throw new Error('no database in tests'); }
        async end() {}
    },
}));

const PAGE2 = 'IlsnLUluZmluaXR5JywgMCwgJ2h0dHBzOi8vb3BlbmFsZXgub3JnL1cxMjMnXSI=';

describe('isVerifiedAssistant (oxjob #1686)', () => {
    it('is true only for the exact secret on a keyless request', () => {
        expect(isVerifiedAssistant(null, TOKEN, TOKEN)).toBe(true);
    });

    it('is false when the header is absent or wrong', () => {
        expect(isVerifiedAssistant(null, null, TOKEN)).toBe(false);
        expect(isVerifiedAssistant(null, '', TOKEN)).toBe(false);
        expect(isVerifiedAssistant(null, 'yes', TOKEN)).toBe(false);
        expect(isVerifiedAssistant(null, TOKEN.slice(0, -1), TOKEN)).toBe(false);
        expect(isVerifiedAssistant(null, TOKEN + 'x', TOKEN)).toBe(false);
    });

    it('is false while the secret is unset (feature off)', () => {
        expect(isVerifiedAssistant(null, TOKEN, undefined)).toBe(false);
        expect(isVerifiedAssistant(null, '', '')).toBe(false);
    });

    it('is false for a keyed request: a key always means its own budget', () => {
        expect(isVerifiedAssistant('some-api-key', TOKEN, TOKEN)).toBe(false);
    });
});

const SEARCH = '/works?search=coral+reefs';
const ASSISTANT = { [VERIFIED_ASSISTANT_HEADER]: TOKEN };
const DOUBLE8_VERIFIED_ASSISTANT = 7;

describe('verified AI assistants on the API path (oxjob #1686)', () => {
    afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });

    it('header absent: the normal keyless budget, bucket and 10/s', async () => {
        const { res, checks, rows } = await run(SEARCH);
        expect(res.status).toBe(200);
        expect(checks).toEqual([{ bucket: `credits:${IP}`, dailyLimit: 1000, perSecondLimit: 10 }]);
        expect(res.headers.get('X-RateLimit-Limit')).toBe('1000');
        expect(rows[0].doubles[DOUBLE8_VERIFIED_ASSISTANT]).toBe(0);
    });

    it('header with the wrong value: the normal keyless budget', async () => {
        const { checks, rows } = await run(SEARCH, { headers: { [VERIFIED_ASSISTANT_HEADER]: 'true' } });
        expect(checks).toEqual([{ bucket: `credits:${IP}`, dailyLimit: 1000, perSecondLimit: 10 }]);
        expect(rows[0].doubles[DOUBLE8_VERIFIED_ASSISTANT]).toBe(0);
    });

    it('header with the right value: 5M credits a day in its own bucket, at 50/s', async () => {
        const { res, checks, rows } = await run(SEARCH, { headers: ASSISTANT });
        expect(res.status).toBe(200);
        expect(checks).toEqual([{ bucket: `credits:verified-assistant:${IP}`, dailyLimit: 5_000_000, perSecondLimit: 50 }]);
        expect(res.headers.get('X-RateLimit-Limit')).toBe('5000000');
        expect(res.headers.get('X-RateLimit-Remaining')).toBe('4999990'); // a search costs 10
        expect(rows[0].doubles[DOUBLE8_VERIFIED_ASSISTANT]).toBe(1);
    });

    it("its budget is its own: an IP whose keyless budget is spent still serves the assistant", async () => {
        const spent = { [`credits:${IP}`]: { counter: { count: 1000, date: today(`credits:${IP}`) } } };
        expect((await run(SEARCH, { buckets: spent })).res.status).toBe(429);
        expect((await run(SEARCH, { buckets: spent, headers: ASSISTANT })).res.status).toBe(200);
    });

    it('secret unset: the header does nothing (feature off)', async () => {
        const { checks, rows } = await run(SEARCH, { headers: ASSISTANT, env: { VERIFIED_ASSISTANT_TOKEN: undefined } });
        expect(checks).toEqual([{ bucket: `credits:${IP}`, dailyLimit: 1000, perSecondLimit: 10 }]);
        expect(rows[0].doubles[DOUBLE8_VERIFIED_ASSISTANT]).toBe(0);
    });

    it('keyed requests keep their own budget, even with the right header', async () => {
        vi.spyOn(console, 'error').mockImplementation(() => {}); // the fail-open DB lookup logs
        const { checks, rows } = await run(SEARCH, { headers: { ...ASSISTANT, Authorization: 'Bearer test-key-123' } });
        expect(checks).toEqual([{ bucket: 'credits:test-key-123', dailyLimit: 100000, perSecondLimit: 50 }]);
        expect(rows[0].doubles[DOUBLE8_VERIFIED_ASSISTANT]).toBe(0);
    });

    it('the website (trustedUi) keeps the normal keyless budget', async () => {
        const uiToken = await mintUiToken(UI_SECRET, Date.now(), 1800, IP);
        const { checks, rows } = await run(SEARCH, { headers: { 'X-OpenAlex-UI': uiToken } });
        expect(checks).toEqual([{ bucket: `credits:${IP}`, dailyLimit: 1000, perSecondLimit: 10 }]);
        expect(rows[0].doubles[DOUBLE7_TRUSTED_UI]).toBe(1);
        expect(rows[0].doubles[DOUBLE8_VERIFIED_ASSISTANT]).toBe(0);
    });

    it('stays keyless: page 2 of a cursor still needs a key (oxjob #1682)', async () => {
        const { res, checks, rows } = await run(`/works?filter=publication_year:2020&cursor=${PAGE2}`, { headers: ASSISTANT });
        expect(res.status).toBe(401);
        expect(checks).toEqual([]);
        expect(rows[0].doubles[DOUBLE8_VERIFIED_ASSISTANT]).toBe(1);
    });

    // Since 9 Nov 2026 the anonymous-search ladder no longer sheds verified assistants: on 5 Nov it refused 16% of
    // Claude's in-budget searches, each one a person asking claude.ai, for 0.5% of what it shed that day.
    it('the anonymous-search ladder passes it: at RED it searches from its own budget', async () => {
        const { res, checks, rows } = await run(SEARCH, { headers: ASSISTANT, env: { FORCE_HEALTH_STATE: 'RED' } });
        expect(res.status).toBe(200);
        expect(checks).toEqual([{ bucket: `credits:verified-assistant:${IP}`, dailyLimit: 5_000_000, perSecondLimit: 50 }]);
        expect(rows.some((r) => r.blobs[4] === 'anon-search-ladder')).toBe(false);
        expect(rows[0].doubles[DOUBLE8_VERIFIED_ASSISTANT]).toBe(1);
    });

    it('the ladder still sheds anonymous search without the header, or with a wrong one', async () => {
        for (const headers of [{}, { [VERIFIED_ASSISTANT_HEADER]: 'true' }] as Record<string, string>[]) {
            const { res, checks, rows } = await run(SEARCH, { headers, env: { FORCE_HEALTH_STATE: 'RED' } });
            expect(res.status).toBe(503);
            expect(checks).toEqual([]);
            expect(rows.some((r) => r.blobs[4] === 'anon-search-ladder')).toBe(true);
        }
    });

    it('the ladder still sheds it while the secret is unset (feature off)', async () => {
        const { res } = await run(SEARCH, { headers: ASSISTANT, env: { FORCE_HEALTH_STATE: 'RED', VERIFIED_ASSISTANT_TOKEN: undefined } });
        expect(res.status).toBe(503);
    });
});

const CLOUD_IP = '160.79.106.138';
const FETCHER = 'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-User/1.0; +claude-user@anthropic.com)';

describe("code run in Anthropic's cloud (oxjob #1686, 23 Dec 2026)", () => {
    afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); resetHealthCachesForTests(); });

    it('is anything from the published range but the exact Claude-User fetcher', () => {
        for (const ip of ['160.79.104.0', CLOUD_IP, '160.79.111.255']) expect(isAnthropicCloudCode(ip, 'curl/8.5.0')).toBe(true);
        for (const ip of ['160.79.103.255', '160.79.112.0', '160.7.106.1', '2607:6bc0::1', IP, '', null]) expect(isAnthropicCloudCode(ip, 'curl/8.5.0')).toBe(false);
        expect(isAnthropicCloudCode(CLOUD_IP, null)).toBe(true);
        expect(isAnthropicCloudCode(CLOUD_IP, 'Claude-User (+claude-user@anthropic.com)')).toBe(true);
        expect(isAnthropicCloudCode(CLOUD_IP, FETCHER)).toBe(false);
    });

    // A SEARCH_HEALTH namespace over one real controller; records each budget call's body.
    function health() {
        const dobj = new SearchHealthController(fakeState() as any, {} as any);
        const bodies: unknown[] = [];
        return { bodies, ns: { idFromName: (n: string) => n, get: () => ({ fetch: async (u: string, init?: RequestInit) => {
            if (u.endsWith('/check-anon-budget')) bodies.push(JSON.parse(String(init?.body)));
            return dobj.fetch(new Request(u, init));
        } }) } };
    }
    const code = { ...ASSISTANT, 'User-Agent': 'python-urllib/3.13' };

    it('RED pauses its works searches before any charge; the fetcher, lists and lookups go on', async () => {
        const env = { FORCE_HEALTH_STATE: 'RED' };
        const { res, checks, rows } = await run(SEARCH, { ip: CLOUD_IP, headers: code, env });
        expect(res.status).toBe(503);
        expect(res.headers.get('Retry-After')).toBe('60');
        expect(checks).toEqual([]);
        expect(rows[0].blobs[4]).toBe('anon-search-ladder');
        expect(rows[0].doubles[DOUBLE8_VERIFIED_ASSISTANT]).toBe(1);
        expect((await run(SEARCH, { ip: CLOUD_IP, headers: { ...ASSISTANT, 'User-Agent': FETCHER }, env })).res.status).toBe(200);
        expect((await run('/works?filter=publication_year:2020', { ip: CLOUD_IP, headers: code, env })).res.status).toBe(200);
        expect((await run('/works/W2741809807', { ip: CLOUD_IP, headers: code, env })).res.status).toBe(200);
    });

    it('GREEN: no limit, and its $500 budget as before', async () => {
        const { res, checks } = await run(SEARCH, { ip: CLOUD_IP, headers: code });
        expect(res.status).toBe(200);
        expect(checks).toEqual([{ bucket: `credits:verified-assistant:${CLOUD_IP}`, dailyLimit: 5_000_000, perSecondLimit: 50 }]);
    });

    it('ORANGE: an exact quote in full text takes 8 of the pool\'s 20, for Claude\'s code and for anyone else (oxjob #4131)', async () => {
        vi.spyOn(Date, 'now').mockReturnValue(Date.now());
        const { ns, bodies } = health();
        const env = { FORCE_HEALTH_STATE: 'ORANGE', SEARCH_HEALTH: ns };
        const QUOTE = '/works?filter=fulltext.search.exact:%22the+quick+brown+fox+jumps%22&per_page=25';
        for (const opts of [{ ip: CLOUD_IP, headers: code }, {}]) {
            const out: number[] = [];
            for (const u of [QUOTE, QUOTE, QUOTE, SEARCH]) out.push((await run(u, { ...opts, env })).res.status);
            expect(out).toEqual([200, 200, 429, 200]);
        }
        expect(bodies[0]).toEqual({ force: 'ORANGE', pool: 'cloud-code', cost: 8 });
        expect(bodies[3]).toEqual({ force: 'ORANGE', pool: 'cloud-code' });
    });

    it('ORANGE: 20/s in a pool of its own, and other keyless callers keep their 20/s', async () => {
        const now = Date.now();
        vi.spyOn(Date, 'now').mockReturnValue(now);   // no refill between calls
        const { ns, bodies } = health();
        const env = { FORCE_HEALTH_STATE: 'ORANGE', SEARCH_HEALTH: ns };
        const statuses = async (opts: object, n: number) => {
            const out: number[] = [];
            for (let i = 0; i < n; i++) {
                const { res } = await run(SEARCH, { ...opts, env });
                out.push(res.status);
                if (res.status === 429) expect(Number(res.headers.get('Retry-After'))).toBeGreaterThanOrEqual(30);
            }
            return out;
        };
        const cloud = await statuses({ ip: CLOUD_IP, headers: code }, 25);
        expect(cloud).toEqual([...Array(20).fill(200), ...Array(5).fill(429)]);
        expect(bodies[0]).toEqual({ force: 'ORANGE', pool: 'cloud-code' });
        const others = await statuses({}, 25);
        expect(others).toEqual([...Array(20).fill(200), ...Array(5).fill(429)]);
        expect(bodies[25]).toEqual({ force: 'ORANGE' });
    });

    it('a key takes it out of the pool', async () => {
        vi.spyOn(console, 'error').mockImplementation(() => {}); // the fail-open DB lookup logs
        const { res } = await run(SEARCH, { ip: CLOUD_IP, headers: { ...code, Authorization: 'Bearer test-key-123' }, env: { FORCE_HEALTH_STATE: 'RED' } });
        expect(res.status).toBe(200);
    });
});
