import { describe, it, expect, vi, afterEach } from 'vitest';
import { originAbortMs, ORIGIN_ABORT_MS, OQL_ORIGIN_ABORT_MS, ORIGIN_WAIT_HEADER } from './originAbort';
import { requestOqlText } from './syncGate';
import { runWorker } from './testHarness';

const params = (qs: string) => new URL(`https://api.openalex.org/${qs}`).searchParams;

describe('originAbortMs (oxjob #1598)', () => {
    it('keeps 9 s for plain requests', () => {
        expect(ORIGIN_ABORT_MS).toBe(9000);
        expect(originAbortMs(requestOqlText(params('works?filter=publication_year:2020'), null))).toBe(9000);
        expect(originAbortMs(requestOqlText(params('works?group_by=authorships.author.id'), null))).toBe(9000);
    });

    it('waits 12 s for OQL, past the engine\'s own 11 s deadline', () => {
        expect(OQL_ORIGIN_ABORT_MS).toBe(12000);
        expect(originAbortMs(requestOqlText(params(''), { oql: 'get the count of all works by author' }))).toBe(12000);
        expect(originAbortMs(requestOqlText(params('?format=csv&cursor=*'), { oql: 'get the count of all works by author' }))).toBe(12000);
        expect(originAbortMs(requestOqlText(params('?oql=' + encodeURIComponent('works where year is 2025')), null))).toBe(12000);
        expect(originAbortMs(requestOqlText(params('?oqo=' + encodeURIComponent('{"get_rows":"works"}')), null))).toBe(12000);
        expect(originAbortMs(requestOqlText(params(''), { oqo: { get_rows: 'works' } }))).toBe(12000);
    });

    it('a POST body without OQL keeps 9 s', () => {
        expect(originAbortMs(requestOqlText(params('works'), { filter: 'x' }))).toBe(9000);
    });
});

describe('the origin is told how long the proxy waits (oxjob #1682)', () => {
    afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });

    async function waitSent(path: string): Promise<string | null> {
        const sent: (string | null)[] = [];
        await runWorker(path, {
            fetch: async (input: string | Request) => {
                sent.push((input as Request).headers.get(ORIGIN_WAIT_HEADER));
                return new Response('{"meta":{}}', { status: 200, headers: { 'Content-Type': 'application/json' } });
            },
        });
        expect(sent).toHaveLength(1);
        return sent[0];
    }

    it('9 s for a plain request, 12 s for OQL', async () => {
        expect(await waitSent('/works?search=quantum')).toBe('9000');
        expect(await waitSent('/works?filter=publication_year:2020')).toBe('9000');
        expect(await waitSent('/?oql=' + encodeURIComponent('works where year is 2025'))).toBe('12000');
    });

    it('nothing on the paths Cloudflare caches, where the origin\'s 503 would be kept for everyone', async () => {
        for (const path of ['/works?per-page=1&select=id', '/entities', '/properties', '/changefiles']) {
            expect(await waitSent(path), path).toBeNull();
        }
    });
});
