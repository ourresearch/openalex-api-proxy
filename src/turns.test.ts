import { describe, it, expect } from 'vitest';
import { takeTurn } from './turns';

describe('takeTurn (oxjob #4119)', () => {
    it('with no burst and no waiting is the plain rule: a call sooner than the interval is refused', () => {
        let seed = 7;
        const random = () => (seed = (seed * 1103515245 + 12345) % 2 ** 31) / 2 ** 31;
        for (const interval of [40, 200, 1000]) {
            const state = { tat: 0 };
            let last = 0;
            let now = 1_798_000_000_000;
            for (let i = 0; i < 5000; i++) {
                now += Math.floor(random() * interval * 1.5);
                const elapsed = now - last;
                const refused = last > 0 && elapsed < interval;
                if (!refused) last = now;
                expect(takeTurn(state, now, interval))
                    .toEqual(refused ? { success: false, retryAfter: (interval - elapsed) / 1000 } : { success: true, waitMs: 0 });
            }
        }
    });

    it('lets a burst through at once, then spaces the rest', () => {
        const state = { tat: 0 };
        const waits = Array.from({ length: 30 }, () => takeTurn(state, 5000, 100, 10, 10_000)).map((t) => t.success && t.waitMs);
        expect(waits).toEqual([...Array(10).fill(0), ...Array.from({ length: 20 }, (_, i) => (i + 1) * 100)]);
    });

    it('refuses past the longest wait and leaves the state as it was', () => {
        const state = { tat: 0 };
        for (let i = 0; i < 11; i++) expect(takeTurn(state, 5000, 1000, 1, 10_000).success).toBe(true);
        const before = { ...state };
        expect(takeTurn(state, 5000, 1000, 1, 10_000)).toEqual({ success: false, retryAfter: 11 });
        expect(state).toEqual(before);
        expect(takeTurn(state, 6000, 1000, 1, 10_000)).toEqual({ success: true, waitMs: 10_000 });
    });
});
