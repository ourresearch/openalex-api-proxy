import { describe, it, expect } from 'vitest';
import { mapPool } from '../src/pool';

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

describe('mapPool', () => {
  it('keeps the items order when calls finish out of order', async () => {
    const out = await mapPool([30, 5, 20, 1, 10], 3, async (ms, i) => {
      await sleep(ms);
      return `${i}:${ms}`;
    });
    expect(out).toEqual(['0:30', '1:5', '2:20', '3:1', '4:10']);
  });

  it('never has more than `limit` calls in flight, and uses all of them', async () => {
    let inFlight = 0;
    let most = 0;
    await mapPool(Array.from({ length: 20 }, (_, i) => i), 4, async () => {
      inFlight++;
      most = Math.max(most, inFlight);
      await sleep(5);
      inFlight--;
    });
    expect(most).toBe(4);
  });

  it('calls fn once per item', async () => {
    const seen: number[] = [];
    await mapPool([1, 2, 3, 4, 5, 6, 7], 3, async (x) => { seen.push(x); });
    expect(seen.sort()).toEqual([1, 2, 3, 4, 5, 6, 7]);
  });

  it('handles an empty list and a limit larger than the list', async () => {
    expect(await mapPool([], 4, async (x) => x)).toEqual([]);
    expect(await mapPool([1, 2], 10, async (x) => x * 2)).toEqual([2, 4]);
  });

  it('treats a limit below 1 as 1', async () => {
    let inFlight = 0;
    let most = 0;
    await mapPool([1, 2, 3], 0, async () => {
      inFlight++;
      most = Math.max(most, inFlight);
      await sleep(2);
      inFlight--;
    });
    expect(most).toBe(1);
  });
});
