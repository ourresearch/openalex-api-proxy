/**
 * Run `fn` over `items` with at most `limit` calls in flight, and return the answers in the items' order.
 *
 * The CV parser matches each publication against OpenAlex (oxjob #2744). One at a time, a 69-entry list that OpenAlex
 * mostly doesn't hold took about two minutes to match, past the website's wait, because every such entry runs up to
 * five searches. `fn` must not throw: a rejection stops the whole run, as Promise.all does.
 */
export async function mapPool<T, R>(
  items: readonly T[],
  limit: number,
  fn: (item: T, index: number) => Promise<R>
): Promise<R[]> {
  const out = new Array<R>(items.length);
  let next = 0;
  const lane = async (): Promise<void> => {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i], i);
    }
  };
  const lanes = Math.max(1, Math.min(Math.floor(limit) || 1, items.length));
  await Promise.all(Array.from({ length: lanes }, lane));
  return out;
}
