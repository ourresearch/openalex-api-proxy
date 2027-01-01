/**
 * Pure parsing of the Claude model's response text into CvPublication[].
 * Kept free of I/O so it can be unit-tested directly.
 */

import { cleanYear, type CvPublication } from './openalexMatcher';

/**
 * Parse the model's response text (a JSON array, possibly wrapped in
 * markdown code fences) into a list of publications.
 * Throws if the content is not valid JSON or not an array.
 *
 * The model read an uploaded CV, so its JSON is untrusted: each field is checked
 * for its type, and an element that isn't an object with a title or DOI string is
 * dropped (oxjob #1762). The DOI's shape is checked where it is used (cleanDOI).
 */
export function parsePublicationsJson(content: string): CvPublication[] {
  let jsonStr = content.trim();
  if (jsonStr.startsWith('```')) {
    jsonStr = jsonStr.replace(/^```(?:json)?\n?/, '').replace(/\n?```$/, '');
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(jsonStr);
  } catch {
    throw new Error('Failed to parse publications from CV');
  }

  if (!Array.isArray(parsed)) {
    throw new Error('Failed to parse publications from CV');
  }

  return parsed.flatMap((p: unknown): CvPublication[] => {
    if (!p || typeof p !== 'object' || Array.isArray(p)) return [];
    const { title, doi, year, authors, venue, pages } = p as Record<string, unknown>;
    if (typeof title !== 'string' && typeof doi !== 'string') return [];
    // Where it appeared and its pages (oxjob #4529): shown to Jev and to the person, so trimmed and capped; left out
    // when the CV gave none.
    const v = shortText(venue, MAX_VENUE_CHARS);
    const pg = shortText(typeof pages === 'number' && Number.isInteger(pages) ? String(pages) : pages, MAX_PAGES_CHARS);
    return [{
      title: typeof title === 'string' ? title : '',
      doi: typeof doi === 'string' ? doi : null,
      year: cleanYear(year),
      authors: typeof authors === 'string' ? authors : null,
      ...(v ? { venue: v } : {}),
      ...(pg ? { pages: pg } : {}),
    }];
  });
}

const MAX_VENUE_CHARS = 300;
const MAX_PAGES_CHARS = 40;

/** A trimmed, whitespace-collapsed string of at most `max` characters, or null (empty or not a string). */
function shortText(value: unknown, max: number): string | null {
  if (typeof value !== 'string') return null;
  const s = value.replace(/\s+/g, ' ').trim();
  return s ? s.substring(0, max) : null;
}
