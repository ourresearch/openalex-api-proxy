/**
 * OpenAlex work matching with multi-strategy fallback.
 *
 * Strategies (in order):
 *   1. DOI lookup (most reliable — exact match)
 *   2. Title search via title.search filter + fuzzy similarity
 *   3. Full-text search (default.search) + fuzzy similarity
 *   4. Keyword search with year filter (if year available)
 *   5. Short title / last-resort keyword search
 *
 * In strategies 2-5, Jev (TypeSafe's decision model) decides which result, if any, is the publication (sameWork.ts,
 * oxjob #1330); the word-overlap `bestMatch` decides only when Jev can't answer. A result whose pages can't be the CV
 * entry's reaches Jev only with a near-identical title, and `bestMatch` only with the same title (oxjob #4529).
 *
 * The apiBase parameter controls which URL to call. When running
 * inside the proxy's service binding, set OPENALEX_API_BASE to the
 * upstream backend so sub-requests don't loop back through the proxy.
 */

import { jevPick, citationLine, MAX_CANDIDATES } from './sameWork';

// ─── Types ───────────────────────────────────────────────────

export interface CvPublication {
  title: string;
  doi?: string | null;
  year?: number | null;
  authors?: string | null;
  /** Where it appeared, as the CV wrote it: journal, book, proceedings or event (oxjob #4529). */
  venue?: string | null;
  /** The page or page range, as the CV wrote it ("129-146", "p. 134") (oxjob #4529). */
  pages?: string | null;
}

export interface MatchedWork {
  cvPublication: CvPublication;
  oaWork: {
    id: string;
    display_name: string;
    publication_year: number;
    authorships: any[];
    primary_location: any;
  };
  alreadyLinked: boolean;
  /** How the work was chosen: by DOI, by Jev (with its probability), or by the word-overlap fallback. */
  match: MatchInfo;
}

export interface MatchInfo {
  matcher: 'doi' | 'jev' | 'heuristic';
  p: number | null;
}

export interface PublicationMatch extends MatchInfo {
  work: any;
}

// ─── Public API ──────────────────────────────────────────────

/**
 * Search OpenAlex for a single publication using fallback strategies.
 * Returns the matched work or null.
 */
export async function searchOpenAlex(
  publication: CvPublication,
  apiBase: string = 'https://api.openalex.org',
  apiKey?: string
): Promise<any | null> {
  return (await matchPublication(publication, apiBase))?.work ?? null;
}

/** searchOpenAlex, plus how the work was chosen. The OpenAlex and Jev keys come from setApiKey and setJevKey. */
export async function matchPublication(
  publication: CvPublication,
  apiBase: string = 'https://api.openalex.org'
): Promise<PublicationMatch | null> {
  // The DOI and year come from the model, which read them from the uploaded CV: untrusted, and spliced into URLs
  // fetched with our API key. Only a DOI-shaped DOI (each segment encoded) and a 4-digit year are used (oxjob #1762).
  const year = cleanYear(publication.year);

  // Strategy 1: DOI lookup (most reliable — exact match, no similarity needed)
  if (publication.doi) {
    const cleanDoi = cleanDOI(publication.doi);
    if (cleanDoi) {
      const parsed = await fetchJson(
        `${apiBase}/works/doi:${doiPath(cleanDoi)}`
      );
      if (parsed?.id) {
        console.log(`  DOI match: ${cleanDoi} → "${parsed.display_name?.substring(0, 60)}"`);
        return { work: parsed, matcher: 'doi', p: null };
      }
    }
  }

  if (!publication.title || publication.title.length < 10) return null;

  // Sanitize title for use in API filters — remove characters that break filter syntax
  const safeTitle = publication.title
    .substring(0, 200)
    .replace(/[:"'()[\]{}|\\]/g, ' ')  // strip chars that break filter syntax
    .replace(/\s+/g, ' ')
    .trim();
  const titleEncoded = encodeURIComponent(safeTitle);

  // Strategy 2: title.search filter — best for exact/near-exact titles
  console.log(`  Searching for: "${safeTitle.substring(0, 80)}"`);
  const result1 = await fetchJson(
    `${apiBase}/works?filter=title.search:${titleEncoded}&per_page=10`
  );
  const match1 = await pick(result1?.results, publication, year, 0.35);
  if (match1) return match1;

  // Strategy 3: Full-text search — catches partial title matches and subtitles
  await delay(200);
  const result2 = await fetchJson(
    `${apiBase}/works?search=${titleEncoded}&per_page=10`
  );
  const match2 = await pick(result2?.results, publication, year, 0.35);
  if (match2) return match2;

  // Strategy 4: Keywords + year filter (tighter constraint, different result set)
  const keyWords = extractKeyWords(publication.title);
  if (keyWords.split(' ').length >= 3) {
    await delay(200);
    const yearFilter = year !== null ? `&filter=publication_year:${year}` : '';
    const result3 = await fetchJson(
      `${apiBase}/works?search=${encodeURIComponent(keyWords)}${yearFilter}&per_page=10`
    );
    const match3 = await pick(result3?.results, publication, year, 0.3);
    if (match3) return match3;

    // Strategy 4b: Keywords without year (in case year is wrong or missing)
    if (yearFilter) {
      await delay(200);
      const result3b = await fetchJson(
        `${apiBase}/works?search=${encodeURIComponent(keyWords)}&per_page=10`
      );
      const match3b = await pick(result3b?.results, publication, year, 0.35);
      if (match3b) return match3b;
    }
  }

  // Strategy 5: First few significant words only — helps when Claude truncated or mangled the title
  const firstWords = keyWords.split(' ').slice(0, 4).join(' ');
  if (firstWords.length > 10 && firstWords !== keyWords) {
    await delay(200);
    const yearFilter = year !== null ? `&filter=publication_year:${year}` : '';
    const result5 = await fetchJson(
      `${apiBase}/works?search=${encodeURIComponent(firstWords)}${yearFilter}&per_page=10`
    );
    const match5 = await pick(result5?.results, publication, year, 0.4);
    if (match5) return match5;
  }

  console.log(`  No match found for: "${publication.title.substring(0, 80)}"`);
  return null;
}

// ─── DOI Cleaning ───────────────────────────────────────────

// 10.<registrant>/<suffix>: a numeric registrant (optionally dotted) and a suffix with no whitespace, no control
// characters, and no `?` or `#` (they would end the URL path).
const DOI_SHAPE = /^10\.\d{4,9}(?:\.\d+)*\/[^\s?#\u0000-\u001f\u007f-\u009f]+$/;

export function cleanDOI(doi: unknown): string | null {
  if (typeof doi !== 'string' || !doi) return null;
  let d = doi.trim();
  // Strip URL prefixes
  d = d.replace(/^https?:\/\/doi\.org\//i, '');
  d = d.replace(/^https?:\/\/dx\.doi\.org\//i, '');
  d = d.replace(/^doi:\s*/i, '');
  if (!DOI_SHAPE.test(d)) return null;
  // A "." or ".." segment would walk the request path out of /works/doi: (to /query/text, /text, ...).
  if (d.split('/').some((seg) => seg === '.' || seg === '..')) return null;
  return d;
}

/** A cleaned DOI as URL path text: each segment percent-encoded, so nothing in it can leave the path component. */
export function doiPath(cleanDoi: string): string {
  return cleanDoi.split('/').map(encodeURIComponent).join('/');
}

// ─── Year ────────────────────────────────────────────────────

export const MIN_YEAR = 1000;
export const MAX_YEAR = 2100;

/** A publication year: a 4-digit integer (or a string of exactly 4 digits) in [MIN_YEAR, MAX_YEAR], else null. */
export function cleanYear(year: unknown): number | null {
  const n = typeof year === 'number' ? year
    : typeof year === 'string' && /^\d{4}$/.test(year.trim()) ? Number(year.trim())
    : NaN;
  return Number.isInteger(n) && n >= MIN_YEAR && n <= MAX_YEAR ? n : null;
}

// ─── Title similarity ────────────────────────────────────────

const STOP_WORDS = new Set([
  'the', 'a', 'an', 'of', 'in', 'on', 'for', 'and', 'or', 'to',
  'is', 'are', 'was', 'were', 'by', 'from', 'with', 'at', 'its',
  'vs', 'between', 'that', 'this', 'not', 'do', 'does', 'did',
  'has', 'have', 'had', 'be', 'been', 'being', 'as', 'but',
  'if', 'about', 'into', 'through', 'during', 'before', 'after',
  'above', 'below', 'up', 'down', 'out', 'off', 'over', 'under',
  'again', 'further', 'then', 'once', 'here', 'there', 'when',
  'where', 'why', 'how', 'all', 'each', 'every', 'both', 'few',
  'more', 'most', 'other', 'some', 'such', 'no', 'nor', 'can',
  'will', 'just', 'should', 'now', 'also', 'than', 'too', 'very',
]);

function tokenize(title: string): Set<string> {
  if (!title) return new Set();
  return new Set(
    title
      .toLowerCase()
      .replace(/<[^>]*>/g, '')        // strip HTML
      .replace(/[^\w\s]/g, ' ')       // remove punctuation
      .replace(/\s+/g, ' ')
      .trim()
      .split(' ')
      .filter((w) => w.length > 2 && !STOP_WORDS.has(w))
  );
}

/**
 * Fuzzy title similarity using word overlap (F1 score).
 * Also considers stem/prefix matching for partial word matches.
 */
export function titleSimilarity(title1: string, title2: string): number {
  const words1 = tokenize(title1);
  const words2 = tokenize(title2);

  if (words1.size === 0 || words2.size === 0) return 0;

  // Exact word overlap
  let exactOverlap = 0;
  for (const w of words1) {
    if (words2.has(w)) exactOverlap++;
  }

  // Fuzzy word matching: check if any word in set2 starts with or contains a word from set1
  let fuzzyOverlap = 0;
  for (const w1 of words1) {
    if (words2.has(w1)) continue; // already counted
    for (const w2 of words2) {
      if (w1.length >= 4 && w2.length >= 4) {
        if (w2.startsWith(w1) || w1.startsWith(w2)) {
          fuzzyOverlap += 0.8;
          break;
        }
      }
    }
  }

  const totalOverlap = exactOverlap + fuzzyOverlap;
  const recall = totalOverlap / words1.size;
  const precision = totalOverlap / words2.size;

  if (recall + precision === 0) return 0;
  return (2 * recall * precision) / (recall + precision);
}

/**
 * Pick the best matching result, considering title similarity + year bonus.
 */
export function bestMatch(
  results: any[] | undefined,
  publication: CvPublication,
  threshold: number = 0.35
): any | null {
  if (!results || results.length === 0) return null;

  let best: any = null;
  let bestScore = 0;

  for (const r of results) {
    let score = titleSimilarity(publication.title, r.display_name);

    // Year match bonus: boost score if years align
    if (publication.year && r.publication_year) {
      if (publication.year === r.publication_year) {
        score += 0.05;
      } else if (Math.abs(publication.year - r.publication_year) <= 1) {
        score += 0.02; // off by one year (common for preprint → published)
      }
    }

    if (score > bestScore) {
      bestScore = score;
      best = r;
    }
  }

  if (bestScore >= threshold) {
    console.log(
      `  Title match (${(bestScore * 100).toFixed(0)}%): "${publication.title.substring(0, 60)}" → "${best.display_name?.substring(0, 60)}"`
    );
    return best;
  }

  if (best) {
    console.log(
      `  Rejected (${(bestScore * 100).toFixed(0)}%): "${publication.title.substring(0, 50)}" ≠ "${best.display_name?.substring(0, 50)}"`
    );
  }
  return null;
}

/**
 * One strategy's answer. Jev chooses among the five results whose titles are closest to the publication's (shown in
 * the API's order, which is what #1318 measured), and its "none of these" stands: the next strategy runs. Only when
 * Jev can't answer (no key, timeout, error) does the word-overlap `bestMatch` decide, as before #1330. Word overlap
 * can't tell "O crime de ..." from "O novo crime de ...", so it may take a result on other pages only if the title is
 * the same.
 */
async function pick(
  allResults: any[] | undefined,
  publication: CvPublication,
  year: number | null,
  threshold: number
): Promise<PublicationMatch | null> {
  const results = withoutPageConflicts(allResults, publication);
  if (!results || results.length === 0) return null;
  const shown = results
    .map((r, i) => ({ r, i, s: titleSimilarity(publication.title, r.display_name) }))
    .sort((a, b) => b.s - a.s) // stable: equal scores keep the API's order
    .slice(0, MAX_CANDIDATES)
    .sort((a, b) => a.i - b.i)
    .map((x) => x.r);
  const jev = await jevPick(citationLine(publication, year), year, shown, _jevKey);
  if (jev) return jev.work ? { work: jev.work, matcher: 'jev', p: jev.p } : null;
  const title = foldTitle(publication.title);
  const safe = results.filter((r) => !pagesConflict(publication, r) || foldTitle(r.display_name) === title);
  const fallback = bestMatch(safe, publication, threshold);
  return fallback ? { work: fallback, matcher: 'heuristic', p: null } : null;
}

// ─── Pages ───────────────────────────────────────────────────

/**
 * A candidate whose pages can't hold the CV entry's pages is a different work, unless its title is near-identical
 * (the same once folded, or titleSimilarity of the folded titles at or above this), where a typo in either record is
 * the likelier story (oxjob #4529). Measured on 2,308,405 publisher-deposited references that print their own title,
 * page and the true work's DOI, before titles were folded and unknown last pages left open: the page falls outside
 * OpenAlex's pages for 2.03%, and outside with a title scoring under 0.9 for 0.38% (0.35% at 0.8, 0.43% at 0.95).
 * ZD 31821's two wrong matches score 0.55 and 0.21 folded.
 */
export const PAGES_OVERRIDE_TITLE_SIMILARITY = 0.9;

/**
 * A title reduced to what makes it the same title: no tags, accents, case, punctuation or extra spaces, letters and digits
 * of any script kept. titleSimilarity alone reads only ASCII words, so it scores two identical Chinese titles 0.
 */
function foldTitle(title: unknown): string {
  return String(title ?? '')
    .replace(/<\/?[a-z][^>]*>/gi, '') // OpenAlex titles carry tags (CO<sub>2</sub>) that a CV's don't
    .normalize('NFKD')
    .replace(/\p{M}/gu, '')
    .toLowerCase()
    .replace(/[^\p{L}\p{N}]+/gu, ' ')
    .trim();
}

/** True when two titles are the same once folded, or so close that a typo in the pages is the likelier story. */
function nearIdenticalTitles(a: unknown, b: unknown): boolean {
  const foldedA = foldTitle(a);
  const foldedB = foldTitle(b);
  if (foldedA !== '' && foldedA === foldedB) return true;
  return titleSimilarity(foldedA, foldedB) >= PAGES_OVERRIDE_TITLE_SIMILARITY;
}

/** A single number this high is an article number, not a page. */
const MIN_ARTICLE_NUMBER = 10000;

/**
 * Page text as [first, last]: "129-146", "129–146", "pp. 129-146", "p. 134", "134", and "1129-46" (= 1129-1146).
 * Null for anything else, so only plain pages compare: roman numerals, several ranges, and article or supplement
 * numbers, which show as a letter joined to the digits ("e0012", "S134"), a leading zero ("045001") or a single number
 * of 5 or more digits.
 */
export function pageRange(text: unknown): [number, number] | null {
  if (typeof text === 'number') text = String(text);
  if (typeof text !== 'string') return null;
  const s = text.trim().replace(/^(?:págs?|pags?|pgs?|pp|p|s)(?:\.\s*|\s+)(?=\d)/i, '');
  const m = /^([1-9]\d{0,5})(?:\s*[-‐‑‒–—]\s*(\d{1,6}))?$/.exec(s);
  if (!m || m[2] === '0') return null;
  const first = Number(m[1]);
  let last = m[2] === undefined ? first : Number(m[2]);
  if (m[2] !== undefined && last < first && m[2].length < m[1].length) {
    // Shortened last page: 1129-46 means 1129-1146.
    last = Number(m[1].slice(0, m[1].length - m[2].length) + m[2]);
  } else if (m[2]?.startsWith('0')) {
    return null; // a leading zero is fine only in a shortened last page (1105-09)
  }
  if (last < first) return null;
  if (last === first && first >= MIN_ARTICLE_NUMBER) return null;
  return [first, last];
}

/**
 * The work's own pages (biblio), when both are plain page numbers. With only a first page the end is unknown, not the
 * same page, so the range is left open.
 */
function workPageRange(work: any): [number, number] | null {
  const fp = work?.biblio?.first_page;
  const lp = work?.biblio?.last_page;
  if (typeof fp !== 'string' || !/^\d{1,6}$/.test(fp.trim())) return null;
  if (lp == null || lp === '') {
    const only = pageRange(fp);
    return only && [only[0], Infinity];
  }
  if (typeof lp !== 'string' || !/^\d{1,6}$/.test(lp.trim())) return null;
  return pageRange(`${fp.trim()}-${lp.trim()}`);
}

/**
 * True when the CV entry and the work both give plain pages and the two ranges don't meet: an abstract on p. 134 of a
 * proceedings is not an article on pp. 231-251 of a journal (ZD 31821). A work with no last page conflicts only when
 * the entry ends before the work starts.
 */
export function pagesConflict(publication: CvPublication, work: any): boolean {
  const cv = pageRange(publication.pages);
  const w = workPageRange(work);
  if (!cv || !w) return false;
  return cv[1] < w[0] || w[1] < cv[0];
}

/**
 * The results Jev may choose from: those whose pages could be the entry's, or whose title is near-identical.
 * Measured, before the same two changes, on publisher-deposited references (a person wrote the first page, the DOI
 * names the true work): the cited first page falls outside OpenAlex's pages for 1.69% of 26.3M pairs (oxjob #4529);
 * the title override above keeps about four in five of those.
 */
function withoutPageConflicts(results: any[] | undefined, publication: CvPublication): any[] | undefined {
  if (!results || !pageRange(publication.pages)) return results;
  return results.filter((r) => {
    if (!pagesConflict(publication, r)) return true;
    if (nearIdenticalTitles(publication.title, r.display_name)) return true;
    console.log(
      `  Pages rule out "${String(r.display_name ?? '').substring(0, 50)}" (pp. ${r.biblio?.first_page}-${r.biblio?.last_page ?? ''}, CV ${publication.pages})`
    );
    return false;
  });
}

// ─── Title cleaning ──────────────────────────────────────────

function cleanTitle(title: string): string {
  if (!title) return '';
  return title
    .replace(/<[^>]*>/g, '')             // Remove HTML tags
    .replace(/\s*\([^)]*\)\s*/g, ' ')    // Remove parenthetical text
    .replace(/[^\w\s]/g, ' ')            // Remove special chars
    .replace(/\s+/g, ' ')               // Collapse whitespace
    .trim();
}

export function extractKeyWords(title: string): string {
  return cleanTitle(title)
    .toLowerCase()
    .split(/\s+/)
    .filter((w) => w.length > 2 && !STOP_WORDS.has(w))
    .slice(0, 8)
    .join(' ');
}

// ─── Helpers ─────────────────────────────────────────────────

// Module-level API key — set once per request via setApiKey()
let _apiKey: string | undefined;
export function setApiKey(key?: string) { _apiKey = key; }

// Jev key (worker secret TYPESAFE_API_KEY), set once per request via setJevKey(); unset = word-overlap matching only.
let _jevKey: string | undefined;
export function setJevKey(key?: string) { _jevKey = key; }

async function fetchJson(url: string): Promise<any | null> {
  try {
    // Add include_xpac and mailto to every request
    const separator = url.includes('?') ? '&' : '?';
    const fullUrl = `${url}${separator}include_xpac=true&mailto=team@ourresearch.org`;
    const headers: Record<string, string> = {
      'User-Agent': 'OpenAlex-CV-Parser/1.0 (mailto:team@ourresearch.org)',
    };
    if (_apiKey) {
      headers['Authorization'] = `Bearer ${_apiKey}`;
    }
    const resp = await fetch(fullUrl, { headers });
    if (!resp.ok) {
      console.log(`  API error ${resp.status} for: ${fullUrl.substring(0, 150)}`);
      // Release the unread body: an open one holds one of the Worker's 6 connections, and 4 lanes match at once (#2744).
      await resp.body?.cancel().catch(() => {});
      return null;
    }
    return await resp.json();
  } catch (err: any) {
    console.error(`  Fetch error: ${err.message}`);
    return null;
  }
}

const delay = (ms: number) => new Promise((r) => setTimeout(r, ms));
