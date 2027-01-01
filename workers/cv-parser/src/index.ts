/**
 * OpenAlex CV Parser — Cloudflare Worker
 *
 * Accepts file uploads (PDF, DOCX, DOC, TXT), extracts text,
 * sends to Claude API to identify publications, then matches
 * them against OpenAlex works.
 *
 * Ported from cv-parse-server.js (Express/Node.js) to CF Workers runtime.
 */

import Anthropic from '@anthropic-ai/sdk';
import { extractText } from './extractText';
import { parsePublicationsJson } from './parseClaudeResponse';
import { mapPool } from './pool';
import {
  matchPublication,
  setApiKey,
  setJevKey,
  type CvPublication,
  type MatchedWork,
} from './openalexMatcher';

export interface Env {
  ANTHROPIC_API_KEY: string;
  OPENALEX_API_BASE?: string; // Direct upstream URL to avoid proxy loop
  OPENALEX_API_KEY?: string;  // API key to avoid 429 rate limits
  TYPESAFE_API_KEY?: string;  // Jev, which decides which search result is the publication (oxjob #1330)
  USERS_API_BASE?: string;    // Where signed-in callers are checked (default user.openalex.org)
}

// Each parse is a paid Sonnet call and this worker answers on its public
// workers.dev URL with CORS *, so only signed-in OpenAlex users may parse,
// and uploads are capped (oxjob #1782).
const MAX_UPLOAD_BYTES = 10 * 1024 * 1024;

// Publications are matched this many at a time (oxjob #2744). One at a time, a long list timed out on the website
// (it waited 2 minutes): a 69-entry list that OpenAlex mostly doesn't hold took 254 s to match alone, because each
// such entry runs up to five searches with Jev saying "none" to each. Four lanes took 60 s for the same list, at most
// 9 OpenAlex requests started in any second (each lane still pauses 200 ms between searches and publications).
const MATCH_CONCURRENCY = 4;

async function isSignedIn(request: Request, env: Env): Promise<boolean> {
  const auth = request.headers.get('Authorization') || '';
  if (!/^Bearer\s+\S+/i.test(auth)) return false;
  try {
    const resp = await fetch(`${env.USERS_API_BASE || 'https://user.openalex.org'}/users/me`, {
      headers: { Authorization: auth },
      signal: AbortSignal.timeout(10000),
    });
    return resp.ok;
  } catch {
    return false;
  }
}

interface ParseCvResponse {
  totalParsed: number;
  matched: MatchedWork[];
  unmatched: CvPublication[];
}

// ─── Main Worker Entry ───────────────────────────────────────

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    // CORS preflight
    if (request.method === 'OPTIONS') {
      return new Response(null, {
        status: 204,
        headers: corsHeaders(),
      });
    }

    // Only accept POST to /api/parse-cv
    const url = new URL(request.url);
    // Trim trailing slashes with a scan, not /\/+$/: that regex backtracks
    // quadratically on a long interior run of slashes (#1762 finding).
    let end = url.pathname.length;
    while (end > 0 && url.pathname.charCodeAt(end - 1) === 47) end--;
    const path = url.pathname.slice(0, end);

    if (request.method === 'POST' && path === '/api/parse-cv') {
      if (Number(request.headers.get('Content-Length') || 0) > MAX_UPLOAD_BYTES) {
        return jsonResponse(413, { error: 'CV file is too large (10 MB max)' });
      }
      if (!(await isSignedIn(request, env))) {
        return jsonResponse(401, { error: 'Sign in to OpenAlex to parse a CV' });
      }
      try {
        const result = await handleParseCv(request, env);
        return jsonResponse(200, result);
      } catch (err: any) {
        console.error('CV parse error:', err);
        return jsonResponse(500, { error: err.message || 'Internal error' });
      }
    }

    // Health check
    if (request.method === 'GET' && (path === '' || path === '/')) {
      return jsonResponse(200, { status: 'ok', service: 'openalex-cv-parser' });
    }

    return jsonResponse(404, { error: 'Not found' });
  },
};

// ─── Core Handler ────────────────────────────────────────────

async function handleParseCv(request: Request, env: Env): Promise<ParseCvResponse> {
  const formData = await request.formData();

  // workers-types declares formData.get() as string | null, but at runtime a
  // multipart file part arrives as a File — go through `unknown` so the
  // instanceof narrowing typechecks.
  const file = formData.get('file') as unknown;
  if (!(file instanceof File)) {
    throw new Error('No file uploaded');
  }
  if (file.size > MAX_UPLOAD_BYTES) {
    throw new Error('CV file is too large (10 MB max)');
  }

  const authorId = (formData.get('authorId') as string) || '';
  const authorName = (formData.get('authorName') as string) || '';

  console.log(`Processing CV: ${file.name} (${(file.size / 1024).toFixed(1)} KB)`);

  // Step 1: Extract text from the uploaded file
  console.log('Extracting text...');
  const buffer = await file.arrayBuffer();
  const text = await extractText(Buffer.from(buffer), file.name);
  console.log(`Extracted ${text.length} chars`);

  // Step 2: Parse publications with Claude
  console.log('Sending to Claude...');
  const publications = await parsePublicationsWithClaude(text, env.ANTHROPIC_API_KEY);
  console.log(`Claude found ${publications.length} publications`);

  // Step 3: Match against OpenAlex (with rate limiting)
  // Set API key for authenticated requests (avoids 429 rate limits)
  setApiKey(env.OPENALEX_API_KEY);
  setJevKey(env.TYPESAFE_API_KEY);
  console.log(`Matching against OpenAlex (${MATCH_CONCURRENCY} at a time)...`);
  const apiBase = env.OPENALEX_API_BASE || 'https://api.openalex.org';
  const authorShortId = authorId.replace('https://openalex.org/', '').toUpperCase();
  const matchStart = Date.now();

  // Each call answers a match or the publication itself (unmatched); it never throws, so one bad entry can't stop
  // the others. Answers come back in the CV's order.
  const answers = await mapPool(publications, MATCH_CONCURRENCY, async (pub): Promise<MatchedWork | CvPublication> => {
    try {
      const found = await matchPublication(pub, apiBase);
      if (!found) return pub;
      const oaWork = found.work;
      // Check if this work is already linked to the author
      const isAlreadyLinked = oaWork.authorships?.some((a: any) => {
        const aid = (a.author?.id || '')
          .replace('https://openalex.org/', '')
          .toUpperCase();
        return aid === authorShortId;
      });
      return {
        cvPublication: pub,
        oaWork: {
          id: oaWork.id,
          display_name: oaWork.display_name,
          publication_year: oaWork.publication_year,
          authorships: oaWork.authorships,
          primary_location: oaWork.primary_location,
        },
        alreadyLinked: !!isAlreadyLinked,
        match: { matcher: found.matcher, p: found.p },
      };
    } catch (err: any) {
      console.error(`Error matching "${pub.title}":`, err?.message);
      return pub;
    } finally {
      // Rate limit: each lane pauses between publications
      await delay(200);
    }
  });

  const matched: MatchedWork[] = [];
  const unmatched: CvPublication[] = [];
  for (const a of answers) {
    if ('oaWork' in a) matched.push(a);
    else unmatched.push(a);
  }
  console.log(`Matched ${publications.length} publications in ${((Date.now() - matchStart) / 1000).toFixed(1)} s`);

  console.log(`Done: ${matched.length} matched, ${unmatched.length} unmatched`);

  return {
    totalParsed: publications.length,
    matched,
    unmatched,
  };
}

// ─── Claude API ──────────────────────────────────────────────

async function parsePublicationsWithClaude(
  text: string,
  apiKey: string
): Promise<CvPublication[]> {
  const anthropic = new Anthropic({ apiKey });

  // Truncate very long CVs to ~100k chars
  const truncated = text.length > 100000 ? text.substring(0, 100000) : text;

  const response = await anthropic.messages.create({
    // claude-sonnet-4-20250514 was retired by Anthropic (API now 404s it);
    // claude-sonnet-5 is its successor. Sonnet 5 runs adaptive thinking by
    // default and uses a denser tokenizer, so max_tokens is raised and the
    // text block is located by type below (content[0] may be a thinking block).
    model: 'claude-sonnet-5',
    // 20000 (was 16000): venue and pages add about 15 output tokens a publication (oxjob #4529). A non-streaming call
    // may ask for at most 21,333 (the SDK refuses a call it expects to pass 10 minutes).
    max_tokens: 20000,
    messages: [
      {
        role: 'user',
        content: `You are analyzing a CV or publication list. Extract all scholarly publications (journal articles, conference papers, book chapters, preprints, etc.) from the following text.

For each publication, return a JSON array where each element has:
- "title": the FULL title of the publication as plain text (no HTML tags, no superscripts, no formatting). Include subtitles after a colon if present.
- "doi": the DOI if present anywhere in the reference (just the DOI like "10.1234/example", not a URL). Look for patterns like "doi:", "DOI:", "https://doi.org/", or "dx.doi.org/". Return null if no DOI found.
- "year": the publication year (4-digit number), or null
- "authors": a string with the author names as they appear, or null
- "venue": where it appeared, as written: the journal, book, proceedings or event name, or null
- "pages": the page or page range as written (for example "129-146" or "p. 134"), or null. Use null for a total page count (like "14 pp." or "14 pages"), an article number, or a volume or issue number

Important:
- Strip any HTML tags, superscript markers, or formatting from titles
- Use the exact scholarly title as it would appear in a citation — do NOT truncate or abbreviate
- Look carefully for DOIs — they are the most reliable way to match publications. Check the end of each reference, footnotes, and any URLs.
- Return ONLY valid JSON — an array of objects. No other text, no markdown code fences.
- If no publications are found, return an empty array [].

Here is the text:

${truncated}`,
      },
    ],
  });

  // A list too long for one answer is cut off mid-JSON (oxjob #2744): say so, instead of "Failed to parse".
  if (response.stop_reason === 'max_tokens') {
    console.error(`Claude hit max_tokens on ${truncated.length} chars of CV text`);
    throw new Error(
      'Your file lists more publications than we can read at once. Please split it into smaller files (about 50 entries each) and upload them one at a time.'
    );
  }

  const textBlock = response.content.find((b: any) => b.type === 'text');
  if (!textBlock) {
    console.error('No text block in Claude response; stop_reason:', response.stop_reason);
    throw new Error('Failed to parse publications from CV');
  }
  const content = (textBlock as any).text.trim();

  try {
    return parsePublicationsJson(content);
  } catch (err) {
    console.error('Failed to parse Claude response:', content.substring(0, 500));
    throw err;
  }
}

// ─── Helpers ─────────────────────────────────────────────────

const delay = (ms: number) => new Promise((r) => setTimeout(r, ms));

function corsHeaders(): Record<string, string> {
  return {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
  };
}

function jsonResponse(status: number, body: any): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json',
      ...corsHeaders(),
    },
  });
}
