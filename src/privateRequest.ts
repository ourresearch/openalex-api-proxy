// POST /private-request (oxjob #3401): a plain GET whose path and query travel in the body, {"path": "/works?filter=..."}.
// Cloudflare's invocation logs and our analytics both keep request URLs, and the reference checker's URLs would hold
// words of people's unpublished drafts; bodies are in neither. The outer fetch in index.ts swaps the POST for the GET it
// stands for, so every price, gate and header is that GET's, and anything that logs its URL writes privatePath instead.

export const MAX_PRIVATE_BODY_BYTES = 16 * 1024;
const TOO_BIG = `The body is over ${MAX_PRIVATE_BODY_BYTES} bytes.`;
const WORKS_PATH = /^\/works(?:[/?]|$)/;

export interface PrivateRequest {
    original: Request;  // the POST, body unread: what a caller who may not do this is answered from
    problem?: string;   // why the body won't do; told only to a caller who may
}

// Weak: gone with the request.
const PRIVATE_REQUESTS = new WeakMap<Request, PrivateRequest>();

export const privateRequestOf = (req: Request): PrivateRequest | undefined => PRIVATE_REQUESTS.get(req);
export const isPrivateRequest = (req: Request): boolean => PRIVATE_REQUESTS.has(req);

/** The GET a POST /private-request stands for, remembered as private; any other request as it is. */
export async function unwrapPrivateRequest(req: Request): Promise<Request> {
    if (req.method !== "POST") return req;
    const { origin, pathname } = new URL(req.url);
    if (pathname !== "/private-request") return req;

    const body = await smallBody(req);
    const target = body === null ? TOO_BIG : targetOf(origin, body);
    const headers = new Headers(req.headers);
    headers.delete("Content-Type");
    headers.delete("Content-Length");
    const get = new Request(typeof target === "string" ? `${origin}/works` : target, { method: "GET", headers });
    PRIVATE_REQUESTS.set(get, { original: req, problem: typeof target === "string" ? target : undefined });
    return get;
}

/**
 * The body's text, or null when it is too big. Anyone can post here, and this runs before the key check, so no more than
 * the limit is ever held, whatever the Content-Length says or if there is none.
 */
export async function smallBody(req: Request): Promise<string | null> {
    if (Number(req.headers.get("Content-Length")) > MAX_PRIVATE_BODY_BYTES) return null;
    const reader = req.clone().body?.getReader();
    if (!reader) return "";
    const decoder = new TextDecoder();
    let text = "";
    let size = 0;
    for (;;) {
        const { done, value } = await reader.read();
        if (done) return text + decoder.decode();
        size += value.byteLength;
        if (size > MAX_PRIVATE_BODY_BYTES) {
            reader.cancel().catch(() => {});  // not awaited: a clone's cancel waits for the original, which nobody reads
            return null;
        }
        text += decoder.decode(value, { stream: true });
    }
}

/** The URL the body asks for, or what is wrong with it. */
function targetOf(origin: string, body: string): URL | string {
    let path: unknown;
    try { path = JSON.parse(body)?.path; } catch { /* refused just below */ }
    if (typeof path === "string" && WORKS_PATH.test(path)) {
        // The origin is already closed by the path's "/", so nothing in it can name a host; "/works/../x" can still leave /works.
        const url = new URL(origin + path);
        if (url.origin === origin && WORKS_PATH.test(url.pathname)) return url;
    }
    return 'The body must be JSON with a path under /works, such as {"path": "/works?filter=publication_year:2025"}.';
}

/** What to log as a private request's path: parameter names, never a value or an id. Null for any other request. */
export function privatePath(req: Request, url: URL): string | null {
    if (!isPrivateRequest(req)) return null;
    if (url.pathname !== "/works") return "/works/*";
    const names = [...url.searchParams.keys()].map((name) => `${name}=`).join("&");
    return names ? `/works?${names}` : "/works";
}
