import { describe, it, expect, vi, afterEach } from "vitest";
import { isChangefilesBrowsePath, isChangefileDownloadPath, isSnapshotCredentialsPath } from "./changefilesPaths";
import { runWorker, HARNESS_IP } from "./testHarness";

// Keyed requests look their key up in api_keys_view: a free key and a daily-sync (Member+) key.
vi.mock("pg", () => ({
    Client: class {
        async connect() {}
        async query(_sql: string, [key]: string[]) {
            const plan = key === "free-key" ? null : key === "sync-key" ? "member-plus" : undefined;
            return { rows: plan === undefined ? [] : [{
                max_per_day: 10_000, max_credits_per_day: 10_000, is_grandfathered: false, onetime_credits_balance: 0,
                onetime_credits_expires_at: null, plan, rate_throttled: false, throttle_scope: null, user_id: `user-${key}`, org_id: null,
            }] };
        }
        async end() {}
    },
}));

describe("isChangefilesBrowsePath", () => {
    it("matches the changefiles index", () => {
        expect(isChangefilesBrowsePath("/changefiles")).toBe(true);
    });

    it("matches a single date listing", () => {
        expect(isChangefilesBrowsePath("/changefiles/2026-06-05")).toBe(true);
    });

    it("tolerates a trailing slash", () => {
        expect(isChangefilesBrowsePath("/changefiles/")).toBe(true);
        expect(isChangefilesBrowsePath("/changefiles/2026-06-05/")).toBe(true);
    });

    it("tolerates an already-normalized (no leading slash) path", () => {
        expect(isChangefilesBrowsePath("changefiles")).toBe(true);
        expect(isChangefilesBrowsePath("changefiles/2026-06-05")).toBe(true);
    });

    it("is case-insensitive", () => {
        expect(isChangefilesBrowsePath("/Changefiles/2026-06-05")).toBe(true);
    });

    // SECURITY BOUNDARY: a download must never be treated as free/keyless browse.
    it("does NOT match an actual file download", () => {
        expect(isChangefilesBrowsePath("/changefiles/2026-06-05/works_2026-06-05.jsonl.gz")).toBe(false);
        expect(isChangefilesBrowsePath("/changefiles/2026-06-05/authors_2026-06-05.parquet")).toBe(false);
    });

    it("does NOT match a malformed date", () => {
        expect(isChangefilesBrowsePath("/changefiles/2026-6-5")).toBe(false);
        expect(isChangefilesBrowsePath("/changefiles/latest")).toBe(false);
    });

    it("does NOT match unrelated or look-alike paths", () => {
        expect(isChangefilesBrowsePath("/works")).toBe(false);
        expect(isChangefilesBrowsePath("/changefiles-extra")).toBe(false);
        expect(isChangefilesBrowsePath("/snapshots")).toBe(false);
    });
});

describe("isChangefileDownloadPath", () => {
    it("matches a real download (jsonl.gz and parquet)", () => {
        expect(isChangefileDownloadPath("/changefiles/2026-06-05/works_2026-06-05.jsonl.gz")).toBe(true);
        expect(isChangefileDownloadPath("/changefiles/2026-06-05/authors_2026-06-05.parquet")).toBe(true);
    });

    it("is case-insensitive and tolerates leading-slash-free input", () => {
        expect(isChangefileDownloadPath("changefiles/2026-06-05/works.jsonl.gz")).toBe(true);
    });

    // SECURITY BOUNDARY: the browse/listing paths must never be gated as downloads
    // (and vice-versa) — the two predicates must be mutually exclusive.
    it("does NOT match the listing endpoints", () => {
        expect(isChangefileDownloadPath("/changefiles")).toBe(false);
        expect(isChangefileDownloadPath("/changefiles/2026-06-05")).toBe(false);
        expect(isChangefileDownloadPath("/changefiles/2026-06-05/")).toBe(false);
    });

    it("does NOT match a nested path below the filename", () => {
        expect(isChangefileDownloadPath("/changefiles/2026-06-05/works/extra")).toBe(false);
    });
});

describe("the two predicates are mutually exclusive", () => {
    const paths = [
        "/changefiles",
        "/changefiles/2026-06-05",
        "/changefiles/2026-06-05/",
        "/changefiles/2026-06-05/works_2026-06-05.jsonl.gz",
        "/changefiles/2026-06-05/works/extra",
        "/changefiles/latest",
        "/works",
    ];
    for (const p of paths) {
        it(`never classifies "${p}" as both browse and download`, () => {
            expect(isChangefilesBrowsePath(p) && isChangefileDownloadPath(p)).toBe(false);
        });
    }
});

describe("isSnapshotCredentialsPath", () => {
    it("matches /snapshots/credentials with the download gate's normalization", () => {
        expect(isSnapshotCredentialsPath("/snapshots/credentials")).toBe(true);
        expect(isSnapshotCredentialsPath("/snapshots/credentials/")).toBe(true);
        expect(isSnapshotCredentialsPath("//SNAPSHOTS/Credentials")).toBe(true);
        expect(isSnapshotCredentialsPath("/snapshots")).toBe(false);
        expect(isSnapshotCredentialsPath("/snapshots/credentials/x")).toBe(false);
    });
});

// The origin decodes %2F before it routes, so the two plan-gated matchers judge encoded separators as slashes; the
// free browse matcher doesn't (oxjob #1762).
describe("encoded separators in daily-sync paths", () => {
    it("the gated matchers see %2F and %5C (any case) and doubled slashes as one slash", () => {
        for (const p of ["/snapshots%2Fcredentials", "/snapshots%2fcredentials", "/snapshots%5Ccredentials", "/snapshots%2F%2Fcredentials",
                         "/SNAPSHOTS%2FCredentials/", "/snapshots//credentials"]) {
            expect(isSnapshotCredentialsPath(p), p).toBe(true);
        }
        for (const p of ["/changefiles%2F2026-10-20%2Fworks_2026-10-20.jsonl.gz", "/changefiles/2026-10-20%2fworks.parquet",
                         "/changefiles%5C2026-10-20%5Cworks.parquet", "/changefiles//2026-10-20//works.parquet"]) {
            expect(isChangefileDownloadPath(p), p).toBe(true);
        }
    });

    it("the gated matchers see any encoded letter, digit or dot as itself (oxjob #1831)", () => {
        for (const p of ["/snapshots/%63redentials", "/%73napshots/credentials", "/%53NAPSHOTS/%43redentials", "/snapshots/credential%73/",
                         "/%73%6e%61%70%73%68%6f%74%73%2f%63%72%65%64%65%6e%74%69%61%6c%73"]) {
            expect(isSnapshotCredentialsPath(p), p).toBe(true);
        }
        for (const p of ["/%63hangefiles/2026-10-20/works.parquet", "/changefiles/2026%2D10-2%30/works.parquet", "/changefiles/2026-10-20/works%2Eparquet"]) {
            expect(isChangefileDownloadPath(p), p).toBe(true);
        }
        for (const p of ["/snapshots/credentials%3Fx", "/snapshots/%2563redentials", "/snapshots/%zzredentials", "/works/W1", "/%77orks/W1"]) {
            expect(isSnapshotCredentialsPath(p) || isChangefileDownloadPath(p), p).toBe(false);  // the origin routes none of these there
        }
        expect(isChangefilesBrowsePath("/%63hangefiles")).toBe(false);
    });

    it("the free browse matcher still matches only what it says, and the predicates stay exclusive", () => {
        for (const p of ["/changefiles%2F2026-10-20", "/changefiles%2F2026-10-20%2Fworks.parquet"]) {
            expect(isChangefilesBrowsePath(p), p).toBe(false);
        }
        expect(isChangefileDownloadPath("/changefiles%2F2026-10-20")).toBe(false);
    });

    it("leaves other encoded slashes alone", () => {
        expect(isChangefileDownloadPath("/works/https%3A%2F%2Fdoi.org%2F10.1%2Fx")).toBe(false);
        expect(isSnapshotCredentialsPath("/works/https%3A%2F%2Fdoi.org%2F10.1%2Fx")).toBe(false);
    });
});

// Every way to a changefile download is plan-gated alike, including api.openalex.org/content/..., which the content
// branch forwards to the content worker as /changefiles/... (oxjob #1762).
describe("daily-sync gates judge the path the content worker is asked for", () => {
    afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });

    const FILE = "/changefiles/2026-10-20/works_2026-10-20.jsonl.gz";
    const HD = { HYPERDRIVE: { connectionString: "postgres://test" } };
    function contentWorker() {
        const paths: string[] = [];
        return {
            paths,
            CONTENT_WORKER: { fetch: async (r: Request) => {
                paths.push(new URL(r.url).pathname);
                return new Response(null, { status: 302, headers: { Location: "https://s3.test/signed", "X-Credits-Cost": "0" } });
            } },
        };
    }

    for (const path of [`/content${FILE}`, `/CONTENT${FILE}`, `/Content${FILE}`, `/content/${FILE}`, `/content${FILE}/`]) {
        it(`${path}: no key 401, a free key 403, neither reaching the content worker or the limiter`, async () => {
            const w = contentWorker();
            const keyless = await runWorker(path, { env: { ...HD, CONTENT_WORKER: w.CONTENT_WORKER } });
            expect(keyless.res.status).toBe(401);
            expect(keyless.checks).toEqual([]);
            const free = await runWorker(path, { env: { ...HD, CONTENT_WORKER: w.CONTENT_WORKER }, headers: { Authorization: "Bearer free-key" } });
            expect(free.res.status).toBe(403);
            expect(free.checks).toEqual([]);
            expect(w.paths).toEqual([]);
        });
    }

    it("a daily-sync key still gets its download through /content", async () => {
        const w = contentWorker();
        const { res } = await runWorker(`/content${FILE}`, { env: { ...HD, CONTENT_WORKER: w.CONTENT_WORKER }, headers: { Authorization: "Bearer sync-key" } });
        expect(res.status).toBe(302);
        expect(w.paths).toEqual([FILE]);
    });

    it("snapshot credentials are gated through /content too", async () => {
        const w = contentWorker();
        expect((await runWorker("/content/snapshots/credentials", { env: { ...HD, CONTENT_WORKER: w.CONTENT_WORKER } })).res.status).toBe(401);
        expect(w.paths).toEqual([]);
    });

    it("an encoded separator doesn't open them: POST /snapshots%2Fcredentials and /content/changefiles%2F... (oxjob #1762)", async () => {
        const w = contentWorker();
        const origin: string[] = [];
        const fetch = async (input: string | Request) => {
            origin.push(typeof input === "string" ? input : input.url);
            return new Response('{"meta":{}}', { status: 200, headers: { "Content-Type": "application/json" } });
        };
        const env = { ...HD, CONTENT_WORKER: w.CONTENT_WORKER };
        const creds = (headers: Record<string, string> = {}) => runWorker("/snapshots%2Fcredentials", { method: "POST", env, headers, fetch });
        expect((await creds()).res.status).toBe(401);
        expect((await creds({ Authorization: "Bearer free-key" })).res.status).toBe(403);
        expect(origin).toEqual([]);
        expect((await creds({ Authorization: "Bearer sync-key" })).res.status).toBe(200);  // a daily-sync key still gets through
        expect(origin).toHaveLength(1);
        const file = await runWorker("/content/changefiles%2F2026-10-20%2Fworks_2026-10-20.jsonl.gz", { env });
        expect(file.res.status).toBe(401);
        expect(w.paths).toEqual([]);
    });

    it("nor does an encoded letter: POST /snapshots/%63redentials (oxjob #1831)", async () => {
        const origin: string[] = [];
        const fetch = async (input: string | Request) => {
            origin.push(typeof input === "string" ? input : input.url);
            return new Response("{}", { status: 200, headers: { "Content-Type": "application/json" } });
        };
        const creds = (headers: Record<string, string> = {}) => runWorker("/snapshots/%63redentials", { method: "POST", env: HD, headers, fetch });
        expect((await creds()).res.status).toBe(401);
        expect((await creds({ Authorization: "Bearer free-key" })).res.status).toBe(403);
        expect(origin).toEqual([]);
        expect((await creds({ Authorization: "Bearer sync-key" })).res.status).toBe(200);
        expect(origin).toHaveLength(1);
    });

    it("an encoded slash in a works lookup is unaffected", async () => {
        const origin: string[] = [];
        const { res } = await runWorker("/works/https%3A%2F%2Fdoi.org%2F10.1/x", { env: HD, fetch: async (input: string | Request) => {
            origin.push(typeof input === "string" ? input : input.url);
            return new Response('{"id":"https://openalex.org/W1"}', { status: 200, headers: { "Content-Type": "application/json" } });
        } });
        expect(res.status).toBe(200);
        expect(res.headers.get("X-RateLimit-Credits-Used")).toBe("0");
        expect(origin).toHaveLength(1);
    });

    it("an upper-case /CONTENT prefix is stripped like /content, so a PDF download needs a key", async () => {
        const w = contentWorker();
        expect((await runWorker("/CONTENT/works/W2741809807.pdf", { env: { ...HD, CONTENT_WORKER: w.CONTENT_WORKER } })).res.status).toBe(401);
        expect(w.paths).toEqual([]);
    });
});

// The listing tolerates an invalid key ("YOUR_API_KEY") as anonymous. The key string used to name the credits bucket
// anyway, so ?api_key=<someone's IP or /64> spent that network's keyless budget (oxjob #1762).
describe("an invalid key on a changefiles listing is metered as the keyless caller", () => {
    afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });

    const HD = { HYPERDRIVE: { connectionString: "postgres://test" } };

    it("?api_key=<another IP> spends the caller's own budget, not that IP's", async () => {
        const { res, checks } = await runWorker("/changefiles?api_key=198.51.100.9&rerank=true", { env: HD });
        expect(res.status).toBe(200);
        expect(checks.map(c => c.bucket)).toEqual([`credits:${HARNESS_IP}`]);
    });

    it("nor can it name an IPv6 /64 or a verified assistant's bucket", async () => {
        const ip = "2001:db8:abcd:12::1";
        for (const named of ["2001:db8:1:2::/64", "verified-assistant:198.51.100.9"]) {
            const { checks } = await runWorker(`/changefiles/2026-10-20?api_key=${named}`, { env: HD, ip });
            expect(checks.map(c => c.bucket)).toEqual(["credits:2001:db8:abcd:12::/64"]);
        }
    });

    it("falls under the keyless gates too: a mailto shares its contact budget", async () => {
        const { checks } = await runWorker("/changefiles?api_key=YOUR_API_KEY&mailto=r.lee@ox.ac.uk", { env: HD });
        expect(checks.map(c => c.bucket)).toEqual([`credits:${HARNESS_IP}`, expect.stringMatching(/^credits:contact:/)]);
    });

    it("a valid key still spends its own bucket there", async () => {
        const { checks } = await runWorker("/changefiles?api_key=free-key", { env: HD });
        expect(checks.map(c => c.bucket)).toEqual(["credits:user:user-free-key"]);
    });
});
