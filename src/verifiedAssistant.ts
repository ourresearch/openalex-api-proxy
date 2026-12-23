// Verified AI assistants get their own keyless budget (oxjob #1686).
//
// Claude's web fetch (all of claude.ai), ChatGPT, Mistral and Perplexity fetch for a person from a few shared IPs.
// On the 1,000-credit keyless budget per IP, claude.ai's one IP ran dry about 3 minutes after midnight UTC and got
// ~49K 429s a day; 99% of its 234K searches in the week of 5 Oct 2026 failed. Verified assistants now get
// 5,000,000 credits ($500) a day per IP, in a rate-limit bucket of their own (so the per-second cap derived from it
// is 50/s). Jason, 2026-10-14: fund every assistant well, so people get used to asking OpenAlex. Serving all of
// claude.ai's refused demand that day was ~0.3% of ES CPU; the cap allows ~14x that before anything is refused. Everything else about them stays keyless: the keyless cursor rule, the
// search-length gate and the anonymous boolean throttle all still apply. The anon-search ladder doesn't, except for
// code run in Anthropic's cloud (isAnthropicCloudCode below).
//
// How the Worker knows, without trusting the client: a Cloudflare Transform Rule (phase http_request_late_transform)
// on api.openalex.org sets VERIFIED_ASSISTANT_HEADER to the Worker secret VERIFIED_ASSISTANT_TOKEN when Cloudflare
// has verified the bot as an AI assistant (cf.verified_bot_category eq "AI Assistant"), excluding Cloudflare's own
// network (ASN 13335), whose "AI Assistant" traffic is a platform any customer can drive. The rule overwrites a client-sent header when it matches; when it doesn't match, a
// client-sent header passes through, so the value must equal the secret. Secret unset = feature off.

import { timingSafeEqual } from "./uiToken";

export const VERIFIED_ASSISTANT_HEADER = "X-OpenAlex-Verified-Assistant";
export const VERIFIED_ASSISTANT_CREDITS_PER_DAY = 5_000_000;

export function isVerifiedAssistant(apiKey: string | null, presented: string | null, secret: string | undefined): boolean {
    // A key always wins: the caller is on its own budget, never the assistant one.
    if (apiKey || !secret || !presented) return false;
    return timingSafeEqual(presented, secret);
}

// Code run in Anthropic's cloud (claude.ai's sandbox, API code execution, Claude Code's cloud), as opposed to Claude's
// own page fetches. The Transform Rule trusts Anthropic's whole published range since 2026-11-22 (oxjob #2075), so this
// code has the assistant budget too. It keeps that budget, but on the anon-search ladder it is rationed, in a pool of its
// own (searchHealth.ts): on 2026-12-23 it reached 25% of ES time while the ladder refused 2M other keyless searches.
// Claude's fetcher (this string in its User-Agent) passes wherever it comes from: it used this range until 2026-12-09, other
// addresses since, and may move back. A script that copies the string is not rationed; other "claude-user" names are code.
// Range: platform.claude.com/docs/en/api/ip-addresses (the Transform Rule trusts no IPv6 one).
const CLAUDE_FETCHER = "compatible; Claude-User/1.0";

export function isAnthropicCloudCode(ip: string | null, userAgent: string | null): boolean {
    const m = /^160\.79\.(\d{1,3})\.\d{1,3}$/.exec(ip || "");   // 160.79.104.0/21 = 160.79.104.* to 160.79.111.*
    return !!m && Number(m[1]) >= 104 && Number(m[1]) <= 111 && !(userAgent || "").includes(CLAUDE_FETCHER);
}
