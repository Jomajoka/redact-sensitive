'use strict';

/**
 * redact-sensitive
 *
 * Redact sensitive data from text and logs before it leaves your app.
 * Zero dependencies. Works in Node.js and browsers (via bundlers).
 *
 *   const { redact } = require('redact-sensitive');
 *   redact('Contact me at ana@example.com or 555-123-4567');
 *   // 'Contact me at [EMAIL] or [PHONE]'
 */

const DEFAULT_REPLACEMENT = '[REDACTED]';

function luhnValid(digits) {
  let sum = 0;
  let doubleIt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (doubleIt) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    doubleIt = !doubleIt;
  }
  return digits.length >= 13 && sum % 10 === 0;
}

// IBAN length for each country in the SWIFT IBAN registry.
const IBAN_LENGTHS = {
  AD: 24, AE: 23, AL: 28, AT: 20, AX: 18, AZ: 28, BA: 20, BE: 16, BG: 22, BH: 22,
  BI: 27, BR: 29, BY: 28, CH: 21, CR: 22, CY: 28, CZ: 24, DE: 22, DJ: 27, DK: 18,
  DO: 28, EE: 20, EG: 29, ES: 24, FI: 18, FK: 18, FO: 18, FR: 27, GB: 22, GE: 22,
  GF: 27, GI: 23, GL: 18, GP: 27, GR: 27, GT: 28, HN: 28, HR: 21, HU: 28, IE: 22,
  IL: 23, IQ: 23, IS: 26, IT: 27, JO: 30, KW: 30, KZ: 20, LB: 28, LC: 32, LI: 21,
  LT: 20, LU: 20, LV: 21, LY: 25, MC: 27, MD: 24, ME: 22, MF: 27, MK: 19, MN: 20,
  MQ: 27, MR: 27, MT: 31, MU: 30, NC: 27, NI: 28, NL: 18, NO: 15, OM: 23, PF: 27,
  PK: 24, PL: 28, PM: 27, PS: 29, PT: 25, QA: 29, RE: 27, RO: 24, RS: 22, RU: 33,
  SA: 24, SC: 31, SD: 18, SE: 24, SI: 19, SK: 24, SM: 27, SO: 23, ST: 25, SV: 28,
  TF: 27, TL: 23, TN: 24, TR: 26, UA: 29, VA: 22, VG: 24, WF: 27, XK: 20, YE: 30,
  YT: 27,
};

// Build one alternative per length so a match stops exactly where the IBAN
// ends. E.g. for 16 (BE): BE\d{2}(?: ?[A-Z0-9]{4}){3}, so in
// "BE68 5390 0754 7034 CODE" the following word is never pulled in.
function buildIbanRegex() {
  const countriesByLength = {};
  for (const [country, length] of Object.entries(IBAN_LENGTHS)) {
    (countriesByLength[length] = countriesByLength[length] || []).push(country);
  }
  const alternatives = Object.entries(countriesByLength).map(([length, countries]) => {
    const rest = Number(length) - 4;
    const fullGroups = Math.floor(rest / 4);
    const remainder = rest % 4;
    return (
      `(?:${countries.join('|')})\\d{2}(?: ?[A-Z0-9]{4}){${fullGroups}}` +
      (remainder ? `(?: ?[A-Z0-9]{${remainder}})` : '')
    );
  });
  return new RegExp(`\\b(?:${alternatives.join('|')})\\b`, 'g');
}

// ISO 13616 mod-97 check: move the first 4 chars to the end, turn letters
// into numbers (A=10 ... Z=35), and the result mod 97 must equal 1.
function ibanValid(match) {
  const iban = match.replace(/ /g, '');
  const rearranged = iban.slice(4) + iban.slice(0, 4);
  let remainder = 0;
  for (const ch of rearranged) {
    const value = ch >= 'A' && ch <= 'Z' ? String(ch.charCodeAt(0) - 55) : ch;
    for (const digit of value) {
      remainder = (remainder * 10 + Number(digit)) % 97;
    }
  }
  return remainder === 1;
}

// Query-string parameter names whose values are secrets, mapped to the
// label that replaces the value. Looked up by the normalised param name
// (lower-case, '_'/'-' stripped), so `access_token`, `access-token` and
// `accessToken` all map to the same label.
const QUERY_PARAM_LABELS = {
  token: '[TOKEN]',
  accesstoken: '[TOKEN]',
  refreshtoken: '[TOKEN]',
  idtoken: '[TOKEN]',
  auth: '[TOKEN]',
  authorization: '[TOKEN]',
  session: '[TOKEN]',
  sessionid: '[TOKEN]',
  apikey: '[API_KEY]',
  secret: '[SECRET]',
  clientsecret: '[SECRET]',
  password: '[PASSWORD]',
  passwd: '[PASSWORD]',
  pwd: '[PASSWORD]',
};

// Cookie names whose values are session identifiers, matched by the
// normalised name (lower-case, '_'/'-' stripped) — the same care as
// QUERY_PARAM_LABELS — so `session_id`, `session-id` and `sessionId`
// all match, while `mysession` or `sessionid2` do not.
const SESSION_COOKIE_NAMES = new Set([
  'session',
  'sessionid',
  'sessiontoken',
  'sid',
  'auth',
  'authtoken',
  'token',
  'accesstoken',
  'refreshtoken',
  'idtoken',
]);

// Redact the values of session-like cookies inside one Cookie /
// Set-Cookie header value, keeping everything else readable: cookie
// names, harmless cookies (`theme=dark`), flag attributes with no value
// (`HttpOnly`, `Secure`) and attributes with harmless values
// (`Path=/`, `Expires=...`, `Max-Age=3600`, `SameSite=Lax`).
// Pairs are split on ';'; a session value runs to the next ';', or to a
// ',' when headers are comma-joined on one log line (commas are not
// valid in cookie values, so a session value never contains one).
// An empty value has nothing to leak and is left alone.
function redactCookieHeaderValue(headerValue, label) {
  return replaceSpans(headerValue, cookieSecretSpans(headerValue), label);
}

// The session cookie values inside one Cookie / Set-Cookie header value, as
// [start, end] offsets into `headerValue`. Shared by redact() (which
// replaces these spans) and findSensitive() (which reports them), so the two
// cannot disagree about what a session value is.
function cookieSecretSpans(headerValue) {
  const spans = [];
  let offset = 0;
  for (const part of headerValue.split(';')) {
    const span = cookiePartSecretSpan(part);
    if (span) spans.push([offset + span[0], offset + span[1]]);
    offset += part.length + 1;
  }
  return spans;
}

// The secret span inside one `name=value` cookie part, or null if the part
// is not a session cookie or has nothing to redact.
function cookiePartSecretSpan(part) {
  const eq = part.indexOf('=');
  if (eq === -1) return null;
  if (!SESSION_COOKIE_NAMES.has(normalizeKeyName(part.slice(0, eq).trim()))) return null;
  const raw = part.slice(eq + 1);
  const leading = (raw.match(/^\s*/) || [''])[0];
  const trailing = (raw.match(/\s*$/) || [''])[0];
  const core = raw.slice(leading.length, raw.length - trailing.length);
  if (core === '') return null;
  const coreStart = eq + 1 + leading.length;
  if (core.startsWith('"')) {
    // A quoted value: the secret is what sits between the quotes, which
    // stay in place.
    const closing = core.indexOf('"', 1);
    if (closing === -1) return null;
    return [coreStart + 1, coreStart + closing];
  }
  // An unquoted cookie value is a run of cookie-octets (RFC 6265):
  // a double-quote cannot occur inside it, so a '"' after the value
  // is the closing quote of surrounding log syntax (e.g. a JSON
  // string), not part of the value — stop there too, keeping it
  // untouched. Same for ',' separating combined cookie headers, and
  // for a space or tab: neither is a cookie-octet, so a value ends
  // there when headers share one log line (#117).
  const comma = core.indexOf(',');
  const quote = core.indexOf('"');
  const space = core.search(/[ \t]/);
  const cut = [comma, quote, space].filter((i) => i !== -1);
  const end = cut.length === 0 ? core.length : Math.min(...cut);
  if (end === 0) return null;
  return [coreStart, coreStart + end];
}

// Replaces each [start, end] span of `text` with `label`. Spans must be in
// order and must not overlap.
function replaceSpans(text, spans, label) {
  let out = '';
  let last = 0;
  for (const [start, end] of spans) {
    out += text.slice(last, start) + label;
    last = end;
  }
  return out + text.slice(last);
}

function ipv4Valid(text) {
  const parts = text.split('.');
  return (
    parts.length === 4 &&
    parts.every((part) => {
      const n = Number(part);
      return n >= 0 && n <= 255 && String(n) === part;
    })
  );
}

// Each group is 1-4 hex digits; eight groups, or fewer with exactly one `::`.
// A dotted IPv4 tail counts as two groups. A bare `::` is not redacted, since
// in prose it is far more often punctuation than the unspecified address.
function ipv6Valid(text) {
  if (text === '::') return false;
  let address = text;
  if (address.includes('.')) {
    const cut = address.lastIndexOf(':') + 1;
    if (!ipv4Valid(address.slice(cut))) return false;
    address = address.slice(0, cut) + '0:0';
  }
  const halves = address.split('::');
  if (halves.length > 2) return false;
  const groups = halves.flatMap((half) => (half === '' ? [] : half.split(':')));
  if (!groups.every((group) => /^[0-9A-Fa-f]{1,4}$/.test(group))) return false;
  return halves.length === 2 ? groups.length <= 7 : groups.length === 8;
}

/** @type {import('./index.d.ts').RedactPattern[]} */
const PATTERNS = [
  {
    name: 'connectionString',
    label: '[PASSWORD]',
    // Database / cache / queue connection strings:
    // mongodb://user:pass@host, postgres://user:pass@host:5432/db,
    // redis://:pass@host (no username), amqp://user:pass@host/vhost.
    // Only the password is replaced; scheme, user and host stay readable.
    // The userinfo is captured greedily up to the last '@' before the
    // host, because a password may itself contain '@' or ':' — the
    // simpler urlPassword shape below stops at the first '@' and cannot
    // handle a missing username, so this pattern runs first.
    regex: /\b((?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql2?|rediss?|amqps?):\/\/)([^\s/,]+)@([^\s/:,]+)/gi,
    // Receives the effective label as an extra final argument from
    // redact(), so keepLabels / options.labels are honoured here too.
    replacement: (match, prefix, userinfo, host, _offset, _string, label) => {
      const colon = userinfo.indexOf(':');
      // No ':' means userinfo is a bare username with no password, and a
      // trailing ':' means an empty password — nothing to redact.
      if (colon === -1 || colon === userinfo.length - 1) return match;
      return `${prefix}${userinfo.slice(0, colon + 1)}${label || '[PASSWORD]'}@${host}`;
    },
    // findSensitive() reports only the password, the part after the first
    // ':' in the userinfo — and nothing when replacement() above keeps the
    // match as it is.
    spanFor: (match, [prefix, userinfo]) => {
      const colon = userinfo.indexOf(':');
      if (colon === -1 || colon === userinfo.length - 1) return [];
      return [[prefix.length + colon + 1, prefix.length + userinfo.length]];
    },
  },
  {
    name: 'urlPassword',
    label: '[PASSWORD]',
    // https://user:password@host — redact only the password part.
    regex: /(\/\/[^/\s:@]+:)([^/\s@]+)(@)/g,
    replacement: '$1[PASSWORD]$3',
    spanGroup: 2,
  },
  {
    name: 'slackWebhook',
    label: '[WEBHOOK]',
    // Incoming webhook URLs contain the bearer secret in their three-part
    // /services/ path. Match only Slack's webhook hosts (including GovSlack),
    // so ordinary Slack pages and similarly named hosts stay readable.
    regex: /\bhttps:\/\/hooks\.slack(?:-gov)?\.com\/services\/[A-Za-z0-9_-]+\/[A-Za-z0-9_-]+\/[A-Za-z0-9_-]+/gi,
  },
  {
    name: 'urlQuerySecret',
    label: '[REDACTED]',
    // Secrets passed as URL query values: ?token=abc123&user=ana redacts
    // only the value of a sensitive param, never the param name or other
    // params. The label depends on the param name (see QUERY_PARAM_LABELS),
    // so this pattern uses `labelFor` instead of a fixed label.
    regex: /([?&](?:access[_-]?token|refresh[_-]?token|id[_-]?token|api[_-]?key|client[_-]?secret|session[_-]?id|token|secret|auth|authorization|password|passwd|pwd|session)=)([^&\s"'<>#,;]+)/gi,
    labelFor: (match, groups) => {
      const prefix = groups[0];
      const name = prefix.slice(1, -1).toLowerCase().replace(/[_-]/g, '');
      return [prefix, QUERY_PARAM_LABELS[name] || '[REDACTED]'];
    },
  },
  {
    name: 'authHeader',
    label: '[TOKEN]',
    // Authorization: Bearer <token> / Basic <base64 user:pass> in log text.
    // Only the credential is replaced; the header name and scheme stay.
    // Other schemes (Negotiate, Digest, ...) are left alone: their tokens
    // are session-bound challenge responses, not reusable static credentials.
    regex: /\b(Authorization|Proxy-Authorization)(:)([ \t]*)(Bearer|Basic)([ \t]+)([^\s"'<>,;}\]]+)/gi,
    labelFor: (match, groups) => {
      const [header, colon, afterColon, scheme, afterScheme] = groups;
      const label = scheme.toLowerCase() === 'basic' ? '[CREDENTIALS]' : '[TOKEN]';
      return [header + colon + afterColon + scheme + afterScheme, label];
    },
  },
  {
    name: 'sessionCookie',
    label: '[TOKEN]',
    // Session cookie values in `Cookie` / `Set-Cookie` header lines:
    // `Cookie: session=<id>; theme=dark` redacts only the value of a
    // session-like cookie name (see SESSION_COOKIE_NAMES). Cookie names,
    // harmless cookies and Set-Cookie attributes stay readable.
    // Runs before genericApiKey / email / phone so a session value is
    // never mangled by another pattern first.
    regex: /\b((?:Set-Cookie|Cookie):[ \t]*)([^\r\n]*)/gi,
    // Receives the effective label as an extra final argument from
    // redact(), so keepLabels / options.labels are honoured here too.
    replacement: (match, prefix, headerValue, _offset, _string, label) =>
      prefix + redactCookieHeaderValue(headerValue, label || '[TOKEN]'),
    // One span per session cookie value, without its quotes.
    spanFor: (match, [prefix, headerValue]) =>
      cookieSecretSpans(headerValue).map(([start, end]) => [prefix.length + start, prefix.length + end]),
  },
  {
    name: 'sentryDsn',
    label: '[DSN]',
    // A Sentry DSN is https://<public-key>@<sentry-host>/<numeric-project-id>.
    // The host has "sentry" as a whole dot-separated label (ingest.sentry.io,
    // regional subdomains such as ingest.us.sentry.io, or a self-hosted
    // sentry.example.com) — a host that merely contains "sentry" inside
    // another label (notsentry.example.com) is not a DSN. Running before
    // `email` so the key is redacted as a DSN instead of being mangled by
    // the email pattern, which would also hide the host. Only the key is
    // replaced; scheme, host and project id stay readable.
    regex: /\b(https?:\/\/)([^/\s:@]+)@((?:[A-Za-z0-9-]+\.)*sentry(?:\.[A-Za-z0-9-]+)*)\/(\d+)/gi,
    // Receives the effective label as an extra final argument from redact(),
    // so keepLabels / options.labels are honoured here too.
    replacement: (match, scheme, key, host, projectId, _offset, _string, label) =>
      `${scheme}${label || '[DSN]'}@${host}/${projectId}`,
    spanGroup: 2,
  },
  {
    name: 'email',
    label: '[EMAIL]',
    // The lookbehind lists every local-part character (including `-`) so a match
    // can only start at the beginning of a run; otherwise a long digit-dash run
    // with no `@` is re-scanned from every position (quadratic).
    regex: /(?<![A-Za-z0-9._%+\[\]-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g,
  },
  {
    name: 'awsAccessKey',
    label: '[AWS_KEY]',
    // AKIA = long-term access key id; ASIA = temporary session credentials.
    // Allow suffixes longer than the standard 16 chars so over-long ids still redact.
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16,}\b/g,
  },
  {
    name: 'mailchimpKey',
    label: '[API_KEY]',
    // Mailchimp API keys are 32 lowercase hex characters followed by a
    // data-centre suffix such as -us14. The suffix is what makes the shape
    // distinctive: a bare 32-character hex string is just as likely to be a
    // hash, so it is left untouched. Runs with the other token patterns,
    // before genericApiKey, so `api_key = <key>` is reported as this type.
    regex: /\b[0-9a-f]{32}-us\d{1,2}\b/g,
  },
  {
    name: 'githubToken',
    label: '[TOKEN]',
    // Classic tokens: ghp_/gho_/ghu_/ghs_/ghr_ + 20 or more alphanumerics.
    // Fine-grained tokens: github_pat_ + a long run of letters, digits and
    // underscores (22 chars, an underscore, then 59 chars in the real format).
    regex: /\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g,
  },
  {
    name: 'pypiToken',
    label: '[TOKEN]',
    // PyPI API tokens: the literal `pypi-` prefix followed by a long
    // base64url body (letters, digits, '_' and '-'). A 40-character minimum
    // keeps short placeholder text such as `pypi-abc` untouched. The
    // lookahead (rather than \b) also handles bodies ending in a non-word
    // character like '-'.
    regex: /\bpypi-[A-Za-z0-9_-]{40,}(?![A-Za-z0-9_-])/g,
  },
  {
    name: 'npmToken',
    label: '[TOKEN]',
    // npm access tokens: `npm_` followed by exactly 36 base64 characters.
    // The trailing word boundary means a shorter body stays untouched and
    // a longer run is not a token either (no partial match on 37 chars).
    regex: /\bnpm_[A-Za-z0-9]{36}\b/g,
  },
  {
    name: 'gitlabToken',
    label: '[TOKEN]',
    // GitLab's default glpat- prefix followed by 20+ base64url characters.
    // Consume the full body, including trailing hyphens.
    regex: /\bglpat-[A-Za-z0-9_-]{20,}/g,
  },
  {
    name: 'digitalOceanToken',
    label: '[TOKEN]',
    // Personal access, OAuth access and refresh tokens use distinct prefixes
    // followed by 64 hex characters. Do not match short or overlong bodies.
    regex: /\bdo[por]_v1_[0-9a-fA-F]{64}\b/g,
  },
  {
    name: 'huggingFaceToken',
    label: '[TOKEN]',
    // Hugging Face user and organisation tokens: the literal `hf_` prefix
    // followed by 34 alphanumeric characters. The exact body length keeps
    // short placeholder strings such as `hf_example` untouched.
    regex: /\bhf_[A-Za-z0-9]{34}\b/g,
  },
  {
    name: 'replicateApiToken',
    label: '[API_KEY]',
    // Replicate API tokens: the literal `r8_` prefix followed by 37
    // alphanumeric characters (40 in total). Replicate documents the length
    // and prefix, not the charset. The exact length and word boundaries keep
    // short placeholders such as `r8_example` untouched.
    regex: /\br8_[A-Za-z0-9]{37}\b/g,
  },
  {
    name: 'newRelicApiKey',
    label: '[API_KEY]',
    // New Relic user API keys: the literal `NRAK-` prefix followed by exactly
    // 27 lowercase letters and digits. Word boundaries keep longer
    // alphanumeric strings and other New Relic credentials (`NRJS-`, `NRII-`)
    // untouched.
    regex: /\bNRAK-[a-z0-9]{27}\b/g,
  },
  {
    name: 'figmaToken',
    label: '[TOKEN]',
    // Figma personal access tokens: the literal `figd_` prefix followed by
    // a run of 40 or more alphanumeric characters. Figma publishes no exact
    // length, so no upper bound is pinned; short placeholder strings such
    // as `figd_...` stay untouched.
    regex: /\bfigd_[A-Za-z0-9]{40,}\b/g,
  },
  {
    name: 'vercelApiToken',
    label: '[TOKEN]',
    // Vercel tokens issued since Feb 2026 carry a type prefix: `vcp_`
    // (personal access), `vci_` (integration), `vca_` (app access), `vcr_`
    // (app refresh) and `vck_` (API key), then an alphanumeric body. Vercel
    // publishes no body length, so any run of 20 or more matches; shorter
    // lookalikes such as `vcp_abc` stay readable. `_` and `-` count as token
    // characters on both sides, so a prefix glued to a longer word is not a
    // token. Older tokens are a bare run of 24 alphanumerics, which looks like
    // any identifier, so (as with railwayApiToken) they are only redacted
    // right after `VERCEL_TOKEN` or `VERCEL_API_TOKEN` (in any
    // capitalisation), keeping the key name. The two shapes share one
    // pattern so they can be switched off together with
    // `except: ['vercelApiToken']`. The key name is spelled out with
    // character classes instead of an inline `(?i:...)` modifier, which
    // needs Node 24+ while this package supports Node >= 16: only the key
    // name is case-insensitive, the `vc[piark]_` branch stays case-sensitive,
    // so an upper-case `VCP_...` lookalike is not a token.
    regex: /(?<![A-Za-z0-9_-])(?:([Vv][Ee][Rr][Cc][Ee][Ll]_(?:[Aa][Pp][Ii]_)?[Tt][Oo][Kk][Ee][Nn]["']?[ 	]*[:=][ 	]*["']?)[A-Za-z0-9]{24}|vc[piark]_[A-Za-z0-9]{20,})(?![A-Za-z0-9_-])/g,
    labelFor: (match, groups) => [groups[0] || '', '[TOKEN]'],
  },
  {
    name: 'dockerHubToken',
    label: '[TOKEN]',
    // Docker Hub personal access tokens: the literal `dckr_pat_` prefix
    // followed by exactly 27 characters. Docker draws the body from the
    // base64url alphabet, so `_` and `-` can appear inside it; for the same
    // reason they count as token characters on both sides, so a prefix glued
    // to a longer word (`xdckr_pat_...`) or a longer run is not matched, and
    // placeholders such as `dckr_pat_...` stay untouched.
    regex: /(?<![A-Za-z0-9_-])dckr_pat_[A-Za-z0-9_-]{27}(?![A-Za-z0-9_-])/g,
  },
  {
    name: 'squareAccessToken',
    label: '[TOKEN]',
    // Square personal access tokens: the literal `sq0atp-` prefix followed
    // by exactly 22 characters from the base64url alphabet. The exact
    // length keeps short placeholder strings such as `sq0atp-...` untouched,
    // and the lookarounds mean a longer run is not a token either (no
    // partial match). Square OAuth application secrets (`sq0csp-`) are not
    // covered: Square's docs give no body length for them.
    regex: /(?<![A-Za-z0-9_-])sq0atp-[A-Za-z0-9_-]{22}(?![A-Za-z0-9_-])/g,
  },
  {
    name: 'supabaseToken',
    label: '[TOKEN]',
    // The CLI accepts sbp_, sbp_oauth_ and sbp_v0_ followed by 40 lowercase
    // hex characters. Keep incomplete tokens and longer words untouched.
    regex: /\bsbp_(?:oauth_|v0_)?[a-f0-9]{40}\b/g,
  },
  {
    name: 'notionToken',
    label: '[TOKEN]',
    // Notion API tokens: current `ntn_` tokens and legacy `secret_`
    // tokens, followed by a long run of alphanumeric characters. No
    // exact length is pinned: Notion treats tokens as opaque strings.
    regex: /\b(?:ntn_|secret_)[A-Za-z0-9]{40,}\b/g,
  },
  {
    name: 'slackToken',
    label: '[TOKEN]',
    // Slack tokens use several prefixes: xoxb/xoxa/xoxp/xoxr/xoxs (classic)
    // and xoxe- (newer enterprise/token format).
    regex: /\bxox[baprse]-[A-Za-z0-9-]{10,}\b/g,
  },
  {
    name: 'openaiKey',
    label: '[API_KEY]',
    // sk-<body>, sk-proj-<body> (project keys) and sk-svcacct-<body> (service
    // account keys) are all API keys.
    regex: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9]{20,}\b/g,
  },
  {
    name: 'openRouterApiKey',
    label: '[API_KEY]',
    // OpenRouter API and management keys: the literal `sk-or-v1-` prefix
    // followed by exactly 64 lowercase hex characters (73 in total). The
    // exact body length keeps placeholders such as `sk-or-v1-...` untouched,
    // and the trailing word boundary means a longer run is not matched.
    regex: /\bsk-or-v1-[0-9a-f]{64}\b/g,
  },
  {
    name: 'perplexityApiKey',
    label: '[API_KEY]',
    // Perplexity API keys: the literal `pplx-` prefix followed by exactly 48
    // alphanumeric characters. The exact length keeps placeholders such as
    // `pplx-...` untouched, and `_` and `-` count as key characters on both
    // sides, so a prefix glued to a longer word (`xpplx-...`) or a longer run
    // is not matched.
    regex: /(?<![A-Za-z0-9_-])pplx-[A-Za-z0-9]{48}(?![A-Za-z0-9_-])/g,
  },
  {
    name: 'anthropicApiKey',
    label: '[API_KEY]',
    // Anthropic Claude API keys: sk-ant-api03- and sk-ant-admin01- followed by
    // 93 base64url characters and the literal suffix AA (95 chars total body).
    regex: /(?<![A-Za-z0-9_-])sk-ant-(?:api03|admin01)-[A-Za-z0-9_-]{93}AA(?![A-Za-z0-9_-])/g,
  },
  {
    name: 'googleApiKey',
    label: '[API_KEY]',
    // Google Cloud API keys: the literal `AIza` prefix followed by exactly 35
    // base64url characters. Keys can end in `-` or `_`, so lookarounds are
    // used instead of `\b`; they also keep short or placeholder strings such
    // as `AIza...` and longer runs untouched.
    regex: /(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])/g,
  },
  {
    name: 'stripeKey',
    label: '[API_KEY]',
    // Stripe secret keys: sk_live_... / sk_test_... plus restricted keys
    // rk_live_... / rk_test_... (24+ chars after the prefix). Publishable
    // keys (pk_live_... / pk_test_...) are not secrets and are left alone.
    regex: /\b[sr]k_(?:live|test)_[A-Za-z0-9]{24,}\b/g,
  },
  {
    name: 'groqApiKey',
    label: '[API_KEY]',
    // Groq API keys: the literal `gsk_` prefix followed by exactly 52
    // alphanumeric characters (56 characters total). The exact length
    // keeps placeholders such as `gsk_...` untouched.
    regex: /\bgsk_[A-Za-z0-9]{52}\b/g,
  },
  {
    name: 'resendApiKey',
    label: '[API_KEY]',
    // Resend API keys: the literal `re_` prefix, an 8-character
    // identifier, an underscore, and a 24-character random part. The
    // exact lengths keep short placeholder strings such as `re_...`
    // and near misses like `re_abc` untouched.
    regex: /\bre_[A-Za-z0-9]{8}_[A-Za-z0-9]{24}\b/g,
  },
  {
    name: 'langsmithApiKey',
    label: '[API_KEY]',
    // LangSmith personal access tokens: the literal `lsv2_pt_` prefix, 32
    // lowercase hex characters, an underscore, and 10 more lowercase hex
    // characters. The exact lengths keep short placeholder strings such as
    // `lsv2_pt_...` untouched, and the word boundaries mean a key glued to a
    // longer word or run of word characters is not partially matched.
    // Service keys (`lsv2_sk_`) and tracing keys (`lsv2_tr_`) are out of
    // scope here.
    regex: /\blsv2_pt_[0-9a-f]{32}_[0-9a-f]{10}\b/g,
  },
  {
    name: 'mailgunApiKey',
    label: '[API_KEY]',
    // Mailgun classic private API keys: the literal `key-` prefix followed
    // by exactly 32 lowercase alphanumeric characters. The exact length keeps
    // short placeholders such as `key-...` untouched, and the trailing word
    // boundary prevents partial matches on longer runs.
    regex: /\bkey-[a-z0-9]{32}\b/g,
  },
  {
    name: 'linearApiKey',
    label: '[API_KEY]',
    // Linear API keys: the literal `lin_api_` prefix followed by exactly
    // 40 hex characters. The exact length keeps short placeholder strings
    // such as `lin_api_abc` untouched, and the trailing word boundary
    // means a longer hex run is not a key either (no partial match).
    regex: /\blin_api_[0-9a-fA-F]{40}\b/g,
  },
  {
    name: 'airtableToken',
    label: '[TOKEN]',
    // Airtable personal access tokens use the literal pat prefix followed
    // by exactly 14 alphanumeric characters.
    regex: /(?<![A-Za-z0-9_-])pat[A-Za-z0-9]{14}(?![A-Za-z0-9_-])/g,
  },
  {
    name: 'grafanaServiceAccountToken',
    label: '[TOKEN]',
    // Grafana service account tokens: the literal `glsa_` prefix followed
    // by 32 alphanumeric characters, an underscore, and an 8-char hex checksum.
    regex: /(?<![A-Za-z0-9_-])glsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8}(?![A-Za-z0-9_-])/g,
  },
  {
    name: 'planetscaleServiceToken',
    label: '[TOKEN]',
    // PlanetScale service tokens: the literal `pscale_tkn_` prefix followed
    // by 32 to 64 characters from letters, digits, `_`, `=`, `.` and `-`.
    // The word boundary before the prefix and the trailing lookahead keep
    // placeholders such as `pscale_tkn_...` and longer runs untouched.
    regex: /\bpscale_tkn_[A-Za-z0-9_=.-]{32,64}(?![A-Za-z0-9_=.-])/g,
  },
  {
    name: 'mapboxSecretToken',
    label: '[API_KEY]',
    // Mapbox secret tokens: the literal `sk.` prefix followed by a JWT
    // (`eyJ<header>.eyJ<payload>.<signature>`, all base64url). Public
    // Mapbox tokens start with `pk.` instead and are safe to share, so
    // they are deliberately left alone — and the `jwt` pattern below also
    // skips anything starting `sk.` or `pk.`. Requiring non-empty
    // segments on both sides of two dots keeps placeholders such as
    // `sk.eyJ...` and short strings like `sk.eyJ` or `sk.abc` untouched.
    regex: /(?<![A-Za-z0-9_.-])sk\.eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+(?![A-Za-z0-9_-])/g,
  },
  {
    name: 'bitbucketAccessToken',
    label: '[API_KEY]',
    // Bitbucket access tokens: the literal `ATBB` prefix followed by a
    // long base64 body (28 or more characters). Lookarounds instead of
    // `\b` keep short strings that merely contain `ATBB`, and bodies
    // ending in a non-word character such as `=` padding, working: a
    // bare `ATBB` or a short body stays untouched, and a longer word
    // containing `ATBB` is not a token either (no partial match).
    regex: /(?<![A-Za-z0-9_-])ATBB[A-Za-z0-9+/=_-]{28,}(?![A-Za-z0-9+/=_-])/g,
  },
  {
    name: 'sendgridApiKey',
    label: '[API_KEY]',
    // SendGrid API keys: the literal `SG.` prefix, a 22-character
    // base64url segment, a dot, and a 43-character base64url segment.
    // The exact lengths keep bare mentions such as `SG.` and ordinary
    // dotted words untouched, and the lookarounds mean a longer run
    // is not a key either (no partial match).
    regex: /(?<![A-Za-z0-9_-])SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])/g,
  },
  {
    name: 'brevoApiKey',
    label: '[API_KEY]',
    // Brevo API keys: the literal `xkeysib-` prefix, a 64-character
    // lowercase hex segment, a dash, and a 16-character alphanumeric
    // segment (89 characters in total). The lengths follow the
    // gitleaks `sendinblue-api-token` rule. The exact lengths keep
    // bare mentions such as `xkeysib-` and the SMTP key prefix
    // `xsmtpsib-` untouched, and the lookarounds mean a longer run
    // is not a key either (no partial match).
    regex: /(?<![A-Za-z0-9_-])xkeysib-[0-9a-f]{64}-[A-Za-z0-9]{16}(?![A-Za-z0-9_-])/g,
  },
  {
    name: 'postmanApiKey',
    label: '[API_KEY]',
    // Postman API keys: the literal `PMAK-` prefix followed by exactly
    // 24 lowercase hex characters. The exact length keeps bare mentions
    // such as `PMAK-` untouched, and the lookarounds mean a longer run
    // is not a key either (no partial match).
    regex: /(?<![A-Za-z0-9_-])PMAK-[0-9a-f]{24}(?![A-Za-z0-9_-])/g,
  },
  {
    name: 'twilioApiKey',
    label: '[API_KEY]',
    // Twilio API keys: the literal `SK` prefix followed by exactly 32
    // lowercase hex characters. A Twilio Account SID (`AC` + 32 hex)
    // is an identifier, not a secret, so it has no pattern here and
    // stays readable. The exact length and the lookarounds mean a
    // longer run is not a key either (no partial match).
    regex: /(?<![A-Za-z0-9_-])SK[0-9a-f]{32}(?![A-Za-z0-9_-])/g,
  },
  {
    name: 'telegramBotToken',
    label: '[API_KEY]',
    // Telegram bot tokens: an 8-10 digit bot ID, a colon, and a
    // 35-character base64url secret. The exact lengths keep times
    // (12:30) and ratios (3:5) untouched, and the lookarounds mean a
    // longer ID or secret is not a token either (no partial match).
    // The `bot` lookbehind alternative also covers the glued form in
    // Telegram API URLs (`.../bot<id>:<secret>/...`), where no
    // separator sits between `bot` and the ID.
    regex: /(?:(?<![A-Za-z0-9_-])|(?<=bot))\d{8,10}:[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])/g,
  },
  {
    name: 'discordBotToken',
    label: '[API_KEY]',
    // Discord bot tokens: three dot-separated base64url segments — a
    // 24-28 character bot user ID, a 6-character timestamp segment and
    // a 27-34 character HMAC segment (59-70 characters in total). The
    // tight length bounds keep version numbers (1.2.3), file names
    // (archive.tar.gz) and hostnames untouched, and the lookarounds
    // mean a longer run is not a token either (no partial match).
    regex: /(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{24,28}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,34}(?![A-Za-z0-9_-])/g,
  },
  {
    name: 'herokuApiKey',
    label: '[API_KEY]',
    // Heroku OAuth access tokens: the literal `HRKU-` prefix followed by
    // exactly 60 base64url characters (65 in total). `-` and `_` belong to
    // that alphabet, so the lookarounds treat them as token characters: a
    // token glued to a longer run (`x-HRKU-...`, or a 61st body character
    // that happens to be `-` or `_`) is not a token and is left alone, while
    // sentence punctuation such as `.`, `,` or `)` after a token still ends
    // it. Older unprefixed UUID tokens are deliberately not matched.
    regex: /(?<![A-Za-z0-9_-])HRKU-[A-Za-z0-9_-]{60}(?![A-Za-z0-9_-])/g,
  },
  {
    name: 'netlifyToken',
    label: '[TOKEN]',
    // Netlify authentication tokens (format introduced Nov 2023): `nf` plus
    // one letter naming the token kind — `nfp_` personal access, `nfc_` CLI,
    // `nfo_` OAuth, `nfu_` app.netlify.com, `nfb_` build — then a long
    // base64url body. Netlify does not publish the exact body length, so
    // any run of 32 or more characters matches rather than an exact count;
    // the body runs to the first character outside that alphabet, so
    // sentence punctuation after a token ends it. As with herokuApiKey, `_`
    // and `-` count as token characters in the lookbehind: a prefix glued to
    // a longer word (`xnfp_...`, `my-nfp_...`) is not a token. Legacy
    // unprefixed tokens are deliberately not matched.
    regex: /(?<![A-Za-z0-9_-])nf[pcoub]_[A-Za-z0-9_-]{32,}/g,
  },
  {
    name: 'datadogApiKey',
    label: '[API_KEY]',
    // Datadog API keys are exactly 32 hex characters — the same shape as an
    // MD5 hash — so this is context-bound: the value is redacted only right
    // after a Datadog key name (`DD_API_KEY`, `DATADOG_API_KEY`,
    // `datadog_api_key`, the `DD-API-KEY` header, camelCase `datadogApiKey`).
    // The name stays readable; only the value is replaced. An optional quote
    // may follow the name (JSON keys) and precede the value, and `:` or `=`
    // may be padded with spaces or tabs, but not newlines. The name must not
    // start inside a longer word (`ADD_API_KEY`) and the value must not run
    // on into more key characters, so a 31- or 33-character run is left
    // alone. Hex digits match in either case (the `i` flag).
    regex: /(?<![A-Za-z0-9])((?:DD|DATADOG)[_-]?API[_-]?KEY["']?[ \t]*[:=][ \t]*["']?)[0-9a-f]{32}(?![\w-])/gi,
    labelFor: (match, groups) => [groups[0], '[API_KEY]'],
  },
  {
    name: 'railwayApiToken',
    label: '[API_KEY]',
    // Railway's unprefixed UUID v4 tokens look like ordinary identifiers.
    // Require a Railway key name, preserving it and any quotes or spacing.
    // Do not match a longer key name, a partial value, or across a newline.
    regex: /(?<![A-Za-z0-9_-])(RAILWAY_(?:API_|PROJECT_)?TOKEN["']?[ \t]*[:=][ \t]*["']?)[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}(?![\w-])/gi,
    labelFor: (match, groups) => [groups[0], '[API_KEY]'],
  },
  {
    name: 'datadogAppKey',
    label: '[API_KEY]',
    // Datadog application keys are exactly 40 hex characters — the same shape
    // as a SHA-1 hash or git commit — so, like datadogApiKey, only the value
    // right after a key name is redacted (`DD_APP_KEY`, `DD_APPLICATION_KEY`,
    // `DATADOG_APP_KEY`, `DATADOG_APPLICATION_KEY`, the `DD-APPLICATION-KEY`
    // header). The unprefixed `app_key` / `application_key` form used by the
    // Datadog client libraries and config files is accepted too, but only as
    // a whole name: it must not sit inside a longer `_`- or `-`-joined name
    // (`MY_APP_KEY`, `X-APP-KEY`), though a `-` / `--` CLI flag prefix is
    // fine. A bare 40-hex string, or one after any other name, stays readable.
    regex: /((?:(?<![A-Za-z0-9])(?:DD|DATADOG)[_-]?APP(?:LICATION)?[_-]?KEY|(?<![A-Za-z0-9_])(?<![A-Za-z0-9_]-)APP(?:LICATION)?[_-]?KEY)["']?[ \t]*[:=][ \t]*["']?)[0-9a-f]{40}(?![\w-])/gi,
    labelFor: (match, groups) => [groups[0], '[API_KEY]'],
  },
  {
    name: 'privateKey',
    label: '[PRIVATE_KEY]',
    // A complete BEGIN...END block is replaced whole. If there is no END line
    // (a log line cut off mid-key), the header plus the base64 lines that
    // follow it (16+ chars each, so ordinary words are not swallowed) are replaced.
    // The body never runs past another BEGIN line, so an unterminated header
    // stops at the next one instead of rescanning the rest of the input.
    regex: /-----BEGIN (?:ENCRYPTED |RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----(?:(?:(?!-----BEGIN )[\s\S])*?-----END (?:ENCRYPTED |RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----|(?:\r?\n[A-Za-z0-9+/]{16,}={0,2})*)/g,
  },
  {
    name: 'jwt',
    label: '[TOKEN]',
    // Plain JWTs — but not the JWT-shaped tail of a Mapbox token. Secret
    // tokens (`sk.eyJ...`) are caught by mapboxSecretToken above, and
    // public tokens (`pk.eyJ...`) are safe to share, so a JWT starting
    // right after either prefix is skipped. The word boundary inside the
    // lookbehind keeps this narrow: `task.eyJ...` still redacts as a JWT,
    // only a real `sk.` / `pk.` prefix is exempt.
    regex: /(?<!\b(?:sk|pk)\.)\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g,
  },
  {
    name: 'iban',
    label: '[IBAN]',
    // DE89 3704 0044 0532 0130 00 or DE89370400440532013000. Exact length per
    // country, then mod-97 checked below.
    // Runs before creditCard and phone so their patterns don't grab the digit groups.
    regex: buildIbanRegex(),
    validate: ibanValid,
  },
  {
    name: 'creditCard',
    label: '[CARD]',
    // 13-19 digits, optionally grouped with spaces or dashes. Luhn-checked below.
    regex: /\b(?:\d[ -]?){12,18}\d\b/g,
    validate: (match) => luhnValid(match.replace(/[ -]/g, '')),
  },
  {
    name: 'ssn',
    label: '[SSN]',
    regex: /\b\d{3}-\d{2}-\d{4}\b/g,
  },
  {
    name: 'indianPan',
    label: '[PAN]',
    // Indian Permanent Account Number: five letters, four digits, one letter.
    regex: /\b[A-Z]{5}\d{4}[A-Z]\b/g,
  },
  {
    name: 'phone',
    label: '[PHONE]',
    // +1 555-123-4567, (555) 123-4567, 555-123-4567, +91 98765 43210.
    // A phone needs an area code plus two more digit groups (9+ digits),
    // or a country code plus a 4-5 digit pair — so bare 3-4 / 4-4 digit
    // runs like order numbers (123-4567), year ranges (2024-2027) and
    // invoice codes (INV-2026-0042, 1234-5678) are left alone (#87).
    // The lookbehind keeps a match from starting inside a digit-and-dash
    // run, so dashed serials like 9876-5432-1098-7654 pass through too.
    // The trailing guard keeps a match from ending mid-run, so a longer
    // dashed number like 555-123-4567-8901 passes through whole instead
    // of redacting its first three groups as a phone.
    regex: /(?<![\d-])(?:(?:\+\d{1,3}[\s-]?)?(?:\(\d{2,3}\)[\s-]?|\d{2,3}[\s-])\d{3,4}[\s-]\d{4}\b|(?:\+\d{1,3}[\s-]?)\d{4,5}[\s-]\d{4,5}\b)(?!-\d)/g,
    validate: (match) => match.replace(/\D/g, '').length >= 7,
  },
  {
    name: 'shopifyToken',
    label: '[TOKEN]',
    // Shopify Admin API access tokens and app client secrets: the literal `shpat_`,
    // `shppa_`, `shpca_`, or `shpss_` prefix followed by 32 lowercase hex characters.
    regex: /\bshp(?:at|pa|ca|ss)_[a-f0-9]{32}\b/g,
  },
  {
    name: 'ipv6',
    label: '[IP]',
    // Full (2001:0db8:…:7334), compressed (2001:db8::1, ::1, fe80::) and
    // IPv4-mapped (::ffff:192.0.2.1) forms. Runs before ipv4 so a mapped
    // address is replaced whole. The look-arounds keep it from starting or
    // ending inside a word, so `std::vector` and `Foo::Bar` are not candidates.
    regex: /(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,8}(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f]{1,4})?(?![\w:]|\.\d)/g,
    validate: ipv6Valid,  },
  {
    name: 'ipv4',
    label: '[IP]',
    regex: /\b(?:\d{1,3}\.){3}\d{1,3}\b/g,
    validate: ipv4Valid,
  },
  {
    name: 'circleciApiToken',
    label: '[TOKEN]',
    // CircleCI personal API tokens: the literal `CCIPAT_` prefix, 22
    // alphanumeric characters, an underscore and 40 lowercase hex characters.
    // Both blocks have an exact length and the prefix is provider-specific, so
    // placeholders such as `CCIPAT_...` and longer runs stay untouched. Project
    // API tokens (`CCIPRJ_`) are out of scope: their body shape is not
    // documented.
    regex: /\bCCIPAT_[A-Za-z0-9]{22}_[0-9a-f]{40}\b/g,
  },
  {
    name: 'dynatraceApiToken',
    label: '[TOKEN]',
    // Dynatrace API tokens: the `dt0` prefix, one letter and two digits
    // (`dt0c01` in Dynatrace's own docs), then a 24-character public
    // identifier and a 64-character secret portion, all uppercase letters and
    // digits, joined by dots. Both blocks have an exact length and the prefix
    // is provider-specific, so short placeholders such as `dt0c01....` and
    // longer runs stay untouched.
    regex: /\bdt0[a-zA-Z][0-9]{2}\.[A-Z0-9]{24}\.[A-Z0-9]{64}\b/g,
  },
  {
    name: 'pulumiAccessToken',
    label: '[TOKEN]',
    // Pulumi Cloud access tokens (personal, organization and team tokens, the
    // value of `PULUMI_ACCESS_TOKEN`): the literal `pul-` prefix followed by
    // exactly 40 lowercase hex characters. The prefix is provider-specific and
    // the body has an exact length, so short placeholders such as `pul-...`
    // and longer runs stay untouched.
    regex: /\bpul-[0-9a-f]{40}\b/g,
  },
  {
    name: 'genericApiKey',
    label: '[API_KEY]',
    // The value class includes '+' and '=' because real secret values are
    // often base64 (AWS secret access keys are), and base64 uses both —
    // without them only the first run was replaced and the tail leaked (#35).
    // Quotes are not in the class, so a closing quote is never swallowed.
    regex: /\b(?:api[_-]?key|apikey|(?:aws[_-]?)?secret[_-]?access[_-]?key|secret|token|passwd|password)\s*[:=]\s*['"]?([A-Za-z0-9_\-./+=]{8,})['"]?/gi,
    // Receives the effective label as an extra final argument from redact(),
    // so keepLabels / options.labels are honoured here too.
    replacement: (match, _value, _offset, _string, label) =>
      match.replace(/([:=]\s*['"]?)[A-Za-z0-9_\-./+=]{8,}(['"]?)/, `$1${label || '[API_KEY]'}$2`),
    spanGroup: 1,
  },
];

function validateOptions(options) {
  if (!options.only && !options.except && !options.labels) return;
  const patternNames = PATTERNS.map((pattern) => pattern.name);
  for (const option of ['only', 'except', 'labels']) {
    const validNames = option === 'labels' ? [...patternNames, ...SENSITIVE_KEYS.keys()] : patternNames;
    const valid = new Set(validNames);
    const names = option === 'labels' ? Object.keys(options.labels || {}) : options[option] || [];
    for (const name of names) {
      if (!valid.has(name)) {
        throw new RangeError(`Unknown name "${name}" in options.${option}. Valid names: ${validNames.join(', ')}`);
      }
    }
  }
}

function redact(input, options = {}) {
  validateOptions(options);
  if (input === null || input === undefined) return input;
  if (typeof input !== 'string') return input;

  const replacement = options.replacement || DEFAULT_REPLACEMENT;
  const enabled = new Set(options.only || PATTERNS.map((p) => p.name));
  const disabled = new Set(options.except || []);
  let out = input;

  for (const pattern of PATTERNS) {
    if (!enabled.has(pattern.name) || disabled.has(pattern.name)) continue;
    // Per-type label override, e.g. { labels: { email: '[E-MAIL]' } }.
    // keepLabels: false still wins over everything.
    const label =
      options.keepLabels === false
        ? replacement
        : (options.labels || {})[pattern.name] || pattern.label;
    if (typeof pattern.replacement === 'function') {
      // Function replacements receive the effective label as an extra
      // final argument, so they can honour keepLabels / options.labels.
      out = out.replace(pattern.regex, (...args) => pattern.replacement(...args, label));
    } else if (typeof pattern.replacement === 'string') {
      // String replacements carry the pattern's own label as a placeholder.
      out = out.replace(pattern.regex, pattern.replacement.split(pattern.label).join(label));
    } else if (pattern.labelFor) {
      // Patterns whose label depends on what matched (query param name,
      // auth scheme) and where only the secret part is replaced.
      // labelFor(match, groups) returns [textToKeep, labelForTheSecret].
      out = out.replace(pattern.regex, (match, ...groups) => {
        const [keep, matchLabel] = pattern.labelFor(match, groups);
        const effectiveLabel =
          options.keepLabels === false ? replacement : (options.labels || {})[pattern.name] || matchLabel;
        return keep + effectiveLabel;
      });
    } else if (pattern.validate) {
      out = out.replace(pattern.regex, (match) => (pattern.validate(match) ? label : match));
    } else {
      out = out.replace(pattern.regex, label);
    }
  }

  for (const custom of options.custom || []) {
    const regex = custom instanceof RegExp ? custom : new RegExp(custom.pattern, custom.flags || 'g');
    out = out.replace(regex, custom.replacement || replacement);
  }

  return out;
}

const DEFAULT_MAX_DEPTH = 100;

function redactObject(value, options = {}) {
  validateOptions(options);
  return redactObjectInternal(value, options, new Set(), 0);
}

// Internal worker for redactObject. `seen` holds only the ancestors of
// the value currently being walked (added before recursing, removed
// after), so a genuinely circular reference becomes '[Circular]' while
// the same object shared in two non-circular places is redacted twice.
// `depth` counts nesting levels; past `options.maxDepth` (default 100)
// the value is replaced with '[DEPTH_LIMIT]' instead of recursing until
// the stack overflows.
function redactObjectInternal(value, options, seen, depth) {
  if (typeof value === 'string') return redact(value, options);
  if (Array.isArray(value)) {
    if (seen.has(value)) return '[Circular]';
    if (depth > maxDepth(options)) return '[DEPTH_LIMIT]';
    seen.add(value);
    const out = value.map((item) => redactObjectInternal(item, options, seen, depth + 1));
    seen.delete(value);
    return out;
  }
  if (isPlainObject(value)) {
    if (seen.has(value)) return '[Circular]';
    if (depth > maxDepth(options)) return '[DEPTH_LIMIT]';
    seen.add(value);
    const out = {};
    for (const [key, val] of Object.entries(value)) {
      // A value stored under a sensitive key name is a secret, whatever
      // its type — replace it outright instead of recursing into it.
      const label = sensitiveKeyLabel(key, options);
      out[key] = label !== null ? label : redactObjectInternal(val, options, seen, depth + 1);
    }
    // Object.entries skips symbol keys, which used to drop those
    // properties entirely (#23). Carry enumerable symbol keys over with
    // the same rules as string keys: the symbol's description is checked
    // against the sensitive key names, so Symbol('password') redacts
    // outright, and any other value is recursed into as usual.
    // Non-enumerable properties are not copied, for symbol keys exactly
    // as for string keys.
    for (const sym of Object.getOwnPropertySymbols(value)) {
      if (!Object.prototype.propertyIsEnumerable.call(value, sym)) continue;
      const label = sym.description ? sensitiveKeyLabel(sym.description, options) : null;
      out[sym] = label !== null ? label : redactObjectInternal(value[sym], options, seen, depth + 1);
    }
    seen.delete(value);
    return out;
  }
  return value;
}

function maxDepth(options) {
  const limit = options.maxDepth;
  return typeof limit === 'number' && Number.isFinite(limit) && limit >= 0
    ? Math.floor(limit)
    : DEFAULT_MAX_DEPTH;
}

// Only plain objects (created with {} or Object.create(null)) are safe
// to rebuild key by key. Anything else — Date, RegExp, Buffer, class
// instances — keeps its own internal state, which Object.entries would
// not preserve, so it is passed through unchanged.
function isPlainObject(value) {
  if (!value || typeof value !== 'object') return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

// Key names whose values are always secrets. Matching is case-insensitive
// and ignores '_'/'-' separators, so `apiKey`, `api_key` and `API-KEY`
// all match. Contributors: extend this map to cover new key names.
const SENSITIVE_KEYS = new Map([
  ['password', '[PASSWORD]'],
  ['passwd', '[PASSWORD]'],
  ['pwd', '[PASSWORD]'],
  ['secret', '[SECRET]'],
  ['apikey', '[API_KEY]'],
  ['accesskey', '[API_KEY]'],
  ['token', '[TOKEN]'],
  ['auth', '[TOKEN]'],
  ['authorization', '[TOKEN]'],
  ['privatekey', '[PRIVATE_KEY]'],
  ['clientsecret', '[SECRET]'],
]);

function normalizeKeyName(key) {
  return String(key).toLowerCase().replace(/[_-]/g, '');
}

// Returns the replacement label for a sensitive key name, or null if the
// key is not sensitive. `options.sensitiveKeys` adds extra key names
// (matched the same way) that are replaced with '[REDACTED]'.
function sensitiveKeyLabel(key, options = {}) {
  const name = normalizeKeyName(key);
  if (SENSITIVE_KEYS.has(name)) {
    if (options.keepLabels === false) return options.replacement || DEFAULT_REPLACEMENT;
    // options.labels can also rename a key-based label, matched by the
    // (normalised) key name, e.g. { password: '[PWD]' }.
    if (options.labels && options.labels[name]) return options.labels[name];
    return SENSITIVE_KEYS.get(name);
  }
  const extra = (options.sensitiveKeys || []).map(normalizeKeyName);
  if (extra.includes(name)) return options.replacement || DEFAULT_REPLACEMENT;
  return null;
}

function findSensitive(input, options = {}) {
  validateOptions(options);
  if (typeof input !== 'string') return [];
  // Same enabled / disabled logic as redact(): `only` picks the patterns
  // to look for, `except` removes patterns from that set.
  const enabled = new Set(options.only || PATTERNS.map((p) => p.name));
  const disabled = new Set(options.except || []);
  const found = [];
  // Each finding is the secret span redact() replaces, not the whole match
  // (#68). A secret seen by two patterns — a connection-string password that
  // urlPassword also matches, a Sentry DSN key that email also matches — is
  // reported once, as the pattern that comes first in PATTERNS: redact()
  // runs patterns in that order, so the first one is the one that replaces it.
  const taken = [];
  for (const pattern of PATTERNS) {
    if (!enabled.has(pattern.name) || disabled.has(pattern.name)) continue;
    for (const finding of patternFindings(input, pattern, pattern.name)) {
      if (claimSpan(taken, finding.index, finding.index + finding.value.length)) found.push(finding);
    }
  }
  // Custom patterns are reported as type 'custom'. Like redact(), they are
  // applied regardless of only / except — they are the caller's own patterns,
  // not one of the built-in types. They report the whole match unless the
  // entry declares spanGroup / spanFor, and are never deduplicated against
  // the built-in findings.
  for (const custom of options.custom || []) {
    const regex =
      custom instanceof RegExp
        ? new RegExp(custom.source, custom.flags.includes('g') ? custom.flags : custom.flags + 'g')
        : new RegExp(custom.pattern, custom.flags || 'g');
    const spans = custom instanceof RegExp ? {} : { spanGroup: custom.spanGroup, spanFor: custom.spanFor };
    found.push(...patternFindings(input, { regex, ...spans }, 'custom'));
  }
  // Text order: sort by start position. Array.prototype.sort is stable, so
  // matches starting at the same index keep pattern order as the tie-break.
  found.sort((a, b) => a.index - b.index);
  return found;
}

// Every secret span `pattern` finds in `input`, as findings of type `type`.
function patternFindings(input, pattern, type) {
  // spanGroup needs the group's position, which the `d` flag provides.
  const wantIndices = pattern.spanGroup !== undefined && !pattern.regex.hasIndices;
  const regex = new RegExp(pattern.regex.source, pattern.regex.flags + (wantIndices ? 'd' : ''));
  const findings = [];
  let match;
  while ((match = regex.exec(input)) !== null) {
    if (match[0].length === 0) regex.lastIndex++;
    if (pattern.validate && !pattern.validate(match[0])) continue;
    for (const [start, end] of secretSpans(pattern, match)) {
      // An empty span has nothing to leak, so it is not reported.
      if (end <= start) continue;
      findings.push({ type, value: match[0].slice(start, end), index: match.index + start });
    }
  }
  return findings;
}

// The secret spans in one match, as [start, end] offsets into match[0]:
// - spanFor(match, groups) returns them directly (zero, one or more);
// - spanGroup: n is capture group n;
// - labelFor patterns keep a prefix and replace the rest of the match, so
//   the secret is everything after the kept text;
// - otherwise redact() replaces the whole match, and that is the span.
function secretSpans(pattern, match) {
  if (pattern.spanFor) return pattern.spanFor(match[0], match.slice(1));
  if (pattern.spanGroup !== undefined) {
    const group = match.indices[pattern.spanGroup];
    return group ? [[group[0] - match.index, group[1] - match.index]] : [];
  }
  if (pattern.labelFor) {
    const [keep] = pattern.labelFor(match[0], match.slice(1));
    return [[keep.length, match[0].length]];
  }
  return [[0, match[0].length]];
}

// Records the span [start, end) in `taken` and returns true, unless it shares
// a character with a span already there. `taken` stays sorted by start and
// its spans never overlap, so only the neighbours of the insertion point need
// checking.
function claimSpan(taken, start, end) {
  let lo = 0;
  let hi = taken.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (taken[mid][0] < start) lo = mid + 1;
    else hi = mid;
  }
  if (lo > 0 && taken[lo - 1][1] > start) return false;
  if (lo < taken.length && taken[lo][0] < end) return false;
  taken.splice(lo, 0, [start, end]);
  return true;
}

module.exports = { redact, redactObject, findSensitive, PATTERNS, SENSITIVE_KEYS };



