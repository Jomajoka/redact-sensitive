export interface RedactOptions {
  replacement?: string;
  /** Pattern names to include. Unknown names throw RangeError. */
  only?: string[];
  /** Pattern names to exclude. Unknown names throw RangeError. */
  except?: string[];
  keepLabels?: boolean;
  /** Replacement labels, keyed by pattern name or normalized sensitive key name. For example, `{ email: '[E-MAIL]' }`. Unknown names throw RangeError. `keepLabels: false` still wins over these. */
  labels?: Record<string, string>;
  /**
   * Extra patterns of your own. `findSensitive()` reports a custom match as a
   * whole unless the entry declares `spanGroup` or `spanFor` (see
   * `RedactPattern`) to report only the secret part of it.
   */
  custom?: Array<{
    pattern: string | RegExp;
    flags?: string;
    replacement?: string;
    spanGroup?: number;
    spanFor?: (match: string, groups: string[]) => Array<[number, number]>;
  }>;
  /** Extra object key names whose values redactObject should replace outright. */
  sensitiveKeys?: string[];
  /** Maximum nesting depth redactObject recurses into (default 100). Deeper values are replaced with '[DEPTH_LIMIT]' instead of throwing. */
  maxDepth?: number;
}

export interface SensitiveMatch {
  type: string;
  value: string;
  /** Start position of `value` (the secret part of the match) in the input text. */
  index: number;
}

/** Default sensitive key names (normalised, lower-case) mapped to their label. */
export const SENSITIVE_KEYS: Map<string, string>;

/**
 * One built-in redaction pattern. `name` is the stable identifier used by
 * `options.only` / `options.except` / `options.labels`, `label` is the
 * default replacement text, and `regex` is the pattern to match.
 * The optional members cover the specialised entries:
 * - `replacement`: a string with `$1`-style back-references, or a function
 *   like a `String.replace` callback (it receives the effective label as an
 *   extra final argument).
 * - `labelFor`: for patterns whose label depends on what matched (e.g. the
 *   URL query parameter name, or the auth scheme); returns
 *   `[textToKeep, labelForTheSecret]`.
 * - `validate`: an extra check on a match; only validated matches are redacted.
 * - `spanGroup` / `spanFor`: for patterns that redact only part of a match,
 *   the secret part `findSensitive()` reports. `spanGroup` is a capture group
 *   number; `spanFor` returns `[start, end]` offsets into the match, one per
 *   secret (none if there is nothing to redact). A `labelFor` pattern needs
 *   neither: its secret is everything after the kept text. Without any of
 *   these, the whole match is the secret.
 */
export interface RedactPattern {
  name: string;
  label: string;
  regex: RegExp;
  replacement?: string | ((...args: any[]) => string);
  labelFor?: (match: string, groups: string[]) => [string, string];
  validate?: (match: string) => boolean;
  spanGroup?: number;
  spanFor?: (match: string, groups: string[]) => Array<[number, number]>;
}

/** The built-in patterns, in the order they are applied. */
export const PATTERNS: RedactPattern[];

export function redact(input: string, options?: RedactOptions): string;
export function redactObject<T>(value: T, options?: RedactOptions): T;
/** Each result is the part of the text `redact()` would replace. A secret matched by two built-in patterns is reported once, as the pattern that runs first. Results are sorted by position in the text. `options.only` / `options.except` / `options.custom` work the same way as in `redact()`. */
export function findSensitive(input: string, options?: RedactOptions): SensitiveMatch[];
