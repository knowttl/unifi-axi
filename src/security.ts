export class ToolError extends Error {
  constructor(readonly code: string, message: string) { super(message); }
}

export const REDACTED = '[REDACTED]';
const credentialKey = /^(?:api[-_]?key|authorization|token|accessToken|refreshToken|clientSecret|privateKey)$/i;
const vendorSecretKey = /^(?:password|passphrase)$/i;

// One forward scan per pattern keeps redaction linear on hostile responses.
export function redactPemBlocks(text: string, replace: (match: string) => string = () => REDACTED): string {
  const begin = '-----BEGIN ', end = '-----END ', label = /[^-]+-----/y;
  let result = '', last = 0;
  for (let start = text.indexOf(begin); start >= 0; start = text.indexOf(begin, last)) {
    let stop = -1;
    for (let close = text.indexOf(end, start + begin.length); close >= 0; close = text.indexOf(end, close + 1)) {
      label.lastIndex = close + end.length;
      if (label.test(text)) { stop = label.lastIndex; break; }
    }
    if (stop < 0) break;
    result += text.slice(last, start) + replace(text.slice(start, stop));
    last = stop;
  }
  return result + text.slice(last);
}

export function redactJwts(text: string, replace: (match: string) => string = () => REDACTED): string {
  return text.replace(/\beyJ[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)?/g, (run, rest?: string) => rest === undefined ? run : replace(run));
}

// Reads put this marker where a vendor secret was hidden, so output can say so only when one really was.
export class HiddenVendorSecret {
  toJSON(): string { return REDACTED; }
}
export const hideVendorSecret = (): HiddenVendorSecret => new HiddenVendorSecret();

const MIN_ENCODED_SECRET = 8;

// A form to find in text. Its percent escapes match with their hex digits in
// any case, every other character exactly. The search looks for the longest
// part without such digits, so the text itself is never rewritten to match.
type Form = { text: string; anyCase: Set<number>; anchor: string; offset: number };

const compiled = new Map<string, Form>();
function compileForm(text: string): Form {
  const known = compiled.get(text);
  if (known) return known;
  const anyCase = new Set<number>();
  for (const { index } of text.matchAll(/%[0-9a-f]{2}/gi)) {
    for (const at of [index + 1, index + 2]) if (/[a-f]/i.test(text[at]!)) anyCase.add(at);
  }
  let offset = 0, length = 0;
  for (let start = 0, at = 0; at <= text.length; at++) {
    if (at < text.length && !anyCase.has(at)) continue;
    if (at - start > length) { offset = start; length = at - start; }
    start = at + 1;
  }
  const form = { text, anyCase, anchor: text.slice(offset, offset + length), offset };
  compiled.set(text, form);
  return form;
}

// Whether the form stands at this place in the text.
function formAt(text: string, at: number, form: Form): boolean {
  if (at < 0 || at + form.text.length > text.length) return false;
  for (let index = 0; index < form.text.length; index++) {
    const found = text[at + index]!, wanted = form.text[index]!;
    if (found !== wanted && !(form.anyCase.has(index) && found.toLowerCase() === wanted.toLowerCase())) return false;
  }
  return true;
}

function indexOfForm(text: string, form: Form, from: number): number {
  for (let at = text.indexOf(form.anchor, from + form.offset); at !== -1; at = text.indexOf(form.anchor, at + 1)) {
    if (formAt(text, at - form.offset, form)) return at - form.offset;
  }
  return -1;
}

// Replaces one form, left to right. A random credential fails the comparison
// within a few characters, so only a form that repeats itself costs more time.
function replaceForm(text: string, form: string, replacement: string): string {
  if (!form.includes('%')) return text.split(form).join(replacement);
  const wanted = compileForm(form);
  let result = '', from = 0;
  for (let at = indexOfForm(text, wanted, 0); at !== -1; at = indexOfForm(text, wanted, from)) {
    result += text.slice(from, at) + replacement;
    from = at + form.length;
  }
  return result + text.slice(from);
}

export class Redactor {
  private readonly values = new Set<string>();
  private readonly laterValues = new Set<string>();
  private sorted: string[] = [];
  private sortedLater: string[] = [];
  private vendorSecrets = false;
  private hidden = false;
  private earlierNotice = false;

  register(secret: string): void {
    const forms = [secret, JSON.stringify(secret).slice(1, -1)], later: string[] = [];
    try {
      const encoded = encodeURIComponent(secret);
      forms.push(encoded);
      later.push(encodeURIComponent(encoded), new URLSearchParams({ secret }).toString().slice('secret='.length));
    } catch { /* A lone surrogate has no URL encoding. */ }
    if (secret.length >= MIN_ENCODED_SECRET) {
      const bytes = Buffer.from(secret);
      // Each of the three byte alignments gives a stable core inside longer base64 text.
      for (const offset of [0, 1, 2]) {
        const core = Buffer.concat([Buffer.alloc(offset), bytes]).toString('base64')
          .slice(Math.ceil(offset * 8 / 6), Math.floor((offset + bytes.length) * 8 / 6));
        later.push(core, core.replaceAll('+', '-').replaceAll('/', '_'));
      }
    }
    for (const value of forms) if (value) this.values.add(value);
    for (const value of later) if (value && !this.values.has(value)) this.laterValues.add(value);
    this.sorted = [...this.values].sort((a, b) => b.length - a.length);
    this.sortedLater = [...this.laterValues].sort((a, b) => b.length - a.length);
  }

  // The stored API key stays redacted through text() even when vendor secrets are shown.
  showVendorSecrets(): void { this.vendorSecrets = true; }

  // A hosted run without the switch keeps the earlier notice, which only a hidden string raised.
  keepEarlierNotice(): void { this.earlierNotice = true; }

  // True when the last payload() hid a vendor secret that the showSecrets switch would show.
  get vendorSecretsHidden(): boolean { return this.hidden; }

  text(text: string): string { return this.hide(text, text => text); }

  // The base64 and twice encoded forms go last. Their mark in or next to a JWT would stop its pattern from hiding all of it.
  private hide(text: string, patterns: (text: string) => string): string {
    for (const value of this.sorted) text = replaceForm(text, value, REDACTED);
    text = patterns(text);
    for (const value of this.sortedLater) text = replaceForm(text, value, REDACTED);
    return text;
  }

  payload(value: unknown): unknown {
    this.hidden = false;
    return this.redact(value);
  }

  private redact(value: unknown): unknown {
    if (value instanceof HiddenVendorSecret) {
      this.hidden = true;
      return REDACTED;
    }
    if (typeof value === 'string') return this.hide(value, text => redactJwts(redactPemBlocks(text))
      .replace(/(?:AccountKey|sig)=[^\s;&]+/gi, REDACTED));
    if (Array.isArray(value)) return value.map(item => this.redact(item));
    if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([key, item]) => {
      if (credentialKey.test(key)) return [key, REDACTED];
      if (!this.vendorSecrets && vendorSecretKey.test(key)) {
        if (typeof item === 'string' || item instanceof HiddenVendorSecret
          || !this.earlierNotice && item !== null && item !== undefined) this.hidden = true;
        return [key, REDACTED];
      }
      return [key, this.redact(item)];
    }));
    return value;
  }
}
