export class ToolError extends Error {
  constructor(readonly code: string, message: string) { super(message); }
}

export const REDACTED = '[REDACTED]';
const credentialKey = /^(?:api[-_]?key|authorization|token|accessToken|refreshToken|clientSecret|privateKey)$/i;
const vendorSecretKey = /^(?:password|passphrase)$/i;
// Fields that hold a secret. The controller prefixes most of its own with x_.
export const secretKeyPattern = /^x_|private_?key|preshared_?key|pre_shared_key|password|passphrase|token|secret|api[-_]?key|^openvpn_configuration$|^wireguard_client_configuration_file$/i;

// One forward scan per pattern keeps redaction linear on hostile responses.
export function redactPemBlocks(text: string, replace: (match: string, at: number) => string = () => REDACTED): string {
  const begin = '-----BEGIN ', end = '-----END ', label = /[^-]+-----/y;
  let result = '', last = 0;
  for (let start = text.indexOf(begin); start >= 0; start = text.indexOf(begin, last)) {
    let stop = -1;
    for (let close = text.indexOf(end, start + begin.length); close >= 0; close = text.indexOf(end, close + 1)) {
      label.lastIndex = close + end.length;
      if (label.test(text)) { stop = label.lastIndex; break; }
    }
    if (stop < 0) break;
    result += text.slice(last, start) + replace(text.slice(start, stop), start);
    last = stop;
  }
  return result + text.slice(last);
}

export function redactJwts(text: string, replace: (match: string, at: number) => string = () => REDACTED): string {
  return text.replace(/\beyJ[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)?/g, (run, rest: string | undefined, at: number) => rest === undefined ? run : replace(run, at));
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

type Add = (from: number, to: number) => void;

// Reports every place of one form, also where it overlaps itself. A random credential fails the comparison
// within a few characters, so only a form that repeats itself costs more time.
function findForm(text: string, form: string, add: Add): void {
  const wanted = compileForm(form);
  for (let at = indexOfForm(text, wanted, 0); at !== -1; at = indexOfForm(text, wanted, at + 1)) add(at, at + form.length);
}

// Blanks keep the length of the text, so every place found in a blanked copy is a place in the original.
const blank = (match: string): string => '['.repeat(match.length);

function findPatterns(text: string, add: Add): void {
  const found = (match: string, at: number): string => { add(at, at + match.length); return blank(match); };
  redactJwts(redactPemBlocks(text, found), found).replace(/(?:AccountKey|sig)=[^\s;&]+/gi, found);
}

// Replaces each range once. Ranges that overlap become one.
function replaceRanges(text: string, ranges: [number, number][], replace: (match: string) => string): string {
  let result = '', last = 0, from = -1, to = -1;
  const flush = (): void => { if (to > from) { result += text.slice(last, from) + replace(text.slice(from, to)); last = to; } };
  for (const [start, end] of ranges.sort((a, b) => a[0] - b[0])) {
    if (start < to) { to = Math.max(to, end); continue; }
    flush();
    [from, to] = [start, end];
  }
  flush();
  return result + text.slice(last);
}

export class Redactor {
  private readonly values = new Set<string>();
  private readonly formerValues = new Set<string>();
  private former: string[] = [];
  private vendorSecrets = false;
  private hidden = false;
  private earlierNotice = false;

  register(secret: string): void {
    const former = [secret, JSON.stringify(secret).slice(1, -1)], forms: string[] = [];
    try {
      const encoded = encodeURIComponent(secret);
      former.push(encoded);
      forms.push(encodeURIComponent(encoded), new URLSearchParams({ secret }).toString().slice('secret='.length));
    } catch { /* A lone surrogate has no URL encoding. */ }
    if (secret.length >= MIN_ENCODED_SECRET) {
      const bytes = Buffer.from(secret);
      // Each of the three byte alignments gives a stable core inside longer base64 text.
      for (const offset of [0, 1, 2]) {
        const core = Buffer.concat([Buffer.alloc(offset), bytes]).toString('base64')
          .slice(Math.ceil(offset * 8 / 6), Math.floor((offset + bytes.length) * 8 / 6));
        forms.push(core, core.replaceAll('+', '-').replaceAll('/', '_'));
      }
    }
    for (const value of former) if (value) { this.formerValues.add(value); this.values.add(value); }
    for (const value of forms) if (value) this.values.add(value);
    this.former = [...this.formerValues].sort((a, b) => b.length - a.length);
  }

  // The stored API key stays redacted through text() even when vendor secrets are shown.
  showVendorSecrets(): void { this.vendorSecrets = true; }

  get showsVendorSecrets(): boolean { return this.vendorSecrets; }

  // A hosted run without the switch keeps the earlier notice, which only a hidden string raised.
  keepEarlierNotice(): void { this.earlierNotice = true; }

  // True when the last payload() hid a vendor secret that the showSecrets switch would show.
  get vendorSecretsHidden(): boolean { return this.hidden; }

  text(text: string): string { return this.hide(text, false); }

  // Everything is found in the original text and replaced once, so hiding one part never uncovers another.
  // The patterns also run on copies with the credential blanked, as in 0.1 (its three exact forms) and with every
  // form, because a credential next to a JWT can keep the pattern from matching.
  private hide(text: string, patterns: boolean): string {
    const ranges: [number, number][] = [];
    const add = (from: number, to: number): void => { ranges.push([from, to]); };
    for (const value of this.values) findForm(text, value, add);
    if (patterns) {
      let former = text;
      for (const value of this.former) former = former.split(value).join(blank(value));
      for (const copy of new Set([text, former, replaceRanges(text, [...ranges], blank)])) findPatterns(copy, add);
    }
    return ranges.length ? replaceRanges(text, ranges, () => REDACTED) : text;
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
    if (typeof value === 'string') return this.hide(value, true);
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
