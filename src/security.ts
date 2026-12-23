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

export class Redactor {
  private readonly values = new Set<string>();
  private sorted: string[] = [];
  private vendorSecrets = false;
  private hidden = false;

  register(secret: string): void {
    const forms = [secret, JSON.stringify(secret).slice(1, -1)];
    try {
      const encoded = encodeURIComponent(secret);
      forms.push(encoded, encodeURIComponent(encoded), new URLSearchParams({ secret }).toString().slice('secret='.length));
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
    for (const value of forms) if (value) this.values.add(value);
    this.sorted = [...this.values].sort((a, b) => b.length - a.length);
  }

  // The stored API key stays redacted through text() even when vendor secrets are shown.
  showVendorSecrets(): void { this.vendorSecrets = true; }

  // True when the last payload() hid a vendor secret that the showSecrets switch would show.
  get vendorSecretsHidden(): boolean { return this.hidden; }

  text(text: string): string {
    for (const value of this.sorted) text = text.split(value).join(REDACTED);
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
    if (typeof value === 'string') return redactJwts(redactPemBlocks(this.text(value)))
      .replace(/(?:AccountKey|sig)=[^\s;&]+/gi, REDACTED);
    if (Array.isArray(value)) return value.map(item => this.redact(item));
    if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([key, item]) => {
      if (credentialKey.test(key)) return [key, REDACTED];
      if (!this.vendorSecrets && vendorSecretKey.test(key)) {
        if (typeof item === 'string' || item instanceof HiddenVendorSecret) this.hidden = true;
        return [key, REDACTED];
      }
      return [key, this.redact(item)];
    }));
    return value;
  }
}
