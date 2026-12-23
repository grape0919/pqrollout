// Who issues the tokens a site handles? A verifier of someone else's tokens
// (Google, Microsoft, a partner) can only change when that issuer does, so the
// stage gate must not hold it to the project's own stage.
//
// Recognition is deliberately narrow: only the issuer expression and URLs at or
// near the call are used, never the file path. A site wrongly marked external
// would be let off the gate, so when in doubt it stays internal.
import type { Site } from './analyze.ts';

export interface External {
  name: string;
  /** What the decision rests on, shown to the user. */
  basis: string;
}

// Tested, not extracted: no leading `[a-z0-9-]+`, which would make a long run of such characters
// take quadratic time.
const KNOWN: { name: string; pattern: RegExp }[] = [
  { name: 'Google', pattern: /accounts\.google\.com|googleapis\.com|securetoken\.google\.com|(^|[^a-z])google([^a-z]|$)/i },
  { name: 'Microsoft', pattern: /login\.microsoftonline\.com|sts\.windows\.net|botframework\.com|(^|[^a-z])(microsoft|teams|azure|entra|bot_?connector)([^a-z]|$)/i },
  { name: 'Apple', pattern: /appleid\.apple\.com|(^|[^a-z])apple([^a-z]|$)/i },
  { name: 'GitHub', pattern: /token\.actions\.githubusercontent\.com|(^|[^a-z])github([^a-z]|$)/i },
  // Also by name: the tenant domain usually comes from AUTH0_DOMAIN (redwood's auth0 decoder).
  { name: 'Auth0', pattern: /[a-z0-9-]\.auth0\.com|(^|[^a-z])auth0([^a-z]|$)/i },
  { name: 'Okta', pattern: /[a-z0-9-]\.okta(preview)?\.com/i },
  { name: 'Amazon Cognito', pattern: /cognito-idp\.[a-z0-9-]+\.amazonaws\.com/i },
  { name: 'Facebook', pattern: /(^|[./])facebook\.com|(^|[^a-z])facebook([^a-z]|$)/i },
  { name: 'Slack', pattern: /slack\.com\/openid|(^|[^a-z])slack([^a-z]|$)/i },
  { name: 'Cloudflare Access', pattern: /\.cloudflareaccess\.com|\/cdn-cgi\/access\/certs/i },
  { name: 'Salesforce', pattern: /salesforce\.com/i },
];

const match = (text: string) => KNOWN.find((k) => k.pattern.test(text));

export interface IssuerRule {
  name: string;
  paths: string[];
}

export interface IssuerConfig {
  /** Sites under these paths handle tokens of an issuer outside the project. */
  external?: IssuerRule[];
  /** Sites under these paths are the project's own, whatever was recognised. */
  internal?: string[];
}

/** Minimal glob: `**` any path, `*` any run within a segment. */
export function globToRegExp(glob: string): RegExp {
  const esc = glob.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  const body = esc.replace(/\*\*\/?/g, '\u0000').replace(/\*/g, '[^/]*').replace(/\u0000/g, '.*');
  return new RegExp(`^${body}$`);
}

export function externalIssuerOf(site: Site, config: IssuerConfig = {}): External | undefined {
  if (config.internal?.some((g) => globToRegExp(g).test(site.file))) return undefined;
  for (const rule of config.external ?? []) {
    const hit = rule.paths.find((g) => globToRegExp(g).test(site.file));
    if (hit) return { name: rule.name, basis: `configured path ${hit}` };
  }
  // A signer's `iss` is its own client or app id, which says nothing about who receives
  // the token. Only a verifier's issuer names the other party.
  const issuer = site.role === 'sign' ? undefined : site.issuer;
  if (issuer) {
    const k = match(issuer);
    if (k) return { name: k.name, basis: `issuer ${issuer.slice(0, 60)}` };
  }
  for (const url of site.urls ?? []) {
    const k = match(url);
    if (k) return { name: k.name, basis: `URL ${url.slice(0, 60)}` };
  }
  // A site with no issuer of its own (a signer, or a verifier whose options are
  // elsewhere) in a file whose every URL belongs to one known provider.
  if (!issuer && site.fileUrls?.length) {
    const names = new Set(site.fileUrls.map((u) => match(u)?.name));
    if (names.size === 1 && !names.has(undefined)) {
      return { name: [...names][0]!, basis: `every URL in the file (${site.fileUrls[0]!.slice(0, 50)})` };
    }
  }
  return undefined;
}
