import type { SsoProvider, SsoProviderFactory } from './types.js';
import { trustedHeaderProvider } from './trusted-header.js';

export type { SsoIdentity, SsoProvider, SsoRequest } from './types.js';

/** Add an engine = one file + one line here (e.g. a future native OIDC provider). */
const PROVIDERS: Record<string, SsoProviderFactory> = {
  'trusted-header': trustedHeaderProvider,
};

export interface SsoConfig {
  provider: string;
  /** Group whose first login becomes the owner (admin) when no users exist yet. */
  adminGroup: string;
  /** If set, only members of this group get auto-login/auto-provisioning. */
  allowedGroup: string;
  /** Optional: each new SSO user gets <userRoot>/<username> as their only folder. */
  userRoot: string;
  /** Sandbox tier for auto-provisioned users. */
  userSandbox: 'read-only' | 'workspace-write';
  options: Record<string, string>;
}

export function loadSsoConfig(env: Record<string, string | undefined>): SsoConfig | undefined {
  const provider = (env.MCP_SSO_PROVIDER ?? '').trim();
  if (provider === '') return undefined;
  const options: Record<string, string> = {};
  for (const [k, v] of Object.entries(env)) {
    if (k.startsWith('MCP_SSO_') && v !== undefined) options[k.slice(8).toLowerCase()] = v.trim();
  }
  return { provider, adminGroup: options.admin_group || 'admins', allowedGroup: options.allowed_group || '',
    userRoot: options.user_root || '', userSandbox: options.user_sandbox === 'read-only' ? 'read-only' : 'workspace-write', options };
}

export function createSsoProvider(cfg: SsoConfig): SsoProvider {
  const factory = PROVIDERS[cfg.provider];
  if (!factory) throw new Error(`MCP_SSO_PROVIDER=${cfg.provider}: unknown provider (have: ${Object.keys(PROVIDERS).join(', ')})`);
  return factory(cfg.options);
}
