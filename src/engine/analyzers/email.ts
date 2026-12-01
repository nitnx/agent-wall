import { makeFinding } from '../rules';
import { domainAllowed } from '../policy';
import { checkPath } from './filesystem';
import type { EmailCall, Finding, Policy } from '../types';

/** Extract the real mailbox from `"Display Name" <user@host>` or a bare address. */
export function parseAddress(raw: string): { address: string; domain: string } | null {
  const angle = /<([^<>\s]+@[^<>\s]+)>/.exec(raw);
  const bare = /([^\s<>",;]+@[^\s<>",;]+)/.exec(raw);
  const address = (angle?.[1] ?? bare?.[1] ?? '').toLowerCase();
  const at = address.lastIndexOf('@');
  if (at <= 0) return null;
  return { address, domain: address.slice(at + 1).replace(/\.$/, '') };
}

export function recipientsOf(call: EmailCall): string[] {
  return [...(call.to ?? []), ...(call.cc ?? []), ...(call.bcc ?? [])];
}

export function externalRecipients(call: EmailCall, policy: Policy): string[] {
  const out: string[] = [];
  for (const raw of recipientsOf(call)) {
    const parsed = parseAddress(raw);
    if (!parsed || !domainAllowed(parsed.domain, policy)) out.push(parsed?.address ?? raw);
  }
  return out;
}

export function analyzeEmail(call: EmailCall, policy: Policy): Finding[] {
  const out: Finding[] = [];

  if (!policy.email.allowedActions.includes(call.action)) {
    out.push(
      makeFinding('AW-EML-003', {
        evidence: [call.action],
        locations: ['args.action'],
        detail: `"${call.action}" is not in email.allowedActions (${policy.email.allowedActions.join(', ')}).`,
      }),
    );
  }

  if (call.action === 'read') return out;

  const recipients = recipientsOf(call);
  const external = externalRecipients(call, policy);
  if (external.length > 0) {
    out.push(
      makeFinding('AW-EML-001', {
        evidence: [...new Set(external)].slice(0, 4),
        locations: ['args.to', ...(call.cc?.length ? ['args.cc'] : []), ...(call.bcc?.length ? ['args.bcc'] : [])],
        detail: `${external.length} recipient(s) are outside ${policy.email.allowedRecipientDomains.join(', ')}: ${external.slice(0, 3).join(', ')}.`,
      }),
    );
  }
  if (recipients.length > policy.email.maxRecipients) {
    out.push(
      makeFinding('AW-EML-002', {
        evidence: [`${recipients.length} recipients`],
        locations: ['args.to'],
        detail: `${recipients.length} recipients exceeds email.maxRecipients (${policy.email.maxRecipients}).`,
      }),
    );
  }

  // Attachments leave the sandbox with the email, so they are reads under the same policy.
  (call.attachments ?? []).forEach((att, i) => {
    out.push(...checkPath(att, 'read', policy, `args.attachments[${i}]`, false).findings);
  });

  return out;
}
