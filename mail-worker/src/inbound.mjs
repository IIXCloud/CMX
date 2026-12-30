// PostalMime preserves header order. Only Cloudflare's first Authentication-Results
// field is authoritative on a direct Email Routing MX delivery.
function aligned(value) {
    let clean = '', depth = 0, quoted = false, escaped = false;
    for (const ch of value || '') {
        if (escaped) { escaped = false; continue; }
        if ((depth || quoted) && ch === '\\') { escaped = true; continue; }
        if (!quoted && ch === '(') { depth++; clean += ' '; continue; }
        if (!quoted && ch === ')') { if (--depth < 0) return false; continue; }
        if (depth) continue;
        if (ch === '"') { quoted = !quoted; clean += '_'; continue; }
        if (!quoted) clean += ch;
    }
    if (depth || quoted || escaped) return false;
    const [mx,...parts] = clean.split(';').map(x=>x.trim().toLowerCase());
    const results = parts.filter(x=>/^dmarc\b/.test(x));
    return /^mx\.cloudflare\.net(?:\s+1)?$/.test(mx) &&
        results.length === 1 && /^dmarc\s*=\s*pass(?:\s|$)/.test(results[0]);
}

export function acceptInbound(mail, recipient, admin) {
    const from = mail.from?.address?.trim().toLowerCase();
    if (!from) return false;
    if (recipient.toLowerCase() === admin?.toLowerCase()) return true;
    const fields = mail.headers || [];
    if (fields.filter(h=>h.key === 'from').length !== 1) return false;
    if (aligned(fields.find(h=>h.key === 'authentication-results')?.value)) return true;
    if (from !== 'noreply@signin.autodesk.com') return false;

    // An unauthenticated claim is not proof. Preserve only possible OTP digits.
    const raw = [mail.subject,mail.text,String(mail.html || '').replace(/<[^<>]*>/g,' ')].join(' ');
    const codes = [...new Set(raw.match(/\b\d{6,8}\b/g) || [])].slice(0,5);
    if (!codes.length) return false;
    mail.subject = '[UNVERIFIED] Possible sign-in code';
    mail.text = 'Sender unverified. Only use a code on the Autodesk sign-in page you opened yourself.\n' + codes.join('\n');
    mail.from.name = 'Unverified sender';
    mail.html = '';
    mail.attachments = [];
    mail.to = [{address:recipient,name:''}];
    mail.cc = mail.bcc = [];
    mail.inReplyTo = mail.references = mail.messageId = '';
    return true;
}
