// Verify the Access application token even if an alternate Worker route is enabled.
let certs;
function decode(value) {
    return Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
}
const parse = value => JSON.parse(new TextDecoder().decode(decode(value)));
export async function allowed(req, env) {
    try {
        const url = new URL(req.url);
        if (url.protocol !== 'https:' || url.host !== env.CMX_HOST) return false;
        if (env.CMX_AUTH === 'mtls') {
            // Only edge-provided metadata is authoritative. Never accept client headers.
            const cert = req.cf?.tlsClientAuth;
            if (cert?.certPresented !== '1' || cert.certVerified !== 'SUCCESS' ||
                cert.certRevoked !== '0') return false;
            const normalize = value => value.trim().replaceAll(':', '').toLowerCase();
            const fingerprint = normalize(cert.certFingerprintSHA256);
            return /^[a-f0-9]{64}$/.test(fingerprint) &&
                env.CMX_CERTS.split(',').map(normalize).includes(fingerprint);
        }
        if (env.CMX_AUTH && env.CMX_AUTH !== 'access') return false;
        if (!/^[a-z0-9-]+$/.test(env.CMX_TEAM || '') || !env.CMX_AUD) return false;
        const issuer = 'https://' + env.CMX_TEAM + '.cloudflareaccess.com';
        const parts = req.headers.get('Cf-Access-Jwt-Assertion')?.split('.');
        if (parts?.length !== 3) return false;
        const [head, body, sig] = parts;
        const {alg,kid} = parse(head);
        if (alg !== 'RS256' || !kid) return false;
        if (!certs || certs.issuer !== issuer || certs.until <= Date.now()) {
            const response = await fetch(issuer + '/cdn-cgi/access/certs', {redirect:'error'});
            if (!response.ok) return false;
            certs = {issuer, keys:(await response.json()).keys, until:Date.now()+300000};
        }
        const jwk = certs.keys.find(k => k.kid === kid && k.kty === 'RSA');
        if (!jwk) return false;
        const key = await crypto.subtle.importKey('jwk', jwk,
            {name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'}, false, ['verify']);
        if (!await crypto.subtle.verify('RSASSA-PKCS1-v1_5',key,decode(sig),
            new TextEncoder().encode(head+'.'+body))) return false;
        const token = parse(body);
        const now = Date.now()/1000;
        return token.iss === issuer && token.type === 'app' && !!token.email &&
            [token.aud].flat().includes(env.CMX_AUD) && Number.isFinite(token.exp) &&
            token.exp > now && (token.nbf === undefined || token.nbf <= now);
    } catch {
        return false;
    }
}
