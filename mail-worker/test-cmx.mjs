import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {maintain,usage} from './src/retention.mjs';
import {allowed} from './src/access.mjs';

function fixture() {
    const db = new DatabaseSync(':memory:');
    db.exec(`CREATE TABLE email(email_id INTEGER PRIMARY KEY, type INTEGER, create_time TEXT);
        CREATE TABLE attachments(email_id INTEGER, key TEXT, size INTEGER);
        INSERT INTO email VALUES(1,1,datetime('now','-3 days')), (2,0,datetime('now','-24 hours')),
        (3,0,datetime('now','-2 hours')), (4,0,datetime('now','-1 hour')), (5,0,datetime('now'));
        INSERT INTO attachments VALUES(4,'a',25);`);
    const env = {CMX_RETENTION:'24h-80', db:{prepare(sql) {
        const stmt = db.prepare(sql);
        let args=[];
        return {bind(...a){args=a; return this}, run:()=>stmt.run(...args),
            all:()=>({results:stmt.all(...args),meta:{size_after:1000}})};
    }}};
    const removed=[];
    const service = {async physicsDelete(c,{emailIds}) {
        for (const id of emailIds.split(',').map(Number)) {
            db.prepare('DELETE FROM email WHERE email_id=?').run(id);
            removed.push(id);
        }
    }};
    return {env,removed,service};
}
test('disabled by default, then expires received mail only',async()=>{
    const {env,service,removed}=fixture();
    await maintain({...env,CMX_RETENTION:''},service);
    assert.deepEqual(removed,[]);
    await maintain(env,service);
    assert.deepEqual(removed,[2]);
});
test('80% triggers, 60% stops',async()=>{
    const {env,service,removed}=fixture();
    const sizes=[400,350,300];
    await maintain(env,service,()=>[sizes.shift()*1e6,0]);
    assert.deepEqual(removed,[2,3,4]);
});
test('object pressure skips messages without files',async()=>{
    const {env,service,removed}=fixture();
    await maintain(env,service,()=>[1,removed.includes(4)?6e8:8e8]);
    assert.deepEqual(removed,[2,4]);
});
test('stalled reclamation pauses even across runs',async()=>{
    const {env,service,removed}=fixture();
    for(let i=0;i<2;i++) await maintain(env,service,()=>[400e6,0]);
    assert.deepEqual(removed,[2,3]);
});
test('KV estimate counts a shared attachment only once',async()=>{
    const {env}=fixture();
    env.db.prepare("INSERT INTO attachments VALUES(5,'a',25),(5,'b',12)").run();
    assert.deepEqual(await usage(env),[1000,37]);
});
test('device mode accepts only an approved valid certificate on this host',async()=>{
    const fingerprint='ab'.repeat(32);
    const env={CMX_AUTH:'mtls', CMX_HOST:'mail.example.org',
        CMX_CERTS:'cd'.repeat(32)+', '+Array(32).fill('AB').join(':')};
    const cert={certVerified:'SUCCESS',certPresented:'1',certRevoked:'0',
        certFingerprintSHA256:fingerprint};
    const req={url:'https://mail.example.org/',cf:{tlsClientAuth:cert}};
    assert.equal(await allowed(req,env),true);
    for (const patch of [{certPresented:'0'},{certVerified:'NONE'},{certRevoked:'1'},
        {certFingerprintSHA256:'12'.repeat(32)},{certFingerprintSHA256:''}])
        assert.equal(await allowed({...req,cf:{tlsClientAuth:{...cert,...patch}}},env),false);
    assert.equal(await allowed(req,{...env,CMX_CERTS:''}),false);
    assert.equal(await allowed(req,{...env,CMX_AUTH:'unknown'}),false);
    assert.equal(await allowed(req,{...env,CMX_HOST:'elsewhere.example.org'}),false);
    assert.equal(await allowed(new Request(req.url,{headers:{'Client-Cert':fingerprint}}),env),false);
});
test('Access checks signature, issuer, audience, expiry and host',async t=>{
    const env={CMX_TEAM:'demo',CMX_HOST:'mail.example.org',CMX_AUD:'example'};
    const pair=await crypto.subtle.generateKey({name:'RSASSA-PKCS1-v1_5',modulusLength:2048,
        publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify']);
    const key=await crypto.subtle.exportKey('jwk',pair.publicKey);
    t.mock.method(globalThis,'fetch',async()=>Response.json({keys:[{...key,kid:'1'}]}));
    const encode=x=>Buffer.from(JSON.stringify(x)).toString('base64url');
    const claims={email:'user@example.org',iss:'https://demo.cloudflareaccess.com',aud:['example'],
        type:'app',exp:Date.now()/1000+300};
    async function request(extra={},bad=false){
        const body=encode({alg:'RS256',kid:'1'})+'.'+encode({...claims,...extra});
        const sig=await crypto.subtle.sign('RSASSA-PKCS1-v1_5',pair.privateKey,Buffer.from(body));
        return new Request('https://mail.example.org/',{headers:{'Cf-Access-Jwt-Assertion':
            body+'.'+(bad?'AAAA':Buffer.from(sig).toString('base64url'))}});
    }
    assert.equal(await allowed(await request(),env),true);
    for(const extra of [{aud:['other']},{exp:2},{iss:'invalid'},{type:'service'}])
        assert.equal(await allowed(await request(extra),env),false);
    assert.equal(await allowed(await request({},true),env),false);
    assert.equal(await allowed(await request(),{...env,CMX_HOST:'other'}),false);
    assert.equal(await allowed(new Request('https://mail.example.org'),env),false);
});

import {acceptInbound} from './src/inbound.mjs';
test('authenticated senders, forged results and admin isolation',()=>{
    const make=(...results)=>({from:{address:'a@example.org'},headers:[{key:'from'},...results.map(value=>({key:'authentication-results',value}))]});
    const pass='mx.cloudflare.net; spf=pass; dmarc=pass header.from=example.org';
    assert.ok(acceptInbound(make(pass),'one','admin'));
    for (const bad of ['mx.cloudflare.net; dmarc=fail','other; dmarc=pass','mx.cloudflare.net; spf=pass (x; dmarc=pass )','mx.cloudflare.net; spf=pass reason="x; dmarc=pass "']){
        assert.equal(acceptInbound(make(bad,pass),'one','admin'),false);
    }
    assert.ok(acceptInbound(make(),'admin','admin'));
    assert.equal(acceptInbound(make(),'one','admin'),false);
});
test('unverified sign-in fallback keeps digits only',()=>{
    const mail={from:{address:'noreply@signin.autodesk.com'},headers:[{key:'from'}],html:'<b>123456</b> https://example.org',attachments:[{}]};
    assert.ok(acceptInbound(mail,'one','admin'));
    assert.match(mail.text,/123456/);
    assert.doesNotMatch(mail.text,/https/);
    assert.match(mail.subject,/UNVERIFIED/);
    assert.equal(mail.html,'');
    assert.equal(mail.attachments.length,0);
    assert.equal(acceptInbound({...mail,from:{address:'noreply@signin.autodesk.com.example.org'}},'one','admin'),false);
});
