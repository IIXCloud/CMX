import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {maintain,usage} from './src/retention.mjs';
import {allowed} from './src/access.mjs';

function fixture() {
    const db = new DatabaseSync(':memory:');
    db.exec(`CREATE TABLE email(email_id INTEGER PRIMARY KEY, type INTEGER, create_time TEXT);
        CREATE TABLE attachments(email_id INTEGER);
        INSERT INTO email VALUES(1,1,datetime('now','-3 days')), (2,0,datetime('now','-24 hours')),
        (3,0,datetime('now','-2 hours')), (4,0,datetime('now','-1 hour')), (5,0,datetime('now'));
        INSERT INTO attachments VALUES(4);`);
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
    await maintain(env,service,()=>[1,removed.includes(4)?6e9:8e9]);
    assert.deepEqual(removed,[2,4]);
});
test('stalled reclamation pauses even across runs',async()=>{
    const {env,service,removed}=fixture();
    for(let i=0;i<2;i++) await maintain(env,service,()=>[400e6,0]);
    assert.deepEqual(removed,[2,3]);
});
test('bucket pagination',async()=>{
    const {env}=fixture();
    env.r2={list:({cursor})=>({objects:[{size:25}],truncated:!cursor,cursor:'next'})};
    assert.deepEqual(await usage(env),[1000,50]);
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
