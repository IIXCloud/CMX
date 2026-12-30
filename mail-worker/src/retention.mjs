// Dedicated D1 and R2 only. Permanent deletion requires explicit deployment opt-in.
const MB = 1_000_000;
const HIGH = [400 * MB, 8000 * MB];
const LOW = [300 * MB, 6000 * MB];

export async function usage(env) {
    const { meta } = await env.db.prepare('SELECT 1').all();
    if (!Number.isSafeInteger(meta.size_after)) throw Error('Missing D1 size');
    let bytes = 0, cursor;
    if (env.r2) {
        for (let page = 0; ; page++) {
            if (page >= 10) throw Error('Bucket listing too large for automatic cleanup');
            const result = await env.r2.list({limit: 1000, cursor});
            for (const object of result.objects) bytes += object.size;
            if (!result.truncated) break;
            cursor = result.cursor;
        }
    }
    return [meta.size_after, bytes];
}

export async function maintain(env, service, measure = usage) {
    if (env.CMX_RETENTION !== '24h-80') return;
    const purge = async (filter, count) => {
        const {results} = await env.db.prepare(
            'SELECT email_id FROM email WHERE type = 0 ' + filter +
            ' ORDER BY create_time ASC, email_id ASC LIMIT ?'
        ).bind(count).all();
        if (results.length) await service.physicsDelete({env}, {
            emailIds: results.map(row => row.email_id).join(',')
        });
        return results.length;
    };
    // Keep each invocation bounded. Backlogs drain over successive runs.
    const expired = "AND create_time <= datetime('now','-24 hours')";
    if (await purge(expired, 10) === 10) return;
    let sizes = await measure(env);
    await env.db.prepare("CREATE TABLE IF NOT EXISTS cmx_retention_state(id INTEGER PRIMARY KEY)").run();
    const previous = await env.db.prepare("SELECT id FROM cmx_retention_state").all();
    const modes = new Set(previous.results.map(row => row.id));
    for (let i=0; i<2; i++) {
        if (sizes[i] >= HIGH[i] && !modes.has(i+2)) {
            await env.db.prepare('INSERT OR IGNORE INTO cmx_retention_state(id) VALUES(?)').bind(i+2).run();
            modes.add(i+2);
        }
    }
    const hot = sizes.map((n,i) => modes.has(i+2));
    for (let i = 0; i <= 3; i++) {
        const [db, files] = hot.map((h,j) => h && sizes[j] > LOW[j]);
        for (const j of [0,1]) {
            if (hot[j] && sizes[j] <= LOW[j]) {
                await env.db.prepare('DELETE FROM cmx_retention_state WHERE id=?').bind(j+2).run();
                hot[j] = false;
            }
        }
        if ((!db && !files) || i === 3) return;
        // Avoid repeatedly destroying fresh mail if disk pages aren't reclaimed.
        if (modes.has(1)) {
            console.warn('CMX pressure deletion paused. Inspect storage.');
            return;
        }
        const withFiles = 'AND EXISTS (SELECT 1 FROM attachments a WHERE a.email_id=email.email_id)';
        if (!await purge(db ? '' : withFiles, 1)) return;
        const next = await measure(env);
        if ((!db || next[0] >= sizes[0]) && (!files || next[1] >= sizes[1])) {
            await env.db.prepare('INSERT OR IGNORE INTO cmx_retention_state(id) VALUES(1)').run();
            console.warn('CMX storage did not shrink. Pressure deletion paused.');
            return;
        }
        sizes = next;
    }
}
