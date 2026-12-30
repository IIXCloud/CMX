# CMX receive-only Worker

Use an isolated Cloudflare deployment. Never commit real hosts, account names, recipient lists, IDs, Access configuration or credentials. The example names below are placeholders. The upstream UI can still display disabled controls.

## Workers Free with approved devices

1. Skip R2 and Zero Trust signup. In Workers Builds import this branch from GitHub, name the Worker cmx and set the root to mail-worker. Disable preview builds. Leave the build command empty and use pnpm exec wrangler deploy as the deploy command. Wrangler builds the UI and requests dedicated D1 (db) and KV (kv) resources. Verify the bindings after deploy and redeploy. Keep workers.dev and preview URLs off. Leave S3 and paid services disabled. Stop if asked to enter billing information.
2. Under Worker Settings → Variables and Secrets, set domain as a JSON array containing the mail domain and admin as the administrator mailbox. Save password and jwt_secret as independent random secrets before initialization. Set CMX_HOST to the exact webmail hostname without a scheme and CMX_AUTH to mtls. Leave CMX_TEAM and CMX_AUD unset. Keep settings out of GitHub. Only connect the exact webmail hostname, never a wildcard route.
3. In SSL/TLS → Client Certificates, enable mTLS for the webmail hostname only and issue a separate Cloudflare-managed client certificate for each approved device. Save each certificate and private key securely at creation. Never share a private key or use online converters. On each device with OpenSSL, run the commands below locally. Import the password-protected P12 into that device's personal certificate store. Protect or remove temporary key files after import. Set CMX_CERTS as a Worker secret containing only the SHA-256 hex fingerprints separated by commas. Omit the label and equals sign. Colons inside fingerprints are fine. Revoke lost certificates and remove their fingerprints.
4. Verify an unapproved browser cannot open the UI, attachments or API. Test valid device access and the separate Cloud Mail password login for both users. Device certificates gate the site, not individual mailboxes. Grant minimal roles, verify mailbox isolation and test attachment privacy before live use. Disable self-service address changes after assigning aliases. Never expose webmail without a working gate. An existing Access organization can use CMX_AUTH=access with CMX_TEAM and CMX_AUD instead of device certificates.
5. Preserve existing MX and routing rules until reviewed. Use one test address, then one explicit Email Routing rule per approved address pointing to this Worker. Avoid enabling catch-all delivery. Only drop unmatched mail on a dedicated domain where doing so is safe. Use only exact routes. Admin mail keeps Cloudflare baseline checks. Other mailboxes require DMARC pass except for a flagged digits-only fallback for sign-in codes from the configured Autodesk address. There is no custom size cap. Large bodies and attachments may still hit D1 row or Workers Free runtime limits. Validate representative mail before cutover.
6. Test with disposable data first. This branch enables permanent cleanup with CMX_RETENTION set to 24h-80 in wrangler.toml. Verify both scheduled triggers are registered. Check after the next scheduled run and after a full day. Set this variable to off in wrangler.toml and redeploy to stop CMX cleanup. Upstream automatic cleanup is replaced. Manual deletion is still available.

### Local certificate commands

Use separate files for each device. Enter a strong export password at the prompt.

```sh
openssl x509 -in client.pem -noout -fingerprint -sha256
openssl pkcs12 -export -in client.pem -inkey client.key -out client.p12
```

## Cleanup behavior

Every hour at minutes 07, 22, 37 and 52 UTC the job removes up to ten received messages at least 24 hours old, including trash and starred mail. When expiry is caught up it checks D1 allocated bytes and the estimated size of distinct attachment keys recorded in D1. At 400 MB or 800 MB it starts deleting the oldest received messages, even if fresh, toward 300 MB or 600 MB. Object-only pressure selects messages with attachments. This uses upstream permanent deletion, including attachment and star cleanup. There are no ZIP backups. Thresholds are decimal and local to these dedicated resources. They do not enforce account-wide billing or provider quotas.

Pressure deletion is limited to three messages per run. A backlog or traffic spike may exceed these targets. D1 may retain allocated pages. If measured storage stalls, pressure cleanup pauses and ordinary expiration continues. Inspect D1, KV, shared attachment references, and orphaned objects. Upstream attachment removal errors can leave objects behind. After resolving the cause, clear the pause with DELETE FROM cmx_retention_state WHERE id=1 in the dedicated D1 console. IDs 2 and 3 track active D1 and KV cleanup. Monitor Worker failures and usage, including KV writes and deletes. Storage cleanup does not reset daily usage.

Run node --test test-cmx.mjs with Node 24 for local checks. Tests use in-memory SQLite, simulated storage measurements and a local signing key. They do not deploy or access live mail.

With retention enabled, newly stored KV attachments also expire 24 hours after their last upload. The estimate excludes cache data, unrelated keys and other namespaces. It is not a hard quota. Watch daily KV operation limits. All HTTP requests including assets pass through the Worker.
