# Signed extensions for a local terminal

Open a local terminal's context menu and choose **Run signed output extension…**. Select a `.gsext` file. The approval dialog identifies the extension, the SHA-256 fingerprint of its publisher key and the requested `session.output.read` capability. Approval applies to this terminal from that moment for up to 15 minutes. **Revoke local observer** ends the grant immediately. Closing the terminal or the extension window also ends it.

The extension receives a bounded plain-text snapshot of new terminal output in a Chromium worker. It can return a string to display in its own window. The host bounds both the snapshot and displayed response to 65,536 characters. Each window uses its own ephemeral browser partition. The worker has no application API, Node loader, network access, filesystem handles, vault access, terminal input or PTY identifiers.

## Deploy a publisher

Install the publisher's Ed25519 SPKI public key in PEM format as `resources/extension-root.pem` within the GHOSTSHELL distribution. Protect this file and the installation directory with administrator-only write access. Keep the signing key with the publisher. On an enrolled installation, authorize action `plugin` on the hexadecimal SHA-256 digest of the signed payload. An ordinary local observer uses action `observe` on resource `local-pty`.

A local grant expires at the earliest of 15 minutes, the extension's expiry and the managed policy grant's expiry. The host rechecks the extension file, its signature, publisher root and policy every second. Replacing the signed code, withdrawing its file or revoking its key closes the extension. Managed audit events record opening and closure against a digest of the local session identifier.

## Package an extension

The following Node module signs a minimal line-count viewer. Run it on the publisher's signing machine with the private key path as its first argument. The example generates a new `line-count.gsext` and prints the policy resource digest. The maximum envelope size is 256 KiB.

```js
import { createHash, sign } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'

const code = `self.onmessage = ({ data }) => {
    if (data.type === 'output') {
        self.postMessage(String(data.text.split(/\\r?\\n/).length) + ' lines in the current snapshot')
    }
}`
const payload = JSON.stringify({
    version: 1,
    name: 'Line count',
    issued: new Date().toISOString(),
    expires: new Date(Date.now() + 7 * 86400000).toISOString(),
    capability: 'session.output.read',
    code,
})
const signature = sign(null, Buffer.from('ghostshell-session-extension-v1\0' + payload), readFileSync(process.argv[2]))
writeFileSync('line-count.gsext', JSON.stringify({ payload, signature: signature.toString('base64') }), { flag: 'wx' })
console.log(createHash('sha256').update(payload).digest('hex'))
```

## Legacy desktop modules

Bundled Angular modules run as trusted workbench code. Standalone compatibility requires a signed, offline [desktop plugin catalog](DESKTOP-PLUGINS.md) and a dedicated local-only profile. Managed workstations always use bundled modules. Desktop modules have full application privileges. Prefer a signed output extension for a read-only viewer.
