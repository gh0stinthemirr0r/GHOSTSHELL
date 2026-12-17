# Desktop plugin trust and rollback

Applies to GHOSTSHELL 0.3.0-preview.3. Settings → Plugins shows the active compatibility policy and installed modules. Unmanaged installations default to bundled modules. The catalog view never searches npm. A package copied into the user plugin directory, an inherited `NODE_PATH`, or a value in `GHOSTSHELL_PLUGINS` cannot add a desktop plugin.

## Choose an extension model

Use a [signed session extension](SESSION-EXTENSIONS.md) for a read-only output viewer. Desktop Angular modules execute with full workbench privileges. An approved desktop module can access files, services and session data. Its declared capabilities inform the review and do not sandbox its code.

Managed workstations remain bundled only. The presence of any enterprise enrollment file disables desktop compatibility, including an incomplete deployment. Standalone compatibility requires a dedicated local-only workspace. Vault-enabled, encrypted, managed, remote, inventory, administrator and production profile configurations stay bundled only. Before the first compatibility module executes, the main process rechecks the workspace and staged selection and marks the window as a compatibility workbench. The profile service blocks opening and saving sensitive profiles in that window. The main process also restricts vault access, managed operations and sensitive configuration saves. Reloading the window cannot remove this restriction. These checks prevent accidental use of privileged features. They cannot sandbox a desktop module or unload executed code. Close every compatibility-mode window and restart in bundled mode before using real credentials, connecting to production or enrolling the workstation.

The application verifies the names, versions, package metadata and JavaScript entry hashes of all 17 shipped desktop modules before loading the first one. The Windows, Linux and macOS packaging scripts write the expected SHA-256 pairs into `app/dist/builtin-hashes.json` for inclusion inside the app archive. A development checkout validates the expected names, paths and versions without requiring a previous package build. This check detects mismatched files. Its trust depends on protecting the application archive and installation directory. It does not authenticate an unsigned installer or independently cover native dependencies.

## Provision a standalone catalog

1. Review each extension and its dependencies offline. Produce one self-contained CommonJS bundle per version, with its Angular module as the default export. Bundle private dependencies and use the host's shared GHOSTSHELL and Angular interfaces. Installation never runs package scripts or resolves dependencies.
2. In the administrator-protected application resources directory, provision `desktop-plugin-root.pem` containing an Ed25519 public key in SPKI PEM format. Use a dedicated publisher key and keep its private key away from workstations. Install `desktop-plugin-min-revision` containing the minimum positive decimal catalog revision.
3. Install `desktop-plugins/catalog.json` and approved bundles named `desktop-plugins/<lowercase SHA-256>.cjs`. The signed catalog contains the exact bundle hashes. Each file must be a regular file, without links. Limit each bundle to 24 MiB. The catalog envelope is limited to 512 KiB and 128 entries. Protect the root, revision floor, catalog and bundles against user writes.
4. For the dedicated standalone process, explicitly set `GHOSTSHELL_BUNDLED_PLUGINS_ONLY=0`. Leave it unset on normal workstations. The user config and plugin folder cannot specify the publisher key or resource directory.
5. Open **Settings → Plugins → Reviewed catalog**. Review the publisher label, exact version, digest and capability changes. Stage the change and restart GHOSTSHELL. To remove a module from the next session, select **Deactivate**.

A signing service creates a UTF-8 JSON payload with this structure. The illustrative digest must be replaced with the exact bundle hash.

```json
{
  "schema": 1,
  "revision": 4,
  "issued": "2026-12-16T12:00:00Z",
  "expires": "2027-01-16T12:00:00Z",
  "packages": [
    {
      "packageName": "ghostshell-example",
      "version": "1.0.0",
      "author": "Example publisher",
      "description": "Reviewed local workspace module",
      "capabilities": ["desktop.full"],
      "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    }
  ]
}
```

Sign the exact UTF-8 bytes of `ghostshell-desktop-catalog-v1`, one NUL byte and the payload string, in that order. The outer JSON object has a string field `payload` containing this unchanged JSON text and a string field `signature` containing the standard Base64 Ed25519 signature. Package names start with `ghostshell-`, `tabby-` or `terminus-` and use lowercase letters, digits and hyphens. Names that shadow built-in modules are rejected. Use exact semantic versions and include `desktop.full` in every capability list.

## Recover a previous selection

The main process validates the complete next selection and atomically replaces `plugins/desktop-activation.json` in the user data folder. It retains one previous selection. **Restore previous selection** is available when every previous digest remains approved and present. It verifies the current catalog and previous bundles before staging them. The administrator must retain previous versions in the active catalog for rollback. Removing an approval revokes rollback to that version.

An expired or invalid catalog, rejected revision, unknown digest or modified active bundle leaves third-party activation disabled. Restart with bundled mode, close the application, and move the activation file to a backup location if the previous selection references removed approvals. Have the administrator repair the catalog or application files before attempting to re-enable reviewed modules. Revocation takes effect on a fresh launch. Running desktop modules retain privileges until the process exits.

## Validate changes

From `src`, run `node --import ./scripts/test-register.mjs --test app/test/pluginTrust.test.ts`. The tests use temporary files and disposable keys. They check the built-in set, privileged configuration restrictions, signature and revision enforcement, bundle tampering, package name restrictions, atomic failed updates and verified rollback. To verify packaged startup, run `node scripts/driver/desktop-plugins.mjs path/to/GhostShell.exe` against a disposable unpacked copy. Omit the executable path for a local development build. The driver uses an isolated temporary production profile, checks the expected module set, tests restrictions on compatibility and activation changes, and checks packaged hashes. It removes the temporary profile when finished.
