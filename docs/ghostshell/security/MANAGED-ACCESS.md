# Managed access

The standalone workstation and portable troubleshooting command run without an identity provider, PAM service or inventory server. Enroll a workstation when the organization needs centrally approved actions. The administrator must control the installed application, its resources directory and update mechanism. A user-writable portable installation cannot enforce machine policy against its owner.

## Enroll a workstation

During live broadcast, GHOSTSHELL checks the whole reviewed target set against the current policy before it forwards input. Revoking one grant, changing the endpoint or replacing a session stops delivery to every secondary pane. A paste awaiting confirmation goes through the same check before secondary writes. The primary terminal stays available. Review the targets again to resume after access is restored.

1. Create an Ed25519 signing identity in the organization's signing environment. Install its public key in SubjectPublicKeyInfo PEM format as `resources/enterprise-root.pem`. Keep the signing key with the policy issuer.
2. Issue the policy for the OS security principal. On Windows use the SID reported by `whoami /user`. On Unix use the numeric UID as a string. Identify the tenant, issuer, monotonically increasing revision, issue time, expiry and exact grants. The scope shown in security settings identifies the effective resource. An SSH connection resource serializes the protocol, profile ID, host, configured port and account as a JSON array. Local commands, forwarding and other protocols have additional fields.
3. Serialize the policy to a UTF-8 JSON string. Sign the bytes of `ghostshell-access-v1`, one zero byte, then the exact UTF-8 payload with Ed25519. Store the envelope as JSON with the original string in `payload` and the base64 signature in `signature`. Install it as `resources/enterprise-policy.json`. Install the minimum acceptable revision as decimal text in `resources/enterprise-min-revision`.
4. Distribute the three files and their directory with administrator-only write access. During initial enrollment install the envelope and floor before the root. Replace the envelope atomically on renewal and advance the floor to reject earlier policy. Make the replacement policy restrict revoked grants before disconnecting active sessions. A policy applies to newly authorized operations. A session already connected can retain its underlying transport.

For example, a policy granting one operator permission to record a workstation path probe for one incident can contain the following payload. Substitute the actual principal and validity window before signing.

```json
{
  "version": 1,
  "revision": 1,
  "actor": "S-1-5-21-123456789-234567890-345678901-1001",
  "tenant": "network-lab",
  "issuer": "network-operations",
  "issued": "2026-11-13T08:00:00Z",
  "expires": "2026-11-14T08:00:00Z",
  "grants": [
    {"action":"record","resource":"workstation","ticket":"INC-42","expires":"2026-11-13T16:00:00Z"}
  ]
}
```

With the example policy active during its validity window, enter `INC-42` in Network operations and run a workstation path investigation. Changing the ticket or adding a bastion requires its own matching grant. Expiry, a bad signature, an incorrect actor or an older revision denies managed use. Replacing an installation during an update must preserve enrollment through the organization's deployment tooling.

## Optional credential broker

The reference adapter uses Vault OIDC sign-in and an SSH one-time-password role. The signed policy's optional `vault` object contains an HTTPS origin in `address`, an absolute administrator-controlled Vault CLI path in `executable`, its lowercase hexadecimal SHA-256 in `sha256`, and the names `oidcMount`, `oidcRole`, `sshMount` and `sshRole`. Use the exact granted IP, port and username. The client rechecks policy after sign-in and issuance, checks the returned account and destination, and keeps the token in process memory. Provision the identity provider, Vault role, and target authentication backend according to the deployment. [Vault OIDC](https://developer.hashicorp.com/vault/docs/auth/jwt) · [Vault SSH one-time passwords](https://developer.hashicorp.com/vault/docs/secrets/ssh/one-time-ssh-passwords)

## Collect audit events

Set the optional `siemURL` in the signed policy to the collector's HTTPS endpoint. The collector must durably store or deduplicate each event using its `Idempotency-Key`, then return a successful response other than 202 with JSON `{"id":"<same UUID>"}`. The desktop queues encrypted events across outages. Events carry the actor, tenant, action, hashed resource, ticket, transport and result. They omit raw terminal output. The local limit is 10,000 outstanding events. Up to 2,000 acknowledged records remain for up to 30 days. Site-specific collector authentication and SIEM mapping require deployment validation. [Policy implementation](../../../src/ghostshell-core/src/managedAccess.ts) · [Audit transport](../../../src/app/lib/managedAudit.ts)
