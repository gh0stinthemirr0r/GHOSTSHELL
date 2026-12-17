# Network troubleshooting

## Diagnose an endpoint

Open **Network operations → Path**, enter a host and port, and select TLS for a service that expects an immediate TLS handshake. Run from the workstation first. If you already have an SSH session to a Linux bastion, select it to compare perspectives. An optional Linux VRF scopes the remote probe. Each observation includes its time, vantage and raw result. STARTTLS services need a protocol-specific probe.

The portable diagnostic runs the same workstation checks from a Node.js 20+ shell. Copy `ghostshell-diagnose.cjs` from the desktop package's `resources/extras` directory. For a source build, run `node scripts/build-modules.mjs diagnose` from `src/` after installing dependencies and use the generated file in `src/extras/`. Replace `edge.example.net` and `443` with the service you want to investigate.

```sh
node ghostshell-diagnose.cjs edge.example.net 443 --tls
node ghostshell-diagnose.cjs edge.example.net 443 --tls --json > site-a.json
```

Repeat the second command where the failure occurs, using `site-b.json`. Bring the files together and run the comparison offline. No account, inventory server or agent installation is required. Exit 0 indicates completed checks, 2 indicates an unresolved probe, and 1 indicates invalid input or a tool error.

```sh
node ghostshell-diagnose.cjs --compare site-a.json site-b.json
```

| Observation | Next investigation |
|---|---|
| DNS answers differ across sites | Compare resolver, search domain, A/AAAA answers and split-horizon policy. Check the route to the actual answer on each side. |
| DNS succeeds and TCP is refused | Check the target address, expected listener, port and available firewall or device counters. Preserve the socket error. |
| TCP times out | Compare the selected route and source interface with the other vantage. Inspect both directions and applicable NAT, ACL and routing state. A timeout alone leaves the cause open. |
| TCP succeeds and TLS fails | Inspect certificate validity, chain, requested hostname, SNI and protocol support. Repeat with the hostname clients actually use. |
| TCP and TLS succeed | Move up to the application protocol, authorization and timing. Record whether the symptom is intermittent. |
| Identical addresses exist in separate tenants | Keep the tenant, device ID and VRF with the evidence. Run a second probe in the intended routing context. |

Windows uses `Find-NetRoute`, Linux uses `ip route get`, and macOS and BSD use `route -n get`. Missing tools and restricted route lookups appear as unresolved observations. Bastion probes use the remote host's resolver, iproute2, netcat and optionally OpenSSL. The side-by-side file workflow also serves bastions without these Linux tools. Check each platform's native SSH package against its own peers before deployment. Windows x64 is the desktop build exercised in this delivery.

## Use a local inventory

Open **Network operations → Inventory → Import inventory JSON**. A version 1 file identifies a source, a tenant and a stable device ID. A management address may be a hostname, IPv4 or IPv6. Optional fields include site, role, platform, VRF, owner, HA peer, bastion and environment. Use `prod`, `stage` or `dev` for the environment. The import updates the named inventory source after review. Omitted devices from that source become retired and personal profile overrides are preserved. The NetBox adapter is an alternative for teams that already operate it.

```json
{"version":1,"source":"branch-lab","devices":[{"id":"r1","tenant":"blue","name":"edge-01","address":"2001:db8::10","site":"west","vrf":"blue","environment":"dev"}]}
```

## Collect and hand off evidence

In **Network operations**, the Devices view shows supported device probes alongside their original CLI output. Change records display the canary, exact commands and the expected postcheck. After a disconnect with an uncertain write, inspect the device before starting another change. The Evidence view can export a signed receipt for the ticket and a separately encrypted original for the investigating engineer. Keep the trusted sender fingerprint available through an independent channel.

Use a local PCAP when the incident needs packet timestamps. Live collection requires a supported capture host with the necessary tools and rights. To correlate counters, firewall hits or a NAT translation, expand **Attach device-side evidence** in the Path view, choose the device session, and paste the observed output. The case identifies the source, time and operator-supplied origin. Save the encrypted case in the Evidence view. For a successful workstation connection the path report records the actual source and peer addresses and looks up the route to that peer.
