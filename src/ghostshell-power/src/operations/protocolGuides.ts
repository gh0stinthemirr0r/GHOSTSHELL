/** Local evidence review only. Input is never executed or included in the result.
 * One redacted record (same device, context and window) per question. Explicit
 * operator comparisons can be used when a device uses another output format. */
type Decision = 'pass'|'fail'|'unknown'

interface GuideStep {
    id: string
    title: string
    prompt: string
    match: RegExp
    contrary: RegExp
}

function step (id: string, title: string, prompt: string, match: RegExp, contrary: RegExp): GuideStep {
    return { id, title, prompt, match, contrary }
}

const guides: Record<string, GuideStep[]> = {
    DNS: [
        step('dns-reply', 'Resolver response', 'Use a single lookup for the requested name, record type and resolver. Check for a response code such as status: NOERROR.',
            /\b(?:status|rcode)\s*[:=]\s*NOERROR\b/i, /\b(?:status|rcode)\s*[:=]\s*(?:NXDOMAIN|SERVFAIL|REFUSED|FORMERR)\b|\bno servers could be reached\b/i),
        step('dns-count', 'Answer records', 'For a name expected to exist, check the response count, such as ANSWER: 2. A successful response may still have no answers.',
            /\bANSWER\s*[:=]\s*[1-9]\d*\b/i, /\bANSWER\s*[:=]\s*0\b/i),
        step('dns-scope', 'Expected service addresses', 'Compare A, AAAA and aliases against the intended DNS view and a healthy vantage. Record “answers: match” or “answers: mismatch”.',
            /^\s*answers\s*[:=]\s*match\s*$/im, /^\s*answers\s*[:=]\s*mismatch\s*$/im),
    ],
    DHCP: [
        step('dhcp-offer', 'Offer or advertise', 'For a new lease, follow one client transaction on the intended VLAN. Look for DHCPOFFER or DHCPv6 Advertise. For renewals review the renewal exchange separately.',
            /\bDHCPOFFER\b|\bDHCPv6\s+Advertise\b/i, /\b(?:no offers received|offer timeout|no advertise received)\b/i),
        step('dhcp-grant', 'Lease grant', 'Check for a matching DHCPACK or successful DHCPv6 reply. Keep client identifiers out of pasted evidence.',
            /\bDHCPACK\b|\bDHCPv6\s+Reply\s*[:=]\s*Success\b/i, /\b(?:DHCPNAK|NoAddrsAvail|NoPrefixAvail|NotOnLink)\b/i),
        step('dhcp-options', 'Client configuration', 'Compare the assigned subnet, gateway or router advertisement, DNS and lease lifetime with site expectations. Record “lease: match” or “lease: mismatch”.',
            /^\s*lease\s*[:=]\s*match\s*$/im, /^\s*lease\s*[:=]\s*mismatch\s*$/im),
    ],
    BGP: [
        step('bgp-state', 'Peer state', 'Select one peer, VRF and address family expected to be established. Paste a state line such as BGP state = Established.',
            /\b(?:BGP\s+)?state\s*[:=]\s*Established\b/i, /\b(?:BGP\s+)?state\s*[:=]\s*(?:Idle|Connect|Active|OpenSent|OpenConfirm|Cease)\b/i),
        step('bgp-routes', 'Accepted routes', 'For a peer expected to supply routes, check a count such as Accepted prefixes: 14. Review thresholds against a known-good sample.',
            /\b(?:accepted prefixes|prefixes received)\s*[:=]\s*[1-9]\d*\b/i, /\b(?:accepted prefixes|prefixes received)\s*[:=]\s*0\b/i),
        step('bgp-choice', 'Selected path', 'Compare the expected prefix, policy, selected next hop and forwarding table. Record “path: match” or “path: mismatch”.',
            /^\s*path\s*[:=]\s*match\s*$/im, /^\s*path\s*[:=]\s*mismatch\s*$/im),
    ],
    OSPF: [
        step('ospf-scope', 'Area and interface', 'Compare area, interface type, address family, timers and MTU on both ends. Record “adjacency settings: match” or “adjacency settings: mismatch”.',
            /^\s*adjacency settings\s*[:=]\s*match\s*$/im, /^\s*adjacency settings\s*[:=]\s*mismatch\s*$/im),
        step('ospf-state', 'Expected full adjacency', 'For neighbors expected to be fully adjacent, check a state such as FULL/DR. Two-way can be intentional. Check the network type and roles before interpreting it.',
            /\bFULL\/(?:DR|BDR|DROTHER|-)|\bstate\s*[:=]\s*full\b/i, /\bstate\s*[:=]\s*down\b|\badjacency lost\b/i),
        step('ospf-route', 'Reachability through the area', 'Review the expected advertisement, route type, cost and installed next hop. Record “route: match” or “route: mismatch”.',
            /^\s*route\s*[:=]\s*match\s*$/im, /^\s*route\s*[:=]\s*mismatch\s*$/im),
    ],
    STP: [
        step('stp-root', 'Expected root', 'Match the root bridge against the design for the same VLAN or MST instance. Record “root: match” or “root: mismatch”.',
            /^\s*root\s*[:=]\s*match\s*$/im, /^\s*root\s*[:=]\s*mismatch\s*$/im),
        step('stp-role', 'Port role and protection', 'Compare the role and forwarding state at both ends. An alternate port may be intentionally blocked. Record “port role: match” or “port role: mismatch”.',
            /^\s*port role\s*[:=]\s*match\s*$/im, /^\s*port role\s*[:=]\s*mismatch\s*$/im),
        step('stp-events', 'Topology stability', 'Compare two time-bounded observations during a period with no expected changes. Record the difference as “topology changes: 0” or the actual positive count.',
            /^\s*topology changes\s*[:=]\s*0\s*$/im, /^\s*topology changes\s*[:=]\s*[1-9]\d*\s*$/im),
    ],
    IPsec: [
        step('ipsec-ike', 'IKE security association', 'Review the state for the intended tunnel, such as IKE SA: established. Omit credentials, key material and identity values.',
            /\bIKE(?:v[12])?\s+SA\s*[:=]\s*(?:established|up)\b/i, /\bIKE(?:v[12])?\s+SA\s*[:=]\s*(?:down|failed|expired)\b/i),
        step('ipsec-child', 'Traffic security association', 'Check the matching selectors and child association for the affected traffic. Use a status such as CHILD_SA: installed.',
            /\b(?:CHILD_SA|IPsec SA)\s*[:=]\s*(?:installed|up|active)\b/i, /\b(?:CHILD_SA|IPsec SA)\s*[:=]\s*(?:absent|down|failed|expired)\b/i),
        step('ipsec-direction', 'Traffic direction', 'During a known exchange compare protected traffic counter deltas in both directions. Record “counter deltas: both”, “counter deltas: one” or “counter deltas: none”. Missing return evidence leaves the cause open.',
            /^\s*counter deltas\s*[:=]\s*both\s*$/im, /^\s*counter deltas\s*[:=]\s*(?:one|none)\s*$/im),
    ],
    TLS: [
        step('tls-handshake', 'Handshake', 'For one endpoint and one attempt, supply a negotiated protocol line such as Protocol: TLSv1.3. A negotiated version alone does not establish identity.',
            /^\s*(?:protocol|protocol version)\s*[:=]\s*TLSv1(?:\.[0-3])?\s*$/im, /\bhandshake failure\b|\bhandshake failed\b|\bwrong version number\b/i),
        step('tls-trust', 'Certificate verification', 'Check verification against the expected trust store. Use a line such as Verify return code: 0 (ok). Inspect validity dates and local time.',
            /^\s*(?:verify return code\s*:\s*0\s*\(ok\)|verification\s*:\s*ok)\s*$/im, /\bverify return code\s*:\s*[1-9]\d*\b|\bcertificate has expired\b|\bunable to verify the first certificate\b/i),
        step('tls-name', 'Requested identity', 'Compare the requested TLS name or IP with the certificate identity from the same attempt. Record “identity: match” or “identity: mismatch”.',
            /^\s*identity\s*[:=]\s*match\s*$/im, /^\s*identity\s*[:=]\s*mismatch\s*$|\bhostname mismatch\b|\bERR_TLS_CERT_ALTNAME_INVALID\b/im),
    ],
}

export const protocolNames = Object.keys(guides)
const empty: GuideStep[] = []

export function protocolSteps (name: string): readonly GuideStep[] {
    return Object.prototype.hasOwnProperty.call(guides, name) ? guides[name] : empty
}

function check (step: GuideStep, text: string): {status: Decision, reason: string} {
    if (!text || typeof text !== 'string' || !text.trim()) { return { status: 'unknown', reason: 'Awaiting evidence.' } }
    if (text.length > 8192 || /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/.test(text)) {
        return { status: 'unknown', reason: 'Use a plain text excerpt up to 8,192 characters.' }
    }
    const line = text.split(/\r?\n/).map(s => s.trim()).filter(Boolean)
    const positive = line.some(s => step.match.test(s) && !/\b(?:no|not|never|without|missing|failed|expected|previous|last|prior)\b/i.test(s))
    const negative = line.some(s => step.contrary.test(s))
    if (positive && negative) { return { status: 'unknown', reason: 'Conflicting observations. Separate the attempts.' } }
    if (negative) { return { status: 'fail', reason: 'Evidence disagrees with this expectation. Check the original record.' } }
    if (positive) { return { status: 'pass', reason: 'Expected evidence found for this check.' } }
    return { status: 'unknown', reason: 'No recognized evidence. Verify the format and scope.' }
}

export function reviewProtocol (name: string, observations: Record<string, string>) {
    const steps = protocolSteps(name).map(item => ({
        id: item.id, title: item.title, prompt: item.prompt, ...check(item, observations[item.id]),
    }))
    const next = steps.find(item => item.status === 'fail') ?? steps.find(item => item.status === 'unknown')
    const status: Decision = !steps.length ? 'unknown' : next?.status ?? 'pass'
    return { protocol: steps.length ? name : 'Unsupported', status, steps,
        next: next ? next.title : steps.length ? 'Compare against the original records before closing the case.' : 'Choose a supported protocol.' }
}
