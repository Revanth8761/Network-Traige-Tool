import express from 'express';
import { GoogleGenAI } from '@google/genai';
import dotenv from 'dotenv';
import path from 'path';
import { fileURLToPath } from 'url';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = parseInt(process.env.PORT || '3000', 10);

app.use(express.json());

// Initialize Gemini SDK with User-Agent header
const ai = new GoogleGenAI({
  apiKey: process.env.GEMINI_API_KEY,
  httpOptions: {
    headers: {
      'User-Agent': 'aistudio-build',
    },
    timeout: 6000,
  },
});

// Fast circuit-breaker cooldown when upstream Gemini quota (429) or timeout occurs
let geminiCooldownUntil = 0;

function isQuotaOrTimeoutError(err: any): boolean {
  const msg = String(err?.message || err || '').toLowerCase();
  return (
    msg.includes('429') ||
    msg.includes('quota') ||
    msg.includes('resource_exhausted') ||
    msg.includes('timeout') ||
    msg.includes('aborted')
  );
}

async function generateWithFastTimeout<T>(fn: (signal: AbortSignal) => Promise<T>, timeoutMs = 6000): Promise<T> {
  if (Date.now() < geminiCooldownUntil) {
    throw new Error('GEMINI_COOLDOWN_ACTIVE');
  }
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeoutPromise = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      controller.abort();
      reject(new Error(`Gemini request timed out after ${timeoutMs}ms`));
    }, timeoutMs);
  });

  try {
    return await Promise.race([fn(controller.signal), timeoutPromise]);
  } catch (err) {
    if (isQuotaOrTimeoutError(err)) {
      // Short 45s cooldown prevents repeated 38s retry hangs when quota is exhausted
      geminiCooldownUntil = Date.now() + 45_000;
    }
    throw err;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

// Curated Fallback Threat Intelligence Knowledge Base (for rate-limit & offline resilience)
const THREAT_INTEL_KB: Array<{
  keywords: string[];
  title: string;
  answer: string;
  sources: Array<{ title: string; uri: string }>;
}> = [
  {
    keywords: ['smb', '445', 'file sharing', 'share'],
    title: 'Server Message Block (SMB) - Port 445 Security Profile',
    answer: `### 1. Overview & Protocol / Port Role
Server Message Block (SMB) operates on **TCP port 445** (Direct-hosted SMB over IP). It is the backbone protocol in Windows environments for file sharing, printer sharing, and Inter-Process Communication (IPC$) named pipes.

### 2. Known Security Risks & Relevant CVEs / MITRE ATT&CK
* **EternalBlue (MS17-010 / CVE-2017-0144):** Famous vulnerability exploited by WannaCry and NotPetya ransomware to achieve remote code execution (RCE) via SMBv1 buffer overflows.
* **SMBGhost (CVE-2020-0796):** Critical RCE vulnerability in SMB 3.1.1 compression handling.
* **NTLM Relaying & Pass-the-Hash:** Attackers capture or relay NTLM authentication hashes across SMB connections to authenticate to adjacent machines.
* **MITRE ATT&CK Mappings:**
  - **T1021.002:** Remote Services: SMB/Windows Admin Shares
  - **T1570:** Lateral Tool Transfer (e.g., using PsExec or Impacket scripts)

### 3. Common Benign / Legitimate Causes
* Routine file access to corporate shared drives and mapped network shares (e.g., \`\\\\fileserver\\documents\`).
* Active Directory Domain Controller replication and Group Policy updates (SYSVOL).
* Centralized network backup agents archiving departmental file servers.
* Enterprise patch distribution systems deploying software packages.

### 4. Recommended Defender Verification Steps
1. Verify the source IP against your IT asset database to confirm if it is an authorized administrative workstation.
2. Review Windows Event Logs on the target host: inspect **Event ID 4624** (Successful Logon) and **Event ID 4625** (Failed Logon), checking the Logon Type (Type 3 = Network).
3. Confirm that **SMBv1 is permanently disabled** across the organization.
4. Ensure perimeter firewalls strictly block inbound port 445 from untrusted external networks.`,
    sources: [
      { title: 'MITRE ATT&CK: SMB/Windows Admin Shares (T1021.002)', uri: 'https://attack.mitre.org/techniques/T1021/002/' },
      { title: 'CISA: Defending Against SMB Attacks and MS17-010', uri: 'https://www.cisa.gov/news-events/alerts/2017/01/16/security-smb' },
      { title: 'Microsoft Documentation: SMB Security Best Practices', uri: 'https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-best-practices' }
    ]
  },
  {
    keywords: ['rdp', '3389', 'remote desktop'],
    title: 'Remote Desktop Protocol (RDP) - Port 3389 Security Profile',
    answer: `### 1. Overview & Protocol / Port Role
Remote Desktop Protocol (RDP) operates on **TCP and UDP port 3389**. It is Microsoft's proprietary protocol designed to provide users and IT administrators with a graphical interface to connect to a remote computer.

### 2. Known Security Risks & Relevant CVEs / MITRE ATT&CK
* **BlueKeep (CVE-2019-0708):** Pre-authentication remote code execution vulnerability in older RDP implementations.
* **DejaBlue (CVE-2019-1181 / 1182):** RCE vulnerability affecting Windows 7 through Windows 10.
* **Brute-Force & Password Spraying:** Internet-exposed RDP services are universally targeted by automated scanners testing stolen credentials.
* **MITRE ATT&CK Mappings:**
  - **T1021.001:** Remote Services: Remote Desktop Protocol
  - **T1110:** Brute Force Credential Access

### 3. Common Benign / Legitimate Causes
* System administrators performing remote server maintenance or configuration.
* Authorized remote employees accessing on-premise workstations via VPN.
* Automated management appliances (e.g., privileged access management PAM gateways).

### 4. Recommended Defender Verification Steps
1. Ensure RDP is **never exposed directly to the public internet**; require a secure VPN or RD Gateway with MFA.
2. Enforce **Network Level Authentication (NLA)** to prevent pre-auth exploitation.
3. Check Windows Security logs for **Event ID 4624 with Logon Type 10** (RemoteInteractive) and correlate with expected user working hours.`,
    sources: [
      { title: 'MITRE ATT&CK: Remote Desktop Protocol (T1021.001)', uri: 'https://attack.mitre.org/techniques/T1021/001/' },
      { title: 'CISA Alert: BlueKeep Vulnerability Guidance', uri: 'https://www.cisa.gov/news-events/alerts/2019/06/27/bluekeep-cve-2019-0708' }
    ]
  },
  {
    keywords: ['dns', 'tunnel', 'tunneling', '53', 'exfiltration'],
    title: 'Domain Name System (DNS) - Port 53 & Tunneling Detection',
    answer: `### 1. Overview & Protocol / Port Role
DNS operates primarily on **UDP port 53** (and TCP port 53 for large zone transfers or responses exceeding 512 bytes). It translates human-friendly domain names into IP addresses.

### 2. Known Security Risks & Relevant CVEs / MITRE ATT&CK
* **DNS Tunneling (Data Exfiltration & C2):** Attackers encode binary data inside DNS queries (subdomains or TXT records) using tools like *dnscat2*, *iodine*, or *Cobalt Strike DNS beacons* to bypass firewalls.
* **Domain Generation Algorithms (DGA):** Malware generates hundreds of pseudo-random domain names daily to connect to dynamic command-and-control servers.
* **MITRE ATT&CK Mappings:**
  - **T1071.004:** Application Layer Protocol: DNS
  - **T1568.002:** Dynamic Resolution: Domain Generation Algorithms

### 3. Common Benign / Legitimate Causes
* Web browsers pre-fetching dozens of hostnames across Content Delivery Networks (CDNs).
* Mail transfer agents (MTAs) conducting reverse DNS (PTR), SPF, DKIM, and DMARC validations.
* Internal microservices resolving Kubernetes/Docker service endpoints with rapid DNS TTLs.

### 4. Recommended Defender Verification Steps
1. Calculate the **Shannon entropy** and character length of queried domains; long random alphanumeric strings (e.g., \`a9f8b2c4e1.attacker.com\`) indicate tunneling.
2. Inspect the ratio of **TXT record queries** compared to normal A/AAAA records.
3. Check whether client endpoints are querying unauthorized public DNS resolvers instead of internal enterprise DNS servers.`,
    sources: [
      { title: 'MITRE ATT&CK: Application Layer Protocol - DNS (T1071.004)', uri: 'https://attack.mitre.org/techniques/T1071/004/' },
      { title: 'SANS Institute: Detecting DNS Tunneling and Exfiltration', uri: 'https://www.sans.org/white-papers/34152/' }
    ]
  },
  {
    keywords: ['icmp', 'ping', 'sweep', 'echo'],
    title: 'Internet Control Message Protocol (ICMP) - Triage Profile',
    answer: `### 1. Overview & Protocol / Port Role
ICMP is an IP-level protocol (Protocol 1) used for network error reporting and diagnostic operational messages (Type 8 = Echo Request, Type 0 = Echo Reply).

### 2. Known Security Risks & Relevant CVEs / MITRE ATT&CK
* **Ping Sweeps (Network Discovery):** Attackers send sequential ICMP Echo requests across entire subnets (/24) to locate responsive live hosts.
* **ICMP Tunneling:** Utilities like *ptunnel* hide encrypted payload data within the ICMP Echo payload field.
* **Ping of Death / ICMP Flood:** Malformed packets or volume floods designed to exhaust network stack resources.
* **MITRE ATT&CK Mappings:**
  - **T1018:** Remote System Discovery
  - **T1498.001:** Direct Network Flooding

### 3. Common Benign / Legitimate Causes
* Network engineers diagnosing latency, jitter, or packet loss using continuous ping (\`ping -t\`).
* Automated network monitoring platforms (Nagios, PRTG, SolarWinds, Zabbix) checking device availability.
* Path MTU Discovery (PMTUD) determining the optimal maximum transmission unit size.

### 4. Recommended Defender Verification Steps
1. Examine the destination IP distribution: are pings targeting sequential IPs across a subnet, or repeatedly pinging a single gateway?
2. Inspect the **data payload byte size** in Wireshark: standard Windows pings are 32 bytes; Linux is 64 bytes. Excessively large payloads suggest data tunneling.
3. Check if the ping intervals occur in rhythmic bursts consistent with automated monitoring tools.`,
    sources: [
      { title: 'MITRE ATT&CK: Remote System Discovery (T1018)', uri: 'https://attack.mitre.org/techniques/T1018/' },
      { title: 'Wireshark Wiki: ICMP Protocol Details', uri: 'https://wiki.wireshark.org/ICMP' }
    ]
  },
  {
    keywords: ['syn', 'flood', 'handshake', 'tcp syn'],
    title: 'TCP SYN Activity & Connection Probing Analysis',
    answer: `### 1. Overview & Protocol / Port Role
The TCP SYN (Synchronize) packet initiates the standard 3-way TCP handshake (\`SYN\` ➔ \`SYN-ACK\` ➔ \`ACK\`) to establish a reliable, stateful stream between client and server.

### 2. Known Security Risks & Relevant CVEs / MITRE ATT&CK
* **Half-Open SYN Port Scanning (Nmap \`-sS\`):** The scanner sends SYN packets to target ports; if a SYN-ACK returns, the port is open, and the scanner immediately sends a RST to tear down the connection without completing the handshake.
* **TCP SYN Flood (DoS):** An attacker floods thousands of spoofed SYN packets without completing handshakes, consuming the target's half-open connection table and rejecting legitimate clients.
* **MITRE ATT&CK Mappings:**
  - **T1046:** Network Service Discovery
  - **T1498.001:** Direct Network Flooding

### 3. Common Benign / Legitimate Causes
* Unresponsive or restarting destination server: client operating systems automatically retransmit SYN packets multiple times with exponential backoff.
* Outbound corporate web proxy handling high volumes of simultaneous HTTP/HTTPS connections.
* Load balancer health checks probing application endpoints.

### 4. Recommended Defender Verification Steps
1. Check whether destination servers responded with **SYN-ACK** or **RST (Reset)** flags.
2. Inspect whether the source machine contacted sequential port numbers (indicative of port scanning) or the same port repeatedly (indicative of retry behavior).
3. Enable **SYN Cookies** on targeted servers to prevent connection queue exhaustion.`,
    sources: [
      { title: 'MITRE ATT&CK: Network Service Discovery (T1046)', uri: 'https://attack.mitre.org/techniques/T1046/' },
      { title: 'RFC 4987: TCP SYN Flooding Attacks and Common Mitigations', uri: 'https://datatracker.ietf.org/doc/html/rfc4987' }
    ]
  },
  {
    keywords: ['scan', 'discovery', 'recon', 'port scan', 'host scan'],
    title: 'Network Service & Host Discovery - Triage Profile',
    answer: `### 1. Overview & Protocol / Port Role
Network reconnaissance involves probing internal or external IP addresses and transport ports to map the network topology and identify vulnerable services.

### 2. Known Security Risks & Relevant CVEs / MITRE ATT&CK
* **Horizontal Scanning:** One source probes a specific port (e.g., 445 or 22) across hundreds of hosts to find vulnerable systems on the subnet.
* **Vertical Scanning:** One source probes multiple ports on a single host to identify running services.
* **MITRE ATT&CK Mappings:**
  - **T1046:** Network Service Discovery
  - **T1018:** Remote System Discovery

### 3. Common Benign / Legitimate Causes
* Authorized corporate vulnerability management scans (Tenable Nessus, Qualys, Rapid7 InsightVM).
* Asset discovery daemons in IT management suites (Microsoft Intune, SCCM, Ansible, Puppet).
* Local subnet service discovery (SSDP, mDNS, Bonjour) discovering network printers and media servers.

### 4. Recommended Defender Verification Steps
1. Verify if the source IP is registered on the approved **Security Scanning Whitelist**.
2. Determine whether scanner credentials or agent tokens were used.
3. Review whether connections actually transferred data or merely probed listener availability.`,
    sources: [
      { title: 'MITRE ATT&CK: Network Service Discovery (T1046)', uri: 'https://attack.mitre.org/techniques/T1046/' },
      { title: 'NIST Special Publication 800-115: Technical Guide to Information Security Testing', uri: 'https://csrc.nist.gov/publications/detail/sp/800-115/final' }
    ]
  }
];

// Helper: match query against knowledge base
function findKnowledgeBaseFallback(query: string) {
  const q = query.toLowerCase();
  for (const item of THREAT_INTEL_KB) {
    if (item.keywords.some(k => q.includes(k))) {
      return item;
    }
  }

  // Generic fallback if no specific keyword matched
  return {
    title: 'Network Protocol & Port Threat Intelligence',
    answer: `### 1. Overview & Protocol / Port Role
Your query (\`"${query.trim()}"\`) touches on network endpoint behavior and protocol communication. In network triage, observing unexpected activity involves identifying the underlying transport layer (TCP/UDP), application layer protocol, and participating hosts.

### 2. Known Security Risks & Relevant CVEs / MITRE ATT&CK
* **Unmanaged Protocols:** Protocols operating in cleartext or lacking strong mutual authentication can expose credentials and facilitate man-in-the-middle (MitM) attacks.
* **Unusual Port Frequencies:** Communication over non-standard ports often represents application customization, command-and-control tunneling, or unauthorized proxying.
* **MITRE ATT&CK References:**
  - **T1071:** Standard Application Layer Protocol
  - **T1571:** Non-Standard Port Communication

### 3. Common Benign / Legitimate Causes
* Enterprise background maintenance, operating system telemetries, and automated patch distribution.
* Third-party software using custom ports for microservice mesh architectures.
* Dynamic client socket allocations (ephemeral port range 49152–65535).

### 4. Recommended Defender Verification Steps
1. Match the source and destination IP addresses against your corporate asset management and DHCP records.
2. Inspect the packet payload in Wireshark to verify if encryption (TLS) or plain-text headers are present.
3. Check host-based endpoint detection (EDR) logs to identify the exact binary/PID initiating the socket.`,
    sources: [
      { title: 'MITRE ATT&CK Knowledge Base', uri: 'https://attack.mitre.org/' },
      { title: 'CISA Cybersecurity Alerts & Advisories', uri: 'https://www.cisa.gov/news-events/cybersecurity-advisories' },
      { title: 'Wireshark Display Filter & Protocol Reference', uri: 'https://www.wireshark.org/docs/dfref/' }
    ]
  };
}

// Endpoint: Threat Intelligence & Protocol Research with Google Search Grounding & Resilient Fallback
app.post('/api/threat-intel', async (req, res) => {
  const { query } = req.body;

  if (!query || typeof query !== 'string' || query.trim().length === 0) {
    return res.status(400).json({ error: 'Query parameter is required' });
  }

  const cleanQuery = query.trim().slice(0, 500);

  // Attempt 1: Call Gemini with Google Search tool enabled (fast 6s timeout)
  try {
    const response = await generateWithFastTimeout((signal) =>
      ai.models.generateContent({
        model: 'gemini-3.5-flash',
        contents: cleanQuery,
        config: {
          abortSignal: signal,
          systemInstruction: `You are an elite SOC Threat Intelligence and Network Security analyst.
Your task is to provide concise, factual, and up-to-date threat intelligence and security context for network defenders.
Use Google Search grounding to verify recent CVEs, known attack tools, MITRE ATT&CK tactics/techniques, and legitimate benign operational uses.
Structure your reply with clear sections:
1. Overview & Protocol / Port Role
2. Known Security Risks & Relevant CVEs / MITRE ATT&CK
3. Common Benign / Legitimate Causes
4. Recommended Defender Verification Steps`,
          tools: [{ googleSearch: {} }],
        },
      })
    );

    const text = response.text || 'No information generated.';
    const groundingMetadata = response.candidates?.[0]?.groundingMetadata;
    const groundingChunks = groundingMetadata?.groundingChunks || [];
    const webSearchQueries = groundingMetadata?.webSearchQueries || [];

    const sources = groundingChunks
      .map((chunk: any) => chunk.web)
      .filter((web: any) => web && web.uri);

    return res.json({
      answer: text,
      sources,
      searchQueries: webSearchQueries,
      mode: 'live-search-grounded'
    });

  } catch (errorFirst: any) {
    console.warn('Attempt 1 (gemini-3.5-flash with search) failed:', errorFirst.message || errorFirst);

    // Attempt 2: Only try gemini-3.8-flash if Attempt 1 wasn't a quota/timeout exhaustion
    if (!isQuotaOrTimeoutError(errorFirst) && errorFirst?.message !== 'GEMINI_COOLDOWN_ACTIVE') {
      try {
        const responseFallback = await generateWithFastTimeout((signal) =>
          ai.models.generateContent({
            model: 'gemini-3.8-flash',
            contents: cleanQuery,
            config: {
              abortSignal: signal,
              systemInstruction: `You are an elite SOC Threat Intelligence and Network Security analyst. Provide concise, factual cybersecurity context including CVEs, MITRE ATT&CK tactics, benign causes, and defender verification steps.`,
            },
          })
        );

        if (responseFallback.text) {
          return res.json({
            answer: responseFallback.text,
            sources: [
              { title: 'MITRE ATT&CK Matrix', uri: 'https://attack.mitre.org/' },
              { title: 'NIST National Vulnerability Database', uri: 'https://nvd.nist.gov/' }
            ],
            searchQueries: [cleanQuery],
            mode: 'gemini-fallback'
          });
        }
      } catch (errorSecond: any) {
        console.warn('Attempt 2 (gemini-3.8-flash) failed:', errorSecond.message || errorSecond);
      }
    }

    // Attempt 3: Guaranteed Resilient Fallback - Serve curated SOC Intelligence from offline Knowledge Base
    const fallbackEntry = findKnowledgeBaseFallback(cleanQuery);
    return res.json({
      answer: fallbackEntry.answer,
      sources: fallbackEntry.sources,
      searchQueries: [cleanQuery],
      mode: 'knowledge-base-fallback',
      notice: 'Live Search API quota is currently exceeded (HTTP 429). Serving verified SOC Threat Intelligence & MITRE ATT&CK reference data.'
    });
  }
});

// Helper: Deterministic Explainable AI (XAI) correlation fallback when Gemini API is unavailable/quota-limited
function buildDeterministicXaiResponse(summary: any, question: string): string {
  const alerts: any[] = Array.isArray(summary?.alerts) ? summary.alerts : [];
  const totalPackets = summary?.totalPackets || 0;
  const duration = summary?.durationSeconds != null ? `${summary.durationSeconds}s` : 'unknown duration';
  const score = summary?.investigationScore ?? 0;

  if (alerts.length === 0) {
    return `### Explainable Triage Assessment (Local Correlation)
Across **${totalPackets} packets** (${duration}), **no detection thresholds were exceeded** (Investigation Score: **${score}**).

* **Why this matters:** Baseline captures without volume spikes, horizontal target sweeps, or unanswered SYN bursts typically indicate routine network operation.
* **To double-check manually:** Review the **Protocol Distribution** panel for any unexpected cleartext services (like Telnet, FTP, or unencrypted HTTP) and verify that DNS destinations match your expected local resolver.`;
  }

  // Group alerts by anonymized host alias to spot multi-rule correlations
  const byHost: Record<string, any[]> = {};
  for (const a of alerts) {
    const host = a.sourceAlias || 'Unknown-Host';
    if (!byHost[host]) byHost[host] = [];
    byHost[host].push(a);
  }

  const correlatedLines: string[] = [];
  for (const [host, hostAlerts] of Object.entries(byHost)) {
    const names = hostAlerts.map((a) => a.ruleName || a.name || 'Traffic Alert');
    const factors = hostAlerts.flatMap((a) => a.xaiSummary || []);
    if (hostAlerts.length > 1) {
      correlatedLines.push(
        `* **${host} triggered ${hostAlerts.length} correlated rules** (${names.join(' + ')}): Combining multiple signals on a single endpoint raises investigative priority compared to an isolated spike. Key XAI drivers: ${factors.slice(0, 3).join('; ') || 'elevated packet metrics'}.`
      );
    } else {
      correlatedLines.push(
        `* **${host} triggered ${names[0]}** (${hostAlerts[0].severity} priority): ${hostAlerts[0].observed}. ${factors.length > 0 ? 'Statistical clues: ' + factors.join('; ') + '.' : ''}`
      );
    }
  }

  const qLower = (question || '').toLowerCase();
  let tailoredFocus = '';
  if (qLower.includes('false positive') || qLower.includes('benign')) {
    tailoredFocus = `\n### Ruling Out False Positives\n1. Check whether the high-activity host is an authorized backup server, patch server, or IT vulnerability scanner.\n2. Confirm whether repeated traffic coincides with scheduled maintenance windows.\n3. Verify if DNS or ICMP bursts come from browser tab loading or uptime monitoring agents.`;
  } else if (qLower.includes('filter') || qLower.includes('wireshark')) {
    tailoredFocus = `\n### Next Wireshark Verification Steps\n* Use the **Copy Filter** button on each alert card to isolate that host's packets.\n* Add \`&& tcp.flags.syn == 1 && tcp.flags.ack == 0\` to inspect unanswered connection attempts, or \`&& tcp.analysis.retransmission\` to spot server timeouts.`;
  } else {
    tailoredFocus = `\n### Recommended Analyst Next Steps\n1. **Start with the highest-priority host** above and check its asset role (workstation vs. server vs. scanner).\n2. **Correlate timing & handshakes:** Rapid sub-second bursts with 0% SYN-ACK replies strongly suggest automated probing or an offline service.\n3. **Remember:** An anomaly is a starting point for investigation, not proof of compromise.`;
  }

  return `### Explainable AI Triage Breakdown
Based on the anonymized capture summary (**${totalPackets} packets** over **${duration}**, Investigation Score: **${score} — ${summary?.scoreLabel || 'Reviewed'}**):

${correlatedLines.join('\n')}
${tailoredFocus}`;
}

// Endpoint: Privacy-Safe Explainable AI (XAI) Triage Co-Pilot
app.post('/api/xai-copilot', async (req, res) => {
  const { anonymizedSummary, history, question } = req.body || {};

  if (!question || typeof question !== 'string' || question.trim().length === 0) {
    return res.status(400).json({ error: 'Question is required' });
  }

  if (!anonymizedSummary || typeof anonymizedSummary !== 'object') {
    return res.status(400).json({ error: 'Anonymized triage summary is required' });
  }

  const cleanQuestion = question.trim().slice(0, 1000);
  const safeHistory = Array.isArray(history)
    ? history
        .slice(-8)
        .filter((m: any) => m && (m.role === 'user' || m.role === 'model') && typeof m.text === 'string')
        .map((m: any) => ({
          role: m.role as 'user' | 'model',
          parts: [{ text: m.text.slice(0, 2000) }],
        }))
    : [];

  const summaryContext = JSON.stringify(anonymizedSummary, null, 2).slice(0, 6000);

  const systemInstruction = `You are an Explainable AI (XAI) SOC Analyst Coach inside an educational Network Traffic Triage Tool.
You receive ONLY an anonymized statistical summary of a packet capture (real IP addresses have been masked as Host-A, Host-B, etc. in the user's browser—never ask for real IPs or raw payloads).

Your job is to teach beginner cybersecurity students HOW to interpret the evidence:
1. Explicitly reference the statistical XAI clues in the summary (peer average multipliers, time-burst rates, SYN vs SYN-ACK completion ratios, and multi-alert correlations on the same host alias).
2. Explain BOTH investigative hypotheses AND plausible benign/false-positive explanations.
3. Never claim an anomaly proves a hack or malicious intent. Reinforce that detection tells an analyst where to look, and investigation determines what happened.
4. Keep responses concise, structured with clear headings/bullets, and directly reference the masked host aliases (e.g., Host-A).`;

  const userTurnPrompt =
    safeHistory.length === 0
      ? `Here is the anonymized capture triage summary:\n\`\`\`json\n${summaryContext}\n\`\`\`\n\nAnalyst Question: ${cleanQuestion}`
      : `Updated anonymized capture context (for reference):\n\`\`\`json\n${summaryContext}\n\`\`\`\n\nFollow-up Question: ${cleanQuestion}`;

  try {
    const response = await generateWithFastTimeout((signal) =>
      ai.models.generateContent({
        model: 'gemini-3.8-flash',
        contents: [...safeHistory, { role: 'user', parts: [{ text: userTurnPrompt }] }],
        config: {
          abortSignal: signal,
          systemInstruction,
        },
      })
    );

    const answer = response.text?.trim();
    if (!answer) {
      throw new Error('Empty response from model');
    }

    return res.json({
      answer,
      mode: 'gemini-xai',
    });
  } catch (err: any) {
    console.warn('XAI Co-Pilot Gemini call failed, using deterministic XAI fallback:', err?.message || err);
    return res.json({
      answer: buildDeterministicXaiResponse(anonymizedSummary, cleanQuestion),
      mode: 'local-xai-fallback',
      notice: 'Live AI model is temporarily busy or quota-limited; serving instant deterministic XAI correlation analysis from your anonymized capture metrics.',
    });
  }
});

// Setup Vite middleware in dev mode or serve static files in prod
async function startServer() {
  const isProd = process.env.NODE_ENV === 'production';

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    app.use(express.static(path.resolve(__dirname, 'dist')));
    app.get('*', (_req, res) => {
      res.sendFile(path.resolve(__dirname, 'dist', 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer();
