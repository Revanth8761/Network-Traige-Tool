# Network Traffic Triage Tool

> An educational, browser-based cybersecurity tool for analyzing Wireshark CSV exports locally with explainable, rule-based detection logic.

---

## 🛡️ Core Educational Philosophy

> **"An anomaly is a starting point for investigation, not proof of compromise. Detection tells an analyst where to look. Investigation determines what actually happened."**

This tool does **NOT** claim that unusual traffic automatically indicates malicious activity. In production Security Operations Centers (SOCs), network anomalies happen constantly due to routine business operations (backups, OS updates, monitoring software, dynamic IP allocations). This tool teaches aspiring SOC analysts and network defenders how to triage traffic, formulate hypotheses, and identify what warrants further scrutiny.

---

## 🔒 Privacy & Local Processing Guarantee

- **100% Client-Side Packet Analysis:** All CSV parsing, statistical XAI calculations, and rule evaluations execute entirely within your browser via standard JavaScript. Raw packet captures and real IP addresses are never uploaded to any remote server.
- **Privacy-Safe Explainable AI (XAI) Co-Pilot:** When you ask the optional XAI Co-Pilot a question, your browser automatically replaces all real IP addresses with generic aliases (`Host-A`, `Host-B`, etc.) and sends only aggregated counts—never raw packet rows. You can click **"Inspect Anonymized Data"** to verify the exact JSON sent.
- **Selective Threat Intel Research (Search Grounding):** When you choose to research a specific port, protocol, or alert, only that specific search term is sent to the backend proxy for Google Search Grounding.
- **Zero Telemetry & Tracking:** No cookies, third-party libraries, ads, or analytics trackers are included.
- **Offline Capable:** You can disconnect your computer from the internet completely, and all local CSV parsing, statistical XAI metrics, alert detection, Wireshark filter generation, and `.md` report exports will continue to work seamlessly.

---

## 🔍 Threat Intelligence & Research (Google Search Grounded)

Integrated directly into the tool is a live **Threat Intelligence & Protocol Research** engine powered by `gemini-3.5-flash` with the `googleSearch` tool:
- **Live Google Search Grounding:** Grounded in real-time web search results to fetch up-to-date CVEs, known exploit tools, and MITRE ATT&CK tactics.
- **Instant Research from Alerts:** Each alert card includes a **"Research on Google Search"** action that pre-populates queries (e.g., investigating Port 445 SMB risks, DNS tunneling signatures, or TCP SYN flood patterns).
- **Cited Sources:** Directly displays clickable Google Search source references and web URLs returned by the grounding metadata.

---

## 🧠 Explainable AI (XAI) & SOC Workflow Features

1. **Local Statistical XAI (100% In-Browser):**
   - **Peer Baseline Multipliers:** Compares every flagged host against the average host in the same capture (e.g., `4.8x peer average`).
   - **Time-Burst & Cadence Analysis:** Uses Wireshark `Time` values to compute packet rates (`pkts/sec`) and burst windows (`85 pkts over 1.2s`).
   - **TCP Handshake Completion Ratio:** Correlates `[SYN]` packets with `[SYN, ACK]` and `[RST]` responses to distinguish active connections from unanswered scans.
   - **Visual Score Feature Attribution Bar:** Shows what percentage of the Investigation Priority Score comes from Volume, Reconnaissance/Scanning, Protocol Anomalies, or Handshake behavior.
2. **Privacy-Safe XAI Triage Co-Pilot:**
   - Multi-turn conversational analyst coach that correlates anonymized alerts (`Host-A`, `Host-B`) and explains findings in plain English.
   - Includes a browser-only alias legend and an inspectable anonymized JSON payload preview.
3. **1-Click Wireshark Filter & Markdown Export:**
   - Every alert card generates a ready-to-copy Wireshark display filter (e.g., `ip.src == 192.168.1.25 && tcp.flags.syn == 1`).
   - Click **"Export Report (.md)"** to download a complete, formatted triage report locally.

---

## 🚀 How to Run Locally on Windows

You do **not** need to install Node.js, Python, npm, or any development tools to use this project on your Windows laptop.

### Quick Start:
1. Download or copy the project folder to your Windows machine (e.g., `C:\Projects\network-traffic-triage`).
2. Double-click **`index.html`** to open it in your default web browser (Google Chrome, Microsoft Edge, Mozilla Firefox, or Brave).
3. The application starts with a clean, empty workspace so no sample data is leaked into your session.
4. Drag and drop your own Wireshark CSV export (or click any of the **Demo Data** buttons to test).

---

## 🦈 How to Export Traffic from Wireshark

To analyze real traffic from your own lab or home network:

1. Open **Wireshark** on your machine.
2. Select your network interface and start a packet capture.
3. Perform your test activity (e.g., browsing a web page, pinging your router, running an authorized scan on a local virtual machine).
4. Stop the capture after 30 to 60 seconds.
5. In the top menu, click:  
   **File** ➔ **Export Packet Dissections** ➔ **As CSV...**
6. Save the file (e.g., `my-capture.csv`).
7. Drag and drop the `.csv` file into the upload zone of this tool.

> **Ethical & Legal Notice:** Only capture and analyze traffic from networks, systems, and devices that you own or have explicit, written authorization to monitor.

---

## 📋 Supported Wireshark CSV Columns

Wireshark allows customized column layouts. The parser tolerates standard naming variations:

| Canonical Field | Recognized Column Names | Purpose |
|---|---|---|
| **Source** | `Source`, `Source IP`, `src`, `ip.src`, `Source Address`, `src ip` | Identifies the initiating host |
| **Destination** | `Destination`, `Destination IP`, `dst`, `ip.dst`, `Destination Address` | Identifies the contacted host |
| **Protocol** | `Protocol`, `proto`, `prot` | Identifies the transport/application protocol |
| **Length** | `Length`, `len`, `packet length`, `frame length`, `size`, `bytes` | Calculates average packet size |
| **Info** | `Info`, `information`, `description`, `summary` | Used for port extraction and TCP flag detection |
| **Time** | `Time`, `timestamp`, `packet time`, `time_epoch` | Displayed in raw packet inspector |
| **Packet No.** | `No.`, `no`, `number`, `frame.number` | Frame reference number |

*If optional columns (such as Length or Info) are absent, the tool will notify you and continue triage using available fields.*

---

## ⚙️ Detection Rules & Default Thresholds

The triage engine evaluates 7 explainable rules. All thresholds can be customized in the **Threshold Settings** modal.

| Rule | Default Threshold | Why It Could Matter | Possible Benign Explanation |
|---|---|---|---|
| **1. High Packet Volume** | > 50 packets per source | High network resource utilization; heavy transfer or data collection | Scheduled backup, OS updates, file share sync, media stream |
| **2. Possible Host Scanning** | > 10 unique destinations | Lateral movement reconnaissance, subnet sweeps | Vulnerability scanners (Nessus), network monitoring (PRTG, SolarWinds) |
| **3. Possible Port Scanning** | > 10 ports on same target | Service discovery, probing for exposed services | Multi-service enterprise client, microservice RPC queries |
| **4. High ICMP Activity** | > 30 ICMP packets | Ping sweeps, automated polling, ICMP tunneling | Continuous ping diagnostics (`ping -t`), latency monitoring agent |
| **5. High DNS Query Activity** | > 30 DNS packets | Rapid resolution, DNS tunneling, beaconing | Heavy browser tab loading across CDNs, email server anti-spam SPF/PTR checks |
| **6. Repeated Communication** | > 40 packets per pair | Long-running socket, persistent control channel | HTTP keep-alive, continuous database pool, remote desktop session |
| **7. TCP SYN Heavy Activity** | > 15 SYN packets | Half-open SYN scanning, connection flooding, unresponsive host | Server offline causing automatic TCP retries, NAT gateway handling multiple clients |

---

## 🧠 Why Thresholds Are Not Universal

Security thresholds are **environmental**:
- A busy domain controller or web proxy will legitimately handle thousands of packets per minute.
- An isolated smart thermostat or industrial PLC that suddenly contacts 12 external IP addresses should immediately trigger a priority investigation.
- **Rule of Thumb:** Triage rules flag deviations from an expected baseline, not absolute universal truth.

---

## 🎯 Recruiter & Video Demonstration Walkthrough

When presenting this project in a demonstration or job interview, follow this 4-step scenario:

### 1. Test 1: Normal Traffic Baseline
- **Action:** Click **"1. Normal Traffic Baseline"**.
- **Observation:** Dashboard displays clean metrics, distributed protocols (DNS, TLS, NTP, ARP), and **0 alerts**.
- **Talking Point:** Explain that in healthy networks, the baseline state produces no alarms.

### 2. Test 2: High Packet Volume (> 50 Packets)
- **Action:** Click **"2. High-Volume Source"**.
- **Observation:** Trigger alert: `HIGH PACKET VOLUME HOST` (`192.168.1.45` generated 60+ packets).
- **Talking Point:** Discuss why volume alone doesn't equal an attack. Explain how an SMB backup or patch download looks identical at the packet count level.

### 3. Test 3: Network Reconnaissance & Multi-Anomaly
- **Action:** Click **"3. Mixed SOC Lab Capture"**.
- **Observation:** Triggers `POSSIBLE HOST SCANNING` (18 destinations), `POSSIBLE PORT SCANNING`, `HIGH ICMP ACTIVITY`, and `HIGH DNS ACTIVITY`.
- **Talking Point:** Point to the **Investigation Priority Score** and show the transparent `+25`, `+20` breakdown.

### 4. Test 4: The Investigative Mindset
- **Action:** Open one of the alert cards and review the **Suggested Investigation Steps**.
- **Talking Point:** Walk through the 7-step SOC triage workflow:
  1. Observe anomaly.
  2. Identify endpoints.
  3. Determine protocol.
  4. Verify expected business function.
  5. Check supporting telemetry.
  6. Correlate with logs.
  7. Decide on escalation.

---

## 📁 Sample Datasets Included

1. **`samples/normal-traffic.csv`**: Benign LAN browsing, DNS queries, NTP time synchronization, and ARP resolution.
2. **`samples/high-volume-traffic.csv`**: Standard LAN traffic with one host performing a bulk 60+ packet file transfer over SMB.
3. **`samples/mixed-soc-lab.csv`**: A rich educational dataset exhibiting subnet sweeps, ping diagnostic bursts, port sweeps, and DNS queries.

---

## ⚠️ Known Limitations

1. **CSV vs. Full PCAP:** A CSV export contains summary metadata, not full payload byte streams or packet disassembly trees.
2. **Encryption:** Modern web traffic (HTTPS / TLS 1.3) encrypts payload content; triage is performed using endpoint headers, frequencies, and timing.
3. **NAT & Proxies:** Multiple internal endpoints routing through a NAT gateway share a single IP from an external perspective.
4. **Tool Scope:** This tool is designed for educational triage and does **not** replace Wireshark, Zeek, Suricata, Snort, or full enterprise SIEM platforms.

---

## 🔮 Future Improvements (Version 2 Roadmap)

- [ ] Direct client-side WebAssembly `.pcap` and `.pcapng` parser.
- [x] Time-window burst analysis & capture packet rate (`pkts/sec`).
- [ ] Baseline comparison mode (upload baseline CSV vs. active capture CSV).
- [x] Exportable Markdown SOC Incident Triage Summary Report.
- [ ] Interactive network host communication graph (visual node-link diagram).
- [ ] Detection rule editor allowing custom user-defined regex rules.

---

## 📄 License
Educational Open-Source Project. Free to use for study, teaching, and portfolio demonstration.
