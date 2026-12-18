/**
 * Network Traffic Triage Tool - Core Logic
 * Fully client-side, privacy-preserving, explainable network analysis engine
 */

(function () {
  'use strict';

  // --- Safe HTML Sanitizer Helper ---
  function escapeHtml(str) {
    if (str === null || str === undefined) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  // --- Default Configurable Thresholds ---
  const DEFAULT_THRESHOLDS = {
    highPacketVolume: 50,
    uniqueDestinations: 10,
    uniquePorts: 10,
    highIcmp: 30,
    highDns: 30,
    repeatedCommunication: 40,
    highSyn: 15
  };

  let thresholds = { ...DEFAULT_THRESHOLDS };

  // --- State ---
  let parsedPackets = [];
  let currentFileName = '';
  let isDemoData = false;
  let activeAlerts = [];
  let trafficStats = null;

  // --- Tolerant Header Synonyms & Wireshark Variants ---
  const COLUMN_ALIASES = {
    source: [
      'source', 'source ip', 'src', 'ip.src', 'ipv6.src', 'eth.src',
      'source address', 'src ip', 'sourceip', 'src_ip', 'ip source',
      'source_ip', 'saddr', 'ip.addr', '_ws.col.source'
    ],
    destination: [
      'destination', 'destination ip', 'dst', 'ip.dst', 'ipv6.dst', 'eth.dst',
      'destination address', 'dst ip', 'destinationip', 'dst_ip', 'ip destination',
      'destination_ip', 'daddr', '_ws.col.destination'
    ],
    protocol: [
      'protocol', 'proto', 'prot', 'ip.proto', 'transport', 'highest protocol',
      '_ws.col.protocol', 'type'
    ],
    length: [
      'length', 'len', 'packet length', 'frame length', 'size', 'bytes',
      'frame.len', 'packet_length', 'pkt_len', '_ws.col.length', 'wire length'
    ],
    info: [
      'info', 'information', 'description', 'summary', 'details',
      'packet summary', '_ws.col.info', 'message', 'data'
    ],
    time: [
      'time', 'timestamp', 'packet time', 'time_epoch', 'time_delta',
      'frame.time_relative', 'frame.time', 'time_relative', 'rel time', '_ws.col.time'
    ],
    number: [
      'no.', 'no', 'number', 'frame.number', 'packet', 'index', '#', 'packet number'
    ]
  };

  // Helper to normalize header strings (removes punctuation, quotes, whitespace)
  function normalizeHeader(str) {
    if (!str) return '';
    return str.toString().toLowerCase().replace(/[^a-z0-9]/g, '');
  }

  // --- Sample Data Embeds (allows 1-click test mode without manual file search) ---
  const SAMPLES = {
    normal: `"No.","Time","Source","Destination","Protocol","Length","Info"
"1","0.000000","192.168.1.15","192.168.1.1","DNS","74","Standard query 0x1a2b A api.internal.local"
"2","0.001250","192.168.1.1","192.168.1.15","DNS","90","Standard query response 0x1a2b A 192.168.1.50"
"3","0.002100","192.168.1.15","192.168.1.50","TCP","66","54321 → 443 [SYN] Seq=0 Win=64240 Len=0 MSS=1460"
"4","0.003150","192.168.1.50","192.168.1.15","TCP","66","443 → 54321 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0 MSS=1460"
"5","0.003300","192.168.1.15","192.168.1.50","TCP","54","54321 → 443 [ACK] Seq=1 Ack=1 Win=64240 Len=0"
"6","0.005100","192.168.1.15","192.168.1.50","TLSv1.3","517","Client Hello"
"7","0.008400","192.168.1.50","192.168.1.15","TLSv1.3","1420","Server Hello, Change Cipher Spec, Application Data"
"8","0.008900","192.168.1.15","192.168.1.50","TCP","54","54321 → 443 [ACK] Seq=464 Ack=1367 Win=64240 Len=0"
"9","0.012000","192.168.1.20","192.168.1.1","DNS","71","Standard query 0x2c4e A gateway.local"
"10","0.012800","192.168.1.1","192.168.1.20","DNS","87","Standard query response 0x2c4e A 192.168.1.1"
"11","0.015000","192.168.1.20","192.168.1.1","NTP","90","NTPVersion 4, client, poll 6, precision -6"
"12","0.016200","192.168.1.1","192.168.1.20","NTP","90","NTPVersion 4, server, poll 6, precision -6"
"13","0.020100","192.168.1.30","Broadcast","ARP","42","Who has 192.168.1.1? Tell 192.168.1.30"
"14","0.020500","192.168.1.1","192.168.1.30","ARP","42","192.168.1.1 is at 00:1a:2b:3c:4d:5e"
"15","0.025000","192.168.1.15","192.168.1.50","TLSv1.3","230","Application Data"
"16","0.026100","192.168.1.50","192.168.1.15","TLSv1.3","350","Application Data"
"17","0.030000","192.168.1.15","192.168.1.50","TCP","54","54321 → 443 [ACK] Seq=640 Ack=1663 Win=64240 Len=0"
"18","0.040000","192.168.1.10","192.168.1.1","DNS","70","Standard query 0x9f1a A mail.corp.lan"
"19","0.040900","192.168.1.1","192.168.1.10","DNS","86","Standard query response 0x9f1a A 192.168.1.80"
"20","0.045000","192.168.1.10","192.168.1.80","TCP","66","49152 → 993 [SYN] Seq=0 Win=64240 Len=0 MSS=1460"
"21","0.046100","192.168.1.80","192.168.1.10","TCP","66","993 → 49152 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0 MSS=1460"
"22","0.046300","192.168.1.10","192.168.1.80","TCP","54","49152 → 993 [ACK] Seq=1 Ack=1 Win=64240 Len=0"
"23","0.050000","192.168.1.10","192.168.1.80","TLSv1.3","480","Client Hello"
"24","0.053000","192.168.1.80","192.168.1.10","TLSv1.3","1380","Server Hello, Application Data"
"25","0.053500","192.168.1.10","192.168.1.80","TCP","54","49152 → 993 [ACK] Seq=427 Ack=1327 Win=64240 Len=0"`,

    highVolume: `"No.","Time","Source","Destination","Protocol","Length","Info"
"1","0.0000","192.168.1.10","192.168.1.1","DNS","74","Standard query A fileserver.corp.lan"
"2","0.0011","192.168.1.1","192.168.1.10","DNS","90","Standard query response A 192.168.1.99"
"3","0.0025","192.168.1.10","192.168.1.99","TCP","66","51234 → 445 [SYN] Seq=0 Win=64240 Len=0"
"4","0.0030","192.168.1.99","192.168.1.10","TCP","66","445 → 51234 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0"
"5","0.0032","192.168.1.10","192.168.1.99","TCP","54","51234 → 445 [ACK] Seq=1 Ack=1 Win=64240 Len=0"
${Array.from({ length: 60 }, (_, i) => `"${i + 6}","${(0.01 + i * 0.0002).toFixed(4)}","192.168.1.45","192.168.1.99","SMB2","1514","Write Request Len: 1460 Off: ${i * 1460}"`).join('\n')}`,

    mixedSoc: `"No.","Time","Source","Destination","Protocol","Length","Info"
"1","0.0010","10.0.1.10","10.0.1.1","DNS","74","Standard query A intranet.corp.local"
"2","0.0015","10.0.1.1","10.0.1.10","DNS","90","Standard query response A 10.0.1.20"
"3","0.0020","10.0.1.10","10.0.1.20","TCP","66","50001 → 80 [SYN] Seq=0 Win=64240 Len=0"
"4","0.0025","10.0.1.20","10.0.1.10","TCP","66","80 → 50001 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0"
"5","0.0028","10.0.1.10","10.0.1.20","TCP","54","50001 → 80 [ACK] Seq=1 Ack=1 Win=64240 Len=0"
${Array.from({ length: 18 }, (_, i) => `"${i + 6}","${(0.01 + i * 0.0002).toFixed(4)}","10.0.1.50","10.0.1.${i + 1}","TCP","66","4410${i} → 445 [SYN] Seq=0 Win=1024 Len=0"`).join('\n')}
${Array.from({ length: 35 }, (_, i) => `"${i + 24}","${(0.02 + i * 0.001).toFixed(4)}","10.0.1.75","10.0.1.1","ICMP","98","Echo (ping) request id=0x0001, seq=${i + 1}"`).join('\n')}
${Array.from({ length: 34 }, (_, i) => `"${i + 59}","${(0.06 + i * 0.0005).toFixed(4)}","10.0.1.90","10.0.1.1","DNS","74","Standard query A host${i + 1}.corp.lan"`).join('\n')}
${[443, 80, 22, 21, 25, 3389, 8080, 8443, 53, 445, 139, 1433].map((port, i) => `"${i + 93}","${(0.08 + i * 0.0002).toFixed(4)}","10.0.1.200","10.0.1.80","TCP","66","610${i + 10} → ${port} [SYN] Seq=0 Win=64240 Len=0"`).join('\n')}
${Array.from({ length: 44 }, (_, i) => `"${i + 105}","${(0.09 + i * 0.0002).toFixed(4)}","10.0.1.33","10.0.1.99","TCP","1420","Application Data Stream Chunk ${i + 1}"`).join('\n')}`
  };

  // --- Fast Chunk-Sliced RFC 4180 CSV Parser (supports , ; or tab) ---
  function detectDelimiter(headerSample) {
    let commas = 0;
    let semis = 0;
    let tabs = 0;
    let inQuotes = false;
    const limit = Math.min(headerSample.length, 4096);
    for (let i = 0; i < limit; i++) {
      const ch = headerSample[i];
      if (ch === '"') inQuotes = !inQuotes;
      else if (!inQuotes) {
        if (ch === '\n' || ch === '\r') break;
        if (ch === ',') commas++;
        else if (ch === ';') semis++;
        else if (ch === '\t') tabs++;
      }
    }
    if (tabs > commas && tabs >= semis) return '\t';
    if (semis > commas && semis > tabs) return ';';
    return ',';
  }

  function parseCSV(text) {
    const cleanText = text.charCodeAt(0) === 0xFEFF ? text.slice(1) : text;
    const delimiter = detectDelimiter(cleanText);
    const rows = [];
    let currentRow = [];
    let currentCell = '';
    let insideQuotes = false;
    let i = 0;
    const len = cleanText.length;
    let chunkStart = 0;

    while (i < len) {
      const char = cleanText[i];

      if (insideQuotes) {
        if (char === '"') {
          currentCell += cleanText.slice(chunkStart, i);
          if (cleanText[i + 1] === '"') {
            currentCell += '"';
            i += 2;
          } else {
            insideQuotes = false;
            i++;
          }
          chunkStart = i;
        } else {
          i++;
        }
      } else {
        if (char === '"') {
          if (i > chunkStart) currentCell += cleanText.slice(chunkStart, i);
          insideQuotes = true;
          i++;
          chunkStart = i;
        } else if (char === delimiter) {
          currentCell += cleanText.slice(chunkStart, i);
          currentRow.push(currentCell.trim());
          currentCell = '';
          i++;
          chunkStart = i;
        } else if (char === '\r' || char === '\n') {
          currentCell += cleanText.slice(chunkStart, i);
          currentRow.push(currentCell.trim());
          if (currentRow.some(cell => cell.length > 0)) {
            rows.push(currentRow);
          }
          currentRow = [];
          currentCell = '';
          if (char === '\r' && cleanText[i + 1] === '\n') i += 2;
          else i++;
          chunkStart = i;
        } else {
          i++;
        }
      }
    }

    if (chunkStart < len) {
      currentCell += cleanText.slice(chunkStart);
    }
    if (currentCell.length > 0 || currentRow.length > 0) {
      currentRow.push(currentCell.trim());
      if (currentRow.some(cell => cell.length > 0)) {
        rows.push(currentRow);
      }
    }

    return rows;
  }

  // --- Robust Header Field Locator ---
  function mapHeaders(headers) {
    const rawHeaders = headers.map(h => (h || '').toString().trim());
    const lowerHeaders = rawHeaders.map(h => h.toLowerCase().replace(/^["']|["']$/g, ''));
    const normalizedHeaders = rawHeaders.map(normalizeHeader);
    const mapping = {};

    for (const [canonical, aliases] of Object.entries(COLUMN_ALIASES)) {
      const normalizedAliases = aliases.map(normalizeHeader);

      // Pass 1: Direct or lowercase exact match
      for (let idx = 0; idx < lowerHeaders.length; idx++) {
        if (aliases.includes(lowerHeaders[idx])) {
          mapping[canonical] = idx;
          break;
        }
      }

      // Pass 2: Normalized alphanumeric match
      if (mapping[canonical] === undefined) {
        for (let idx = 0; idx < normalizedHeaders.length; idx++) {
          if (normalizedAliases.includes(normalizedHeaders[idx])) {
            mapping[canonical] = idx;
            break;
          }
        }
      }

      // Pass 3: Prefix & heuristic matching
      if (mapping[canonical] === undefined) {
        for (let idx = 0; idx < normalizedHeaders.length; idx++) {
          const norm = normalizedHeaders[idx];
          if (canonical === 'source' && (norm.startsWith('src') || norm.startsWith('source'))) {
            mapping[canonical] = idx;
            break;
          } else if (canonical === 'destination' && (norm.startsWith('dst') || norm.startsWith('dest'))) {
            mapping[canonical] = idx;
            break;
          } else if (canonical === 'protocol' && (norm.startsWith('proto') || norm === 'protocol')) {
            mapping[canonical] = idx;
            break;
          } else if (canonical === 'length' && (norm.startsWith('len') || norm.includes('length'))) {
            mapping[canonical] = idx;
            break;
          } else if (canonical === 'info' && (norm.includes('info') || norm.includes('summary'))) {
            mapping[canonical] = idx;
            break;
          }
        }
      }
    }

    return mapping;
  }

  // --- Info Field Port Extractor ---
  function extractDestinationPort(info) {
    if (!info) return null;
    // Wireshark common TCP/UDP pattern: "54321 → 443" or "54321 > 80" or "port 8080"
    const match = info.match(/(?:→|>)\s*(\d{1,5})/) || info.match(/port\s*(\d{1,5})/i);
    if (match) {
      const port = parseInt(match[1], 10);
      if (port > 0 && port <= 65535) {
        return port;
      }
    }
    return null;
  }

  // --- Time Window & Cadence Helper ---
  function updateSpan(map, key, timeVal) {
    if (isNaN(timeVal)) return;
    const existing = map.get(key);
    if (!existing) {
      map.set(key, { min: timeVal, max: timeVal, count: 1 });
    } else {
      if (timeVal < existing.min) existing.min = timeVal;
      if (timeVal > existing.max) existing.max = timeVal;
      existing.count++;
    }
  }

  function describeBurst(count, spanObj) {
    if (!spanObj || spanObj.count < 2) {
      return { durationSec: null, ratePerSec: null, label: 'Timestamp span unavailable' };
    }
    const duration = Math.max(0, spanObj.max - spanObj.min);
    if (duration === 0) {
      return { durationSec: 0, ratePerSec: null, label: `${count} events at identical timestamp (instant burst)` };
    }
    const rate = count / duration;
    const formattedDur = duration < 1 ? `${(duration * 1000).toFixed(1)} ms` : `${duration.toFixed(2)}s`;
    const cadenceHint = rate >= 25 && count >= 8 ? 'automated/scripted burst' : rate >= 5 ? 'rapid sequence' : 'steady interval';
    return {
      durationSec: Number(duration.toFixed(4)),
      ratePerSec: Number(rate.toFixed(1)),
      label: `${count} events in ${formattedDur} (~${rate.toFixed(1)}/sec — ${cadenceHint})`
    };
  }

  // --- Traffic Analysis & Aggregation ---
  function analyzeTraffic(packets, fieldMap) {
    const totalPackets = packets.length;
    const sourceCounts = new Map();
    const destCounts = new Map();
    const pairCounts = new Map();
    const protocolCounts = new Map();
    const sourceDestinations = new Map(); // src -> Set of dst
    const sourceDestPorts = new Map();     // `${src}|${dst}` -> Set of ports
    const sourceIcmpCounts = new Map();
    const sourceDnsCounts = new Map();
    const sourceSynCounts = new Map();
    const sourceSynAckReceived = new Map();
    const sourceRstReceived = new Map();
    const sourceProtocols = new Map();     // src -> Map(proto -> count)

    // Timestamp tracking for Local Time-Burst XAI
    const sourceTimeSpans = new Map();
    const pairTimeSpans = new Map();
    const icmpTimeSpans = new Map();
    const dnsTimeSpans = new Map();
    const synTimeSpans = new Map();
    const portScanTimeSpans = new Map();

    let minTime = Infinity;
    let maxTime = -Infinity;
    let validTimeCount = 0;

    let totalLength = 0;
    let lengthCount = 0;

    for (const p of packets) {
      const src = p.source || 'Unknown';
      const dst = p.destination || 'Unknown';
      const proto = p.protocol ? p.protocol.toUpperCase() : 'OTHER';
      const length = p.length ? parseInt(p.length, 10) : NaN;
      const timeVal = p.time !== undefined && p.time !== '' ? parseFloat(p.time) : NaN;
      const info = p.info || '';

      if (!isNaN(timeVal)) {
        if (timeVal < minTime) minTime = timeVal;
        if (timeVal > maxTime) maxTime = timeVal;
        validTimeCount++;
      }

      // Tally packet length
      if (!isNaN(length) && length > 0) {
        totalLength += length;
        lengthCount++;
      }

      // Protocols
      protocolCounts.set(proto, (protocolCounts.get(proto) || 0) + 1);

      // Track TCP handshake responses back to the initiating client (dst of SYN-ACK/RST)
      if (proto === 'TCP' && dst !== 'Unknown') {
        if (info.includes('[SYN, ACK]') || info.includes('[SYN,ACK]')) {
          sourceSynAckReceived.set(dst, (sourceSynAckReceived.get(dst) || 0) + 1);
        }
        if (info.includes('[RST')) {
          sourceRstReceived.set(dst, (sourceRstReceived.get(dst) || 0) + 1);
        }
      }

      // Sources
      if (src !== 'Unknown') {
        sourceCounts.set(src, (sourceCounts.get(src) || 0) + 1);
        updateSpan(sourceTimeSpans, src, timeVal);

        if (!sourceProtocols.has(src)) {
          sourceProtocols.set(src, new Map());
        }
        const spMap = sourceProtocols.get(src);
        spMap.set(proto, (spMap.get(proto) || 0) + 1);

        // Track unique destinations contacted by this source
        if (dst !== 'Unknown') {
          if (!sourceDestinations.has(src)) {
            sourceDestinations.set(src, new Set());
          }
          sourceDestinations.get(src).add(dst);

          // Track pair communication
          const pairKey = `${src} ➔ ${dst}`;
          if (!pairCounts.has(pairKey)) {
            pairCounts.set(pairKey, { count: 0, src, dst, proto });
          }
          pairCounts.get(pairKey).count++;
          updateSpan(pairTimeSpans, pairKey, timeVal);

          // Extract destination port if present
          const dstPort = extractDestinationPort(info);
          if (dstPort) {
            const hostPairKey = `${src}|${dst}`;
            if (!sourceDestPorts.has(hostPairKey)) {
              sourceDestPorts.set(hostPairKey, new Set());
            }
            sourceDestPorts.get(hostPairKey).add(dstPort);
            updateSpan(portScanTimeSpans, hostPairKey, timeVal);
          }
        }

        // ICMP count
        if (proto === 'ICMP' || proto.includes('ICMP')) {
          sourceIcmpCounts.set(src, (sourceIcmpCounts.get(src) || 0) + 1);
          updateSpan(icmpTimeSpans, src, timeVal);
        }

        // DNS count
        if (proto === 'DNS' || proto.includes('DNS')) {
          sourceDnsCounts.set(src, (sourceDnsCounts.get(src) || 0) + 1);
          updateSpan(dnsTimeSpans, src, timeVal);
        }

        // TCP SYN Detection
        if (proto === 'TCP' && info.includes('[SYN]') && !info.includes('[SYN, ACK]') && !info.includes('[SYN,ACK]')) {
          sourceSynCounts.set(src, (sourceSynCounts.get(src) || 0) + 1);
          updateSpan(synTimeSpans, src, timeVal);
        }
      }

      // Destinations
      if (dst !== 'Unknown') {
        destCounts.set(dst, (destCounts.get(dst) || 0) + 1);
      }
    }

    // Sort Top Sources
    const topSources = Array.from(sourceCounts.entries())
      .map(([ip, count]) => ({ ip, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 10);

    // Sort Top Destinations
    const topDestinations = Array.from(destCounts.entries())
      .map(([ip, count]) => ({ ip, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 10);

    // Sort Protocols
    const protocolList = Array.from(protocolCounts.entries())
      .map(([protocol, count]) => ({ protocol, count }))
      .sort((a, b) => b.count - a.count);

    const mostActiveSource = topSources.length > 0 ? topSources[0] : { ip: 'N/A', count: 0 };
    const mostContactedDest = topDestinations.length > 0 ? topDestinations[0] : { ip: 'N/A', count: 0 };
    const mostCommonProto = protocolList.length > 0 ? protocolList[0] : { protocol: 'N/A', count: 0 };
    const avgPacketLength = lengthCount > 0 ? Math.round(totalLength / lengthCount) : null;

    // Peer Baselines & Capture Duration
    const captureDuration = validTimeCount >= 2 && maxTime >= minTime ? Number((maxTime - minTime).toFixed(3)) : null;
    const avgPacketsPerSource = sourceCounts.size > 0 ? totalPackets / sourceCounts.size : 0;
    let totalUniqueDestEdges = 0;
    for (const dSet of sourceDestinations.values()) {
      totalUniqueDestEdges += dSet.size;
    }
    const avgUniqueDestsPerSource = sourceDestinations.size > 0 ? totalUniqueDestEdges / sourceDestinations.size : 0;

    return {
      totalPackets,
      uniqueSourcesCount: sourceCounts.size,
      uniqueDestinationsCount: destCounts.size,
      captureDuration,
      avgPacketsPerSource,
      avgUniqueDestsPerSource,
      topSources,
      topDestinations,
      protocolList,
      mostActiveSource,
      mostContactedDest,
      mostCommonProto,
      avgPacketLength,
      sourceCounts,
      destCounts,
      pairCounts,
      sourceDestinations,
      sourceDestPorts,
      sourceIcmpCounts,
      sourceDnsCounts,
      sourceSynCounts,
      sourceSynAckReceived,
      sourceRstReceived,
      sourceProtocols,
      sourceTimeSpans,
      pairTimeSpans,
      icmpTimeSpans,
      dnsTimeSpans,
      synTimeSpans,
      portScanTimeSpans
    };
  }

  // Helper: Summarize dominant protocol for a source host
  function getTopSourceProtocol(stats, src) {
    const protoMap = stats.sourceProtocols.get(src);
    if (!protoMap || protoMap.size === 0) return 'Unknown';
    let bestProto = 'Unknown';
    let bestCount = 0;
    for (const [proto, cnt] of protoMap.entries()) {
      if (cnt > bestCount) {
        bestCount = cnt;
        bestProto = proto;
      }
    }
    return `${bestProto} (${bestCount} pkts)`;
  }

  // Helper: Build Wireshark display filter safely
  function buildIpFilter(ip) {
    if (!ip || ip === 'Unknown') return '';
    return ip.includes(':') ? `ipv6.addr == ${ip}` : `ip.src == ${ip}`;
  }

  // --- Rule-Based Explainable Detection Engine (with Local Statistical XAI) ---
  function runDetectionEngine(stats, userThresholds) {
    const alerts = [];
    const scoreItems = [];

    // RULE 1: HIGH PACKET VOLUME
    for (const [src, count] of stats.sourceCounts.entries()) {
      if (count > userThresholds.highPacketVolume) {
        const peerAvg = stats.avgPacketsPerSource > 0 ? stats.avgPacketsPerSource : count;
        const peerMult = (count / peerAvg).toFixed(1);
        const sharePct = ((count / Math.max(1, stats.totalPackets)) * 100).toFixed(1);
        const burst = describeBurst(count, stats.sourceTimeSpans.get(src));
        const topProto = getTopSourceProtocol(stats, src);

        alerts.push({
          id: `rule1-${src}`,
          name: 'HIGH PACKET VOLUME HOST',
          severity: 'Medium',
          source: src,
          destination: 'Multiple / Aggregated',
          observed: `${count} packets generated (${sharePct}% of capture)`,
          threshold: `>${userThresholds.highPacketVolume} packets`,
          wiresharkFilter: `${buildIpFilter(src)}`,
          xaiFactors: [
            { label: 'Peer Comparison', value: `${peerMult}x capture avg (${peerAvg.toFixed(1)} pkts/host)` },
            { label: 'Time Cadence', value: burst.label },
            { label: 'Dominant Protocol', value: topProto }
          ],
          whyItMatters:
            'A host generating significantly more traffic than other systems on the network may warrant investigation to determine if the activity represents a heavy business process or an unmanaged endpoint.',
          benignExplanations: [
            'Legitimate large file transfer or database synchronization',
            'Automated software or operating system update download',
            'Scheduled corporate cloud backup in progress',
            'Local media streaming or web conferencing application'
          ],
          suggestedInvestigation: [
            'Identify device hostname, MAC address, and system owner via DHCP/asset inventory.',
            'Review active protocols and transport layer ports used by this host.',
            'Confirm whether scheduled maintenance or batch jobs run during this capture window.',
            'Check endpoint process logs to see which binary initiated the socket connections.'
          ]
        });
        scoreItems.push({
          name: `High packet volume (${src}: ${count} pkts)`,
          category: 'Traffic Volume',
          color: '#38bdf8',
          points: 20
        });
      }
    }

    // RULE 2: POSSIBLE HOST SCANNING
    for (const [src, destSet] of stats.sourceDestinations.entries()) {
      const destCount = destSet.size;
      if (destCount > userThresholds.uniqueDestinations) {
        const peerAvgDest = stats.avgUniqueDestsPerSource > 0 ? stats.avgUniqueDestsPerSource : destCount;
        const peerMult = (destCount / peerAvgDest).toFixed(1);
        const synSent = stats.sourceSynCounts.get(src) || 0;
        const synAcks = stats.sourceSynAckReceived.get(src) || 0;
        const handshakeText = synSent > 0
          ? `${synSent} SYN sent / ${synAcks} SYN-ACK replies (${Math.round(((synSent - Math.min(synSent, synAcks)) / synSent) * 100)}% unanswered)`
          : 'Non-SYN discovery traffic';
        const burst = describeBurst(stats.sourceCounts.get(src) || destCount, stats.sourceTimeSpans.get(src));

        alerts.push({
          id: `rule2-${src}`,
          name: 'POSSIBLE HOST SCANNING / DISCOVERY',
          severity: 'Medium',
          source: src,
          destination: `${destCount} unique destination endpoints`,
          observed: `${destCount} distinct destination IP addresses contacted`,
          threshold: `>${userThresholds.uniqueDestinations} destinations`,
          wiresharkFilter: `${buildIpFilter(src)} && (tcp.flags.syn == 1 || icmp)`,
          xaiFactors: [
            { label: 'Peer Comparison', value: `${peerMult}x peer avg (${peerAvgDest.toFixed(1)} targets/host)` },
            { label: 'Time Cadence', value: burst.label },
            { label: 'TCP Handshake Ratio', value: handshakeText }
          ],
          whyItMatters:
            'A single host initiating communication with a broad sweep of internal destination addresses in a short time frame often aligns with network reconnaissance, asset sweeps, or peer discovery.',
          benignExplanations: [
            'Authorised network management tool (e.g., SolarWinds, PRTG, Ansible)',
            'Legitimate scheduled vulnerability scan (e.g., Nessus, Qualys, OpenVAS)',
            'Dynamic service discovery or multicast DNS resolution on local LAN',
            'Active Directory domain controller discovering member servers'
          ],
          suggestedInvestigation: [
            'Check if the source IP is registered as an approved IT management or scanner system.',
            'Examine whether connections succeeded (established 3-way handshake) or were reset/ignored.',
            'Review whether the destination addresses are sequential (e.g., .1, .2, .3 subnet sweep).',
            'Contact the administrator of the source machine to confirm current administrative actions.'
          ]
        });
        scoreItems.push({
          name: `Host discovery sweep (${src}: ${destCount} hosts)`,
          category: 'Host Discovery',
          color: '#fbbf24',
          points: 25
        });
      }
    }

    // RULE 3: POSSIBLE PORT SCANNING
    for (const [hostPairKey, portSet] of stats.sourceDestPorts.entries()) {
      const [src, dst] = hostPairKey.split('|');
      const portCount = portSet.size;
      if (portCount > userThresholds.uniquePorts) {
        const portSample = Array.from(portSet).slice(0, 6).join(', ') + (portSet.size > 6 ? '...' : '');
        const burst = describeBurst(portCount, stats.portScanTimeSpans.get(hostPairKey));
        const synSent = stats.sourceSynCounts.get(src) || 0;
        const synAcks = stats.sourceSynAckReceived.get(src) || 0;
        const rsts = stats.sourceRstReceived.get(src) || 0;
        const handshakeText = synSent > 0
          ? `${synSent} SYN / ${synAcks} SYN-ACK / ${rsts} RST`
          : `${portCount} target ports probed`;

        alerts.push({
          id: `rule3-${src}-${dst}`,
          name: 'POSSIBLE PORT SCANNING (SERVICE DISCOVERY)',
          severity: 'High',
          source: src,
          destination: dst,
          observed: `${portCount} distinct destination ports contacted (e.g., ${portSample})`,
          threshold: `>${userThresholds.uniquePorts} unique ports on target`,
          wiresharkFilter: `${buildIpFilter(src)} && ip.dst == ${dst} && (tcp.flags.syn == 1 || udp)`,
          xaiFactors: [
            { label: 'Port Diversity', value: `${portCount} distinct services targeted on 1 host` },
            { label: 'Time Cadence', value: burst.label },
            { label: 'Handshake / Reset Ratio', value: handshakeText }
          ],
          whyItMatters:
            'Contacting dozens of distinct transport ports on a single destination system is typical of port scanners probing for open listener services, but can also stem from multi-service diagnostic applications.',
          benignExplanations: [
            'Security audit or approved penetration testing engagement',
            'Complex client application querying multiple local microservices or RPC endpoints',
            'Network discovery daemon attempting auto-configuration with an appliance',
            'Misconfigured client attempting multiple fallback ports'
          ],
          suggestedInvestigation: [
            'Compare probed port numbers against standard service definitions (SSH, HTTP, SMB, RDP, DB).',
            'Inspect target host firewall logs to see whether connection requests were dropped or accepted.',
            'Determine whether the source host was compromised or running unexpected command-line tools.',
            'Check endpoint detection and response (EDR) telemetry for process execution (nmap, masscan, netcat).'
          ]
        });
        scoreItems.push({
          name: `Port sweep on ${dst} (${portCount} ports)`,
          category: 'Port Probing',
          color: '#f87171',
          points: 25
        });
      }
    }

    // RULE 4: HIGH ICMP ACTIVITY
    for (const [src, count] of stats.sourceIcmpCounts.entries()) {
      if (count > userThresholds.highIcmp) {
        const burst = describeBurst(count, stats.icmpTimeSpans.get(src));
        const uniqueTargets = stats.sourceDestinations.get(src)?.size || 1;
        alerts.push({
          id: `rule4-${src}`,
          name: 'HIGH ICMP ACTIVITY (PING TRAFFIC)',
          severity: 'Low',
          source: src,
          destination: 'Gateway / Internal Targets',
          observed: `${count} ICMP packets generated`,
          threshold: `>${userThresholds.highIcmp} ICMP packets`,
          wiresharkFilter: `${buildIpFilter(src)} && icmp`,
          xaiFactors: [
            { label: 'Time Cadence', value: burst.label },
            { label: 'Target Spread', value: `${uniqueTargets} destination IP(s) contacted` },
            { label: 'Protocol Concentration', value: `${((count / Math.max(1, stats.sourceCounts.get(src) || count)) * 100).toFixed(0)}% of host traffic is ICMP` }
          ],
          whyItMatters:
            'High volumes of ICMP Echo Requests can indicate ping sweeps during reconnaissance, persistent connectivity checks, or potential denial-of-service attempts if volume escalates rapidly.',
          benignExplanations: [
            'Network administrator executing a continuous ping (`ping -t`) to diagnose packet loss',
            'Automated network uptime monitoring agent polling device health',
            'Path MTU discovery or route tracing utility (`traceroute` / `tracert`)',
            'Local cluster node executing heartbeat checks'
          ],
          suggestedInvestigation: [
            'Verify whether an engineer was conducting latency or cable diagnostic tests.',
            'Check destination IPs to see if traffic targeted a single node or an entire CIDR range.',
            'Inspect ICMP payload size in Wireshark to ensure packets are not carrying tunnelled data (ICMP exfiltration).',
            'Confirm if the ping rate is consistent with standard 1-second interval diagnostics.'
          ]
        });
        scoreItems.push({
          name: `High ICMP volume (${src}: ${count} pkts)`,
          category: 'ICMP / Ping',
          color: '#34d399',
          points: 15
        });
      }
    }

    // RULE 5: HIGH DNS QUERY ACTIVITY
    for (const [src, count] of stats.sourceDnsCounts.entries()) {
      if (count > userThresholds.highDns) {
        const burst = describeBurst(count, stats.dnsTimeSpans.get(src));
        alerts.push({
          id: `rule5-${src}`,
          name: 'HIGH DNS QUERY ACTIVITY',
          severity: 'Low',
          source: src,
          destination: 'DNS Resolver / Gateway',
          observed: `${count} DNS query/response packets`,
          threshold: `>${userThresholds.highDns} DNS packets`,
          wiresharkFilter: `${buildIpFilter(src)} && dns`,
          xaiFactors: [
            { label: 'Query Cadence', value: burst.label },
            { label: 'Host Share', value: `${((count / Math.max(1, stats.sourceCounts.get(src) || count)) * 100).toFixed(0)}% of host packets are DNS` }
          ],
          whyItMatters:
            'A surge in DNS queries may represent rapid web browsing, software updates, automated microservice lookups, or potentially suspicious domain generation algorithms (DGA) and DNS tunnelling.',
          benignExplanations: [
            'Intensive browser tab loading across multiple content delivery networks (CDNs)',
            'System-level update or package manager resolving dependencies',
            'Email server performing anti-spam reverse DNS (PTR) or SPF lookups',
            'Internal load-balancer querying service endpoints with short TTLs'
          ],
          suggestedInvestigation: [
            'Examine queried domain names in the Wireshark packet details pane.',
            'Look for patterns of high-entropy or pseudo-random domain names (e.g., `x78j2.domain.com`).',
            'Determine whether query types are standard A/AAAA records or unusual TXT records (often used in data exfiltration).',
            'Correlate DNS timing with active user sessions on the endpoint.'
          ]
        });
        scoreItems.push({
          name: `High DNS activity (${src}: ${count} queries)`,
          category: 'DNS Surge',
          color: '#a78bfa',
          points: 15
        });
      }
    }

    // RULE 6: REPEATED SOURCE-TO-DESTINATION COMMUNICATION
    for (const [pairKey, data] of stats.pairCounts.entries()) {
      if (data.count > userThresholds.repeatedCommunication) {
        const burst = describeBurst(data.count, stats.pairTimeSpans.get(pairKey));
        alerts.push({
          id: `rule6-${data.src}-${data.dst}`,
          name: 'REPEATED SOURCE-TO-DESTINATION COMMUNICATION',
          severity: 'Low',
          source: data.src,
          destination: data.dst,
          observed: `${data.count} packets exchanged between these two hosts`,
          threshold: `>${userThresholds.repeatedCommunication} packets`,
          wiresharkFilter: `ip.src == ${data.src} && ip.dst == ${data.dst}`,
          xaiFactors: [
            { label: 'Stream Cadence', value: burst.label },
            { label: 'Primary Protocol', value: data.proto }
          ],
          whyItMatters:
            'High-volume repetitive communication indicates an established continuous channel. While standard for client-server workflows, it can warrant verification for unexpected persistent connections.',
          benignExplanations: [
            'Long-running HTTP/HTTPS API session or continuous database connection pool',
            'File synchronization service (OneDrive, Dropbox, internal NFS/SMB share)',
            'Secure SSH or RDP remote desktop administrative session',
            'Continuous telemetry or metric collection daemon'
          ],
          suggestedInvestigation: [
            'Confirm if the destination host is a sanctioned internal or external server.',
            'Review the transport protocol and ports involved in this stream.',
            'Check if traffic occurs in periodic bursts (beaconing) or continuous bulk transmission.',
            'Verify whether authentication took place at the start of the session.'
          ]
        });
        scoreItems.push({
          name: `Frequent pair traffic (${data.src} ➔ ${data.dst})`,
          category: 'Repeated Pair',
          color: '#60a5fa',
          points: 15
        });
      }
    }

    // RULE 7: TCP SYN HEAVY ACTIVITY
    for (const [src, count] of stats.sourceSynCounts.entries()) {
      if (count > userThresholds.highSyn) {
        const synAcks = stats.sourceSynAckReceived.get(src) || 0;
        const rsts = stats.sourceRstReceived.get(src) || 0;
        const unansweredPct = Math.round(((count - Math.min(count, synAcks)) / count) * 100);
        const burst = describeBurst(count, stats.synTimeSpans.get(src));

        alerts.push({
          id: `rule7-${src}`,
          name: 'TCP SYN HEAVY ACTIVITY (REPEATED CONNECTION ATTEMPTS)',
          severity: 'Medium',
          source: src,
          destination: 'Various targets',
          observed: `${count} TCP SYN connection initiation packets`,
          threshold: `>${userThresholds.highSyn} SYN packets`,
          wiresharkFilter: `${buildIpFilter(src)} && tcp.flags.syn == 1 && tcp.flags.ack == 0`,
          xaiFactors: [
            { label: 'Handshake Completion', value: `${count} SYN sent, ${synAcks} SYN-ACK replies (${unansweredPct}% unanswered)` },
            { label: 'Connection Resets', value: `${rsts} RST packets returned to host` },
            { label: 'Time Cadence', value: burst.label }
          ],
          whyItMatters:
            'A high volume of TCP SYN packets without corresponding ACK completions suggests frequent connection requests that either target unavailable services, execute half-open SYN port scans, or hint at flooding.',
          benignExplanations: [
            'Client attempting to reach a temporarily offline or restarting server, causing repeated retries',
            'Network address translation (NAT) router handling hundreds of outbound web connections',
            'Aggressive keep-alive or connection polling by an enterprise software agent',
            'Client failover trying alternate destination addresses'
          ],
          suggestedInvestigation: [
            'Inspect whether SYN-ACK responses were returned by destination servers.',
            'Check if the SYN packets contacted the same port or sequentially incremented ports.',
            'Look for TCP retransmission flags in Wireshark indicating server unreachability.',
            'Verify endpoint network adapter health and cable connection.'
          ]
        });
        scoreItems.push({
          name: `Repeated SYN packets (${src}: ${count} SYNs)`,
          category: 'TCP SYN Burst',
          color: '#f59e0b',
          points: 20
        });
      }
    }

    // Sort Alerts: High first, then Medium, then Low, then Info
    const severityOrder = { High: 3, Medium: 2, Low: 1, Informational: 0 };
    alerts.sort((a, b) => severityOrder[b.severity] - severityOrder[a.severity]);

    // Calculate Explainable Investigation Score
    const totalScore = scoreItems.reduce((sum, item) => sum + item.points, 0);
    let scoreLabel = 'Baseline Traffic';
    if (totalScore >= 60) {
      scoreLabel = 'Priority Investigation Required';
    } else if (totalScore >= 30) {
      scoreLabel = 'Elevated Activity Detected';
    } else if (totalScore > 0) {
      scoreLabel = 'Low Investigative Interest';
    }

    return {
      alerts,
      score: totalScore,
      scoreLabel,
      scoreItems
    };
  }

  // --- UI Controller & Rendering ---

  // DOM Elements
  const dropZone = document.getElementById('drop-zone');
  const fileInput = document.getElementById('file-input');
  const fileStatusBox = document.getElementById('file-status-box');
  const fileNameDisplay = document.getElementById('file-name-display');
  const packetCountDisplay = document.getElementById('packet-count-display');
  const parseStatusBadge = document.getElementById('parse-status-badge');
  const missingFieldsNotice = document.getElementById('missing-fields-notice');
  const demoBadge = document.getElementById('demo-badge');

  // Dashboard Sections
  const emptyStateSection = document.getElementById('empty-state-section');
  const dashboardSection = document.getElementById('dashboard-section');
  const clearDataBtn = document.getElementById('clear-data-btn');
  const totalPacketsMetric = document.getElementById('metric-total-packets');
  const uniqueSourcesMetric = document.getElementById('metric-unique-sources');
  const uniqueDestinationsMetric = document.getElementById('metric-unique-dests');
  const activeSourceMetric = document.getElementById('metric-active-source');
  const activeSourceMeta = document.getElementById('metric-active-source-meta');
  const contactedDestMetric = document.getElementById('metric-contacted-dest');
  const contactedDestMeta = document.getElementById('metric-contacted-dest-meta');
  const commonProtoMetric = document.getElementById('metric-common-proto');
  const commonProtoMeta = document.getElementById('metric-common-proto-meta');
  const avgLenMetric = document.getElementById('metric-avg-len');
  const captureDurationMetric = document.getElementById('metric-capture-duration');
  const packetRateMeta = document.getElementById('metric-packet-rate');

  // Score & Attribution Elements
  const scoreValue = document.getElementById('score-value');
  const scoreLabel = document.getElementById('score-label');
  const scoreBreakdown = document.getElementById('score-breakdown');
  const scoreAttributionContainer = document.getElementById('score-attribution-container');
  const attributionTrack = document.getElementById('attribution-track');
  const attributionLegend = document.getElementById('attribution-legend');
  const exportReportBtn = document.getElementById('export-report-btn');

  // Lists & Distribution
  const topSourcesList = document.getElementById('top-sources-list');
  const topDestsList = document.getElementById('top-dests-list');
  const protoDistributionList = document.getElementById('proto-distribution-list');

  // Alerts Elements
  const alertsFeed = document.getElementById('alerts-feed');
  const alertCountBadge = document.getElementById('alert-count-badge');
  const alertSearchInput = document.getElementById('alert-search-input');
  const alertSeverityFilter = document.getElementById('alert-severity-filter');
  const alertSourceFilter = document.getElementById('alert-source-filter');

  // Raw Packet Table
  const packetTableBody = document.getElementById('packet-table-body');
  const packetTableCount = document.getElementById('packet-table-count');

  // Settings Modal Elements
  const settingsModal = document.getElementById('settings-modal');
  const openSettingsBtn = document.getElementById('open-settings-btn');
  const closeSettingsBtn = document.getElementById('close-settings-btn');
  const resetSettingsBtn = document.getElementById('reset-settings-btn');
  const saveSettingsBtn = document.getElementById('save-settings-btn');

  // Settings Inputs
  const inputHighPacket = document.getElementById('thresh-packet-vol');
  const inputHostScan = document.getElementById('thresh-host-scan');
  const inputPortScan = document.getElementById('thresh-port-scan');
  const inputIcmp = document.getElementById('thresh-icmp');
  const inputDns = document.getElementById('thresh-dns');
  const inputRepeat = document.getElementById('thresh-repeat');
  const inputSyn = document.getElementById('thresh-syn');

  // Sync Input Fields with Thresholds
  function syncThresholdInputs() {
    inputHighPacket.value = thresholds.highPacketVolume;
    inputHostScan.value = thresholds.uniqueDestinations;
    inputPortScan.value = thresholds.uniquePorts;
    inputIcmp.value = thresholds.highIcmp;
    inputDns.value = thresholds.highDns;
    inputRepeat.value = thresholds.repeatedCommunication;
    inputSyn.value = thresholds.highSyn;
  }

  // --- Render Dashboard UI ---
  function renderDashboard() {
    if (!trafficStats) return;

    if (emptyStateSection) {
      emptyStateSection.classList.add('hidden');
    }
    dashboardSection.classList.remove('hidden');

    // Overview Cards
    totalPacketsMetric.textContent = trafficStats.totalPackets.toLocaleString();
    uniqueSourcesMetric.textContent = trafficStats.uniqueSourcesCount.toLocaleString();
    uniqueDestinationsMetric.textContent = trafficStats.uniqueDestinationsCount.toLocaleString();

    activeSourceMetric.textContent = trafficStats.mostActiveSource.ip;
    activeSourceMeta.textContent = `${trafficStats.mostActiveSource.count.toLocaleString()} packets generated`;

    contactedDestMetric.textContent = trafficStats.mostContactedDest.ip;
    contactedDestMeta.textContent = `${trafficStats.mostContactedDest.count.toLocaleString()} packets received`;

    commonProtoMetric.textContent = trafficStats.mostCommonProto.protocol;
    commonProtoMeta.textContent = `${trafficStats.mostCommonProto.count.toLocaleString()} packets recorded`;

    avgLenMetric.textContent = trafficStats.avgPacketLength !== null ? `${trafficStats.avgPacketLength} B` : 'N/A';

    if (trafficStats.captureDuration !== null) {
      const dur = trafficStats.captureDuration;
      captureDurationMetric.textContent = dur < 1 ? `${(dur * 1000).toFixed(1)} ms` : `${dur.toFixed(2)} s`;
      const rate = dur > 0 ? `${(trafficStats.totalPackets / dur).toFixed(1)} pkts/sec` : 'Instant burst';
      packetRateMeta.textContent = rate;
    } else {
      captureDurationMetric.textContent = 'N/A';
      packetRateMeta.textContent = 'No timestamps';
    }

    // Top Sources with Relative Progress Bar
    const maxSourceCount = trafficStats.topSources.length > 0 ? trafficStats.topSources[0].count : 1;
    topSourcesList.innerHTML = '';
    if (trafficStats.topSources.length === 0) {
      topSourcesList.innerHTML = '<p class="text-secondary text-sm">No source host data available.</p>';
    } else {
      trafficStats.topSources.forEach((item, idx) => {
        const percent = Math.max(5, Math.round((item.count / maxSourceCount) * 100));
        const div = document.createElement('div');
        div.className = 'rank-item';
        div.innerHTML = `
          <div class="rank-item-header">
            <span class="rank-item-name">${idx + 1}. ${escapeHtml(item.ip)}</span>
            <span class="rank-item-count">${item.count.toLocaleString()} pkts</span>
          </div>
          <div class="progress-track">
            <div class="progress-bar" style="width: ${percent}%;"></div>
          </div>
        `;
        topSourcesList.appendChild(div);
      });
    }

    // Top Destinations with Relative Progress Bar
    const maxDestCount = trafficStats.topDestinations.length > 0 ? trafficStats.topDestinations[0].count : 1;
    topDestsList.innerHTML = '';
    if (trafficStats.topDestinations.length === 0) {
      topDestsList.innerHTML = '<p class="text-secondary text-sm">No destination host data available.</p>';
    } else {
      trafficStats.topDestinations.forEach((item, idx) => {
        const percent = Math.max(5, Math.round((item.count / maxDestCount) * 100));
        const div = document.createElement('div');
        div.className = 'rank-item';
        div.innerHTML = `
          <div class="rank-item-header">
            <span class="rank-item-name">${idx + 1}. ${escapeHtml(item.ip)}</span>
            <span class="rank-item-count">${item.count.toLocaleString()} pkts</span>
          </div>
          <div class="progress-track">
            <div class="progress-bar progress-bar-alt" style="width: ${percent}%;"></div>
          </div>
        `;
        topDestsList.appendChild(div);
      });
    }

    // Protocol Distribution with Percentages
    protoDistributionList.innerHTML = '';
    trafficStats.protocolList.forEach(item => {
      const share = trafficStats.totalPackets > 0 ? ((item.count / trafficStats.totalPackets) * 100).toFixed(1) : 0;
      const div = document.createElement('div');
      div.className = 'rank-item';
      div.innerHTML = `
        <div class="rank-item-header">
          <span class="rank-item-name">${escapeHtml(item.protocol)}</span>
          <span class="rank-item-count">${item.count.toLocaleString()} pkts (${share}%)</span>
        </div>
        <div class="progress-track">
          <div class="progress-bar progress-bar-proto" style="width: ${share}%;"></div>
        </div>
      `;
      protoDistributionList.appendChild(div);
    });

    // Run Detection Engine
    const triage = runDetectionEngine(trafficStats, thresholds);
    activeAlerts = triage.alerts;

    // Render Investigation Score & Visual XAI Attribution Bar
    scoreValue.textContent = triage.score;
    scoreLabel.textContent = triage.scoreLabel;
    scoreBreakdown.innerHTML = '';
    if (triage.scoreItems.length === 0) {
      scoreBreakdown.innerHTML = '<span class="score-tag">+0 (No triggered risk rules)</span>';
      scoreAttributionContainer.classList.add('hidden');
    } else {
      triage.scoreItems.forEach(item => {
        const tag = document.createElement('span');
        tag.className = 'score-tag';
        tag.textContent = `+${item.points} ${item.name}`;
        scoreBreakdown.appendChild(tag);
      });

      // Group points by category for the XAI Feature Attribution bar
      const byCategory = new Map();
      triage.scoreItems.forEach(item => {
        const existing = byCategory.get(item.category) || { category: item.category, color: item.color, points: 0 };
        existing.points += item.points;
        byCategory.set(item.category, existing);
      });

      attributionTrack.innerHTML = '';
      attributionLegend.innerHTML = '';
      scoreAttributionContainer.classList.remove('hidden');

      Array.from(byCategory.values()).forEach(cat => {
        const pct = ((cat.points / Math.max(1, triage.score)) * 100).toFixed(1);
        const seg = document.createElement('div');
        seg.className = 'attribution-segment';
        seg.style.width = `${pct}%`;
        seg.style.backgroundColor = cat.color;
        seg.title = `${cat.category}: +${cat.points} pts (${pct}%)`;
        attributionTrack.appendChild(seg);

        const legItem = document.createElement('span');
        legItem.className = 'attribution-legend-item';
        legItem.innerHTML = `<span class="attribution-dot" style="background: ${escapeHtml(cat.color)};"></span> ${escapeHtml(cat.category)} (${pct}%)`;
        attributionLegend.appendChild(legItem);
      });
    }

    // Refresh Anonymized Context for Privacy-Safe XAI Co-Pilot
    refreshXaiContext();

    // Populate Source Filter Dropdown
    populateFilterDropdowns();

    // Render Alerts
    renderAlerts();

    // Render Packet Table Preview (First 50 packets)
    renderPacketTable();
  }

  // --- Populate Filter Dropdowns ---
  function populateFilterDropdowns() {
    // Retain previous selection if valid
    const currentSrcVal = alertSourceFilter.value;
    alertSourceFilter.innerHTML = '<option value="ALL">All Source IPs</option>';
    if (trafficStats) {
      Array.from(trafficStats.sourceCounts.keys()).sort().forEach(src => {
        const opt = document.createElement('option');
        opt.value = src;
        opt.textContent = src;
        alertSourceFilter.appendChild(opt);
      });
    }
    if (currentSrcVal) {
      alertSourceFilter.value = currentSrcVal;
    }
  }

  // --- Render Filtered Alerts ---
  function renderAlerts() {
    const searchTerm = alertSearchInput.value.toLowerCase().trim();
    const severityFilter = alertSeverityFilter.value;
    const sourceFilter = alertSourceFilter.value;

    const filtered = activeAlerts.filter(alert => {
      if (severityFilter !== 'ALL' && alert.severity !== severityFilter) {
        return false;
      }
      if (sourceFilter !== 'ALL' && alert.source !== sourceFilter) {
        return false;
      }
      if (searchTerm) {
        const searchable = `${alert.name} ${alert.source} ${alert.destination} ${alert.observed} ${alert.whyItMatters}`.toLowerCase();
        if (!searchable.includes(searchTerm)) {
          return false;
        }
      }
      return true;
    });

    alertCountBadge.textContent = `${filtered.length} of ${activeAlerts.length} Alerts`;
    alertsFeed.innerHTML = '';

    if (filtered.length === 0) {
      if (activeAlerts.length === 0) {
        alertsFeed.innerHTML = `
          <div class="empty-state">
            <svg class="empty-icon" fill="none" viewBox="0 0 24 24" stroke="currentColor">
              <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" />
            </svg>
            <h3 style="font-size: 1.1rem; color: #f8fafc; font-weight: 700;">No Anomalies Triggered</h3>
            <p style="margin-top: 0.35rem; font-size: 0.85rem;">All observed traffic is within your configured baseline thresholds.</p>
            <p style="margin-top: 0.25rem; font-size: 0.78rem; color: #94a3b8;">Remember: Benign baseline traffic is the standard state for most production networks.</p>
          </div>
        `;
      } else {
        alertsFeed.innerHTML = `
          <div class="empty-state">
            <h3 style="font-size: 1rem; color: #f8fafc; font-weight: 600;">No Alerts Match Selected Filters</h3>
            <p style="margin-top: 0.35rem; font-size: 0.85rem;">Try clearing your search term or setting severity / source filters back to "All".</p>
          </div>
        `;
      }
      return;
    }

    const MAX_ALERTS_DOM = 100;
    const displayAlerts = filtered.slice(0, MAX_ALERTS_DOM);

    if (filtered.length > MAX_ALERTS_DOM) {
      const capNotice = document.createElement('div');
      capNotice.className = 'notice-banner';
      capNotice.style.marginBottom = '1rem';
      capNotice.textContent = `Showing top ${MAX_ALERTS_DOM} of ${filtered.length} matching alerts (ordered by severity) to keep your browser responsive. Use the search and filters above to inspect specific IPs.`;
      alertsFeed.appendChild(capNotice);
    }

    displayAlerts.forEach(alert => {
      const card = document.createElement('div');
      const sevClass = alert.severity.toLowerCase();
      card.className = `alert-card severity-${sevClass}`;

      let badgeColor = 'badge-info';
      if (alert.severity === 'High') badgeColor = 'badge-high';
      else if (alert.severity === 'Medium') badgeColor = 'badge-medium';
      else if (alert.severity === 'Low') badgeColor = 'badge-low';

      const xaiHtml = alert.xaiFactors && alert.xaiFactors.length > 0
        ? `
          <div class="xai-evidence-box">
            <div class="xai-evidence-title">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                <polyline points="22 12 18 12 15 21 9 3 6 12 2 12"></polyline>
              </svg>
              Local XAI Feature Attribution (Why this triggered)
            </div>
            <div class="xai-factors-grid">
              ${alert.xaiFactors.map(f => `
                <div class="xai-factor-pill">
                  <span class="xai-factor-label">${escapeHtml(f.label)}</span>
                  <span class="xai-factor-value">${escapeHtml(f.value)}</span>
                </div>
              `).join('')}
            </div>
          </div>
        `
        : '';

      const filterHtml = alert.wiresharkFilter
        ? `
          <div class="wireshark-filter-bar">
            <div style="display: flex; align-items: center; gap: 0.5rem; flex-wrap: wrap;">
              <span style="font-size: 0.72rem; text-transform: uppercase; font-weight: 700; color: #94a3b8;">Wireshark Filter:</span>
              <code class="wireshark-filter-code">${escapeHtml(alert.wiresharkFilter)}</code>
            </div>
            <button type="button" class="btn btn-sm copy-filter-btn" data-filter="${escapeHtml(alert.wiresharkFilter)}">
              Copy Filter
            </button>
          </div>
        `
        : '';

      card.innerHTML = `
        <div class="alert-header">
          <div class="alert-title-group">
            <span class="badge ${badgeColor}">${escapeHtml(alert.severity)}</span>
            <span class="alert-name">${escapeHtml(alert.name)}</span>
          </div>
        </div>

        <div class="alert-meta-grid">
          <div class="alert-meta-item">
            <strong>Source Host:</strong>
            <span>${escapeHtml(alert.source)}</span>
          </div>
          <div class="alert-meta-item">
            <strong>Destination:</strong>
            <span>${escapeHtml(alert.destination)}</span>
          </div>
          <div class="alert-meta-item">
            <strong>Observed:</strong>
            <span>${escapeHtml(alert.observed)}</span>
          </div>
          <div class="alert-meta-item">
            <strong>Threshold:</strong>
            <span>${escapeHtml(alert.threshold)}</span>
          </div>
        </div>

        ${xaiHtml}

        <div class="alert-body-section">
          <h4>Why this activity could matter:</h4>
          <p>${escapeHtml(alert.whyItMatters)}</p>
        </div>

        <div class="alert-body-section">
          <h4>Possible benign explanations:</h4>
          <ul class="alert-list">
            ${alert.benignExplanations.map(exp => `<li>${escapeHtml(exp)}</li>`).join('')}
          </ul>
        </div>

        <div class="suggested-box">
          <h4>Suggested Investigation Steps:</h4>
          <ol class="alert-list">
            ${alert.suggestedInvestigation.map(step => `<li>${escapeHtml(step)}</li>`).join('')}
          </ol>
        </div>

        ${filterHtml}

        <div class="alert-actions-row">
          <button type="button" class="btn btn-sm btn-accent alert-xai-btn" data-alert-name="${escapeHtml(alert.name)}" data-source="${escapeHtml(alert.source)}" style="border-color: rgba(52, 211, 153, 0.4); color: #34d399; background: rgba(52, 211, 153, 0.1);">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
              <path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"></path>
            </svg>
            Explain with XAI Co-Pilot
          </button>
          <button type="button" class="btn btn-sm btn-accent alert-intel-btn" data-query="${escapeHtml(alert.name + ' - ' + alert.observed)}">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
              <circle cx="11" cy="11" r="8"></circle>
              <line x1="21" y1="21" x2="16.65" y2="16.65"></line>
            </svg>
            Research on Google Search
          </button>
        </div>
      `;

      alertsFeed.appendChild(card);
    });
  }

  // --- Render Raw Packet Table Preview ---
  function renderPacketTable() {
    packetTableBody.innerHTML = '';
    const previewList = parsedPackets.slice(0, 50);
    packetTableCount.textContent = `Showing first ${previewList.length} of ${parsedPackets.length} packets`;

    previewList.forEach(p => {
      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td>${escapeHtml(p.number || '-')}</td>
        <td>${escapeHtml(p.time || '-')}</td>
        <td>${escapeHtml(p.source || '-')}</td>
        <td>${escapeHtml(p.destination || '-')}</td>
        <td><span class="badge badge-demo" style="background: rgba(56, 189, 248, 0.1); color: #38bdf8; border: 1px solid rgba(56, 189, 248, 0.2);">${escapeHtml(p.protocol || '-')}</span></td>
        <td>${escapeHtml(p.length || '-')}</td>
        <td class="info-col">${escapeHtml(p.info || '-')}</td>
      `;
      packetTableBody.appendChild(tr);
    });
  }

  // --- Process CSV String (from File or Demo) ---
  function processCSVData(csvText, filename, isDemo = false) {
    currentFileName = filename;
    isDemoData = isDemo;

    fileStatusBox.classList.remove('hidden');
    fileNameDisplay.textContent = filename;
    demoBadge.classList.toggle('hidden', !isDemo);

    try {
      const rows = parseCSV(csvText);
      if (rows.length < 2) {
        showParseError('The file appears to be empty or contains only a header line.');
        return;
      }

      const headers = rows[0];
      const fieldMap = mapHeaders(headers);

      // Validate critical fields
      const missingFields = [];
      if (fieldMap.source === undefined) missingFields.push('Source');
      if (fieldMap.destination === undefined) missingFields.push('Destination');

      if (fieldMap.source === undefined && fieldMap.destination === undefined) {
        showParseError('This CSV does not appear to contain a Source address or Destination address column. Analysis cannot proceed without endpoints.');
        return;
      }

      // Warn if optional fields are missing
      const optionalWarnings = [];
      if (fieldMap.protocol === undefined) optionalWarnings.push('Protocol');
      if (fieldMap.length === undefined) optionalWarnings.push('Length');
      if (fieldMap.info === undefined) optionalWarnings.push('Info (port/flag analysis)');

      if (optionalWarnings.length > 0 || missingFields.length > 0) {
        missingFieldsNotice.classList.remove('hidden');
        missingFieldsNotice.textContent = `Notice: Missing fields detected: ${[...missingFields, ...optionalWarnings].join(', ')}. Triage is functioning with available columns.`;
      } else {
        missingFieldsNotice.classList.add('hidden');
      }

      // Convert rows to normalized packet objects with safe cell extraction
      parsedPackets = [];
      for (let i = 1; i < rows.length; i++) {
        const row = rows[i];
        if (!row || row.length === 0 || (row.length === 1 && row[0] === '')) continue;

        const getCell = (colIdx, fallback = '') => {
          if (colIdx === undefined || colIdx === null || colIdx < 0 || colIdx >= row.length) {
            return fallback;
          }
          const val = row[colIdx];
          return val !== undefined && val !== null ? val.toString().trim() : fallback;
        };

        parsedPackets.push({
          number: getCell(fieldMap.number, `${i}`),
          time: getCell(fieldMap.time, ''),
          source: getCell(fieldMap.source, 'Unknown') || 'Unknown',
          destination: getCell(fieldMap.destination, 'Unknown') || 'Unknown',
          protocol: getCell(fieldMap.protocol, 'OTHER') || 'OTHER',
          length: getCell(fieldMap.length, ''),
          info: getCell(fieldMap.info, '')
        });
      }

      // Update File Status Display
      parseStatusBadge.className = 'badge badge-success';
      parseStatusBadge.textContent = 'Parsed Successfully';
      packetCountDisplay.textContent = `${parsedPackets.length.toLocaleString()} packets loaded`;

      // Aggregate, reset stale XAI chat thread, and render dashboard
      trafficStats = analyzeTraffic(parsedPackets, fieldMap);
      resetXaiChat();
      renderDashboard();

    } catch (err) {
      console.error(err);
      showParseError('Failed to parse CSV: ' + err.message);
    }
  }

  function showParseError(message) {
    parseStatusBadge.className = 'badge badge-error';
    parseStatusBadge.textContent = 'Parsing Failed';
    packetCountDisplay.textContent = '0 packets';
    missingFieldsNotice.classList.remove('hidden');
    missingFieldsNotice.textContent = message;
    dashboardSection.classList.add('hidden');
    if (emptyStateSection) {
      emptyStateSection.classList.remove('hidden');
    }
  }

  // --- Reset / Clear Loaded Capture ---
  function clearCaptureData() {
    parsedPackets = [];
    trafficStats = null;
    activeAlerts = [];
    currentFileName = '';
    fileInput.value = '';
    fileStatusBox.classList.add('hidden');
    dashboardSection.classList.add('hidden');
    if (emptyStateSection) {
      emptyStateSection.classList.remove('hidden');
    }
    alertSearchInput.value = '';
    alertSeverityFilter.value = 'ALL';
    alertSourceFilter.value = 'ALL';
    resetXaiChat();
  }

  if (clearDataBtn) {
    clearDataBtn.addEventListener('click', clearCaptureData);
  }

  // --- Event Listeners: File Upload & Drag/Drop ---
  const browseBtn = document.getElementById('browse-btn');

  // Open file selector when clicking the drop zone or browse button
  dropZone.addEventListener('click', () => {
    fileInput.click();
  });

  if (browseBtn) {
    browseBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      fileInput.click();
    });
  }

  // Keyboard accessibility
  dropZone.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      fileInput.click();
    }
  });

  // Global window drag prevention so missing the drop zone doesn't hijack browser
  window.addEventListener('dragover', (e) => e.preventDefault());
  window.addEventListener('drop', (e) => e.preventDefault());

  // Drop zone drag events with stopPropagation
  ['dragenter', 'dragover'].forEach(name => {
    dropZone.addEventListener(name, (e) => {
      e.preventDefault();
      e.stopPropagation();
      dropZone.classList.add('dragover');
    });
  });

  ['dragleave', 'dragend'].forEach(name => {
    dropZone.addEventListener(name, (e) => {
      e.preventDefault();
      e.stopPropagation();
      dropZone.classList.remove('dragover');
    });
  });

  dropZone.addEventListener('drop', (e) => {
    e.preventDefault();
    e.stopPropagation();
    dropZone.classList.remove('dragover');
    if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      handleUploadedFile(e.dataTransfer.files[0]);
    }
  });

  fileInput.addEventListener('change', (e) => {
    if (e.target.files && e.target.files.length > 0) {
      handleUploadedFile(e.target.files[0]);
    }
  });

  function handleUploadedFile(file) {
    if (!file) return;

    // Detect if user uploaded raw .pcap or .pcapng binary file instead of CSV export
    const fileName = file.name || 'capture.csv';
    const lowerName = fileName.toLowerCase();

    if (lowerName.endsWith('.pcap') || lowerName.endsWith('.pcapng') || lowerName.endsWith('.cap')) {
      showParseError(`"${fileName}" appears to be a raw PCAP capture file. This tool requires a CSV export from Wireshark. In Wireshark, click: File > Export Packet Dissections > As CSV...`);
      return;
    }

    const reader = new FileReader();
    reader.onload = (event) => {
      const content = event.target ? event.target.result : null;
      if (!content || typeof content !== 'string' || content.trim().length === 0) {
        showParseError(`File "${fileName}" appears to be empty or unreadable.`);
        return;
      }
      // Show immediate feedback before synchronous parse on large captures
      fileStatusBox.classList.remove('hidden');
      fileNameDisplay.textContent = fileName;
      parseStatusBadge.className = 'badge badge-info';
      parseStatusBadge.textContent = 'Analyzing locally...';
      packetCountDisplay.textContent = 'Processing packets...';

      setTimeout(() => {
        processCSVData(content, fileName, false);
        // Reset input value so re-uploading the same file works
        fileInput.value = '';
      }, 10);
    };

    reader.onerror = (err) => {
      console.error(err);
      showParseError('An error occurred while reading the file from your computer.');
      fileInput.value = '';
    };

    reader.readAsText(file);
  }

  // --- Event Listeners: Demo Data Buttons ---
  document.getElementById('load-sample-normal').addEventListener('click', () => {
    processCSVData(SAMPLES.normal, 'normal-traffic.csv (Demo)', true);
  });

  document.getElementById('load-sample-highvol').addEventListener('click', () => {
    processCSVData(SAMPLES.highVolume, 'high-volume-traffic.csv (Demo)', true);
  });

  document.getElementById('load-sample-mixed').addEventListener('click', () => {
    processCSVData(SAMPLES.mixedSoc, 'mixed-soc-lab.csv (Demo)', true);
  });

  // --- Event Listeners: Filters & Search ---
  alertSearchInput.addEventListener('input', renderAlerts);
  alertSeverityFilter.addEventListener('change', renderAlerts);
  alertSourceFilter.addEventListener('change', renderAlerts);

  // --- Event Listeners: Settings Modal ---
  openSettingsBtn.addEventListener('click', () => {
    syncThresholdInputs();
    settingsModal.classList.add('active');
  });

  closeSettingsBtn.addEventListener('click', () => {
    settingsModal.classList.remove('active');
  });

  settingsModal.addEventListener('click', (e) => {
    if (e.target === settingsModal) {
      settingsModal.classList.remove('active');
    }
  });

  resetSettingsBtn.addEventListener('click', () => {
    thresholds = { ...DEFAULT_THRESHOLDS };
    syncThresholdInputs();
    if (trafficStats) {
      renderDashboard();
    }
  });

  saveSettingsBtn.addEventListener('click', () => {
    thresholds.highPacketVolume = parseInt(inputHighPacket.value, 10) || DEFAULT_THRESHOLDS.highPacketVolume;
    thresholds.uniqueDestinations = parseInt(inputHostScan.value, 10) || DEFAULT_THRESHOLDS.uniqueDestinations;
    thresholds.uniquePorts = parseInt(inputPortScan.value, 10) || DEFAULT_THRESHOLDS.uniquePorts;
    thresholds.highIcmp = parseInt(inputIcmp.value, 10) || DEFAULT_THRESHOLDS.highIcmp;
    thresholds.highDns = parseInt(inputDns.value, 10) || DEFAULT_THRESHOLDS.highDns;
    thresholds.repeatedCommunication = parseInt(inputRepeat.value, 10) || DEFAULT_THRESHOLDS.repeatedCommunication;
    thresholds.highSyn = parseInt(inputSyn.value, 10) || DEFAULT_THRESHOLDS.highSyn;

    settingsModal.classList.remove('active');

    if (trafficStats) {
      renderDashboard();
    }
  });

  // --- Threat Intelligence (Google Search Grounded) Handler ---
  const intelForm = document.getElementById('intel-search-form');
  const intelQueryInput = document.getElementById('intel-query-input');
  const intelLoadingBox = document.getElementById('intel-loading-box');
  const intelResultBox = document.getElementById('intel-result-box');
  const intelResultContent = document.getElementById('intel-result-content');
  const intelSourcesContainer = document.getElementById('intel-sources-container');
  const intelSourceList = document.getElementById('intel-source-list');

  function formatInline(str) {
    return str
      .replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>')
      .replace(/`([^`]+)`/g, '<code class="text-mono" style="background: rgba(30,41,59,0.8); padding: 0.1rem 0.3rem; border-radius: 3px;">$1</code>');
  }

  function formatMarkdown(text) {
    if (!text) return '';
    const safe = escapeHtml(text);
    const lines = safe.split('\n');
    let html = '';
    let inList = false;

    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line) {
        if (inList) { html += '</ul>'; inList = false; }
        continue;
      }

      if (line.startsWith('### ') || line.startsWith('## ') || line.startsWith('# ')) {
        if (inList) { html += '</ul>'; inList = false; }
        const headingText = line.replace(/^#+\s*/, '');
        html += `<h4>${headingText}</h4>`;
      } else if (line.match(/^\d+\.\s+/)) {
        if (inList) { html += '</ul>'; inList = false; }
        const itemText = line.replace(/^\d+\.\s+/, '');
        html += `<p style="margin-bottom: 0.35rem;"><strong>${line.match(/^\d+\./)[0]}</strong> ${formatInline(itemText)}</p>`;
      } else if (line.startsWith('* ') || line.startsWith('- ')) {
        if (!inList) { html += '<ul>'; inList = true; }
        const itemText = line.substring(2);
        html += `<li>${formatInline(itemText)}</li>`;
      } else {
        if (inList) { html += '</ul>'; inList = false; }
        html += `<p style="margin-bottom: 0.5rem;">${formatInline(line)}</p>`;
      }
    }
    if (inList) { html += '</ul>'; }
    return html;
  }

  async function performThreatIntelSearch(query) {
    if (!query || !query.trim()) return;
    intelQueryInput.value = query;

    intelLoadingBox.classList.remove('hidden');
    intelResultBox.classList.add('hidden');
    intelResultContent.innerHTML = '';
    intelSourceList.innerHTML = '';
    intelSourcesContainer.classList.add('hidden');

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 12000);

    try {
      const res = await fetch('/api/threat-intel', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ query: query.trim() }),
        signal: controller.signal,
      });
      clearTimeout(timeoutId);

      if (!res.ok) {
        const errData = await res.json().catch(() => ({}));
        throw new Error(errData.error || `Server responded with status ${res.status}`);
      }

      const data = await res.json();
      intelLoadingBox.classList.add('hidden');
      intelResultBox.classList.remove('hidden');

      let htmlOutput = '';
      if (data.notice) {
        htmlOutput += `
          <div style="background: rgba(56, 189, 248, 0.12); border: 1px solid rgba(56, 189, 248, 0.35); border-radius: 6px; padding: 0.5rem 0.75rem; font-size: 0.8rem; color: #bae6fd; margin-bottom: 0.85rem; display: flex; align-items: center; gap: 0.5rem;">
            <span>ℹ️</span>
            <span>${escapeHtml(data.notice)}</span>
          </div>
        `;
      }
      htmlOutput += formatMarkdown(data.answer);
      intelResultContent.innerHTML = htmlOutput;

      // Render Google Search Grounding Sources
      if (data.sources && Array.isArray(data.sources) && data.sources.length > 0) {
        intelSourcesContainer.classList.remove('hidden');
        data.sources.forEach(src => {
          if (!src || !src.uri) return;
          const a = document.createElement('a');
          a.className = 'intel-source-badge';
          a.href = src.uri;
          a.target = '_blank';
          a.rel = 'noopener noreferrer';
          a.innerHTML = `
            <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
              <circle cx="12" cy="12" r="10"></circle>
              <line x1="2" y1="12" x2="22" y2="12"></line>
              <path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"></path>
            </svg>
            <span>${escapeHtml(src.title || src.uri)}</span>
          `;
          intelSourceList.appendChild(a);
        });
      }
    } catch (err) {
      clearTimeout(timeoutId);
      console.error(err);
      intelLoadingBox.classList.add('hidden');
      intelResultBox.classList.remove('hidden');
      const reason = err?.name === 'AbortError' ? 'Live search timed out after 12 seconds.' : err.message;
      intelResultContent.innerHTML = `
        <div style="color: #f87171;">
          <strong>Threat Intelligence Query Notice:</strong> ${escapeHtml(reason)}
          <p style="margin-top: 0.35rem; font-size: 0.8rem; color: #94a3b8;">
            Local packet triage and XAI analysis continue to operate normally in your browser.
          </p>
        </div>
      `;
    }
  }

  if (intelForm) {
    intelForm.addEventListener('submit', (e) => {
      e.preventDefault();
      performThreatIntelSearch(intelQueryInput.value);
    });
  }

  // Quick Suggestion Chips (Threat Intel)
  document.querySelectorAll('.intel-chip[data-query]').forEach(btn => {
    btn.addEventListener('click', () => {
      const query = btn.getAttribute('data-query');
      if (query) performThreatIntelSearch(query);
    });
  });

  // --- Privacy-Safe Explainable AI (XAI) Co-Pilot Logic ---
  const xaiChatThread = document.getElementById('xai-chat-thread');
  const xaiChatForm = document.getElementById('xai-chat-form');
  const xaiChatInput = document.getElementById('xai-chat-input');
  const xaiLoadingBox = document.getElementById('xai-loading-box');
  const xaiAliasLegend = document.getElementById('xai-alias-legend');
  const xaiPayloadPreview = document.getElementById('xai-payload-preview');
  const xaiTogglePreviewBtn = document.getElementById('xai-toggle-preview-btn');
  const xaiClearChatBtn = document.getElementById('xai-clear-chat-btn');

  let xaiHistory = [];
  let currentAnonymizedContext = null;
  let currentIpToAlias = new Map();

  function getHostAlias(ip, ipToAlias) {
    if (!ip || ip === 'Unknown' || ip.startsWith('Multiple') || ip.startsWith('Various') || ip.startsWith('Gateway')) {
      return ip;
    }
    if (ip.includes('unique destination')) return ip;
    if (!ipToAlias.has(ip)) {
      const idx = ipToAlias.size;
      const letter = idx < 26 ? String.fromCharCode(65 + idx) : `Host-${idx + 1}`;
      ipToAlias.set(ip, idx < 26 ? `Host-${letter}` : letter);
    }
    return ipToAlias.get(ip);
  }

  function buildAnonymizedTriageSummary() {
    if (!trafficStats) return null;
    const ipToAlias = new Map();

    // Assign stable aliases to top active sources & alerted hosts first
    trafficStats.topSources.forEach(s => getHostAlias(s.ip, ipToAlias));
    activeAlerts.forEach(a => {
      getHostAlias(a.source, ipToAlias);
      getHostAlias(a.destination, ipToAlias);
    });

    const sanitizedAlerts = activeAlerts.slice(0, 40).map(a => {
      const srcAlias = getHostAlias(a.source, ipToAlias);
      const dstAlias = getHostAlias(a.destination, ipToAlias);
      // O(1) IP masking in observed text
      let safeObserved = a.observed;
      if (a.source && srcAlias !== a.source) {
        safeObserved = safeObserved.split(a.source).join(srcAlias);
      }
      if (a.destination && dstAlias !== a.destination) {
        safeObserved = safeObserved.split(a.destination).join(dstAlias);
      }
      return {
        ruleName: a.name,
        severity: a.severity,
        sourceAlias: srcAlias,
        destinationAlias: dstAlias,
        observed: safeObserved,
        threshold: a.threshold,
        xaiSummary: (a.xaiFactors || []).map(f => `${f.label}: ${f.value}`)
      };
    });

    const topHostProfiles = trafficStats.topSources.slice(0, 5).map(s => ({
      hostAlias: getHostAlias(s.ip, ipToAlias),
      packetCount: s.count,
      uniqueDestinations: trafficStats.sourceDestinations.get(s.ip)?.size || 0,
      synSent: trafficStats.sourceSynCounts.get(s.ip) || 0,
      synAckReceived: trafficStats.sourceSynAckReceived.get(s.ip) || 0,
      icmpCount: trafficStats.sourceIcmpCounts.get(s.ip) || 0,
      dnsCount: trafficStats.sourceDnsCounts.get(s.ip) || 0
    }));

    currentIpToAlias = ipToAlias;

    return {
      totalPackets: trafficStats.totalPackets,
      uniqueSourceCount: trafficStats.uniqueSourcesCount,
      uniqueDestinationCount: trafficStats.uniqueDestinationsCount,
      durationSeconds: trafficStats.captureDuration,
      avgPacketsPerHost: Number(trafficStats.avgPacketsPerSource.toFixed(1)),
      investigationScore: parseInt(scoreValue.textContent, 10) || 0,
      scoreLabel: scoreLabel.textContent,
      topProtocols: trafficStats.protocolList.slice(0, 6),
      topHostProfiles,
      alerts: sanitizedAlerts
    };
  }

  function refreshXaiContext() {
    currentAnonymizedContext = buildAnonymizedTriageSummary();
    if (!currentAnonymizedContext) return;

    // Update Local-Only IP Legend
    xaiAliasLegend.innerHTML = '<span style="font-size: 0.74rem; color: #94a3b8; font-weight: 600;">Local Legend (Browser-Only):</span>';
    if (currentIpToAlias.size > 0) {
      xaiAliasLegend.classList.remove('hidden');
      let shown = 0;
      for (const [realIp, alias] of currentIpToAlias.entries()) {
        if (shown >= 8) break;
        const pill = document.createElement('span');
        pill.className = 'xai-alias-pill';
        pill.textContent = `${alias} = ${realIp}`;
        xaiAliasLegend.appendChild(pill);
        shown++;
      }
    } else {
      xaiAliasLegend.classList.add('hidden');
    }

    if (xaiPayloadPreview) {
      xaiPayloadPreview.textContent = JSON.stringify(currentAnonymizedContext, null, 2);
    }
  }

  function resetXaiChat() {
    xaiHistory = [];
    currentAnonymizedContext = null;
    currentIpToAlias = new Map();
    if (xaiChatThread) {
      xaiChatThread.innerHTML = '';
      xaiChatThread.classList.add('hidden');
    }
    if (xaiClearChatBtn) xaiClearChatBtn.classList.add('hidden');
    if (xaiAliasLegend) xaiAliasLegend.classList.add('hidden');
    if (xaiPayloadPreview) {
      xaiPayloadPreview.textContent = '';
      xaiPayloadPreview.classList.add('hidden');
    }
    if (xaiTogglePreviewBtn) {
      xaiTogglePreviewBtn.textContent = 'Inspect Anonymized Data';
    }
  }

  function renderXaiMessage(role, text, noticeText) {
    xaiChatThread.classList.remove('hidden');
    xaiClearChatBtn.classList.remove('hidden');

    const msgDiv = document.createElement('div');
    msgDiv.className = role === 'user' ? 'xai-msg xai-msg-user' : 'xai-msg xai-msg-model';

    if (role === 'user') {
      msgDiv.innerHTML = `
        <div class="xai-msg-meta"><span>Analyst Question</span></div>
        <div>${escapeHtml(text)}</div>
      `;
    } else {
      let noticeHtml = '';
      if (noticeText) {
        noticeHtml = `
          <div style="background: rgba(56, 189, 248, 0.12); border: 1px solid rgba(56, 189, 248, 0.3); border-radius: 5px; padding: 0.4rem 0.65rem; font-size: 0.76rem; color: #bae6fd; margin-bottom: 0.5rem;">
            ℹ️ ${escapeHtml(noticeText)}
          </div>
        `;
      }
      msgDiv.innerHTML = `
        <div class="xai-msg-meta">
          <span style="color: #34d399;">XAI Triage Coach</span>
          <span>Anonymized Analysis</span>
        </div>
        ${noticeHtml}
        <div>${formatMarkdown(text)}</div>
      `;
    }

    xaiChatThread.appendChild(msgDiv);
    xaiChatThread.scrollTop = xaiChatThread.scrollHeight;
  }

  async function askXaiCopilot(question) {
    if (!question || !question.trim()) return;
    if (!currentAnonymizedContext) refreshXaiContext();
    if (!currentAnonymizedContext) return;

    const cleanQ = question.trim();
    xaiChatInput.value = '';
    renderXaiMessage('user', cleanQ);
    xaiLoadingBox.classList.remove('hidden');

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 12000);

    try {
      const res = await fetch('/api/xai-copilot', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          anonymizedSummary: currentAnonymizedContext,
          history: xaiHistory,
          question: cleanQ
        }),
        signal: controller.signal,
      });
      clearTimeout(timeoutId);

      const data = await res.json();
      xaiLoadingBox.classList.add('hidden');

      if (!res.ok) {
        throw new Error(data.error || `Server error (${res.status})`);
      }

      xaiHistory.push({ role: 'user', text: cleanQ });
      xaiHistory.push({ role: 'model', text: data.answer });
      renderXaiMessage('model', data.answer, data.notice);
    } catch (err) {
      clearTimeout(timeoutId);
      console.error(err);
      xaiLoadingBox.classList.add('hidden');
      const reason = err?.name === 'AbortError' ? 'Request timed out after 12 seconds' : err.message;
      renderXaiMessage('model', `Could not reach the live XAI Co-Pilot (${reason}). Note: all Local Statistical XAI clues, peer comparisons, time-burst rates, handshake ratios, and Wireshark filters shown on the dashboard above remain 100% computed locally in your browser.`);
    }
  }

  if (xaiChatForm) {
    xaiChatForm.addEventListener('submit', (e) => {
      e.preventDefault();
      askXaiCopilot(xaiChatInput.value);
    });
  }

  if (xaiTogglePreviewBtn) {
    xaiTogglePreviewBtn.addEventListener('click', () => {
      if (!currentAnonymizedContext) refreshXaiContext();
      xaiPayloadPreview.classList.toggle('hidden');
      xaiTogglePreviewBtn.textContent = xaiPayloadPreview.classList.contains('hidden')
        ? 'Inspect Anonymized Data'
        : 'Hide Anonymized Data';
    });
  }

  if (xaiClearChatBtn) {
    xaiClearChatBtn.addEventListener('click', () => {
      xaiHistory = [];
      xaiChatThread.innerHTML = '';
      xaiChatThread.classList.add('hidden');
      xaiClearChatBtn.classList.add('hidden');
    });
  }

  document.querySelectorAll('.xai-quick-prompt').forEach(btn => {
    btn.addEventListener('click', () => {
      const prompt = btn.getAttribute('data-prompt');
      if (prompt) askXaiCopilot(prompt);
    });
  });

  // --- Exportable SOC Triage Report (.md) ---
  function exportTriageReport() {
    if (!trafficStats) return;
    const scoreText = scoreValue.textContent;
    const labelText = scoreLabel.textContent;
    const lines = [
      `# Network Traffic Triage Report`,
      ``,
      `- **Capture File:** \`${currentFileName || 'Uploaded Capture'}\``,
      `- **Generated:** ${new Date().toISOString()}`,
      `- **Total Packets:** ${trafficStats.totalPackets}`,
      `- **Unique Sources / Destinations:** ${trafficStats.uniqueSourcesCount} / ${trafficStats.uniqueDestinationsCount}`,
      `- **Capture Duration:** ${trafficStats.captureDuration !== null ? trafficStats.captureDuration + 's' : 'N/A'}`,
      `- **Investigation Priority Score:** **${scoreText}** (${labelText})`,
      ``,
      `> *"An anomaly is a starting point for investigation, not proof of compromise. Detection tells an analyst where to look. Investigation determines what actually happened."*`,
      ``,
      `## Top Source Hosts`,
      ...trafficStats.topSources.map((s, idx) => `${idx + 1}. \`${s.ip}\` — ${s.count} packets`),
      ``,
      `## Protocol Distribution`,
      ...trafficStats.protocolList.map(p => `- **${p.protocol}:** ${p.count} packets`),
      ``,
      `## Triage Alerts (${activeAlerts.length})`,
      ``
    ];

    if (activeAlerts.length === 0) {
      lines.push(`No detection thresholds were exceeded in this capture.`);
    } else {
      activeAlerts.forEach((a, i) => {
        lines.push(`### ${i + 1}. [${a.severity}] ${a.name}`);
        lines.push(`- **Source:** \`${a.source}\` | **Destination:** \`${a.destination}\``);
        lines.push(`- **Observed:** ${a.observed} (Threshold: ${a.threshold})`);
        if (a.wiresharkFilter) {
          lines.push(`- **Wireshark Filter:** \`${a.wiresharkFilter}\``);
        }
        if (a.xaiFactors && a.xaiFactors.length > 0) {
          lines.push(`- **Local XAI Attribution:**`);
          a.xaiFactors.forEach(f => lines.push(`  - ${f.label}: ${f.value}`));
        }
        lines.push(`- **Why This Could Matter:** ${a.whyItMatters}`);
        lines.push(`- **Possible Benign Explanations:**`);
        a.benignExplanations.forEach(b => lines.push(`  - ${b}`));
        lines.push(`- **Suggested Investigation Steps:**`);
        a.suggestedInvestigation.forEach((s, idx) => lines.push(`  ${idx + 1}. ${s}`));
        lines.push(``);
      });
    }

    const blob = new Blob([lines.join('\n')], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    const baseName = (currentFileName || 'capture').replace(/[^a-z0-9._-]/gi, '_').replace(/\.csv$/i, '');
    link.download = `triage-report-${baseName}.md`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  }

  if (exportReportBtn) {
    exportReportBtn.addEventListener('click', exportTriageReport);
  }

  // Delegate button clicks on alert cards (Research, Explain with XAI, Copy Wireshark Filter)
  alertsFeed.addEventListener('click', (e) => {
    const copyBtn = e.target.closest('.copy-filter-btn');
    if (copyBtn) {
      const filterStr = copyBtn.getAttribute('data-filter');
      if (filterStr && navigator.clipboard) {
        navigator.clipboard.writeText(filterStr).then(() => {
          const prev = copyBtn.textContent;
          copyBtn.textContent = '✓ Copied!';
          setTimeout(() => { copyBtn.textContent = prev; }, 1600);
        }).catch(() => {});
      }
      return;
    }

    const xaiBtn = e.target.closest('.alert-xai-btn');
    if (xaiBtn) {
      const alertName = xaiBtn.getAttribute('data-alert-name');
      const srcIp = xaiBtn.getAttribute('data-source');
      const alias = currentIpToAlias.get(srcIp) || srcIp;
      const xaiSection = document.getElementById('xai-copilot-section');
      if (xaiSection) xaiSection.scrollIntoView({ behavior: 'smooth' });
      askXaiCopilot(`Explain the "${alertName}" alert for ${alias} in plain English: what do the statistical clues mean, what benign causes could explain it, and how should I verify it?`);
      return;
    }

    const btn = e.target.closest('.alert-intel-btn');
    if (btn) {
      const query = btn.getAttribute('data-query');
      if (query) {
        const intelSection = document.getElementById('threat-intel-section');
        if (intelSection) {
          intelSection.scrollIntoView({ behavior: 'smooth' });
        }
        performThreatIntelSearch(query);
      }
    }
  });

  // --- Initial Load: Keep workspace 100% clean and empty ---
  syncThresholdInputs();
  // Workspace remains pristine and empty until the user uploads a Wireshark CSV or selects a test scenario.
})();
