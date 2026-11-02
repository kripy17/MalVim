#!/usr/bin/env node
/**
 * MalVim Mock Telemetry WebSocket Server (RFC 6455 Zero-Dependency Implementation)
 *
 * Emits authentic dynamic malware analysis telemetry matching MalVim's
 * Guest-to-Host Event Schema across ws://127.0.0.1:8000/ws/events.
 */

import http from 'node:http';
import crypto from 'node:crypto';

const PORT = 8000;
const HOST = '127.0.0.1';
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

const MOCK_EVENTS = [
  {
    seq: 1,
    timestamp_ns: 1730542800100000000,
    timestamp_iso: new Date().toISOString(),
    relative_sec: 0.1,
    category: 'process',
    action: 'process_create',
    actor: { pid: 1042, ppid: 1001, exe: '/bin/bash', cmdline: 'bash -c "chmod +x /tmp/sample.elf && /tmp/sample.elf"' },
    target: { type: 'process', path: '/bin/bash' },
    tags: ['T1059.004'],
    severity: 'info',
    source: 'virtio_serial',
  },
  {
    seq: 2,
    timestamp_ns: 1730542800350000000,
    timestamp_iso: new Date().toISOString(),
    relative_sec: 0.35,
    category: 'file',
    action: 'chmod',
    actor: { pid: 1042, exe: '/bin/bash', cmdline: 'chmod +x /tmp/sample.elf' },
    target: { type: 'file', path: '/tmp/sample.elf', details: { mode: '0755', original_mode: '0644' } },
    tags: ['T1222.002'],
    severity: 'suspicious',
    source: 'syscall_parser',
  },
  {
    seq: 3,
    timestamp_ns: 1730542800720000000,
    timestamp_iso: new Date().toISOString(),
    relative_sec: 0.72,
    category: 'process',
    action: 'execve',
    actor: { pid: 1043, ppid: 1042, exe: '/tmp/sample.elf', cmdline: './sample.elf --daemon --stealth' },
    target: { type: 'process', path: '/tmp/sample.elf' },
    tags: ['sample_root', 'binary_exec'],
    severity: 'suspicious',
    source: 'virtio_serial',
  },
  {
    seq: 4,
    timestamp_ns: 1730542801150000000,
    timestamp_iso: new Date().toISOString(),
    relative_sec: 1.15,
    category: 'file',
    action: 'open_read',
    actor: { pid: 1043, exe: '/tmp/sample.elf', cmdline: './sample.elf --daemon --stealth' },
    target: { type: 'file', path: '/etc/os-release', details: { access: 'O_RDONLY' } },
    tags: ['T1082', 'recon'],
    severity: 'clean',
    source: 'syscall_parser',
  },
  {
    seq: 5,
    timestamp_ns: 1730542801450000000,
    timestamp_iso: new Date().toISOString(),
    relative_sec: 1.45,
    category: 'file',
    action: 'open_read',
    actor: { pid: 1043, exe: '/tmp/sample.elf', cmdline: './sample.elf --daemon --stealth' },
    target: { type: 'file', path: '/etc/passwd', details: { access: 'O_RDONLY' } },
    tags: ['T1082', 'credential_access'],
    severity: 'suspicious',
    source: 'syscall_parser',
  },
  {
    seq: 6,
    timestamp_ns: 1730542802100000000,
    timestamp_iso: new Date().toISOString(),
    relative_sec: 2.1,
    category: 'network',
    action: 'dns_query',
    actor: { pid: 1043, exe: '/tmp/sample.elf', cmdline: './sample.elf --daemon --stealth' },
    target: {
      type: 'dns',
      domain: 'beacon.darkorbit.xyz',
      query_type: 'A',
      addr: '192.168.100.1',
      details: { sink: 'FakeNet Wildcard DNS Responder', status: 'NOERROR' },
    },
    tags: ['T1071.004', 'c2_lookup'],
    severity: 'malicious',
    source: 'fake_dns',
  },
  {
    seq: 7,
    timestamp_ns: 1730542802550000000,
    timestamp_iso: new Date().toISOString(),
    relative_sec: 2.55,
    category: 'network',
    action: 'socket_connect',
    actor: { pid: 1043, exe: '/tmp/sample.elf', cmdline: './sample.elf --daemon --stealth' },
    target: {
      type: 'socket',
      addr: '192.168.100.1',
      port: 443,
      protocol: 'TCP/TLS',
      details: { cipher: 'TLS_AES_256_GCM_SHA384', alpn: 'http/1.1' },
    },
    tags: ['T1071.001', 'tls_beacon'],
    severity: 'malicious',
    source: 'virtio_serial',
  },
  {
    seq: 8,
    timestamp_ns: 1730542803200000000,
    timestamp_iso: new Date().toISOString(),
    relative_sec: 3.2,
    category: 'network',
    action: 'http_request',
    actor: { pid: 1043, exe: '/tmp/sample.elf', cmdline: './sample.elf --daemon --stealth' },
    target: {
      type: 'socket',
      domain: 'beacon.darkorbit.xyz',
      path: '/stage2.bin',
      details: { method: 'GET', status_code: 200, response_bytes: 38912 },
    },
    tags: ['T1105', 'dropper_payload'],
    severity: 'malicious',
    source: 'fake_http',
  },
  {
    seq: 9,
    timestamp_ns: 1730542803800000000,
    timestamp_iso: new Date().toISOString(),
    relative_sec: 3.8,
    category: 'file',
    action: 'file_write',
    actor: { pid: 1043, exe: '/tmp/sample.elf', cmdline: './sample.elf --daemon --stealth' },
    target: {
      type: 'file',
      path: '/tmp/.xmr_daemon',
      details: { bytes_written: 38912, mime: 'application/x-executable' },
    },
    tags: ['T1105', 'dropped_executable'],
    severity: 'malicious',
    source: 'syscall_parser',
  },
  {
    seq: 10,
    timestamp_ns: 1730542804300000000,
    timestamp_iso: new Date().toISOString(),
    relative_sec: 4.3,
    category: 'process',
    action: 'process_spawn',
    actor: { pid: 1043, exe: '/tmp/sample.elf', cmdline: './sample.elf --daemon --stealth' },
    target: {
      type: 'process',
      path: '/bin/chmod',
      details: { child_pid: 1044, cmdline: 'chmod +x /tmp/.xmr_daemon' },
    },
    tags: ['T1222.002'],
    severity: 'suspicious',
    source: 'virtio_serial',
  },
  {
    seq: 11,
    timestamp_ns: 1730542804850000000,
    timestamp_iso: new Date().toISOString(),
    relative_sec: 4.85,
    category: 'file',
    action: 'file_write',
    actor: { pid: 1043, exe: '/tmp/sample.elf', cmdline: './sample.elf --daemon --stealth' },
    target: {
      type: 'file',
      path: '/etc/cron.d/updater',
      details: { content: '*/5 * * * * root /tmp/.xmr_daemon >/dev/null 2>&1\n' },
    },
    tags: ['T1053.003', 'persistence'],
    severity: 'malicious',
    source: 'syscall_parser',
  },
  {
    seq: 12,
    timestamp_ns: 1730542805400000000,
    timestamp_iso: new Date().toISOString(),
    relative_sec: 5.4,
    category: 'process',
    action: 'execve',
    actor: {
      pid: 1045,
      ppid: 1043,
      exe: '/tmp/.xmr_daemon',
      cmdline: '/tmp/.xmr_daemon --algo rx/0 --url stratum+tcp://192.168.100.1:3333 -u 48B1... --threads 2',
    },
    target: { type: 'process', path: '/tmp/.xmr_daemon' },
    tags: ['T1496', 'cryptominer_active'],
    severity: 'malicious',
    source: 'virtio_serial',
  },
  {
    seq: 13,
    timestamp_ns: 1730542806150000000,
    timestamp_iso: new Date().toISOString(),
    relative_sec: 6.15,
    category: 'security',
    action: 'yara_match',
    actor: { pid: 1045, exe: '/tmp/.xmr_daemon', cmdline: '/tmp/.xmr_daemon' },
    target: {
      type: 'signature',
      rule: 'MALVIM_LINUX_XMRIG_MINER',
      description: 'Matches embedded Stratum protocol keywords and XMR mining signatures',
      details: { strings_matched: ['$stratum', '$pool_donate', '$rx_algo'] },
    },
    tags: ['signature_hit', 'T1496'],
    severity: 'malicious',
    source: 'static_yara',
  },
];

function encodeWebSocketFrame(payloadStr) {
  const payloadBytes = Buffer.from(payloadStr, 'utf8');
  const length = payloadBytes.length;

  let header;
  if (length <= 125) {
    header = Buffer.from([0x81, length]);
  } else if (length <= 65535) {
    header = Buffer.alloc(4);
    header[0] = 0x81;
    header[1] = 126;
    header.writeUInt16BE(length, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x81;
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(length), 2);
  }

  return Buffer.concat([header, payloadBytes]);
}

const server = http.createServer((req, res) => {
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ status: 'MalVim Mock Telemetry Server running', endpoints: ['/ws/events'] }));
});

server.on('upgrade', (req, socket, head) => {
  const key = req.headers['sec-websocket-key'];
  if (!key) {
    socket.destroy();
    return;
  }

  const acceptKey = crypto.createHash('sha1').update(key + WS_GUID).digest('base64');
  const responseHeaders = [
    'HTTP/1.1 101 Switching Protocols',
    'Upgrade: websocket',
    'Connection: Upgrade',
    `Sec-WebSocket-Accept: ${acceptKey}`,
    '',
    '',
  ];

  socket.write(responseHeaders.join('\r\n'));
  console.log('[*] Client connected to MalVim Telemetry WebSocket (/ws/events)');

  // Stream events sequentially to client
  let index = 0;
  const interval = setInterval(() => {
    if (index < MOCK_EVENTS.length) {
      const ev = MOCK_EVENTS[index];
      index += 1;
      const message = JSON.stringify({ type: 'analysis_event', event: ev });
      try {
        socket.write(encodeWebSocketFrame(message));
      } catch (err) {
        clearInterval(interval);
      }
    } else {
      clearInterval(interval);
    }
  }, 1200);

  socket.on('close', () => {
    clearInterval(interval);
    console.log('[-] Client disconnected from /ws/events');
  });

  socket.on('error', () => {
    clearInterval(interval);
  });
});

server.listen(PORT, HOST, () => {
  console.log(`[+] MalVim Mock Telemetry Gateway active at ws://${HOST}:${PORT}/ws/events`);
});
