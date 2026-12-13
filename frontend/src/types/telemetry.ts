export type SessionStatus =
  | 'standby'
  | 'queued'
  | 'initializing'
  | 'running'
  | 'interacting'
  | 'extending'
  | 'terminating'
  | 'completed';

export type OSProfile =
  | 'linux_alpine'
  | 'linux_ubuntu'
  | 'windows_10'
  | 'windows_11'
  | 'linux_arm64'
  | 'linux_arm'
  | 'linux_mips'
  | 'linux_mipsel'
  | 'linux_x86';

export type EventCategory =
  | 'process'
  | 'network'
  | 'file'
  | 'security'
  | 'syscall'
  | 'registry'
  | 'memory'
  | 'system'
  | 'terminal';

export type EventSeverity = 'clean' | 'info' | 'suspicious' | 'malicious';

export interface TargetSample {
  name: string;
  sizeBytes: number;
  sha256: string;
  md5: string;
  mimeType: string;
  architecture: string;
}

export interface SessionInfo {
  id: string;
  sample: TargetSample;
  status: SessionStatus;
  durationSec: number;
  timeRemainingSec: number;
  isAirGapped: boolean;
  networkMode?: 'airgapped' | 'controlled_egress' | 'offline';
  kvmAccelerated: boolean;
  vncUrl: string;
  eventsWsUrl: string;
  startedAt: string;
  osProfile?: OSProfile;
  parent_session_id?: string | null;
  fork_metadata?: any | null;
  isManualStop?: boolean;
}

export interface ActorInfo {
  pid: number;
  ppid?: number;
  exe: string;
  cmdline: string;
}

export interface EventTarget {
  type: 'file' | 'socket' | 'dns' | 'process' | 'signature' | 'registry' | 'memory' | 'system' | 'stream' | string;
  path?: string;
  addr?: string;
  port?: number;
  protocol?: string;
  domain?: string;
  query_type?: string;
  rule?: string;
  description?: string;
  details?: Record<string, unknown>;
}

export interface AnalysisEvent {
  seq: number;
  timestamp_ns: number;
  timestamp_iso: string;
  relative_sec: number;
  category: EventCategory;
  action: string;
  type?: string;
  actor: ActorInfo;
  target?: EventTarget;
  tags: string[];
  severity: EventSeverity;
  source: 'traced' | 'virtio_serial' | 'fake_dns' | 'fake_http' | 'static_yara' | 'syscall_parser' | 'sysmon';
}

export interface ProcessNode {
  pid: number;
  ppid: number | null;
  name: string;
  comm?: string;
  exe: string;
  cmdline: string;
  startTimeSec: number;
  endTimeSec: number | null;
  durationSec?: number | null;
  status: 'running' | 'exited' | 'killed' | 'terminated' | 'suspended' | 'tree_terminated' | 'active';
  risk: EventSeverity;
  tags: string[];
  eventCount: number;
  children: ProcessNode[];
}

export interface IdsAlert {
  sid: number;
  name: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  category: string;
  pattern?: string;
  mitre_technique?: string;
  evidence?: string;
  cve?: string;
}

export interface NetworkSinkEntry {
  id: string;
  timestamp: string;
  relative_sec: number;
  type: 'dns' | 'dns_tunnel' | 'doh' | 'http' | 'https' | 'raw_tcp' | 'smtp' | 'irc' | 'ftp' | 'smb';
  request: string;
  response: string;
  pid: number;
  bytes: number;
  status: 'intercepted' | 'sinked' | 'blocked';
  ids_alerts?: IdsAlert[];
  tls_decrypted?: boolean;
  sni?: string;
  ja3?: string;
  ja3_string?: string;
  request_body?: string;
  response_body?: string;
  headers?: Record<string, string>;
  response_headers?: Record<string, string>;
  method?: string;
  path?: string;
  threat_score?: number;
  ioc_type?: string;
  process_name?: string;
}

export interface CapaCapabilityMatch {
  name: string;
  namespace: string;
  description: string;
  attack_ids: string[];
  scope?: string;
  matched_features: string[];
}

export interface CapaAnalysisResult {
  capabilities: CapaCapabilityMatch[];
  attack_mapping: Record<string, string[]>;
  total_capabilities: number;
  namespaces: string[];
}

export interface MitreTechnique {
  id: string;
  name: string;
  tactic: string;
  confidence: number;
  count: number;
  is_capa?: boolean;
  sources?: string[];
}

export interface EvasionProbe {
  probe_type: string;
  description: string;
  mitre_id: string;
  mitigation: string;
  status: string;
}

export interface EvasionCloakingFeature {
  name: string;
  status: string;
  category: string;
}

export interface EvasionScorecard {
  resistance_score: number;
  resistance_status: string;
  probes_detected_count: number;
  mitigations_active_count: number;
  detected_probes: EvasionProbe[];
  cloaking_features: EvasionCloakingFeature[];
}

export interface ScoreBreakdownItem {
  rule: string;
  technique_id: string;
  points: number;
  reason: string;
  category: string;
}

export interface BlindSpotItem {
  type: string;
  title: string;
  description: string;
  impact?: string;
  mitre_id?: string;
  remediation?: string;
}

export interface VerdictSummary {
  verdict: 'CLEAN' | 'SUSPICIOUS' | 'MALICIOUS';
  confidence: number;
  score: number;
  detectedSignatures: string[];
  mitreTechniques: MitreTechnique[];
  extractedConfigs?: {
    family: string;
    c2Servers: string[];
    mutex?: string;
    encryptionKey?: string;
    installPath?: string;
  };
  capa?: CapaAnalysisResult;
  evasionScorecard?: EvasionScorecard;
  score_breakdown?: ScoreBreakdownItem[];
  blind_spots?: BlindSpotItem[];
  malpedia?: {
    canonical_name: string;
    family_id: string;
    category: string;
    aliases?: string[];
    common_actors?: string[];
    description?: string;
    mitre_techniques?: string[];
    references?: string[];
  };
}

export interface NetworkIoc {
  type: 'domain' | 'ipv4' | 'url';
  value: string;
  protocol: string;
  first_seen: number;
}

export interface FileIoc {
  path: string;
  sha256: string;
  size: number;
  yara_rules: string[];
  threat: string;
}

export interface MitreTechniqueIoc {
  id: string;
  name: string;
  tactic?: string;
}

export interface IocBundle {
  session_id: string;
  network: NetworkIoc[];
  files: FileIoc[];
  mitre_techniques: MitreTechniqueIoc[];
  counts?: {
    network: number;
    files: number;
    mitre: number;
    total: number;
  };
}

export interface ElfTriageResult {
  is_elf: boolean;
  arch?: string;
  bitness?: number;
  endianness?: 'little' | 'big';
  recommended_profile?: OSProfile;
  raw_machine?: number;
  description?: string;
  error?: string;
}

export interface BotnetTelnetAttempt {
  timestamp: string;
  client_ip: string;
  client_port: number;
  username: string;
  password_masked: string;
  login_success: boolean;
  commands: string[];
  stage2_urls: string[];
}

export interface BotnetAttackTask {
  timestamp: string;
  attack_type: string;
  target_ip: string;
  target_port: number;
  duration_sec: number;
  extra_flags: Record<string, any>;
}

export interface BotnetTelemetryReport {
  session_id: string;
  telnet_attempts: BotnetTelnetAttempt[];
  mirai_attacks: BotnetAttackTask[];
  irc_commands: Array<{ timestamp: string; channel: string; command: string }>;
  dht_pings: Array<{ timestamp: string; peer_id: string }>;
  stage2_downloads: string[];
  total_logins: number;
  total_attacks: number;
}
