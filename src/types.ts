export type IpMode = 'fixed_ip' | 'split_tunnel' | 'vpn_proxy';

export type EventSeverity = 'INFO' | 'ALTO' | 'CRITICO';

export type TabId = 'config' | 'chat' | 'sites' | 'report' | 'rules';

export interface SentinelEvent {
  id: string;
  date?: string;
  time: string;
  category: string;
  title: string;
  detail: string;
  severity: EventSeverity;
  sig: string;
}

export interface LearnedNote {
  id: string;
  time: string;
  category: string;
  note: string;
}

export interface ChatMessage {
  id: string;
  time: string;
  role: 'user' | 'assistant';
  text: string;
}

export interface SentinelConfig {
  active_kill_switch: boolean;
  ad_malware_dns_shield: boolean;
  skill_security: boolean;
  skill_software_engineer: boolean;
  continuous_learning: boolean;
  ip_mode: IpMode;
  vpn_proxy_url: string;
  trusted_domains: string[];
  trusted_project_dirs: string[];
  whitelist_procs: string[];
}

export interface BlockedDomainItem {
  domain: string;
  source: 'padrao' | 'online' | 'manual';
}

export interface SentinelStatusResponse {
  cpu: number;
  ram: number;
  blocked_today: number;
  domains_blocked: number;
  builtin_count: number;
  online_count: number;
  custom_count: number;
  has_ai_service: boolean;
  config: SentinelConfig;
  blocked_domains_custom: string[];
  learned_notes: LearnedNote[];
  chat_history: ChatMessage[];
  events: SentinelEvent[];
  c2_ports: number[];
}

export interface ActionResponse {
  ok: boolean;
  message: string;
  [key: string]: unknown;
}

export interface IpCheckResponse {
  ip: string;
  via_proxy: boolean;
  error?: string;
}

export interface DesktopFileInfo {
  id: string;
  filename: string;
  label: string;
  description: string;
}

export interface DailyReportDay {
  date: string;
  label: string;
  alerts: number;
  total_events: number;
  critical: number;
  high: number;
  info: number;
}

export interface DailyReportCategory {
  category: string;
  count: number;
}

export interface DailyReportResponse {
  date: string;
  generated_at: string;
  available_dates: string[];
  summary: {
    total_events: number;
    critical_count: number;
    high_count: number;
    info_count: number;
    alerts_recorded: number;
    domains_blocked_total: number;
    builtin_count: number;
    online_count: number;
    custom_count: number;
    trusted_domains_count: number;
    trusted_dirs_count: number;
    learned_rules_count: number;
    dns_shield_active: boolean;
    kill_switch_active: boolean;
    skill_security_active: boolean;
    continuous_learning_active: boolean;
    ip_mode: IpMode;
    proxy_configured: boolean;
    security_score: number;
  };
  last_7_days: DailyReportDay[];
  by_category: DailyReportCategory[];
  events: SentinelEvent[];
}
