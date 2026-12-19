export interface User {
  email: string;
  disabled: boolean;
  revision: number;
  createdAt: number;
}

export interface DeviceInfo {
  name?: string;
  model?: string;
  os?: string;
  osVersion?: string;
  appVersion?: string;
  [key: string]: unknown;
}

export interface Device {
  email: string;
  deviceId: string;
  createdAt: number;
  lastSeenAt: number | null;
  revoked: boolean;
  deviceInfo?: DeviceInfo;
}

export interface Stats {
  uploaded: number;
  downloaded: number;
  reports: number;
  activeDevices: number;
  series: Array<{ at: number; uploaded: number; downloaded: number }>;
  topUsers: Array<{ email: string; uploaded: number; downloaded: number }>;
  topRoutes: Array<{ route: string; uploaded: number; downloaded: number; count: number }>;
  topDomains: Array<{ domain: string; uploaded: number; downloaded: number; count: number }>;
}

export interface Connection {
  email: string;
  deviceId: string;
  startedAt: number;
  endedAt: number;
  domain: string;
  route: string[];
  uploaded: number;
  downloaded: number;
  rule?: string;
  policy?: string;
  outbound?: string;
  network?: string;
  status?: string;
  latencyMs?: number;
}

export interface ConnectionsResponse {
  total: number;
  connections: Connection[];
}

export interface ServiceInfo {
  publicUrl: string | null;
  publicKey: string;
  version: string;
}
