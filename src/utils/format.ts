import type { Confidence, Direction, LinkType } from "../types/netpath";

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || Number.isNaN(bytes)) {
    return "N/A (no data)";
  }
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let value = bytes;
  let idx = -1;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx++;
  }
  return `${value.toFixed(value >= 100 ? 0 : value >= 10 ? 1 : 2)} ${units[idx]}`;
}

export function formatRate(bytesPerSec: number | null | undefined): string {
  if (bytesPerSec === null || bytesPerSec === undefined || Number.isNaN(bytesPerSec)) {
    return "N/A (no data)";
  }
  return `${formatBytes(bytesPerSec)}/s`;
}

export function formatTimestampNs(ns: number | null | undefined): string {
  if (ns === null || ns === undefined || ns <= 0) return "N/A (no data)";
  const ms = Math.floor(ns / 1_000_000);
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return "N/A (no data)";
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  const ss = String(d.getSeconds()).padStart(2, "0");
  const millis = String(d.getMilliseconds()).padStart(3, "0");
  return `${hh}:${mm}:${ss}.${millis}`;
}

export function formatDateTimeNs(ns: number | null | undefined): string {
  if (ns === null || ns === undefined || ns <= 0) return "N/A (no data)";
  const d = new Date(Math.floor(ns / 1_000_000));
  if (Number.isNaN(d.getTime())) return "N/A (no data)";
  return d.toLocaleString();
}

export function formatEndpoint(ip: string | null | undefined, port: number | null | undefined): string {
  if (!ip) return "N/A (no data)";
  const bracketed = ip.includes(":") ? `[${ip}]` : ip;
  if (port === null || port === undefined || port === 0) return bracketed;
  return `${bracketed}:${port}`;
}

export function formatNullable<T>(val: T | null | undefined, fallback = "N/A (no data)"): string {
  if (val === null || val === undefined || val === "") return fallback;
  return String(val);
}

export function confidenceBadgeClass(confidence: Confidence): string {
  switch (confidence) {
    case "exact":
      return "bg-emerald-500/15 text-emerald-300 border-emerald-500/35";
    case "verified":
      return "bg-cyan-500/15 text-cyan-300 border-cyan-500/35";
    case "estimated":
      return "bg-amber-500/15 text-amber-300 border-amber-500/35";
    case "unknown":
    default:
      return "bg-slate-700/40 text-slate-300 border-slate-600/50";
  }
}

export function protocolBadgeClass(proto: string | null | undefined): string {
  const upper = (proto ?? "").toUpperCase();
  if (upper.includes("TLS") || upper === "HTTPS") {
    return "bg-emerald-500/15 text-emerald-300 border-emerald-500/30";
  }
  if (upper === "DNS") {
    return "bg-teal-500/15 text-teal-300 border-teal-500/30";
  }
  if (upper === "HTTP") {
    return "bg-amber-500/15 text-amber-300 border-amber-500/30";
  }
  if (upper === "TCP") {
    return "bg-sky-500/15 text-sky-300 border-sky-500/30";
  }
  if (upper === "UDP") {
    return "bg-indigo-500/15 text-indigo-300 border-indigo-500/30";
  }
  if (upper.includes("ICMP")) {
    return "bg-purple-500/15 text-purple-300 border-purple-500/30";
  }
  if (upper === "ARP") {
    return "bg-rose-500/15 text-rose-300 border-rose-500/30";
  }
  return "bg-slate-700/40 text-slate-300 border-slate-600/50";
}

export function directionLabel(dir: Direction): string {
  switch (dir) {
    case "ingress":
      return "IN";
    case "egress":
      return "OUT";
    case "loopback":
      return "LOOP";
    default:
      return "UNK";
  }
}

export function linkTypeLabel(lt: LinkType): string {
  switch (lt) {
    case "ethernet":
      return "Ethernet";
    case "null":
      return "Loopback (DLT_NULL)";
    case "loop":
      return "Loop (DLT_LOOP)";
    case "raw_ip":
      return "Raw IP (TUN)";
    default:
      return "Unsupported";
  }
}

export function tcpFlagsLabel(flags: number | null): string {
  if (flags === null || flags === undefined) return "N/A (no data)";
  const names: string[] = [];
  if (flags & 0x01) names.push("FIN");
  if (flags & 0x02) names.push("SYN");
  if (flags & 0x04) names.push("RST");
  if (flags & 0x08) names.push("PSH");
  if (flags & 0x10) names.push("ACK");
  if (flags & 0x20) names.push("URG");
  if (flags & 0x40) names.push("ECE");
  if (flags & 0x80) names.push("CWR");
  return names.length > 0 ? `${names.join(" ")} (0x${flags.toString(16).padStart(2, "0")})` : `0x${flags.toString(16)}`;
}

export function formatSpeedBps(bps: number | null | undefined): string {
  if (bps === null || bps === undefined || bps <= 0) return "Unknown";
  if (bps >= 1_000_000_000) {
    const gbps = bps / 1_000_000_000;
    return Number.isInteger(gbps) ? `${gbps} Gbps` : `${gbps.toFixed(1)} Gbps`;
  }
  if (bps >= 1_000_000) {
    const mbps = bps / 1_000_000;
    return Number.isInteger(mbps) ? `${mbps} Mbps` : `${mbps.toFixed(1)} Mbps`;
  }
  if (bps >= 1_000) {
    return `${Math.round(bps / 1_000)} Kbps`;
  }
  return `${bps} bps`;
}

export function formatDurationSeconds(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined || seconds < 0) return "Unknown";
  const s = Math.floor(seconds);
  const days = Math.floor(s / 86_400);
  const hours = Math.floor((s % 86_400) / 3_600);
  const mins = Math.floor((s % 3_600) / 60);
  const secs = s % 60;
  if (days > 0) return `${days}d ${hours}h ${mins}m`;
  if (hours > 0) return `${hours}h ${mins}m`;
  if (mins > 0) return `${mins}m ${secs}s`;
  return `${secs}s`;
}
