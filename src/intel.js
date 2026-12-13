import { getRootDomain, isIpLiteral } from "./analyzer.js";

const DNS_ENDPOINT = "https://dns.google/resolve";
const RDAP_ENDPOINT = "https://rdap.org/domain/";
const IP_ENDPOINT = "https://ipwho.is/";
const TIMEOUT_MS = 9000;

function cleanHost(host) {
  return String(host).replace(/^\[|\]$/g, "").toLowerCase().replace(/\.$/, "");
}

export function isPublicIPv4(value) {
  const parts = String(value).split(".").map(Number);
  if (parts.length !== 4 || parts.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) return false;
  const [a, b, c] = parts;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && (b === 168 || (b === 0 && c === 0) || (b === 0 && c === 2) || (b === 0 && c === 9) || (b === 0 && c === 10))) return false;
  if (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) return false;
  if (a === 203 && b === 0 && c === 113) return false;
  if (a === 255) return false;
  return true;
}

export function isPublicIPv6(value) {
  const ip = cleanHost(value);
  if (!ip.includes(":")) return false;
  if (ip === "::" || ip === "::1") return false;
  if (/^(fc|fd|fe8|fe9|fea|feb|fec|fed|fee|fef)/i.test(ip)) return false;
  if (/^2001:db8:/i.test(ip)) return false;
  if (/^ff/i.test(ip)) return false;
  if (/^::ffff:/i.test(ip)) return isPublicIPv4(ip.slice(7).replace(/^\[|\]$/g, ""));
  return true;
}
function isPublicIp(value) { return value.includes(":") ? isPublicIPv6(value) : isPublicIPv4(value); }

function isEnrichableDomain(host) {
  const h = cleanHost(host);
  if (isIpLiteral(h) || h === "localhost" || !h.includes(".")) return false;
  if (["local", "localhost", "test", "example", "invalid", "onion"].some((suffix) => h === suffix || h.endsWith(`.${suffix}`))) return false;
  return true;
}

async function fetchJson(url, label) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const response = await fetch(url, {
      method: "GET",
      headers: { Accept: "application/dns-json, application/rdap+json, application/json" },
      signal: controller.signal, cache: "no-store", redirect: "follow"
    });
    if (!response.ok) throw new Error(`${label} returned HTTP ${response.status}`);
    return await response.json();
  } catch (error) {
    if (error.name === "AbortError") throw new Error(`${label} timed out`);
    throw new Error(error.message || `${label} lookup failed`);
  } finally { clearTimeout(timer); }
}

async function queryDns(host, type) {
  const url = `${DNS_ENDPOINT}?name=${encodeURIComponent(host)}&type=${encodeURIComponent(type)}&do=1`;
  const data = await fetchJson(url, `DNS ${type}`);
  return {
    type, status: data.Status, authenticatedData: Boolean(data.AD),
    answers: (data.Answer || []).map((answer) => ({ type: answer.type, ttl: answer.TTL, data: String(answer.data) })).slice(0, 8),
    authority: (data.Authority || []).map((answer) => ({ type: answer.type, ttl: answer.TTL, data: String(answer.data) })).slice(0, 4)
  };
}
function eventDate(rdap, action) {
  const event = (rdap.events || []).find((item) => String(item.eventAction).toLowerCase() === action);
  return event?.eventDate || null;
}
function registrarName(rdap) {
  const entity = (rdap.entities || []).find((item) => (item.roles || []).includes("registrar"));
  const vcard = entity?.vcardArray?.[1];
  const fullName = Array.isArray(vcard) ? vcard.find((item) => item[0] === "fn")?.[3] : null;
  return fullName || entity?.handle || "Not disclosed by registry";
}
async function lookupRdap(domain) {
  const data = await fetchJson(`${RDAP_ENDPOINT}${encodeURIComponent(domain)}`, "RDAP");
  const createdAt = eventDate(data, "registration");
  const expiresAt = eventDate(data, "expiration");
  const updatedAt = eventDate(data, "last changed") || eventDate(data, "last update of rdap database");
  const ageDays = createdAt ? Math.max(0, Math.floor((Date.now() - new Date(createdAt).getTime()) / 86400000)) : null;
  return {
    domain: data.ldhName || domain, handle: data.handle || null, registrar: registrarName(data),
    createdAt, expiresAt, updatedAt, ageDays, status: data.status || [],
    nameservers: (data.nameservers || []).map((item) => item.ldhName || item.unicodeName).filter(Boolean).slice(0, 8),
    entities: (data.entities || []).map((item) => (item.roles || []).join(", ")).filter(Boolean).slice(0, 8)
  };
}
async function lookupIp(ip) {
  const data = await fetchJson(`${IP_ENDPOINT}${encodeURIComponent(ip)}`, "IP intelligence");
  if (data.success === false) throw new Error(data.message || "IP intelligence provider returned no result");
  return {
    ip: data.ip || ip, type: data.type || "Not available", country: data.country || "Not available",
    region: data.region || "Not available", city: data.city || "Not available",
    connection: data.connection || {}, timezone: data.timezone?.id || "Not available",
    latitude: Number.isFinite(data.latitude) ? data.latitude : null,
    longitude: Number.isFinite(data.longitude) ? data.longitude : null
  };
}

export async function runEnrichment(analysis, onProgress = () => {}) {
  const host = cleanHost(analysis.hostname);
  const rootDomain = getRootDomain(host);
  const output = {
    startedAt: new Date().toISOString(), completedAt: null, providersQueried: [],
    rdap: { status: "skipped", data: null, error: null },
    dns: { status: "skipped", records: [], authenticatedData: false, error: null },
    ip: { status: "skipped", data: null, error: null }
  };
  const enrichable = isEnrichableDomain(host);
  if (analysis.isIp) {
    if (isPublicIp(host)) {
      output.ip.status = "pending"; output.providersQueried.push("ipwho.is"); onProgress("ip", "running");
      try { output.ip.data = await lookupIp(host); output.ip.status = "complete"; }
      catch (error) { output.ip.status = "error"; output.ip.error = error.message; }
      onProgress("ip", output.ip.status);
    } else {
      output.ip.status = "skipped";
      output.ip.error = "Private, reserved or non-routable address; external IP lookup skipped.";
    }
    output.completedAt = new Date().toISOString(); return output;
  }
  if (!enrichable) {
    const reason = "Reserved, local or non-public hostname; external lookups skipped.";
    output.rdap.error = reason; output.dns.error = reason; output.ip.error = reason;
    output.completedAt = new Date().toISOString(); return output;
  }
  output.rdap.status = "pending"; output.dns.status = "pending";
  output.providersQueried.push("Google Public DNS", "RDAP.org bootstrap / authoritative RDAP endpoint");
  onProgress("rdap", "running"); onProgress("dns", "running");
  const dnsTypes = ["A", "AAAA", "MX", "NS", "TXT", "CAA"];
  const dnsTasks = dnsTypes.map((type) => queryDns(host, type));
  const [rdapResult, ...dnsResults] = await Promise.allSettled([lookupRdap(rootDomain), ...dnsTasks]);
  if (rdapResult.status === "fulfilled") { output.rdap.status = "complete"; output.rdap.data = rdapResult.value; }
  else { output.rdap.status = "error"; output.rdap.error = rdapResult.reason?.message || "RDAP lookup unavailable"; }
  onProgress("rdap", output.rdap.status);
  output.dns.records = dnsResults.map((result, index) => result.status === "fulfilled" ? result.value : {
    type: dnsTypes[index], status: null, authenticatedData: false, answers: [], error: result.reason?.message || "Lookup unavailable"
  });
  output.dns.authenticatedData = output.dns.records.some((record) => record.authenticatedData);
  const dnsCompleted = output.dns.records.filter((record) => !record.error).length;
  output.dns.status = dnsCompleted > 0 ? "complete" : "error";
  if (dnsCompleted === 0) output.dns.error = "All DNS record lookups failed.";
  onProgress("dns", output.dns.status);
  const addressAnswers = output.dns.records.filter((record) => ["A", "AAAA"].includes(record.type))
    .flatMap((record) => record.answers.map((answer) => answer.data.split(" ")[0].replace(/\.$/, ""))).filter(isPublicIp);
  const selectedIp = addressAnswers[0];
  if (selectedIp) {
    output.ip.status = "pending"; output.providersQueried.push("ipwho.is"); onProgress("ip", "running");
    try { output.ip.data = await lookupIp(selectedIp); output.ip.status = "complete"; }
    catch (error) { output.ip.status = "error"; output.ip.error = error.message; }
    onProgress("ip", output.ip.status);
  } else {
    output.ip.status = "skipped"; output.ip.error = "No public A/AAAA address was returned; IP metadata lookup skipped.";
    onProgress("ip", "skipped");
  }
  output.completedAt = new Date().toISOString(); return output;
}