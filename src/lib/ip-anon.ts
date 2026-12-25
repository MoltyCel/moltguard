// The network address of a caller, for storage: IPv4 to its /24, IPv6 to its /64.
//
// Same rule and same spelling as app/ip_anon.py in moltrust-api. Both services
// write request_log.ip, so one network has to be one string in both.
import { SocketAddress, isIPv4, isIPv6 } from 'node:net';

// Returned unchanged, as in moltrust-api: not the address of a client network.
const PASSTHROUGH = new Set(['', 'unknown', 'localhost', '127.0.0.1', '::1']);

/** The canonical spelling: lower case, no leading zeros, the longest run of zeros as '::'. */
function canonicalV6(ip: string): string {
  return new SocketAddress({ address: ip, family: 'ipv6' }).address;
}

/** A string that is no address comes back unchanged: it has no host part to cut. */
export function anonymizeIp(ip: string): string {
  if (PASSTHROUGH.has(ip)) return ip;
  const text = ip.trim().split('%', 1)[0];        // drop an IPv6 zone id
  if (isIPv4(text)) return text.replace(/\d+$/, '0');
  if (!isIPv6(text)) return ip;

  const address = canonicalV6(text);
  const mapped = /^::ffff:(\d+\.\d+\.\d+)\.\d+$/.exec(address);
  if (mapped) return `${mapped[1]}.0`;

  const [head, tail] = address.split('::');
  const left = head ? head.split(':') : [];
  const right = tail ? tail.split(':') : [];
  const zeros = Array<string>(8 - left.length - right.length).fill('0');
  return canonicalV6(`${[...left, ...zeros, ...right].slice(0, 4).join(':')}::`);
}
