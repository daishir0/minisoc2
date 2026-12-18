// base64url encode/decode that works in both the server (Buffer) and the client (btoa/atob), UTF-8 safe.
// Used to carry path-like values (e.g. a watch directory "/etc|httpd") in a query string without tripping a
// reverse-proxy WAF that flags "/etc", "/var", "|" etc. as LFI/injection attempts.
export function b64urlEncode(s: string): string {
  const b = typeof btoa !== 'undefined' ? btoa(unescape(encodeURIComponent(s))) : Buffer.from(s, 'utf8').toString('base64');
  return b.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
export function b64urlDecode(s: string): string {
  const b = s.replace(/-/g, '+').replace(/_/g, '/');
  try {
    const d = typeof atob !== 'undefined' ? atob(b) : Buffer.from(b, 'base64').toString('binary');
    return decodeURIComponent(escape(d));
  } catch { return ''; }
}
