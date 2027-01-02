import assert from 'node:assert/strict';
import { test } from 'node:test';
import { logTone } from '../../src/lib/logtone';

const acc = (req: string, st: number, size = '199') => `203.0.113.5 - - [02/Jan/2027:18:24:55 +0900] ${req} ${st} ${size} "-" "curl/8.0"`;
const word = (m: string) => { const h = logTone(m); return h ? [h.tone, m.slice(h.at, h.at + h.len)] : null; };

test('access lines take the status class', () => {
  assert.deepEqual(word(acc('"GET / HTTP/1.1"', 200)), ['ok', '200']);
  assert.deepEqual(word(acc('"GET /a HTTP/1.1"', 304, '-')), ['redir', '304']);
  assert.deepEqual(word(acc('"GET /.env HTTP/1.1"', 404)), ['warn', '404']);
  assert.deepEqual(word(acc('"POST /api HTTP/2.0"', 500)), ['err', '500']);
  assert.deepEqual(word(acc('"-"', 400, '0')), ['warn', '400']); // broken request
  assert.equal(logTone(acc('"GET / HTTP/1.1"', 101)), null);
});

test('a status-looking number inside the request or the user agent does not decide it', () => {
  assert.deepEqual(word(acc('"GET /error/500 HTTP/1.1"', 200)), ['ok', '200']);
  assert.deepEqual(word('203.0.113.5 - - [02/Jan/2027:18:24:55 +0900] "GET / HTTP/1.1" 200 512 "-" "bot 404 1"'), ['ok', '200']);
});

test('other lines go by wording', () => {
  assert.deepEqual(word('sshd[201]: Failed password for invalid user admin from 203.0.113.9 port 51234 ssh2'), ['warn', 'Failed password']);
  assert.deepEqual(word('sshd[201]: error: maximum authentication attempts exceeded for root'), ['warn', 'maximum authentication attempts']);
  assert.deepEqual(word('PHP Fatal error: Uncaught PDOException in /srv/app/db.php:41'), ['err', 'Fatal']);
  assert.deepEqual(word('kernel: Out of memory: Killed process 4121 (node)'), ['err', 'Out of memory']);
  assert.deepEqual(word("systemd: web.service: Failed with result 'exit-code'."), ['err', 'Failed with result']);
  assert.deepEqual(word("audit: USER_AUTH pid=1 msg='op=PAM:authentication acct=\"root\" res=failed'"), ['warn', 'res=failed']);
  assert.equal(logTone('sshd[200]: Accepted publickey for deploy from 192.0.2.10 port 40022 ssh2'), null);
  assert.equal(logTone('logrotate: rotating /var/log/httpd/error_log, 0 errors'), null);
});
