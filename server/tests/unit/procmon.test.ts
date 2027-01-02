import assert from 'node:assert/strict';
import { test } from 'node:test';
import { countEpisodes, identNeedle, identOpaque, identSimilar, mutedByCollect, procIdent, procRisks, suggestThreshold } from '../../src/lib/procmonmath';

test('procIdent', () => {
  assert.equal(procIdent('/usr/sbin/httpd', '/usr/sbin/httpd -DFOREGROUND'), '/usr/sbin/httpd');
  assert.equal(procIdent('/usr/bin/node', 'node /srv/app/server.js --port 3000'), 'node /srv/app/server.js');
  assert.equal(procIdent('/usr/bin/python3.11', 'python3.11 -m gunicorn app:app'), 'python3.11 gunicorn');
  assert.equal(procIdent(null, '[kworker/0:1-events]'), '[kernel]');
  assert.equal(procIdent('/usr/bin/node-24', '/usr/bin/node-24 /srv/app/index.js agent'), 'node-24 /srv/app/index.js');
  assert.equal(procIdent('/usr/bin/python3.12', 'python3.12 -c import os; os.system(1)'), 'python3.12 -c');
  assert.equal(procIdent('/usr/bin/bash', 'bash -c curl x | sh'), 'bash -c');
  assert.equal(procIdent('', 'sshd: user@pts/0'), 'sshd:');
  assert.equal(procIdent(null, ''), '?');
  assert.equal(procIdent('/usr/bin/bash', '-bash'), '/usr/bin/bash');
  // how a script was invoked does not make it a different process
  assert.equal(procIdent('/usr/bin/bash', 'bash ./run.sh logs/a.log'), 'bash run.sh');
  assert.equal(procIdent('/usr/bin/bash', 'bash run.sh logs/b.log'), 'bash run.sh');
  assert.equal(procIdent('/usr/bin/bash', 'bash -x .//./run.sh'), 'bash run.sh');
  assert.equal(procIdent('/usr/bin/bash', 'bash ../run.sh'), 'bash ../run.sh');
  assert.equal(procIdent('/usr/bin/bash', 'bash ./'), 'bash ./');
});

test('procIdent follows wrappers into the command they run', () => {
  const S = '/usr/bin/sudo', T = '/usr/bin/timeout';
  assert.equal(procIdent(S, 'sudo -n grep -cE Listen /etc/x.conf'), '/usr/bin/sudo grep');
  assert.equal(procIdent(S, 'sudo -u app -H /usr/bin/python3 /srv/job.py --all'), '/usr/bin/sudo python3 /srv/job.py');
  assert.equal(procIdent(S, 'sudo systemctl restart web'), '/usr/bin/sudo systemctl');
  assert.equal(procIdent(S, 'sudo LANG=C -- bash ./run.sh'), '/usr/bin/sudo bash run.sh');
  assert.equal(procIdent(S, 'sudo -i'), '/usr/bin/sudo');
  assert.equal(procIdent(S, 'sudo bash -c id'), '/usr/bin/sudo bash -c');
  assert.equal(procIdent(S, 'sudo -n env A=1 timeout 5 curl http://x'), '/usr/bin/sudo env timeout curl');
  assert.equal(procIdent(T, 'timeout 3300 ./scan.sh logs/a.log'), '/usr/bin/timeout scan.sh');
  assert.equal(procIdent(T, 'timeout -k 5 30s /usr/bin/dnf updateinfo'), '/usr/bin/timeout /usr/bin/dnf');
  assert.equal(procIdent(T, 'timeout 590 afk ask host:proj long free text 12'), '/usr/bin/timeout afk');
  assert.equal(procIdent(null, 'xargs -0 -n 1 shasum -a 256'), 'xargs shasum');
  assert.equal(procIdent(null, 'xargs -I{} ls -la {}'), 'xargs ls');
  assert.equal(procIdent(null, 'xargs'), 'xargs');
  assert.equal(procIdent('/usr/bin/su', 'su - app -c /srv/backup.sh nightly'), '/usr/bin/su /srv/backup.sh');
  assert.equal(procIdent('/usr/bin/su', 'su - app'), '/usr/bin/su');
  assert.equal(procIdent('/usr/bin/flock', 'flock -n /run/x.lock /srv/job.sh a'), '/usr/bin/flock /srv/job.sh');
  assert.equal(procIdent('/usr/bin/nice', 'nice -n 10 node /srv/w.js'), '/usr/bin/nice node /srv/w.js');
  assert.equal(procIdent('/usr/bin/nohup', 'nohup ./server --port 1'), '/usr/bin/nohup server');
});

test('identity helpers', () => {
  assert.equal(identOpaque('/usr/bin/sudo'), true);
  assert.equal(identOpaque('/usr/bin/sudo bash -c'), true);
  assert.equal(identOpaque('/usr/bin/sudo env'), true);
  assert.equal(identOpaque('/usr/bin/sudo grep'), false);
  assert.equal(identOpaque('xargs'), true);
  assert.equal(identSimilar('/usr/bin/sudo grep', '/usr/bin/grep'), false);
  assert.equal(identSimilar('/usr/bin/sudo grep', '/usr/local/bin/sudo grep'), true);
  assert.equal(identSimilar('/usr/bin/sudo /usr/bin/grep', '/usr/bin/sudo grep'), true);
  assert.equal(identSimilar('/usr/bin/sudo grep', '/usr/bin/sudo cat'), false);
  assert.equal(identNeedle('/usr/bin/sudo grep'), 'grep');
  assert.equal(identNeedle('/usr/bin/timeout bash run.sh'), 'run.sh');
  assert.equal(identNeedle('/usr/bin/sudo'), '/usr/bin/sudo');
  assert.deepEqual(procRisks({ ident: '/usr/bin/sudo', usr: 'root', exe: '/usr/bin/sudo' }), ['root', 'opaque']);
  assert.deepEqual(procRisks({ ident: '/usr/bin/sudo grep', usr: 'root', exe: '/usr/bin/sudo' }), ['root']);
  assert.equal(identOpaque('bash -c'), true);
  assert.equal(identOpaque('python3.12 -e'), true);
  assert.equal(identOpaque('/usr/bin/bash'), true);
  assert.equal(identOpaque('?'), true);
  assert.equal(identOpaque('bash run.sh'), false);
  assert.equal(identOpaque('/usr/sbin/httpd'), false);
  assert.equal(identSimilar('python3.11 /srv/a/collect.py', 'python3.12 /srv/b/collect.py'), true);
  assert.equal(identSimilar('/usr/bin/trivy', '/usr/local/bin/trivy'), true);
  assert.equal(identSimilar('bash run.sh', 'bash run.sh'), false);
  assert.equal(identSimilar('bash -c', 'sh -c'), false);
  assert.equal(identSimilar('bash run.sh', '/opt/run.sh'), false);
  assert.equal(identSimilar('bash run.sh', 'bash other.sh'), false);
  assert.equal(identNeedle('bash run.sh'), 'run.sh');
  assert.equal(identNeedle('/usr/sbin/httpd'), '/usr/sbin/httpd');
  assert.deepEqual(procRisks({ ident: 'bash run.sh', usr: 'app', exe: '/usr/bin/bash' }), []);
  assert.deepEqual(procRisks({ ident: '/tmp/x', usr: 'root', exe: '/tmp/x', deleted: true }), ['tmp', 'deleted', 'root']);
  assert.deepEqual(procRisks({ ident: 'python3 /dev/shm/a.py', usr: 'app', exe: '/usr/bin/python3' }), ['tmp']);
  assert.deepEqual(procRisks({ ident: 'bash -c', usr: 'app' }), ['opaque']);
});

test('countEpisodes', () => {
  const s = [10, 80, 85, 90, 20, 81, 82, -1, 83, 84, 10, 90, -1, -1, -1, 90, 90];
  assert.equal(countEpisodes(s, 80, 3), 2);   // 80,85,90 and 81,82,(gap),83,84
  assert.equal(countEpisodes(s, 80, 4), 1);   // only the run bridged over the one-minute gap
  assert.equal(countEpisodes(s, 80, 2), 3);   // a 3-minute gap ends an episode, the tail starts a new one
  assert.equal(countEpisodes(s, 95, 1), 0);
  assert.equal(countEpisodes([], 50, 1), 0);
});

test('mutedByCollect: only process alerts of a collect-mode host', () => {
  const c = new Set(['h1']);
  assert.equal(mutedByCollect({ kind: 'proc', host_id: 'h1' }, c), true);
  assert.equal(mutedByCollect({ kind: 'proc', host_id: 'h2' }, c), false);
  assert.equal(mutedByCollect({ kind: 'kev', host_id: 'h1' }, c), false);
  assert.equal(mutedByCollect({ kind: 'incident', host_id: 'h1' }, c), false);
  assert.equal(mutedByCollect({ kind: 'proc', host_id: null }, c), false);
});

test('suggestThreshold', () => {
  assert.equal(suggestThreshold(38), 76);
  assert.equal(suggestThreshold(5), 50);
  assert.equal(suggestThreshold(70), 95);
});
