import test from 'node:test';
import assert from 'node:assert/strict';
import {
  computeNextCronRunIso,
  extractAddedUfwDeleteTokens,
  formatProcessEtime,
  generateSystemdUnitContent,
  generateSysvInitScriptContent,
  inferServiceCategory,
  normalizeCronMacro,
  parseFail2banJailDetailOutput,
  parseFail2banJailListOutput,
  parsePeriodicCronDirEntries,
  parsePsProcessTableOutput,
  parseServiceStatusAllOutput,
  parseSystemCronFileContent,
  parseSystemctlListUnitsOutput,
  parseSystemctlShowOutput,
  parseSystemctlUnitFilesOutput,
  parseSystemdUnitFileContent,
  parseUfwShowAddedOutput,
  parseUfwStatusOutput,
  serializeNexusCronFile,
  validateNewCronInput,
  validateNewServiceInput,
} from './linuxShell';
import {
  parseDeploymentCommandChain,
  parseGitLogCommitsOutput,
  serializeDotEnvFile,
  validateDeploymentEnvVars,
  validateDeploymentRepoUrl,
  validateDeploymentTargetPath,
  validateGitBranchOrRef,
} from './gitDeployEngine';

test('parseUfwStatusOutput parses active numbered rules, IPv6, comments, and default policy', () => {
  const verbose = `Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip`;

  const numbered = `Status: active

     To                         Action      From
     --                         ------      ----
[ 1] 22/tcp                     ALLOW IN    Anywhere                   # OpenSSH access
[ 2] 80,443/tcp                 ALLOW IN    Anywhere
[ 3] 3306/tcp                   DENY IN     198.51.100.0/24            # Block external MySQL
[ 4] 22/tcp (v6)                ALLOW IN    Anywhere (v6)              # OpenSSH v6
[ 5] 8000:8080/udp              LIMIT IN    10.0.0.0/8`;

  const parsed = parseUfwStatusOutput(numbered, verbose);
  assert.equal(parsed.enabled, true);
  assert.equal(parsed.defaultPolicy, 'deny (incoming), allow (outgoing), disabled (routed)');
  assert.equal(parsed.rules.length, 5);

  assert.deepEqual(parsed.rules[0], {
    id: '1',
    port: '22',
    protocol: 'TCP',
    action: 'ALLOW',
    sourceIp: 'Anywhere',
    comment: 'OpenSSH access',
    protected: true,
  });

  assert.deepEqual(parsed.rules[2], {
    id: '3',
    port: '3306',
    protocol: 'TCP',
    action: 'DENY',
    sourceIp: '198.51.100.0/24',
    comment: 'Block external MySQL',
    protected: false,
  });

  assert.equal(parsed.rules[3].port, '22');
  assert.equal(parsed.rules[3].protocol, 'TCP');
  assert.equal(parsed.rules[3].sourceIp, 'Anywhere (v6)');
  assert.equal(parsed.rules[3].protected, true);

  assert.equal(parsed.rules[4].port, '8000:8080');
  assert.equal(parsed.rules[4].protocol, 'UDP');
  assert.equal(parsed.rules[4].action, 'ALLOW');
  assert.equal(parsed.rules[4].comment, 'Rate-limited');
});

test('parseUfwShowAddedOutput and extractAddedUfwDeleteTokens handle inactive UFW rules safely', () => {
  const showAdded = `Added user rules (see 'ufw status' for running firewall):
ufw allow 22/tcp comment 'SSH'
ufw allow from 10.0.0.0/24 to any port 5432 proto tcp comment 'Internal PG'
ufw deny 25/udp`;

  const rules = parseUfwShowAddedOutput(showAdded);
  assert.equal(rules.length, 3);
  assert.deepEqual(rules[0], {
    id: 'added-1',
    port: '22',
    protocol: 'TCP',
    action: 'ALLOW',
    sourceIp: 'Anywhere',
    comment: 'SSH',
    protected: true,
  });
  assert.deepEqual(rules[1], {
    id: 'added-2',
    port: '5432',
    protocol: 'TCP',
    action: 'ALLOW',
    sourceIp: '10.0.0.0/24',
    comment: 'Internal PG',
    protected: false,
  });

  assert.deepEqual(extractAddedUfwDeleteTokens(showAdded, 'added-2'), [
    'allow',
    'from',
    '10.0.0.0/24',
    'to',
    'any',
    'port',
    '5432',
    'proto',
    'tcp',
  ]);
  assert.equal(extractAddedUfwDeleteTokens(showAdded, 'added-99'), null);
  assert.equal(extractAddedUfwDeleteTokens(showAdded, '../etc'), null);
});

test('parseFail2banJailListOutput and parseFail2banJailDetailOutput parse live fail2ban-client output', () => {
  const statusOut = `Status
|- Number of jail:      2
\`- Jail list:           sshd, nginx-http-auth`;

  const jails = parseFail2banJailListOutput(statusOut);
  assert.deepEqual(jails, ['sshd', 'nginx-http-auth']);

  const sshdDetail = `Status for the jail: sshd
|- Filter
|  |- Currently failed: 3
|  |- Total failed:     42
|  \`- File list:        /var/log/auth.log
\`- Actions
   |- Currently banned: 2
   |- Total banned:     7
   \`- Banned IP list:   203.0.113.10 198.51.100.77 invalid-token`;

  const parsed = parseFail2banJailDetailOutput('sshd', sshdDetail, '5', '3600');
  assert.deepEqual(parsed, {
    id: 'sshd',
    jail: 'sshd',
    status: 'active',
    failedAttempts24h: 42,
    bannedIps: ['203.0.113.10', '198.51.100.77'],
    maxRetry: 5,
    banTimeMinutes: 60,
  });
});

test('parseSystemctlListUnitsOutput, parseSystemctlUnitFilesOutput, and parseSystemctlShowOutput parse live systemd output', () => {
  const unitsOut = `  nginx.service loaded active running A high performance web server
  postgresql.service loaded inactive dead PostgreSQL RDBMS
  getty@tty1.service loaded active running Getty on tty1
● fail2ban.service loaded failed failed Fail2Ban Service`;

  const parsedUnits = parseSystemctlListUnitsOutput(unitsOut);
  assert.equal(parsedUnits.length, 3);
  assert.deepEqual(parsedUnits[0], {
    name: 'nginx',
    load: 'loaded',
    active: 'active',
    sub: 'running',
    description: 'A high performance web server',
  });
  assert.equal(parsedUnits[2].name, 'fail2ban');
  assert.equal(parsedUnits[2].active, 'failed');

  const unitFiles = parseSystemctlUnitFilesOutput(`nginx.service enabled enabled\npostgresql.service disabled disabled\ngetty@.service static enabled`);
  assert.deepEqual(unitFiles, { nginx: 'enabled', postgresql: 'disabled' });

  const show = parseSystemctlShowOutput(
    `Id=nginx.service\nDescription=Nginx HTTP Server\nActiveState=active\nUnitFileState=enabled\nMainPID=142\nMemoryCurrent=12582912\n\nId=postgresql.service\nActiveState=inactive\nMainPID=0`,
  );
  assert.equal(show.nginx.MainPID, '142');
  assert.equal(show.postgresql.ActiveState, 'inactive');
});

test('parseServiceStatusAllOutput and parsePsProcessTableOutput parse SysVinit status and process metrics', () => {
  const statusAll = ` [ ? ]  hwclock.sh\n [ + ]  nginx\n [ - ]  uuidd`;
  assert.deepEqual(parseServiceStatusAllOutput(statusAll), [
    { name: 'hwclock.sh', state: 'unknown' },
    { name: 'nginx', state: 'active' },
    { name: 'uuidd', state: 'inactive' },
  ]);

  const psOut = `   15  1.5  24576 02-04:15:09 nginx            nginx: master process /usr/sbin/nginx\n  420  0.2   5120       03:20 node             /usr/bin/node server.js`;
  const procs = parsePsProcessTableOutput(psOut);
  assert.equal(procs.length, 2);
  assert.equal(procs[0].pid, 15);
  assert.equal(procs[0].memoryMb, 24);
  assert.equal(procs[0].cpuPercent, 1.5);
  assert.equal(formatProcessEtime(procs[0].etime), '2d 4h');
  assert.equal(formatProcessEtime(procs[1].etime), '3m 20s');
  assert.equal(inferServiceCategory('mariadb'), 'Database');
  assert.equal(inferServiceCategory('fail2ban'), 'Security');
});

test('validateNewServiceInput, generateSystemdUnitContent, and generateSysvInitScriptContent enforce safety and format', () => {
  const badShell = validateNewServiceInput({
    name: 'my-worker',
    execStart: '/bin/sh -c "id; rm -rf /"',
    category: 'System',
    autoStart: true,
    enabledOnBoot: true,
  });
  assert.equal(badShell.valid, false);

  const reserved = validateNewServiceInput({
    name: 'nginx',
    execStart: '/usr/bin/sleep 60',
    category: 'Web',
    autoStart: false,
    enabledOnBoot: false,
  });
  assert.equal(reserved.valid, false);

  const valid = validateNewServiceInput({
    name: 'Queue-Worker.service',
    displayName: 'Queue Worker',
    execStart: '/usr/bin/node /www/wwwroot/app/worker.js --port 4000',
    workingDirectory: '/www/wwwroot/app',
    runAsUser: 'www-data',
    category: 'Web',
    autoStart: true,
    enabledOnBoot: true,
  });
  assert.equal(valid.valid, true);
  assert.equal(valid.spec?.name, 'queue-worker');

  const unitText = generateSystemdUnitContent(
    valid.spec!,
    '/usr/bin/node /www/wwwroot/app/worker.js --port 4000',
    '/var/log/nexus-services/queue-worker.log',
  );
  assert.match(unitText, /^# Managed by NEXUS Service Manager/m);
  assert.match(unitText, /^User=www-data$/m);
  assert.match(unitText, /^ExecStart=\/usr\/bin\/node \/www\/wwwroot\/app\/worker\.js --port 4000$/m);

  const parsedMeta = parseSystemdUnitFileContent('queue-worker', unitText);
  assert.equal(parsedMeta.custom, true);
  assert.equal(parsedMeta.displayName, 'Queue Worker');
  assert.equal(parsedMeta.category, 'Web');

  const initScript = generateSysvInitScriptContent(
    valid.spec!,
    '/usr/bin/node',
    ['/www/wwwroot/app/worker.js', '--port', '4000'],
    '/run/nexus-services/queue-worker.pid',
    '/var/log/nexus-services/queue-worker.log',
  );
  assert.match(initScript, /^#!\/bin\/sh/m);
  assert.match(initScript, /start-stop-daemon --start --background --make-pidfile/);
  assert.match(initScript, /# Managed by NEXUS Service Manager/);
});

test('parseSystemCronFileContent parses /etc/cron.d system files and NEXUS managed entries accurately', () => {
  const distroCronD = `
30 3 * * 0 root test -e /run/systemd/system || SERVICE_MODE=1 /usr/lib/x86_64-linux-gnu/e2fsprogs/e2scrub_all_cron
10 3 * * * root test -e /run/systemd/system || SERVICE_MODE=1 /sbin/e2scrub_all -A -r
`;
  const systemJobs = parseSystemCronFileContent(distroCronD, {
    source: '/etc/cron.d/e2scrub_all',
    hasUserField: true,
    readOnly: true,
    nexusManaged: false,
  });
  assert.equal(systemJobs.length, 2);
  assert.equal(systemJobs[0].name, 'e2scrub_all_cron');
  assert.equal(systemJobs[1].name, 'e2scrub_all');
  assert.equal(systemJobs[0].user, 'root');
  assert.equal(systemJobs[0].expression, '30 3 * * 0');
  assert.equal(systemJobs[0].readOnly, true);
  assert.equal(systemJobs[0].custom, false);
  assert.equal(systemJobs[0].enabled, true);

  const periodic = parsePeriodicCronDirEntries(
    '/etc/cron.daily',
    '0 0 * * *',
    'Daily (cron.daily)',
    ['.placeholder', 'apt-compat', 'dpkg', 'old.dpkg-dist'],
  );
  assert.equal(periodic.length, 2);
  assert.equal(periodic[0].name, 'apt-compat (cron.daily)');
  assert.equal(periodic[1].command, '/etc/cron.daily/dpkg');
  assert.equal(periodic[0].readOnly, true);
});

test('validateNewCronInput, serializeNexusCronFile, and computeNextCronRunIso enforce validation and round-trip cleanly', () => {
  const newlineInject = validateNewCronInput({
    name: 'Evil',
    expression: '* * * * *',
    command: '/usr/bin/id\n* * * * * root /bin/sh',
    user: 'root',
  });
  assert.equal(newlineInject.valid, false);

  const badUser = validateNewCronInput({
    name: 'Test',
    expression: '0 2 * * *',
    command: '/usr/bin/true',
    user: 'root;id',
  });
  assert.equal(badUser.valid, false);

  assert.equal(normalizeCronMacro('@daily'), '0 0 * * *');
  const nextIso = computeNextCronRunIso('15 3 * * *', new Date('2026-12-09T02:00:00Z'));
  assert.equal(nextIso, '2026-12-09T03:15:00.000Z');

  const valid = validateNewCronInput({
    name: 'Cache Cleanup',
    expression: '@hourly',
    command: '/usr/bin/find /tmp -type f -delete',
    user: 'www-data',
  });
  assert.equal(valid.valid, true);
  assert.equal(valid.spec?.expression, '0 * * * *');

  const serialized = serializeNexusCronFile([
    {
      id: 'nexus:cron_abc123',
      name: valid.spec!.name,
      expression: valid.spec!.expression,
      humanSchedule: valid.spec!.humanSchedule,
      command: valid.spec!.command,
      user: valid.spec!.user,
      enabled: false,
      lastRunAt: 'Paused',
      lastExitCode: 0,
      nextRunAt: 'Paused',
      source: '/etc/cron.d/nexus-panel',
      readOnly: false,
      custom: true,
    },
  ]);

  const parsedBack = parseSystemCronFileContent(serialized, {
    source: '/etc/cron.d/nexus-panel',
    hasUserField: true,
    readOnly: false,
    nexusManaged: true,
  });
  assert.equal(parsedBack.length, 1);
  assert.equal(parsedBack[0].id, 'nexus:cron_abc123');
  assert.equal(parsedBack[0].name, 'Cache Cleanup');
  assert.equal(parsedBack[0].enabled, false);
  assert.equal(parsedBack[0].user, 'www-data');
  assert.equal(parsedBack[0].custom, true);
});

test('validateDeploymentTargetPath and validateDeploymentRepoUrl enforce Linux path & Git URL confinement', () => {
  const defaultPath = validateDeploymentTargetPath('', 'My App 01');
  assert.equal(defaultPath.valid, true);
  assert.equal(defaultPath.path, '/www/deployments/my-app-01');

  assert.equal(validateDeploymentTargetPath('/www/example.com', 'site').valid, true);
  assert.equal(validateDeploymentTargetPath('/app/server', 'evil').valid, false);
  assert.equal(validateDeploymentTargetPath('/etc/nginx', 'evil').valid, false);
  assert.equal(validateDeploymentTargetPath('/www/deployments/../../etc/passwd', 'evil').valid, false);
  assert.equal(validateDeploymentTargetPath('/www', 'evil').valid, false);

  assert.equal(validateDeploymentRepoUrl('https://github.com/org/repo.git').valid, true);
  assert.equal(validateDeploymentRepoUrl('git@github.com:org/repo.git').valid, true);
  assert.equal(validateDeploymentRepoUrl('file:///tmp/nexus-git-demo.git').valid, true);
  assert.equal(validateDeploymentRepoUrl('file:///etc/passwd').valid, false);
  assert.equal(validateDeploymentRepoUrl('--upload-pack=evil').valid, false);
  assert.equal(validateDeploymentRepoUrl('https://github.com/org/repo.git;id').valid, false);

  assert.equal(validateGitBranchOrRef('main'), true);
  assert.equal(validateGitBranchOrRef('release/v2.1'), true);
  assert.equal(validateGitBranchOrRef('--orphan'), false);
  assert.equal(validateGitBranchOrRef('feat..bad'), false);
});

test('parseDeploymentCommandChain safely parses &&-chained allowlisted commands and rejects shell injection', () => {
  const valid = parseDeploymentCommandChain(
    'npm ci && npm run build && node -e "console.log(\'deployed ok\')" && rm -rf dist',
  );
  assert.equal(valid.valid, true);
  assert.equal(valid.steps.length, 4);
  assert.equal(valid.steps[0].binary, 'npm');
  assert.deepEqual(valid.steps[0].args, ['ci']);
  assert.equal(valid.steps[2].binary, 'node');
  assert.deepEqual(valid.steps[2].args, ['-e', "console.log('deployed ok')"]);

  assert.equal(parseDeploymentCommandChain('npm run build | tee log.txt').valid, false);
  assert.equal(parseDeploymentCommandChain('npm run build; cat /etc/passwd').valid, false);
  assert.equal(parseDeploymentCommandChain('echo $(id)').valid, false);
  assert.equal(parseDeploymentCommandChain('sh -c "id"').valid, false);
  assert.equal(parseDeploymentCommandChain('curl https://evil.example/a.sh').valid, false);
  assert.equal(parseDeploymentCommandChain('rm -rf /').valid, false);
  assert.equal(parseDeploymentCommandChain('rm -rf ../../outside').valid, false);
  assert.equal(parseDeploymentCommandChain('./bin/migrate --up').valid, true);
});

test('validateDeploymentEnvVars, serializeDotEnvFile, and parseGitLogCommitsOutput process real metadata cleanly', () => {
  const invalid = validateDeploymentEnvVars([{ key: 'bad-key', value: '1', masked: false }]);
  assert.equal(invalid.valid, false);

  const valid = validateDeploymentEnvVars([
    { key: 'NODE_ENV', value: 'production', masked: false },
    { key: 'API_SECRET', value: 'abc 123\nignored', masked: true },
  ]);
  assert.equal(valid.valid, true);
  assert.equal(valid.envVars[1].value, 'abc 123ignored');

  const serialized = serializeDotEnvFile(valid.envVars);
  assert.match(serialized, /NODE_ENV=production/);
  assert.match(serialized, /API_SECRET="abc 123ignored"/);

  const commits = parseGitLogCommitsOutput(
    'abcdef1234567890\x1fabcdef1\x1ffix: real deploy\x1fAdmin\x1f2 minutes ago\n1122334455667788\x1f1122334\x1fchore: init\x1fAdmin\x1f1 hour ago\n',
  );
  assert.equal(commits.length, 2);
  assert.equal(commits[0].shortHash, 'abcdef1');
  assert.equal(commits[0].message, 'fix: real deploy');
  assert.equal(commits[1].author, 'Admin');
});
