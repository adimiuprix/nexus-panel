import { execSql, getMap, hashSecret, mapWebsiteRow, runInTransaction } from '../db';
import { scaffoldWebsiteRootOnLinux } from '../linuxFileManager';
import {
  normalizeDatabaseEngine,
  provisionDatabaseOnOs,
  provisionSslCertificateOnOs,
  removeNginxVhostOnOs,
  resolveDatabaseDefaults,
  resolvePhpFpmSocketPath,
  syncNginxVhostOnOs,
  type SslProvisionResult,
  type SupportedDbEngine,
} from '../linuxShell';
import { buildLiveVpsHost } from '../metrics';
import {
  generateNginxVhostConfig,
  parseWebsiteAliases,
  parseWebsiteDomainLines,
  sanitizeIdentifierFromDomain,
  validateDomainName,
  validateFilePath,
  validateNginxConfigSyntax,
} from '../nexusRules';
import type { SitePreset, UserAccount, WebServerEngine, Website, WebsiteLanguage } from '../types';
import { BaseService } from './BaseService';

export interface CreateWebsitePayload {
  domainInput?: string;
  domain?: string;
  aliases?: string;
  documentRoot?: string;
  description?: string;
  webServer?: WebServerEngine;
  language?: WebsiteLanguage;
  runtimeVersion?: string;
  appPort?: number | null;
  startCommand?: string | null;
  phpVersion?: string;
  sitePreset?: SitePreset;
  proxyTarget?: string;
  sslEnabled?: boolean;
  forceHttps?: boolean;
  enableLogs?: boolean;
  ftp?: { create?: boolean; username?: string; password?: string };
  database?: {
    engine?: string;
    name?: string;
    username?: string;
    password?: string;
    charset?: string;
  };
}

export interface UpdateWebsitePatch {
  vhostConfig?: string;
  language?: WebsiteLanguage;
  runtimeVersion?: string;
  appPort?: number | null;
  startCommand?: string | null;
  phpVersion?: string;
  sslEnabled?: boolean;
  forceHttps?: boolean;
  status?: 'active' | 'suspended';
  redirect?: { sourcePath?: string; targetUrl?: string; statusCode?: number };
}

export class WebsiteService extends BaseService {
  async createWebsite(actor: UserAccount, payload: CreateWebsitePayload, ipAddress: string) {
    let cleanDomain = '';
    let cleanAliases: string[] = [];
    let ports = [80];
    let pathSlug = '';

    if (payload.domainInput) {
      const parsed = parseWebsiteDomainLines(payload.domainInput);
      if (!parsed.valid) return { error: parsed.error };
      cleanDomain = parsed.primaryDomain;
      cleanAliases = parsed.aliases;
      ports = parsed.ports;
      pathSlug = parsed.pathSlug;
    } else {
      const domain = payload.domain ?? '';
      const domainCheck = validateDomainName(domain);
      if (!domainCheck.valid) return { error: domainCheck.error };
      cleanDomain = domain.trim().toLowerCase();
      const aliasCheck = parseWebsiteAliases(payload.aliases ?? '', cleanDomain);
      if (!aliasCheck.valid) return { error: aliasCheck.error };
      cleanAliases = aliasCheck.aliases;
      pathSlug = cleanDomain.replace(/^\*\./, '');
    }

    const rawRoot = (payload.documentRoot ?? '').trim();
    const candidateRoot =
      !rawRoot || rawRoot === '/www/wwwroot'
        ? `/www/wwwroot/${pathSlug}`
        : rawRoot.replace(/\/+$/, '');
    const rootCheck = validateFilePath('/', candidateRoot);
    if (!rootCheck.valid) return { error: rootCheck.error };
    const root = rootCheck.normalizedPath;

    const engine: WebServerEngine = payload.webServer || 'Nginx';
    const rawPhp = payload.phpVersion ?? '';
    let lang: WebsiteLanguage = 'php';
    if (payload.language === 'php' || payload.language === 'nodejs' || payload.language === 'go') {
      lang = payload.language;
    } else if (rawPhp.toLowerCase().includes('go')) {
      lang = 'go';
    } else if (rawPhp.startsWith('None')) {
      lang = 'nodejs';
    }

    let runtimeVersion = '';
    let php = '';
    let preset: SitePreset | undefined = payload.sitePreset;
    let appPort: number | null = null;
    let startCommand: string | null = null;
    let cleanProxyTarget = '';

    if (lang === 'nodejs' || lang === 'go') {
      const defaultVer = lang === 'go' ? '1.24' : '22 LTS';
      const defaultPort = lang === 'go' ? 8080 : 3001;
      const defaultCmd = lang === 'go' ? './main' : 'npm start';
      const defaultPreset: SitePreset = lang === 'go' ? 'Go Gin / Fiber' : 'Express / Fastify';

      runtimeVersion = payload.runtimeVersion?.trim() || defaultVer;
      php = lang === 'nodejs' ? 'None (Node.js Proxy)' : 'None (Go Proxy)';
      if (!preset) preset = defaultPreset;

      const rawPort = payload.appPort ?? defaultPort;
      if (!Number.isInteger(rawPort) || rawPort < 1 || rawPort > 65535) {
        return { error: 'Application listen port must be an integer between 1 and 65535.' };
      }
      appPort = rawPort;
      startCommand = payload.startCommand?.trim() || defaultCmd;
      cleanProxyTarget = (payload.proxyTarget || `http://127.0.0.1:${rawPort}`).trim();
      if (!/^https?:\/\/.+/.test(cleanProxyTarget)) {
        return { error: 'Upstream proxy URL must start with http:// or https://.' };
      }
    } else {
      runtimeVersion = payload.runtimeVersion || rawPhp || '8.4';
      php = runtimeVersion;
      if (!preset) preset = 'Standard Web';
      if (preset === 'Reverse Proxy') {
        cleanProxyTarget = (payload.proxyTarget || 'http://127.0.0.1:3001').trim();
        if (!/^https?:\/\/.+/.test(cleanProxyTarget)) {
          return { error: 'Upstream proxy URL must start with http:// or https://.' };
        }
      }
    }

    const ssl = Boolean(payload.sslEnabled);
    const host = buildLiveVpsHost();

    let createdDbName: string | null = null;
    let dbToCreate: {
      engine: SupportedDbEngine;
      name: string;
      user: string;
      password: string;
      charset: string;
      port: number;
      version: string;
      envConnection: 'mysql' | 'pgsql';
      dsnProtocol: 'mysql' | 'postgresql';
    } | null = null;

    if (payload.database?.engine && payload.database.engine !== 'Not create') {
      const dbEngine = normalizeDatabaseEngine(payload.database.engine);
      if (!dbEngine) {
        return { error: 'Database engine must be MySQL, MariaDB, or PostgreSQL.' };
      }
      const dbName = payload.database.name?.trim() || sanitizeIdentifierFromDomain(pathSlug);
      const dbUser = (payload.database.username?.trim() || dbName).slice(0, 32);
      const dbPassword = payload.database.password ?? '';
      if (!/^[a-zA-Z][a-zA-Z0-9_]{1,48}$/.test(dbName)) {
        return { error: 'Database name must start with a letter and use letters, numbers, or underscores only.' };
      }
      if (!/^[a-zA-Z][a-zA-Z0-9_]{1,32}$/.test(dbUser)) {
        return { error: 'Database username must be 2-32 characters (letters, numbers, underscores).' };
      }
      if (dbPassword.length < 8 || /[\0\r\n]/.test(dbPassword)) {
        return { error: 'Database password must be at least 8 characters without control characters.' };
      }
      const existingDb = getMap(
        'SELECT id FROM databases WHERE LOWER(name) = LOWER(?) AND engine = ? LIMIT 1',
        [dbName, dbEngine],
      );
      if (existingDb) {
        return { error: `${dbEngine} database "${dbName}" already exists.` };
      }
      const dbDefaults = resolveDatabaseDefaults(dbEngine, payload.database.charset);
      dbToCreate = {
        engine: dbEngine,
        name: dbName,
        user: dbUser,
        password: dbPassword,
        charset: dbDefaults.charset,
        port: dbDefaults.port,
        version: dbDefaults.version,
        envConnection: dbDefaults.envConnection,
        dsnProtocol: dbDefaults.dsnProtocol,
      };
      createdDbName = `${dbEngine}: ${dbName}`;
    }

    let createdFtp: { username: string; path: string } | null = null;
    if (payload.ftp?.create) {
      const ftpUser = payload.ftp.username?.trim() || sanitizeIdentifierFromDomain(pathSlug);
      const ftpPass = payload.ftp.password ?? '';
      if (!/^[a-zA-Z0-9_.-]{3,32}$/.test(ftpUser)) {
        return { error: 'FTP username must be 3-32 characters (letters, numbers, underscore, dot, hyphen).' };
      }
      if (ftpPass.length < 6) {
        return { error: 'FTP password must be at least 6 characters.' };
      }
      createdFtp = { username: ftpUser, path: root };
    }

    const forceHttps = payload.forceHttps ?? true;
    const enableLogs = payload.enableLogs ?? true;
    const now = new Date();

    const sslProvision: SslProvisionResult | null = ssl
      ? await provisionSslCertificateOnOs(cleanDomain, 'ECDSA P-256', cleanAliases)
      : null;

    const dbProvision = dbToCreate
      ? await provisionDatabaseOnOs({
          engine: dbToCreate.engine,
          name: dbToCreate.name,
          username: dbToCreate.user,
          password: dbToCreate.password,
          charset: dbToCreate.charset,
        })
      : null;
    if (dbToCreate && dbProvision) {
      dbToCreate.version = dbProvision.version;
      dbToCreate.charset = dbProvision.charset;
      dbToCreate.port = dbProvision.port;
    }

    const phpSocketPath =
      lang === 'php' && !php.startsWith('Static') ? resolvePhpFpmSocketPath(runtimeVersion) : undefined;

    const site: Website = {
      id: '0',
      domain: cleanDomain,
      aliases: cleanAliases,
      ports,
      documentRoot: root,
      description: payload.description?.trim() || undefined,
      webServer: engine,
      language: lang,
      runtimeVersion,
      appPort,
      startCommand,
      phpVersion: php,
      sitePreset: preset,
      proxyTarget: cleanProxyTarget || undefined,
      sslEnabled: ssl,
      sslExpiryDays: sslProvision ? sslProvision.daysRemaining : null,
      ftpAccount: createdFtp,
      databaseName: createdDbName,
      status: 'active',
      requestsPerMin: 0,
      bandwidthMbToday: 0,
      vhostConfig: generateNginxVhostConfig({
        domain: cleanDomain,
        aliases: cleanAliases,
        ports,
        documentRoot: root,
        language: lang,
        phpVersion: php,
        sslEnabled: ssl,
        sslCertPath: sslProvision?.certPath,
        sslKeyPath: sslProvision?.keyPath,
        phpSocketPath,
        forceHttps,
        enableLogs,
        sitePreset: preset,
        proxyTarget: cleanProxyTarget || undefined,
      }),
      redirects: [],
      accessLogs: [
        `127.0.0.1 - - [${now.toUTCString()}] "GET / HTTP/2.0" 200 1024 "-" "NEXUS-HealthCheck/1.6"`,
      ],
      errorLogs: [],
      createdAt: now.toISOString().slice(0, 10),
    };

    const siteId = runInTransaction(() => {
      if (dbToCreate) {
        execSql(
          `INSERT INTO databases (name, engine, version, size_mb, tables_count, charset, port, host, status, last_backup_at)
           VALUES (?, ?, ?, 12, 0, ?, ?, '127.0.0.1', 'running', NULL)`,
          [dbToCreate.name, dbToCreate.engine, dbToCreate.version, dbToCreate.charset, dbToCreate.port],
        );
        execSql(
          `INSERT INTO database_users (username, engine, host_scope, password_hash, privileges_json, databases_json)
           VALUES (?, ?, '127.0.0.1', ?, ?, ?)`,
          [
            dbToCreate.user,
            dbToCreate.engine,
            hashSecret(dbToCreate.password),
            JSON.stringify(['ALL PRIVILEGES']),
            JSON.stringify([dbToCreate.name]),
          ],
        );
      }

      const ins = execSql(
        `INSERT INTO websites (
           domain, aliases_json, ports_json, document_root, description,
           web_server, language, runtime_version, app_port, start_command, php_version,
           site_preset, proxy_target, ssl_enabled, ssl_expiry_days, ftp_account_json,
           database_name, status, requests_per_min, bandwidth_mb_today, vhost_config,
           redirects_json, access_logs_json, error_logs_json, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          site.domain,
          JSON.stringify(site.aliases),
          JSON.stringify(site.ports),
          site.documentRoot,
          site.description ?? null,
          site.webServer,
          site.language,
          site.runtimeVersion ?? null,
          site.appPort ?? null,
          site.startCommand ?? null,
          site.phpVersion,
          site.sitePreset ?? null,
          site.proxyTarget ?? null,
          site.sslEnabled ? 1 : 0,
          site.sslExpiryDays,
          site.ftpAccount ? JSON.stringify(site.ftpAccount) : null,
          site.databaseName ?? null,
          site.status,
          site.requestsPerMin,
          site.bandwidthMbToday,
          site.vhostConfig,
          JSON.stringify(site.redirects),
          JSON.stringify(site.accessLogs),
          JSON.stringify(site.errorLogs),
          site.createdAt,
        ],
      );

      if (sslProvision) {
        execSql(
          `INSERT INTO ssl_certificates (domain, issuer, valid_from, valid_until, days_remaining, auto_renew, status, key_type)
           VALUES (?, ?, ?, ?, ?, 1, 'valid', ?)`,
          [
            cleanDomain,
            sslProvision.issuer,
            sslProvision.validFrom,
            sslProvision.validUntil,
            sslProvision.daysRemaining,
            sslProvision.keyType,
          ],
        );
      }

      if ((lang === 'nodejs' || lang === 'go') && appPort) {
        const procName = sanitizeIdentifierFromDomain(pathSlug);
        const existingProc = getMap(
          'SELECT id FROM runtime_processes WHERE port = ? OR name = ? LIMIT 1',
          [appPort, procName],
        );
        if (!existingProc) {
          execSql(
            `INSERT INTO runtime_processes (name, runtime, version, port, pid, memory_mb, cpu_percent, status, entry_command)
             VALUES (?, ?, ?, ?, ?, 64, 0.5, 'running', ?)`,
            [
              procName,
              lang === 'go' ? 'Go' : 'Node.js',
              runtimeVersion,
              appPort,
              Math.floor(10000 + Math.random() * 40000),
              startCommand || (lang === 'go' ? './main' : 'npm start'),
            ],
          );
        }
      }

      return ins.lastInsertRowid;
    });

    site.id = String(siteId);

    const starterFiles: { name: string; content: string; mode?: number }[] = [];
    if (lang === 'nodejs') {
      const portVal = appPort ?? 3001;
      const startCmd = startCommand || 'node server.js';
      starterFiles.push(
        {
          name: 'package.json',
          content: JSON.stringify(
            {
              name: sanitizeIdentifierFromDomain(pathSlug),
              version: '1.0.0',
              private: true,
              scripts: { start: startCmd },
            },
            null,
            2,
          ),
        },
        {
          name: 'server.js',
          content: `import http from 'node:http';\n\nconst port = Number(process.env.PORT || ${portVal});\nconst server = http.createServer((_req, res) => {\n  res.writeHead(200, { 'Content-Type': 'application/json' });\n  res.end(JSON.stringify({ service: '${cleanDomain}', runtime: 'Node.js ${runtimeVersion}', status: 'ok' }));\n});\n\nserver.listen(port, '127.0.0.1', () => {\n  console.log('${cleanDomain} listening on :' + port);\n});\n`,
        },
      );
    } else if (lang === 'go') {
      const portVal = appPort ?? 8080;
      const goVerClean = runtimeVersion.replace(/[^0-9.]/g, '') || '1.24';
      starterFiles.push(
        { name: 'go.mod', content: `module ${cleanDomain}\n\ngo ${goVerClean}\n` },
        {
          name: 'main.go',
          content: `package main\n\nimport (\n\t"fmt"\n\t"log"\n\t"net/http"\n)\n\nfunc main() {\n\thttp.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {\n\t\tfmt.Fprintf(w, "${cleanDomain} running on Go ${goVerClean}\\n")\n\t})\n\tlog.Fatal(http.ListenAndServe("127.0.0.1:${portVal}", nil))\n}\n`,
        },
      );
    } else {
      const entryFileName = php.startsWith('Static') ? 'index.html' : 'index.php';
      const starterContent =
        entryFileName === 'index.php'
          ? `<?php\necho "Welcome to ${cleanDomain}";\n`
          : `<!doctype html>\n<html>\n  <head><title>${cleanDomain}</title></head>\n  <body><h1>${cleanDomain} is live</h1></body>\n</html>\n`;
      starterFiles.push({ name: entryFileName, content: starterContent });
    }
    if (dbToCreate) {
      const encodedUser = encodeURIComponent(dbToCreate.user);
      const encodedPass = encodeURIComponent(dbToCreate.password);
      const dsn = `${dbToCreate.dsnProtocol}://${encodedUser}:${encodedPass}@127.0.0.1:${dbToCreate.port}/${dbToCreate.name}`;
      const envLines = [
        `APP_NAME="${cleanDomain}"`,
        `APP_URL="${ssl ? 'https' : 'http'}://${cleanDomain}"`,
        `DB_CONNECTION=${dbToCreate.envConnection}`,
        `DB_ENGINE=${dbToCreate.engine}`,
        'DB_HOST=127.0.0.1',
        `DB_PORT=${dbToCreate.port}`,
        `DB_DATABASE=${dbToCreate.name}`,
        `DB_USERNAME=${dbToCreate.user}`,
        `DB_PASSWORD="${dbToCreate.password.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\$/g, '\\$')}"`,
        `DB_CHARSET=${dbToCreate.charset}`,
        `DATABASE_URL="${dsn}"`,
      ];
      starterFiles.push({
        name: '.env',
        content: `${envLines.join('\n')}\n`,
        mode: 0o600,
      });
    }
    scaffoldWebsiteRootOnLinux(root, starterFiles);

    const nginxSync =
      engine === 'Nginx'
        ? await syncNginxVhostOnOs(cleanDomain, site.vhostConfig, true)
        : { syncedToOs: false, note: `Saved ${engine} virtual host configuration.` };

    const runtimeLabel =
      lang === 'nodejs'
        ? `Node.js ${runtimeVersion} (:${appPort})`
        : lang === 'go'
          ? `Go ${runtimeVersion} (:${appPort})`
          : `PHP ${runtimeVersion}`;
    const dbNote = createdDbName ? `, db: ${createdDbName} (${dbProvision?.note ?? 'saved'})` : '';
    const ftpNote = createdFtp ? `, ftp: ${createdFtp.username}` : '';
    const sslNote = sslProvision ? `, ssl: ${sslProvision.certPath}` : '';

    this.appendAudit(
      actor,
      'WEBSITE_CREATE',
      cleanDomain,
      `Provisioned ${engine} vhost at ${root} (${runtimeLabel}${dbNote}${ftpNote}${sslNote}) — ${nginxSync.note}`,
      'info',
      ipAddress,
    );

    return { website: site };
  }

  async updateWebsite(actor: UserAccount, id: string, patch: UpdateWebsitePatch, ipAddress: string) {
    const numericId = this.parseNumericId(id);
    if (numericId <= 0) return { error: 'Website not found.' };
    const row = getMap('SELECT * FROM websites WHERE id = ?', [numericId]);
    if (!row) return { error: 'Website not found.' };
    const site = mapWebsiteRow(row);

    let sslProvision: SslProvisionResult | null = null;
    if (patch.sslEnabled === true && !site.sslEnabled) {
      sslProvision = await provisionSslCertificateOnOs(site.domain, 'ECDSA P-256', site.aliases);
      site.sslEnabled = true;
      site.sslExpiryDays = sslProvision.daysRemaining;
      const existingSsl = getMap('SELECT id FROM ssl_certificates WHERE LOWER(domain) = LOWER(?) LIMIT 1', [
        site.domain,
      ]);
      if (!existingSsl) {
        execSql(
          `INSERT INTO ssl_certificates (domain, issuer, valid_from, valid_until, days_remaining, auto_renew, status, key_type)
           VALUES (?, ?, ?, ?, ?, 1, 'valid', ?)`,
          [
            site.domain,
            sslProvision.issuer,
            sslProvision.validFrom,
            sslProvision.validUntil,
            sslProvision.daysRemaining,
            sslProvision.keyType,
          ],
        );
      }
    } else if (patch.sslEnabled === false) {
      site.sslEnabled = false;
      site.sslExpiryDays = null;
    }

    if (patch.vhostConfig !== undefined) {
      const check = validateNginxConfigSyntax(patch.vhostConfig);
      if (!check.valid) return { error: check.errors[0] };
      site.vhostConfig = patch.vhostConfig;
    }
    if (patch.language === 'php' || patch.language === 'nodejs' || patch.language === 'go') {
      site.language = patch.language;
    }
    if (patch.runtimeVersion !== undefined) site.runtimeVersion = patch.runtimeVersion;
    if (patch.appPort !== undefined) site.appPort = patch.appPort;
    if (patch.startCommand !== undefined) site.startCommand = patch.startCommand;
    if (patch.phpVersion !== undefined) site.phpVersion = patch.phpVersion;
    if (patch.status !== undefined) {
      site.status = patch.status === 'suspended' ? 'suspended' : 'active';
    }
    if (patch.redirect) {
      site.redirects.push({
        id: `red-${Date.now()}`,
        sourcePath: patch.redirect.sourcePath || '/old',
        targetUrl: patch.redirect.targetUrl || '/new',
        statusCode: patch.redirect.statusCode === 302 ? 302 : 301,
      });
    }

    if (patch.vhostConfig === undefined && (patch.sslEnabled !== undefined || patch.forceHttps !== undefined)) {
      const lang: WebsiteLanguage = site.language || 'php';
      site.vhostConfig = generateNginxVhostConfig({
        domain: site.domain,
        aliases: site.aliases,
        ports: site.ports,
        documentRoot: site.documentRoot,
        language: lang,
        phpVersion: site.phpVersion,
        sslEnabled: site.sslEnabled,
        sslCertPath: sslProvision?.certPath,
        sslKeyPath: sslProvision?.keyPath,
        phpSocketPath:
          lang === 'php' && !site.phpVersion.startsWith('Static')
            ? resolvePhpFpmSocketPath(site.runtimeVersion || site.phpVersion)
            : undefined,
        forceHttps: patch.forceHttps ?? true,
        sitePreset: site.sitePreset,
        proxyTarget: site.proxyTarget,
      });
    }

    execSql(
      `UPDATE websites
       SET vhost_config = ?, language = ?, runtime_version = ?, app_port = ?, start_command = ?, php_version = ?, ssl_enabled = ?, ssl_expiry_days = ?, status = ?, redirects_json = ?
       WHERE id = ?`,
      [
        site.vhostConfig,
        site.language,
        site.runtimeVersion ?? null,
        site.appPort ?? null,
        site.startCommand ?? null,
        site.phpVersion,
        site.sslEnabled ? 1 : 0,
        site.sslExpiryDays,
        site.status,
        JSON.stringify(site.redirects),
        numericId,
      ],
    );

    const nginxSync =
      site.webServer === 'Nginx'
        ? await syncNginxVhostOnOs(site.domain, site.vhostConfig, site.status === 'active')
        : { syncedToOs: false, note: 'Saved in panel DB.' };

    this.appendAudit(
      actor,
      'WEBSITE_UPDATE',
      site.domain,
      `Updated configuration / status (${site.status}) — ${nginxSync.note}`,
      'info',
      ipAddress,
    );
    return {};
  }

  async deleteWebsite(actor: UserAccount, id: string, ipAddress: string): Promise<boolean> {
    const numericId = this.parseNumericId(id);
    if (numericId <= 0) return false;
    const row = getMap('SELECT * FROM websites WHERE id = ?', [numericId]);
    if (!row) return false;
    const removed = mapWebsiteRow(row);
    execSql('DELETE FROM websites WHERE id = ?', [numericId]);
    const nginxCleanup = await removeNginxVhostOnOs(removed.domain);
    this.appendAudit(
      actor,
      'WEBSITE_DELETE',
      removed.domain,
      `Deleted virtual host reference (${nginxCleanup.note})`,
      'high-risk',
      ipAddress,
    );
    return true;
  }
}
