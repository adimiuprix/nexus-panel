import type {
  DatabaseInstance,
  DatabaseUser,
  UserAccount,
  WebServerEngine,
  Website,
  WebsiteLanguage,
} from '../../src/types/nexus.ts';
import {
  generateNginxVhostConfig,
  parseWebsiteAliases,
  parseWebsiteDomainLines,
  sanitizeIdentifierFromDomain,
  validateDomainName,
  validateFilePath,
  validateNginxConfigSyntax,
} from '../../src/utils/nexusRules.ts';
import { db, hashSecret, mapServerRow, mapWebsiteRow } from '../db.ts';
import { scaffoldWebsiteRootOnLinux } from '../linuxFileManager.ts';
import { BaseService, type DbRow } from './BaseService.ts';

export interface CreateWebsitePayload {
  serverId: string;
  domainInput?: string;
  domain?: string;
  aliases?: string;
  documentRoot: string;
  description: string;
  webServer: WebServerEngine;
  language?: WebsiteLanguage;
  runtimeVersion?: string;
  appPort?: number | null;
  startCommand?: string | null;
  phpVersion: string;
  sitePreset:
    | 'Standard Web'
    | 'Laravel / Symfony'
    | 'WordPress'
    | 'SPA (React / Vue)'
    | 'Express / Fastify'
    | 'Next.js SSR'
    | 'Go Gin / Fiber'
    | 'Go Standard HTTP'
    | 'Reverse Proxy';
  proxyTarget?: string;
  sslEnabled: boolean;
  forceHttps: boolean;
  enableLogs: boolean;
  ftp: { create: boolean; username?: string; password?: string };
  database: {
    engine: 'Not create' | 'MySQL' | 'MariaDB' | 'PostgreSQL';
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
  status?: 'active' | 'suspended';
  redirect?: { sourcePath: string; targetUrl: string; statusCode: 301 | 302 };
}

export class WebsiteService extends BaseService {
  createWebsite(
    actor: UserAccount,
    payload: CreateWebsitePayload,
    ipAddress: string,
  ): { website?: Website; error?: string } {
    let cleanDomain = '';
    let cleanAliases: string[] = [];
    let ports: number[] = [80];
    let pathSlug = '';

    if (typeof payload.domainInput === 'string') {
      const parsed = parseWebsiteDomainLines(payload.domainInput);
      if (!parsed.valid) return { error: parsed.error };
      cleanDomain = parsed.primaryDomain;
      cleanAliases = parsed.aliases;
      ports = parsed.ports;
      pathSlug = parsed.pathSlug;
    } else {
      const domainCheck = validateDomainName(String(payload.domain ?? ''));
      if (!domainCheck.valid) return { error: domainCheck.error };
      cleanDomain = String(payload.domain).trim().toLowerCase();
      const aliasCheck = parseWebsiteAliases(String(payload.aliases ?? ''), cleanDomain);
      if (!aliasCheck.valid) return { error: aliasCheck.error };
      cleanAliases = aliasCheck.aliases;
      pathSlug = cleanDomain.replace(/^\*\./, '');
    }

    const rawRoot = String(payload.documentRoot ?? '').trim();
    const candidateRoot =
      !rawRoot || rawRoot === '/www/wwwroot'
        ? `/www/wwwroot/${pathSlug}`
        : rawRoot.replace(/\/+$/, '');
    const rootCheck = validateFilePath('/', candidateRoot);
    if (!rootCheck.valid) {
      return { error: rootCheck.error };
    }
    const root = rootCheck.normalizedPath;

    const cleanDescription = String(payload.description ?? '').trim();
    const engine: WebServerEngine = payload.webServer || 'Nginx';

    const lang: WebsiteLanguage =
      payload.language === 'php' || payload.language === 'nodejs' || payload.language === 'go'
        ? payload.language
        : String(payload.phpVersion ?? '').toLowerCase().includes('go')
          ? 'go'
          : String(payload.phpVersion ?? '').startsWith('None')
            ? 'nodejs'
            : 'php';

    let runtimeVersion = '';
    let php = '';
    let preset = payload.sitePreset;
    let appPort: number | null = null;
    let startCommand: string | null = null;
    let cleanProxyTarget = '';

    if (lang === 'nodejs' || lang === 'go') {
      const defaultVer = lang === 'nodejs' ? '22 LTS' : '1.24';
      const defaultPort = lang === 'nodejs' ? 3001 : 8080;
      const defaultCmd = lang === 'nodejs' ? 'npm start' : './main';
      const defaultPreset = lang === 'nodejs' ? 'Express / Fastify' : 'Go Gin / Fiber';

      runtimeVersion = String(payload.runtimeVersion || defaultVer).trim();
      php = lang === 'nodejs' ? 'None (Node.js Proxy)' : 'None (Go Proxy)';
      preset = preset || defaultPreset;

      const rawPort =
        payload.appPort !== undefined && payload.appPort !== null
          ? Number(payload.appPort)
          : defaultPort;
      if (!Number.isInteger(rawPort) || rawPort < 1 || rawPort > 65535) {
        return { error: 'Application listen port must be an integer between 1 and 65535.' };
      }
      appPort = rawPort;
      startCommand = String(payload.startCommand ?? '').trim() || defaultCmd;
      cleanProxyTarget = String(payload.proxyTarget || `http://127.0.0.1:${appPort}`).trim();
      if (!/^https?:\/\/.+/.test(cleanProxyTarget)) {
        return { error: 'Upstream proxy URL must start with http:// or https://.' };
      }
    } else {
      runtimeVersion = String(payload.runtimeVersion || payload.phpVersion || '8.4').trim();
      php = runtimeVersion;
      preset = preset || 'Standard Web';
      if (preset === 'Reverse Proxy') {
        cleanProxyTarget = String(payload.proxyTarget || 'http://127.0.0.1:3001').trim();
        if (!/^https?:\/\/.+/.test(cleanProxyTarget)) {
          return { error: 'Upstream proxy URL must start with http:// or https://.' };
        }
      }
    }

    const ssl = Boolean(payload.sslEnabled);
    const resolvedServerId = this.resolveServerId(payload.serverId);
    const serverRow = db.prepare('SELECT * FROM servers WHERE id = ?').get(resolvedServerId) as DbRow;
    const srv = mapServerRow(serverRow);

    let createdDbName: string | null = null;
    let dbInstanceToCreate: DatabaseInstance | null = null;
    let dbUserToCreate: { user: DatabaseUser; passwordHash: string } | null = null;

    if (payload.database && payload.database.engine && payload.database.engine !== 'Not create') {
      const dbEngine = payload.database.engine;
      const dbName = String(payload.database.name || sanitizeIdentifierFromDomain(pathSlug)).trim();
      const dbUser = String(payload.database.username || dbName).trim();
      const dbPassword = String(payload.database.password ?? '');
      if (!/^[a-zA-Z][a-zA-Z0-9_]{1,48}$/.test(dbName)) {
        return {
          error: 'Database name must start with a letter and use letters, numbers, or underscores only.',
        };
      }
      if (dbPassword.length < 8) {
        return { error: 'Database password must be at least 8 characters.' };
      }
      dbInstanceToCreate = {
        id: '0',
        serverId: srv.id,
        name: dbName,
        engine: dbEngine,
        version: dbEngine === 'PostgreSQL' ? '16.4' : dbEngine === 'MariaDB' ? '11.4.3' : '8.0.40',
        sizeMb: 12,
        tablesCount: 0,
        charset: String(payload.database.charset || (dbEngine === 'PostgreSQL' ? 'UTF8' : 'utf8mb4')),
        port: dbEngine === 'PostgreSQL' ? 5432 : 3306,
        host: srv.ipAddress,
        status: 'running',
        lastBackupAt: null,
      };
      dbUserToCreate = {
        user: {
          id: '0',
          serverId: srv.id,
          username: dbUser,
          engine: dbEngine,
          hostScope: '127.0.0.1',
          privileges: ['ALL PRIVILEGES'],
          databases: [dbName],
        },
        passwordHash: hashSecret(dbPassword),
      };
      createdDbName = `${dbEngine}: ${dbName}`;
    }

    let createdFtp: { username: string; path: string } | null = null;
    if (payload.ftp && payload.ftp.create) {
      const ftpUser = String(payload.ftp.username || sanitizeIdentifierFromDomain(pathSlug)).trim();
      const ftpPass = String(payload.ftp.password ?? '');
      if (!/^[a-zA-Z0-9_.-]{3,32}$/.test(ftpUser)) {
        return {
          error: 'FTP username must be 3-32 characters (letters, numbers, underscore, dot, hyphen).',
        };
      }
      if (ftpPass.length < 6) {
        return { error: 'FTP password must be at least 6 characters.' };
      }
      createdFtp = { username: ftpUser, path: root };
    }

    const site: Website = {
      id: '0',
      serverId: srv.id,
      domain: cleanDomain,
      aliases: cleanAliases,
      ports,
      documentRoot: root,
      description: cleanDescription || undefined,
      webServer: engine,
      language: lang,
      runtimeVersion,
      appPort,
      startCommand,
      phpVersion: php,
      sitePreset: preset,
      proxyTarget: cleanProxyTarget || undefined,
      sslEnabled: ssl,
      sslExpiryDays: ssl ? 90 : null,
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
        forceHttps: payload.forceHttps !== false,
        enableLogs: payload.enableLogs !== false,
        sitePreset: preset,
        proxyTarget: cleanProxyTarget || undefined,
      }),
      redirects: [],
      accessLogs: [
        `127.0.0.1 - - [${new Date().toUTCString()}] "GET / HTTP/2.0" 200 1024 "-" "NEXUS-HealthCheck/1.6"`,
      ],
      errorLogs: [],
      createdAt: new Date().toISOString().slice(0, 10),
    };

    db.exec('BEGIN IMMEDIATE;');
    try {
      if (dbInstanceToCreate) {
        db.prepare(`
          INSERT INTO databases (server_id, name, engine, version, size_mb, tables_count, charset, port, host, status, last_backup_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `).run(
          resolvedServerId,
          dbInstanceToCreate.name,
          dbInstanceToCreate.engine,
          dbInstanceToCreate.version,
          dbInstanceToCreate.sizeMb,
          dbInstanceToCreate.tablesCount,
          dbInstanceToCreate.charset,
          dbInstanceToCreate.port,
          dbInstanceToCreate.host,
          dbInstanceToCreate.status,
          dbInstanceToCreate.lastBackupAt,
        );
      }
      if (dbUserToCreate) {
        db.prepare(`
          INSERT INTO database_users (server_id, username, engine, host_scope, password_hash, privileges_json, databases_json)
          VALUES (?, ?, ?, ?, ?, ?, ?)
        `).run(
          resolvedServerId,
          dbUserToCreate.user.username,
          dbUserToCreate.user.engine,
          dbUserToCreate.user.hostScope,
          dbUserToCreate.passwordHash,
          JSON.stringify(dbUserToCreate.user.privileges),
          JSON.stringify(dbUserToCreate.user.databases),
        );
      }

      const insertSiteRes = db.prepare(`
        INSERT INTO websites (
          server_id, domain, aliases_json, ports_json, document_root, description,
          web_server, language, runtime_version, app_port, start_command, php_version,
          site_preset, proxy_target, ssl_enabled, ssl_expiry_days, ftp_account_json,
          database_name, status, requests_per_min, bandwidth_mb_today, vhost_config,
          redirects_json, access_logs_json, error_logs_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        resolvedServerId,
        site.domain,
        JSON.stringify(site.aliases),
        JSON.stringify(site.ports ?? [80]),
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
      );
      site.id = String(insertSiteRes.lastInsertRowid);

      const starterFiles: { name: string; content: string }[] = [];
      if (lang === 'nodejs') {
        const portVal = appPort ?? 3001;
        const pkgContent = JSON.stringify(
          {
            name: sanitizeIdentifierFromDomain(pathSlug),
            version: '1.0.0',
            private: true,
            scripts: {
              start: startCommand || 'node server.js',
            },
          },
          null,
          2,
        );
        const serverJsContent = `import http from 'node:http';\n\nconst port = Number(process.env.PORT || ${portVal});\nconst server = http.createServer((_req, res) => {\n  res.writeHead(200, { 'Content-Type': 'application/json' });\n  res.end(JSON.stringify({ service: '${cleanDomain}', runtime: 'Node.js ${runtimeVersion}', status: 'ok' }));\n});\n\nserver.listen(port, '127.0.0.1', () => {\n  console.log('${cleanDomain} listening on :' + port);\n});\n`;
        starterFiles.push(
          { name: 'package.json', content: pkgContent },
          { name: 'server.js', content: serverJsContent },
        );
      } else if (lang === 'go') {
        const portVal = appPort ?? 8080;
        const goVerClean = runtimeVersion.replace(/[^0-9.]/g, '') || '1.24';
        const goModContent = `module ${cleanDomain}\n\ngo ${goVerClean}\n`;
        const mainGoContent = `package main\n\nimport (\n\t"fmt"\n\t"log"\n\t"net/http"\n)\n\nfunc main() {\n\thttp.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {\n\t\tfmt.Fprintf(w, "${cleanDomain} running on Go ${goVerClean}\\n")\n\t})\n\tlog.Fatal(http.ListenAndServe("127.0.0.1:${portVal}", nil))\n}\n`;
        starterFiles.push(
          { name: 'go.mod', content: goModContent },
          { name: 'main.go', content: mainGoContent },
        );
      } else {
        const entryFileName = php.startsWith('Static') ? 'index.html' : 'index.php';
        const starterContent =
          entryFileName === 'index.php'
            ? `<?php\necho "Welcome to ${cleanDomain}";\n`
            : `<!doctype html>\n<html>\n  <head><title>${cleanDomain}</title></head>\n  <body><h1>${cleanDomain} is live</h1></body>\n</html>\n`;
        starterFiles.push({ name: entryFileName, content: starterContent });
      }
      scaffoldWebsiteRootOnLinux(root, starterFiles);

      if (ssl) {
        db.prepare(`
          INSERT INTO ssl_certificates (server_id, domain, issuer, valid_from, valid_until, days_remaining, auto_renew, status, key_type)
          VALUES (?, ?, ?, ?, ?, 90, 1, 'valid', 'ECDSA P-256')
        `).run(
          resolvedServerId,
          cleanDomain,
          "Let's Encrypt E6",
          new Date().toISOString().slice(0, 10),
          new Date(Date.now() + 90 * 86400_000).toISOString().slice(0, 10),
        );
      }

      const runtimeLabel =
        lang === 'nodejs'
          ? `Node.js ${runtimeVersion} (:${appPort})`
          : lang === 'go'
            ? `Go ${runtimeVersion} (:${appPort})`
            : `PHP ${runtimeVersion}`;

      this.appendAudit(
        actor,
        'WEBSITE_CREATE',
        cleanDomain,
        `Provisioned ${engine} vhost at ${root} (${runtimeLabel}${createdDbName ? `, db: ${createdDbName}` : ''}${createdFtp ? `, ftp: ${createdFtp.username}` : ''})`,
        resolvedServerId,
        'info',
        ipAddress,
      );
      db.exec('COMMIT;');
    } catch (err) {
      db.exec('ROLLBACK;');
      throw err;
    }

    return { website: site };
  }

  updateWebsite(
    actor: UserAccount,
    id: string,
    patch: UpdateWebsitePatch,
    ipAddress: string,
  ): { error?: string } {
    const numericId = this.parseNumericId(id);
    if (!numericId) return { error: 'Website not found.' };
    const row = db.prepare('SELECT * FROM websites WHERE id = ?').get(numericId) as DbRow | undefined;
    if (!row) return { error: 'Website not found.' };
    const site = mapWebsiteRow(row);

    if (typeof patch.vhostConfig === 'string') {
      const check = validateNginxConfigSyntax(patch.vhostConfig);
      if (!check.valid) return { error: check.errors[0] };
      site.vhostConfig = patch.vhostConfig;
    }
    if (patch.language === 'php' || patch.language === 'nodejs' || patch.language === 'go') {
      site.language = patch.language;
    }
    if (typeof patch.runtimeVersion === 'string') {
      site.runtimeVersion = patch.runtimeVersion;
    }
    if (patch.appPort !== undefined) {
      site.appPort = patch.appPort;
    }
    if (patch.startCommand !== undefined) {
      site.startCommand = patch.startCommand;
    }
    if (typeof patch.phpVersion === 'string') {
      site.phpVersion = patch.phpVersion;
    }
    if (typeof patch.status === 'string') {
      site.status = patch.status === 'suspended' ? 'suspended' : 'active';
    }
    if (patch.redirect) {
      site.redirects.push({
        id: `red-${Date.now()}`,
        sourcePath: String(patch.redirect.sourcePath || '/old'),
        targetUrl: String(patch.redirect.targetUrl || '/new'),
        statusCode: patch.redirect.statusCode === 302 ? 302 : 301,
      });
    }

    db.prepare(
      `UPDATE websites
       SET vhost_config = ?, language = ?, runtime_version = ?, app_port = ?, start_command = ?, php_version = ?, status = ?, redirects_json = ?
       WHERE id = ?`,
    ).run(
      site.vhostConfig,
      site.language,
      site.runtimeVersion ?? null,
      site.appPort ?? null,
      site.startCommand ?? null,
      site.phpVersion,
      site.status,
      JSON.stringify(site.redirects),
      numericId,
    );

    this.appendAudit(
      actor,
      'WEBSITE_UPDATE',
      site.domain,
      `Updated configuration / status (${site.status})`,
      site.serverId,
      'info',
      ipAddress,
    );
    return {};
  }

  deleteWebsite(actor: UserAccount, id: string, ipAddress: string): boolean {
    const numericId = this.parseNumericId(id);
    if (!numericId) return false;
    const row = db.prepare('SELECT * FROM websites WHERE id = ?').get(numericId) as DbRow | undefined;
    if (!row) return false;
    const removed = mapWebsiteRow(row);
    db.prepare('DELETE FROM websites WHERE id = ?').run(numericId);
    this.appendAudit(
      actor,
      'WEBSITE_DELETE',
      removed.domain,
      'Deleted virtual host and document root reference',
      removed.serverId,
      'high-risk',
      ipAddress,
    );
    return true;
  }
}
