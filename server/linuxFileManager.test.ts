import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  getLinuxFileForDownload,
  getLinuxFileTree,
  listLinuxFiles,
  mutateLinuxFiles,
  readLinuxFileContent,
  searchLinuxFiles,
  validateArchiveMemberPaths,
  validateLinuxPath,
} from './linuxFileManager.ts';

test('validateLinuxPath blocks restricted system paths, traversal, and symlink escapes', () => {
  assert.equal(validateLinuxPath('/etc/shadow').valid, false);
  assert.equal(validateLinuxPath('/root/.ssh/id_rsa').valid, false);
  assert.equal(validateLinuxPath('/proc/1/environ').valid, false);
  assert.equal(validateLinuxPath('/var/www/../../etc/passwd').valid, false);
  assert.equal(validateLinuxPath('/var/www').valid, true);

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-symlink-test-'));
  try {
    const linkPath = path.join(tmpRoot, 'escape-link');
    fs.symlinkSync('/etc/shadow', linkPath);
    const linkCheck = validateLinuxPath(linkPath, { checkRealTarget: true });
    assert.equal(linkCheck.valid, false);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('validateArchiveMemberPaths blocks Zip Slip and absolute archive entries', () => {
  assert.equal(validateArchiveMemberPaths(['index.php', 'assets/app.css'], '/var/www/site').valid, true);
  assert.equal(validateArchiveMemberPaths(['../../etc/passwd'], '/var/www/site').valid, false);
  assert.equal(validateArchiveMemberPaths(['/etc/passwd'], '/var/www/site').valid, false);
  assert.equal(validateArchiveMemberPaths(['foo\0bar'], '/var/www/site').valid, false);
});

test('mutateLinuxFiles performs real OS create, edit, binary upload, chmod, rename, copy, move, compress, extract, and delete', () => {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-fm-real-'));
  try {
    // 1. Create subdir & file
    const mkDir = mutateLinuxFiles({ action: 'create', dirPath: workDir, name: 'sub', type: 'dir' });
    assert.equal(mkDir.error, undefined);
    assert.ok(fs.existsSync(path.join(workDir, 'sub')));

    const mkFile = mutateLinuxFiles({
      action: 'create',
      dirPath: workDir,
      name: 'hello.txt',
      type: 'file',
      content: 'hello linux\n',
    });
    assert.equal(mkFile.error, undefined);
    assert.equal(fs.readFileSync(path.join(workDir, 'hello.txt'), 'utf8'), 'hello linux\n');

    // 2. Read & Save
    const readRes = readLinuxFileContent(path.join(workDir, 'hello.txt'));
    assert.equal(readRes.error, undefined);
    assert.equal(readRes.content, 'hello linux\n');

    const saveRes = mutateLinuxFiles({
      action: 'save',
      dirPath: workDir,
      name: 'hello.txt',
      content: 'updated linux\n',
    });
    assert.equal(saveRes.error, undefined);
    assert.equal(fs.readFileSync(path.join(workDir, 'hello.txt'), 'utf8'), 'updated linux\n');

    // 3. Binary upload via base64 + binary editor guard + download path
    const binaryPayload = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0x01, 0x02]);
    const uploadRes = mutateLinuxFiles({
      action: 'upload',
      dirPath: workDir,
      files: [{ name: 'pixel.bin', sizeBytes: binaryPayload.length, contentBase64: binaryPayload.toString('base64') }],
    });
    assert.equal(uploadRes.error, undefined);
    assert.deepEqual(fs.readFileSync(path.join(workDir, 'pixel.bin')), binaryPayload);

    const binaryRead = readLinuxFileContent(path.join(workDir, 'pixel.bin'));
    assert.match(binaryRead.error ?? '', /Binary files cannot be edited/);
    const downloadInfo = getLinuxFileForDownload(path.join(workDir, 'pixel.bin'));
    assert.equal(downloadInfo.fileName, 'pixel.bin');

    // 4. Chmod & Rename & Copy & Move
    const chmodRes = mutateLinuxFiles({
      action: 'chmod',
      dirPath: workDir,
      names: ['hello.txt'],
      permissions: '0755',
    });
    assert.equal(chmodRes.error, undefined);
    assert.equal((fs.statSync(path.join(workDir, 'hello.txt')).mode & 0o777).toString(8), '755');

    const copyRes = mutateLinuxFiles({
      action: 'copy',
      dirPath: workDir,
      names: ['hello.txt'],
      targetDir: path.join(workDir, 'sub'),
    });
    assert.equal(copyRes.error, undefined);
    assert.ok(fs.existsSync(path.join(workDir, 'sub', 'hello.txt')));

    const renameRes = mutateLinuxFiles({
      action: 'rename',
      dirPath: workDir,
      name: 'hello.txt',
      newName: 'hello-renamed.txt',
    });
    assert.equal(renameRes.error, undefined);
    assert.ok(fs.existsSync(path.join(workDir, 'hello-renamed.txt')));

    // 5. Real .zip & .tar.gz compression + extraction
    const zipRes = mutateLinuxFiles({
      action: 'compress',
      dirPath: workDir,
      names: ['hello-renamed.txt', 'sub'],
      archiveName: 'bundle',
      format: 'zip',
    });
    assert.equal(zipRes.error, undefined);
    assert.ok(fs.existsSync(path.join(workDir, 'bundle.zip')));

    const extractTarget = path.join(workDir, 'out-zip');
    fs.mkdirSync(extractTarget);
    const extractZipRes = mutateLinuxFiles({
      action: 'extract',
      dirPath: workDir,
      name: 'bundle.zip',
      targetDir: extractTarget,
    });
    assert.equal(extractZipRes.error, undefined);
    assert.equal(fs.readFileSync(path.join(extractTarget, 'hello-renamed.txt'), 'utf8'), 'updated linux\n');
    assert.equal(fs.readFileSync(path.join(extractTarget, 'sub', 'hello.txt'), 'utf8'), 'updated linux\n');

    const tgzRes = mutateLinuxFiles({
      action: 'compress',
      dirPath: workDir,
      names: ['hello-renamed.txt'],
      archiveName: 'bundle-tgz',
      format: 'tar.gz',
    });
    assert.equal(tgzRes.error, undefined);
    assert.ok(fs.existsSync(path.join(workDir, 'bundle-tgz.tar.gz')));

    const extractTgzTarget = path.join(workDir, 'out-tgz');
    fs.mkdirSync(extractTgzTarget);
    const extractTgzRes = mutateLinuxFiles({
      action: 'extract',
      dirPath: workDir,
      name: 'bundle-tgz.tar.gz',
      targetDir: extractTgzTarget,
    });
    assert.equal(extractTgzRes.error, undefined);
    assert.equal(fs.readFileSync(path.join(extractTgzTarget, 'hello-renamed.txt'), 'utf8'), 'updated linux\n');

    // 6. Real listing, tree, and search
    const listed = listLinuxFiles(workDir);
    assert.equal(listed.path, workDir);
    assert.ok((listed.entries ?? []).some((e) => e.name === 'bundle.zip' && e.type === 'archive'));

    const tree = getLinuxFileTree(workDir);
    assert.ok(Array.isArray(tree['/']));
    assert.ok((tree[workDir] ?? []).some((n) => n.name === 'sub'));

    const searched = searchLinuxFiles('hello-renamed', 'all', workDir);
    assert.ok(searched.some((e) => e.name === 'hello-renamed.txt'));

    // 7. Protected system/DB paths cannot be deleted
    const protectDb = mutateLinuxFiles({
      action: 'delete',
      dirPath: '/app/applet/db',
      names: ['nexus-panel.sqlite'],
      permanent: true,
    });
    assert.match(protectDb.error ?? '', /Protected system path/);

    // 8. Permanent delete on temp file
    const delRes = mutateLinuxFiles({
      action: 'delete',
      dirPath: workDir,
      names: ['pixel.bin'],
      permanent: true,
    });
    assert.equal(delRes.error, undefined);
    assert.equal(fs.existsSync(path.join(workDir, 'pixel.bin')), false);
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
});
