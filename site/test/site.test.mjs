import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '../..');
const brand = JSON.parse(fs.readFileSync(path.join(repoRoot, 'brand', 'brand.config.json'), 'utf8'));
const distDir = path.join(repoRoot, 'site', 'dist');
const landingPath = path.join(distDir, 'index.html');
const docsPath = path.join(distDir, 'docs', 'index.html');

describe('Landing Page, Docs Portal & Brand Consistency', () => {
  it('generates landing page, docs portal, css, and js', () => {
    assert.equal(fs.existsSync(landingPath), true);
    assert.equal(fs.existsSync(docsPath), true);
    assert.equal(fs.existsSync(path.join(distDir, 'styles.css')), true);
    assert.equal(fs.existsSync(path.join(distDir, 'app.js')), true);
  });

  it('includes owner identity, upstream attribution, and dark/light theme support', () => {
    const landing = fs.readFileSync(landingPath, 'utf8');
    const docs = fs.readFileSync(docsPath, 'utf8');
    for (const html of [landing, docs]) {
      assert.ok(html.includes(brand.productName));
      assert.ok(html.includes(brand.owner.name));
      assert.ok(html.includes(brand.owner.github));
      assert.ok(html.includes(brand.owner.linkedin));
      assert.ok(html.includes(brand.owner.portfolio));
      assert.ok(html.includes(brand.owner.x));
      assert.ok(html.includes(brand.owner.email));
      assert.ok(html.includes(brand.upstream.repo));
      assert.ok(html.includes('data-theme-toggle'));
    }
  });

  it('contains all 17 required documentation sections', () => {
    const docs = fs.readFileSync(docsPath, 'utf8');
    const ids = [
      'introduction', 'architecture', 'installation', 'android-setup', 'mcp-server-setup',
      'ai-clients', 'auth-remote', 'security-permissions', 'configuration', 'tool-reference',
      'workflows', 'troubleshooting', 'development', 'testing', 'deployment', 'faq',
      'roadmap-changelog',
    ];
    for (const id of ids) {
      assert.ok(docs.includes(`id="${id}"`), `Missing doc section #${id}`);
    }
  });

  it('has zero broken local asset/href links and zero leaked tokens/tunnel URLs', () => {
    const secretRe = /[a-z0-9-]+\.d\.arc-tunnel\.io|\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b|Bearer\s+[A-Za-z0-9._~+/-]{16,}/i;
    for (const file of [landingPath, docsPath]) {
      const dir = path.dirname(file);
      const html = fs.readFileSync(file, 'utf8');
      assert.doesNotMatch(html, secretRe, `Potential leaked secret/tunnel URL in ${file}`);
      const refs = [...html.matchAll(/(?:src|href)="([^"]+)"/g)].map((m) => m[1]);
      for (const ref of refs) {
        if (/^(https?:|mailto:|#)/.test(ref)) continue;
        const cleanRef = ref.split('#')[0];
        if (!cleanRef) continue;
        assert.equal(
          fs.existsSync(path.join(dir, cleanRef)),
          true,
          `Broken relative link '${ref}' in ${file}`,
        );
      }
    }
  });

  it('keeps BrandConfig.kt synchronized with brand/brand.config.json', () => {
    const kt = fs.readFileSync(
      path.join(repoRoot, 'app/src/main/kotlin/com/danielealbano/androidremotecontrolmcp/brand/BrandConfig.kt'),
      'utf8',
    );
    assert.ok(kt.includes(`PRODUCT_NAME = "${brand.productName}"`));
    assert.ok(kt.includes(`OWNER_NAME = "${brand.owner.name}"`));
    assert.ok(kt.includes(`OWNER_EMAIL = "${brand.owner.email}"`));
    assert.ok(kt.includes(`OWNER_GITHUB_PROFILE_URL = "${brand.owner.github}"`));
    assert.ok(kt.includes(`UPSTREAM_GITHUB_URL = "${brand.upstream.repo}"`));
  });
});
