import assert from 'node:assert/strict';
import test from 'node:test';
import { isSupportedRepositoryUrl, isSafeBranchName } from './index.js';

test('accepts supported public repository URLs', () => {
  assert.equal(isSupportedRepositoryUrl('https://github.com/acme/security-app'), true);
  assert.equal(isSupportedRepositoryUrl('https://gitlab.com/acme/security-app.git'), true);
});

test('rejects unsafe or unsupported repository URLs', () => {
  assert.equal(isSupportedRepositoryUrl('http://github.com/acme/security-app'), false);
  assert.equal(isSupportedRepositoryUrl('https://evil.example/acme/security-app'), false);
  assert.equal(isSupportedRepositoryUrl('git@github.com:acme/security-app.git'), false);
});

test('accepts valid git branch names', () => {
  assert.equal(isSafeBranchName('main'), true);
  assert.equal(isSafeBranchName('master'), true);
  assert.equal(isSafeBranchName('release/v1.0.0'), true);
  assert.equal(isSafeBranchName('feat_dev-2.0'), true);
});

test('rejects unsafe git branch names with flag injection or path traversal', () => {
  assert.equal(isSafeBranchName('--upload-pack=touch /tmp/pwned'), false);
  assert.equal(isSafeBranchName('-v'), false);
  assert.equal(isSafeBranchName('main..master'), false);
  assert.equal(isSafeBranchName('.hidden'), false);
  assert.equal(isSafeBranchName('branch.lock'), false);
});

