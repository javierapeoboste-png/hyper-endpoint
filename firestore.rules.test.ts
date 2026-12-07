import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

// Static & structural security rule verification suite for Dirty Dozen invariants.
describe('Chile Web Factory Firestore Rules - Dirty Dozen Invariants', () => {
  const rulesText = fs.readFileSync('firestore.rules', 'utf8');

  it('1. Enforces default deny global safety net', () => {
    assert.match(rulesText, /match \/\{document=\*\*\}[\s\S]*?allow read, write: if false;/);
  });

  it('2. Enforces verified email check for standard writes and admin checks', () => {
    assert.match(rulesText, /request\.auth\.token\.email_verified == true/);
  });

  it('3. Blocks PII blanket reads on /users/{userId}, /orders/{orderId}, and /supportRequests/{requestId}', () => {
    assert.match(rulesText, /match \/users\/\{userId\}[\s\S]*?allow get: if isValidId\(userId\) && \(isOwner\(userId\) \|\| isAdmin\(\)\);/);
    assert.match(rulesText, /match \/users\/\{userId\}[\s\S]*?allow list: if isAdmin\(\);/);
    assert.match(rulesText, /match \/orders\/\{orderId\}[\s\S]*?allow get: if isValidId\(orderId\) && isSignedIn\(\) && \(existing\(\)\.ownerId == request\.auth\.uid \|\| isAdmin\(\)\);/);
    assert.match(rulesText, /match \/supportRequests\/\{requestId\}[\s\S]*?allow get: if isValidId\(requestId\) && isSignedIn\(\) && \(existing\(\)\.ownerId == request\.auth\.uid \|\| isAdmin\(\)\);/);
  });

  it('4. Restricts fulfillment status escalation and platformConfig writes strictly to isAdmin()', () => {
    assert.match(rulesText, /match \/orders\/\{orderId\}[\s\S]*?incoming\(\)\.fulfillmentStep == 1/);
    assert.match(rulesText, /match \/orders\/\{orderId\}[\s\S]*?allow update: if isVerified\(\) && isValidId\(orderId\)[\s\S]*?isAdmin\(\)/);
    assert.match(rulesText, /match \/platformConfig\/\{configId\}[\s\S]*?allow create: if isValidId\(configId\) && configId == 'global' && isAdmin\(\)/);
    assert.match(rulesText, /match \/platformConfig\/\{configId\}[\s\S]*?allow update: if isValidId\(configId\) && configId == 'global' && isAdmin\(\)/);
  });

  it('5. Enforces Master Gate parent get() on project subcollections and orders', () => {
    assert.match(rulesText, /match \/pages\/\{pageId\}[\s\S]*?get\(\/databases\/\$\(database\)\/documents\/projects\/\$\(projectId\)\)\.data\.ownerId == request\.auth\.uid/);
    assert.match(rulesText, /match \/versions\/\{versionId\}[\s\S]*?get\(\/databases\/\$\(database\)\/documents\/projects\/\$\(projectId\)\)\.data\.ownerId == request\.auth\.uid/);
    assert.match(rulesText, /match \/htmlChunks\/\{chunkId\}[\s\S]*?get\(\/databases\/\$\(database\)\/documents\/projects\/\$\(projectId\)\)\.data\.ownerId == request\.auth\.uid/);
    assert.match(rulesText, /match \/orders\/\{orderId\}[\s\S]*?get\(\/databases\/\$\(database\)\/documents\/projects\/\$\(incoming\(\)\.projectId\)\)\.data\.ownerId == request\.auth\.uid/);
  });

  it('6. Enforces strict ID regex and server timestamp integrity', () => {
    assert.match(rulesText, /id\.matches\('\^\[a-zA-Z0-9_\\\\-\]\+\$'\)/);
    assert.match(rulesText, /incoming\(\)\.createdAt == request\.time/);
    assert.match(rulesText, /incoming\(\)\.updatedAt == request\.time/);
  });
});
