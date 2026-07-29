// Intentionally vulnerable sample file used by the test suite and demos.

function generateCsrfToken() {
  // Weak: Math.random() is not a CSPRNG and is predictable.
  return Math.random().toString(36).substring(2, 15);
}

function generatePasswordResetLink(userId) {
  const token = Math.random().toString(36).slice(2);
  return `https://example.com/reset?user=${userId}&token=${token}`;
}

function safeToken() {
  // Good: uses the Web Crypto API.
  const buf = new Uint8Array(32);
  crypto.getRandomValues(buf);
  return Array.from(buf).map((b) => b.toString(16)).join("");
}
