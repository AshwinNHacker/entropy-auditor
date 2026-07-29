// Toy client-side token utility demonstrating common weak-randomness bugs.

function generateCsrfToken() {
  // BUG: Math.random() is not a CSPRNG.
  return Math.random().toString(36).substring(2, 15);
}

function generatePasswordResetLink(userId) {
  const token = Math.random().toString(36).slice(2);
  return `https://app.example.com/reset?user=${userId}&token=${token}`;
}

module.exports = { generateCsrfToken, generatePasswordResetLink };
