// Public configuration for credential verification. Contains NO secrets.
// Verification stays DISABLED until the dedicated, secure hosted service is operational and reviewed.
window.CA101_VERIFY = {
  enabled: false,
  endpoint: ""      // e.g. https://<project-ref>.supabase.co/functions/v1/verify-credential
};
