# Security

Use the repository's private security-advisory reporting form when available.
Before publication, contact the project owners through an established private
channel. Do not put exploit details, credentials, prompts, traces or personal data
in a public issue. Include affected revisions and a synthetic reproduction.

Security fixes target the latest maintained release; pre-release work targets main.
Inference callers must authenticate and cannot choose another principal's tenant.
Keep operations/status on loopback, constrain provider egress and credential roots,
and give Aether readers only the exact catalog permissions they require.
