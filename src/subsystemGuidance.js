const D = 'https://developer.hashicorp.com/vault'

export const SUBSYSTEM_GUIDANCE = {
  raft: {
    internal_causes: [
      'Raft peer configuration, leadership election, or autopilot health issue inside the Vault cluster.',
      'Snapshot, WAL, or Raft log state mismatch between cluster voters.',
    ],
    external_causes: [
      'Slow disk I/O (fsync latency), full disk, or network latency/packet loss on cluster port 8201.',
    ],
    troubleshooting_steps: [
      { step: 'Check node seal, HA, and Raft state', command: 'vault status' },
      { step: 'List Raft peers and confirm a healthy leader and quorum', command: 'vault operator raft list-peers' },
      { step: 'Check Raft autopilot health, last contact, and log index', command: 'vault operator raft autopilot state' },
      { step: 'Check disk I/O latency and free space on the Raft data volume', command: 'df -h && iostat -xz 1 3' },
    ],
    references: [
      { title: 'Integrated Storage (Raft) configuration', url: `${D}/docs/configuration/storage/raft` },
      { title: 'Integrated Storage concepts', url: `${D}/docs/internals/integrated-storage` },
    ],
  },
  storage: {
    internal_causes: [
      'Vault storage barrier, WAL, or transactional backend encountered a read/write error.',
    ],
    external_causes: [
      'Storage backend (Raft disk, Consul, DynamoDB, Postgres, GCS, S3) throttling, latency, permissions, or unavailability.',
    ],
    troubleshooting_steps: [
      { step: 'Check node seal, HA, and storage status', command: 'vault status' },
      { step: 'Stream debug logs to capture the underlying storage backend error', command: 'vault monitor -log-level=debug' },
      { step: 'Check disk space, I/O latency, and storage backend connectivity', command: 'df -h && iostat -xz 1 3' },
    ],
    references: [
      { title: 'Storage backends', url: `${D}/docs/configuration/storage` },
    ],
  },
  seal: {
    internal_causes: [
      'Seal/unseal state, seal stanza configuration, or seal migration/rewrap issue.',
    ],
    external_causes: [
      'External KMS/HSM unreachable, IAM/credentials denied, or PKCS#11 library/slot unavailable.',
    ],
    troubleshooting_steps: [
      { step: 'Check seal type, sealed state, and recovery/unseal progress', command: 'vault status && curl -s $VAULT_ADDR/v1/sys/seal-status | jq' },
      { step: 'Review the seal stanza in vault.hcl', command: 'grep -n -A12 "seal " /etc/vault.d/vault.hcl' },
      { step: 'Run offline diagnostics against seal and storage config', command: 'vault operator diagnose -config=/etc/vault.d/vault.hcl' },
    ],
    references: [
      { title: 'Seal/Unseal concepts', url: `${D}/docs/concepts/seal` },
      { title: 'Seal configuration', url: `${D}/docs/configuration/seal` },
    ],
  },
  replication: {
    internal_causes: [
      'Performance or DR replication state, Merkle tree sync, WAL stream, or secondary activation mismatch.',
    ],
    external_causes: [
      'Network/firewall disruption or TLS failure on cluster port 8201 between primary and secondary.',
    ],
    troubleshooting_steps: [
      { step: 'Check Performance and DR replication status on primary and secondary', command: 'vault read sys/replication/status' },
      { step: 'Verify cluster port (8201) reachability between primary and secondary', command: 'nc -zv <primary-cluster-host> 8201' },
      { step: 'Inspect server logs around the event for gRPC, WAL, or Merkle errors', command: 'journalctl -u vault --since "-30 min" --no-pager | grep -iE "replication|merkle|wal"' },
    ],
    references: [
      { title: 'Vault Enterprise replication', url: `${D}/docs/enterprise/replication` },
      { title: 'Monitoring Vault replication', url: `${D}/docs/enterprise/replication/monitoring` },
    ],
  },
  ha: {
    internal_causes: [
      'HA leadership transition, request forwarding, or Performance Standby sync issue.',
    ],
    external_causes: [
      'Cluster port (8201) blocked between active and standby nodes, or load balancer routing to a sealed/standby node.',
    ],
    troubleshooting_steps: [
      { step: 'Check active/standby status and leader address', command: 'vault status && vault read sys/leader' },
      { step: 'Query sys/health (200 active, 429 standby, 473 perf standby, 503 sealed)', command: 'curl -s $VAULT_ADDR/v1/sys/health | jq' },
      { step: 'Verify cluster port 8201 connectivity between nodes', command: 'nc -zv <active-host> 8201' },
    ],
    references: [
      { title: 'High availability mode', url: `${D}/docs/concepts/ha` },
      { title: 'Performance standby nodes', url: `${D}/docs/enterprise/performance-standby` },
    ],
  },
  auth: {
    internal_causes: [
      'Auth method configuration, role binding, ACL/Sentinel policy, MFA, or user lockout rule rejected the request.',
    ],
    external_causes: [
      'External identity provider (LDAP, OIDC, Kubernetes, AWS/Azure/GCP IAM) unreachable or caller supplied invalid credentials.',
    ],
    troubleshooting_steps: [
      { step: 'List enabled auth methods and verify mount path and tuning', command: 'vault auth list -detailed' },
      { step: 'Check the audit log for the failing auth request and remote IP', command: 'jq -c \'select(.error != null) | {time, path: .request.path, error}\' /var/log/vault/audit.log | tail -20' },
      { step: 'Stream debug logs while reproducing the login', command: 'vault monitor -log-level=debug' },
    ],
    references: [
      { title: 'Auth methods', url: `${D}/docs/auth` },
    ],
  },
  token: {
    internal_causes: [
      'Token expired, revoked, out of uses, missing policy/capabilities, or lease/quota limit reached.',
    ],
    external_causes: [
      'Client reused an expired/revoked token or generated a lease/token burst.',
    ],
    troubleshooting_steps: [
      { step: 'Inspect the token metadata, policies, TTL, and namespace', command: 'vault token lookup' },
      { step: 'Check token capabilities on the target path', command: 'vault token capabilities <path>' },
      { step: 'Check lease counts and active resource quotas', command: 'vault read sys/internal/counters/activity' },
    ],
    references: [
      { title: 'Tokens', url: `${D}/docs/concepts/tokens` },
      { title: 'Lease, renew, and revoke', url: `${D}/docs/concepts/lease` },
    ],
  },
  identity: {
    internal_causes: [
      'Identity entity, alias, group, SCIM, or OIDC provider configuration mismatch or disabled entity.',
    ],
    external_causes: [
      'Upstream IdP or SCIM client sent mismatched claims, group memberships, or disabled status.',
    ],
    troubleshooting_steps: [
      { step: 'Inspect the token entity_id and linked identity entity', command: 'vault token lookup && vault read identity/entity/id/<entity-id>' },
      { step: 'List identity groups and aliases for mismatches or duplicates', command: 'vault list identity/entity/name && vault list identity/group/name' },
    ],
    references: [
      { title: 'Identity secrets engine', url: `${D}/docs/secrets/identity` },
    ],
  },
  pki: {
    internal_causes: [
      'PKI issuer, role constraints, CRL/OCSP configuration, or certificate chain issue.',
    ],
    external_causes: [
      'Caller CSR, SANs, or key type violates the PKI role or external CA/SCEP/EST/ACME integration failed.',
    ],
    troubleshooting_steps: [
      { step: 'List PKI issuers and check default issuer configuration', command: 'vault list pki/issuers && vault read pki/config/issuers' },
      { step: 'Inspect the target PKI role constraints', command: 'vault read pki/roles/<role-name>' },
      { step: 'Check CRL configuration and tidy/rebuild status', command: 'vault read pki/config/crl' },
    ],
    references: [
      { title: 'PKI secrets engine', url: `${D}/docs/secrets/pki` },
    ],
  },
  transit: {
    internal_causes: [
      'Transit key configuration, minimum decryption version, key type, or Convergent/derived key parameters mismatch.',
    ],
    external_causes: [
      'Caller supplied malformed ciphertext, wrong context/nonce, or key version mismatch.',
    ],
    troubleshooting_steps: [
      { step: 'Inspect the Transit key metadata, type, and min_decryption_version', command: 'vault read transit/keys/<key-name>' },
      { step: 'Verify the caller token has encrypt/decrypt capabilities on the key path', command: 'vault token capabilities transit/decrypt/<key-name>' },
    ],
    references: [
      { title: 'Transit secrets engine', url: `${D}/docs/secrets/transit` },
    ],
  },
  audit: {
    internal_causes: [
      'Audit device configuration or all enabled audit devices failing (Vault blocks requests when no audit device succeeds).',
    ],
    external_causes: [
      'Audit log disk full, file permission denied, or syslog/socket destination unreachable.',
    ],
    troubleshooting_steps: [
      { step: 'List enabled audit devices and their configured paths/options', command: 'vault audit list -detailed' },
      { step: 'Check free disk space and permissions on the audit log directory', command: 'df -h /var/log/vault && ls -ld /var/log/vault' },
    ],
    references: [
      { title: 'Audit devices', url: `${D}/docs/audit` },
    ],
  },
  tls: {
    internal_causes: [
      'Vault listener TLS certificate, key, CA bundle, or client-auth configuration error.',
    ],
    external_causes: [
      'Expired/untrusted certificate, hostname/SAN mismatch, or intermediate proxy/load balancer TLS termination issue.',
    ],
    troubleshooting_steps: [
      { step: 'Inspect the certificate presented by Vault on port 8200', command: 'openssl s_client -connect <vault-host>:8200 -servername <vault-host> </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer -dates' },
      { step: 'Run vault operator diagnose to validate listener TLS config', command: 'vault operator diagnose -config=/etc/vault.d/vault.hcl' },
    ],
    references: [
      { title: 'TCP listener TLS configuration', url: `${D}/docs/configuration/listener/tcp` },
    ],
  },
  network: {
    internal_causes: [
      'Listener address, port binding, or api_addr/cluster_addr configuration error.',
    ],
    external_causes: [
      'Port already in use, OS capability/firewall restriction, DNS failure, or upstream network timeout.',
    ],
    troubleshooting_steps: [
      { step: 'Check listener and address configuration in vault.hcl', command: 'grep -n -E "listener|address|api_addr|cluster_addr" /etc/vault.d/vault.hcl' },
      { step: 'Check open sockets and port reachability', command: 'ss -tlnp | grep vault' },
    ],
    references: [
      { title: 'TCP listener configuration', url: `${D}/docs/configuration/listener/tcp` },
    ],
  },
  enterprise: {
    internal_causes: [
      'Vault Enterprise feature configuration, license entitlement, namespace state, quota, or Secrets Sync issue.',
    ],
    external_causes: [
      'License file missing/expired/mismatched across nodes, or external sync destination unreachable.',
    ],
    troubleshooting_steps: [
      { step: 'Check Vault Enterprise license status and entitled features', command: 'vault read sys/license/status' },
      { step: 'Check namespaces and active cluster status', command: 'vault namespace list -detailed && vault status' },
      { step: 'Stream debug logs to capture the full Enterprise subsystem error', command: 'vault monitor -log-level=debug' },
    ],
    references: [
      { title: 'Vault Enterprise documentation', url: `${D}/docs/enterprise` },
      { title: 'Vault Enterprise license autoloading', url: `${D}/docs/enterprise/license/autoloading` },
    ],
  },
  core: {
    internal_causes: [
      'Vault core request handling, mount routing, plugin lifecycle, or internal state error.',
    ],
    external_causes: [
      'Downstream secrets engine target, storage backend, or client request payload caused the failure.',
    ],
    troubleshooting_steps: [
      { step: 'Check node seal, HA, and storage state', command: 'vault status' },
      { step: 'Stream debug logs to capture the full error chain', command: 'vault monitor -log-level=debug' },
      { step: 'Check the audit log for the failing request path and error', command: 'vault audit list -detailed' },
      { step: 'Run built-in configuration diagnostics', command: 'vault operator diagnose -config=/etc/vault.d/vault.hcl' },
    ],
    references: [
      { title: 'Vault troubleshooting & diagnose', url: `${D}/docs/commands/operator/diagnose` },
      { title: 'Vault architecture internals', url: `${D}/docs/internals/architecture` },
    ],
  },
}
