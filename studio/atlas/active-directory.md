# Active Directory Assessment Guide

## Domain Enumeration & Trust Mapping
During an authorized internal assessment, map the Active Directory topology before testing authentication controls. Identify Domain Controllers, domain functional levels, organizational units, forest trusts, and high-privilege groups (`Domain Admins`, `Enterprise Admins`, `Account Operators`, `Backup Operators`).

- Verify DNS SRV records (`_ldap._tcp.dc._msdcs.<domain>`, `_kerberos._tcp.<domain>`) to confirm Domain Controller addresses.
- Review LDAP read-only directory data for stale computer accounts, unconstrained delegation flags, and overly broad ACLs on sensitive OUs.
- Document every discovered host and privilege path in the Kill-Chain tracker with defensive remediation notes.

## Kerberos Authentication Audits (Kerberoasting & AS-REP)
Kerberos service accounts and pre-authentication settings are common audit targets in enterprise directories.

### Service Principal Name (SPN) Review (Kerberoasting)
- Identify user accounts with `servicePrincipalName` attributes configured. Service tickets (TGS) encrypted with RC4 (`etype 23`) are weaker than AES-256 (`etype 18`) and should be flagged.
- **Remediation:** Migrate service accounts to Group Managed Service Accounts (gMSA), enforce AES-256 Kerberos encryption, and rotate long random passwords (>25 characters).

### Pre-Authentication Review (AS-REP)
- Audit accounts with the `DONT_REQ_PREAUTH` UserAccountControl flag set.
- **Remediation:** Remove the `DONT_REQ_PREAUTH` flag on all user accounts and monitor Event ID 4768 for unusual ticket requests.

## Active Directory Certificate Services (ADCS) Auditing
Misconfigured Enterprise CA templates can allow privilege escalation when low-privileged users can request certificates with arbitrary Subject Alternative Names (SANs).

- **ESC1 (Enrollee Supplies Subject):** Audit templates where `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` is enabled, Client Authentication EKU is present, Manager Approval is disabled, and `Domain Users` have Enroll rights.
- **ESC8 (HTTP Enrollment Relay):** Check whether the CA Web Enrollment endpoint (`/certsrv/`) accepts NTLM over HTTP without Extended Protection for Authentication (EPA) or HTTPS enforcement.
- **Remediation:** Require CA manager approval or remove `ENROLLEE_SUPPLIES_SUBJECT`, enforce HTTPS + EPA on web enrollment, and restrict template enrollment permissions to dedicated groups.

## Delegation & Replication Controls
- **Unconstrained Delegation:** Audit non-DC computer accounts with `TRUSTED_FOR_DELEGATION`. Recommend migrating to Constrained Delegation or Resource-Based Constrained Delegation (RBCD).
- **Replication Rights (DCSync):** Audit non-DC principals holding `DS-Replication-Get-Changes` and `DS-Replication-Get-Changes-All` on the domain root object. Remove unauthorized replication ACLs and alert on unexpected replication traffic.
- **SMB Signing:** Verify SMB signing is enforced across all domain members via GPO to prevent NTLM relay paths.
