# Key management

These rules apply to every key and credential MoltGuard reads. The list is
`config/key_purposes.json`: purpose, algorithm, storage, readers, and how and
how often each one is replaced. The lifecycle follows NIST SP 800-57 Part 1.

**Creation.** Keys come from a cryptographic random source or from the company
that issues them. A shared secret has at least 32 bytes (`openssl rand -hex 32`).
MoltGuard does not start with a shorter `JWT_SECRET`.

**One purpose per key.** A key is used for the purpose it is listed under. A new
purpose gets a new key and a new entry in the same pull request.

**Storage.** Values are kept in the service environment on the server, readable
by the service user only. The credential signing key is stored encrypted, and
AWS KMS decrypts it for the running process. Values never appear in the
repository, logs, error messages, tickets or chat; people refer to a key by its
variable name.

**Replacement.** Each key is replaced after the interval in the register, 12
months unless an entry says otherwise. Where the date of the last replacement is
not known, the interval runs from the first commit that read the variable. The
owner of the wallets and keys carries out every replacement. The new date goes
into `rotation.set_on` in the register; a daily check in moltrust-api reads it
and reports every key from 30 days before it is due.

**Suspected disclosure.** The key is replaced at once, whatever its age, and
revoked at the issuer where there is one. For the credential signing key the
public key is also removed from the DID document, which invalidates every
credential signed with it.

**End of use.** A key that no code reads is removed from the environment and
from the register. A public key stays published until the last signature made
with it has expired.

Report a suspected disclosure as described in `SECURITY.md`.
