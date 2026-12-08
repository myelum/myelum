# Security Policy

## Supported versions

| Version | Security fixes |
| --- | --- |
| 1.3.x | Yes |
| Older than 1.3 | No, please upgrade |

## Reporting a vulnerability

Please report privately through GitHub:

1. Open the repository's **Security** tab.
2. Choose **Report a vulnerability**, or go straight to [a new private advisory](https://github.com/myelum/myelum/security/advisories/new).

If that option is not available to you, open an [issue](https://github.com/myelum/myelum/issues) that only asks for a private contact channel. Do not put any vulnerability details in it.

Include what you can:

- `myelum --version`, your operating system, and whether you built with `--no-default-features`.
- Steps to reproduce, ideally in a small throwaway repository.
- What an attacker gains.

Remove real keys, private code and personal paths before sending. This is a small project, so handling is best effort. Please allow time for a fix before you disclose publicly.

## What is especially worth reporting

- Any network traffic while offline mode or `.engram/no-egress` is in effect.
- An HTTP or TLS crate reaching the `--no-default-features` build.
- A project-local `myelum.toml` changing the provider, endpoint or key without being trusted.
- A secret getting past screening into the ledger, a log or a prompt.
- A path or symlink that escapes the repository root in Memory or `pack`.
- Stored text or file content that makes a hook emit forged instructions to an agent.

## Built-in security boundaries

- **Air-gap compile firewall.** `--no-default-features` omits `myelum-reflex` and every HTTP and TLS crate. CI checks the dependency tree for `ureq`, `rustls`, `webpki`, `reqwest` and `hyper`.
- **Fail-closed zero egress.** `--offline`, `MYELUM_OFFLINE=1`, `DECIDE_OFFLINE=1` or a `.engram/no-egress` file block outbound calls before keys are read, DNS is resolved or a socket is opened. The sentinel check follows symlinks, and an inconclusive check blocks.
- **Trust pinning.** While a project `myelum.toml` sets a provider, endpoint, key variable or visual checks and is not trusted, commands that load it stop with an error. `myelum trust` pins the file's SHA-256 in an owner-only store, and a changed file needs a new review.
- **Endpoint and key hygiene.** Plain `http://` is accepted only on loopback, custom remote gateways need explicit opt-in, proxy environment variables are ignored, and the config takes the name of a key variable, never the key itself.
- **Secret screening.** Known credential prefixes, private key headers, credential assignments and credential URLs are rejected from memory writes. Files such as `.env`, private keys and credential stores are left out of the symbol index.
- **Confinement and permissions.** Memory's source reader and `pack` stay inside the repository root and reject traversal and symlink escapes. On Unix, the data directory is owner-only.
- **Least privilege over MCP.** The server cannot change the ledger or leases unless you pass `--allow-write`.

## Limits to know about

- Reflex is enabled by default. If a provider key is available and nothing says offline, `preflight`, `hook preflight` and the Reflex commands send content to that provider.
- Secret screening is pattern based. It lowers risk and cannot catch every secret.
- The zero-egress rules cover `myelum`'s own traffic. They do not sandbox your coding agent, and they do not sandbox code that `myelum lens cargo` runs for you, such as build scripts and tests.
- `myelum lens http-probe` makes the HTTP request you ask for unless offline mode or the sentinel blocks it.

## Verifying a release

Release archives come with `SHA256SUMS.txt` and a signed build attestation produced by the shared release workflow:

```sh
gh attestation verify myelum-1.3.1-x86_64-unknown-linux-gnu.tar.gz \
  -R myelum/myelum --signer-repo myelum/ci
```
