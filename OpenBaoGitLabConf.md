# How to configure OpenBao/GitLab and OpenSSH

This describes a possible configuration of OpenBao, GitLab and RIA servers (SFTP) which would support DataLad using short-lived SSH certificates.

## Basic principles

```mermaid
flowchart TD
    A[DataLad] -->|ssh to target| B{Check target host}
    B -->|Matches RIA or GitLab host| C[Run helper script]
    B -->|No match| D([Continue SSH as normal])
    C --> E{Check for SSH certificate}
    E -->|No certificate or expiring soon| F[OpenBao login]
    E -->|Valid certificate| G([Continue SSH using certificate])
    F -->|Failed login| H([Abort connection])
    F -->|Successful login| I[Create key-pair and request signing of public key by OpenBao]
    I -->|Signed certificate returned| J([Continue SSH using certificate])
    I -->|Signing failure| K([Abort connection])
```

## Prerequisites

* A running and unsealed [OpenBao](https://openbao.org) server.
* A running GitLab server
* A SFTP target host
* The `bao` command line client

## OpenBao

See <https://openbao.org/docs/secrets/ssh/signed-ssh-certificates/>.

* *SIGNERPATH* - the URL segment that the SSH secret engine is mounted at.
* *ROLE* - the *ssh-client-signer* role that has the right to sign SSH keys. This role needs to be configured as:
  * *allow_user_certificates*: *true*
  * *allowed_users*: **GitLab group principal**_
  * *key_id_format*: *{{token_display_name}}*
  * *key_type*: *ca*
  * *ttl*: *1800*  # seconds

### Microsoft Entra OIDC authentication specifics

See <https://openbao.org/docs/auth/jwt/>

Configuring Entra is beyond the scope of the document - we assume that this is already configured.
The Entra OIDC role needs to have access to the appropriate identifier that your system can uniquely identify the user with. This might be *preferred_username*, although this is not guaranteed to be immutable. If this is the case then you need to ensure that the role has a *user_claim* of *preferred_username* and a *claim_mappings*: {*preferred_username*: *username*} setting to ensure that this plugin can find the user identifier in the OpenBao token's `meta.username` field.

If you are able to use Entra groups then you can create an *external* group to filter users - this will be your *group principal* referred to later. Otherwise, create an internal group with an appropriate name, e.g. *datalad-users*

* BAOUSERSUFFIX - if your OIDC *username* includes a common suffix, typically your tenancy domain then set this to the value (including the separator, i.e. *@*) to allow the script to strip this when generating the certificate.
* BAOCALLBACKMODE - set this to the OIDC callback mode your Entra client has been configured to use.

## GitLab

GitLab's documentation for SSH certificates:

<https://docs.gitlab.com/administration/operations/ssh_certificates/>

* PRINCIPAL - the 'group' principal to select users from - the SSH certificate must this principal. The user name will be extracted from the ID in the certificate.

An example script for *AuthorizedPrincipalsCommand* to run is provided in <example_gitlab-shell-authorized-principals-check.sh>.

## RIA SFTP Server

This needs to the OpenBao signing public key uploading and pointing to with the *TrustedUserCAKeys* sshd_config option.

```ssh_config
Match Group UNIXGROUP
  AllowTcpForwarding no
  AllowAgentForwarding no
  PubkeyAuthentication yes
  TrustedUserCAKeys "path/to/ca/file"
  AuthorizedPrincipalsCommand path/to/authprinccommand %i %u PRINCIPAL
  AuthorizedPrincipalsCommandUser nobody
```

* PRINCIPAL - the 'group' principal to select users from - the SSH certificate must this principal. The user name will be extracted from the ID in the certificate.
* UNIXGROUP - the UNIX group containing the users allowed to login using signed certificates from this CA
* `path/to/ca/file` is the full path to the CA certificate file
* `path/to/authprinccommand` is the full path to the script to run which validates the user certificate. An example is provided in <example_ria-prinicipals-check.sh>.

The script will take the key ID (%i), login username (%u) and the principal expected in the certificate and will then ensure that:

1) The username extracted from the key ID matches the login username
2) The username is in the UNIXGROUP (which could be considered redundant as this is already the case due to the Match statumen)

and then returns the PRINCIPAL which SSH will then validate matches the certificate principals.
