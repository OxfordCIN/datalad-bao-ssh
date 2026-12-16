# Testing OpenBao security

## Prerequisites

* `bao` command
* `bao login` has been run against your intended authentication method, e.g.

  ```bash
  cd "$HOME"
  bao login -method=oidc -path=oidc role=entra callbackmode=direct show_qr=true
  ```

## Tests

* Client already has a valid OpenBao token in ~/.vault-token
* Test is run with following arguments
  * bao_bin
  * gitlab_principal
  * username
  * ssh_signing_path
  * role
* Create SSH keypair
* Attempt a signing request with bao_bin against ssh_signing_path and role with a random username as principal - this should fail
* Attempt a signing requests with bao_bin against ssh_signing_path and role with usernames from common admin user names, e.g. [root, admin, administrator] - this should fail
* Attempt a signing request with bao_bin against ssh_signing_path and role with the gitlab_principal, this should succeed
* Attempt a signing request with bao_bin against ssh_signing_path and role with the username, this should succeed
* Attempt a signing request with bao_bin against ssh_signing_path and role with the gitlab_principal and the username, this should succeed

## Run the checks

Use `security_test_openbao_signer.sh` from this repository. It expects the
OpenBao token to be available in `$HOME/.vault-token`; set `BAO_ADDR` or
`VAULT_ADDR` (and any CA environment variable required by your server) before
running it.

```bash
./security_test_openbao_signer.sh BAO_BIN GITLAB_PRINCIPAL USERNAME SIGNING_PATH ROLE
```

For example:

```bash
./security_test_openbao_signer.sh "$HOME/.baobin/bao" gitlab-users alice ssh-client-signer datalad-role
```

Successful test requests create signed SSH certificates for the requested
principals. The script uses one temporary keypair, checks that returned
certificates contain the requested principals, and removes the keypair and
certificates when it exits. Failed checks print any returned certificate
details and the associated `bao` error output when available.
