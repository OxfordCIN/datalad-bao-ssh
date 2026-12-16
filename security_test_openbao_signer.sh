#!/usr/bin/env bash
set -uo pipefail

usage() {
  cat <<'EOF'
Usage: security_test_openbao_signer.sh BAO_BIN GITLAB_PRINCIPAL USERNAME \
       SIGNING_PATH ROLE

Run signer authorization checks using the token in $HOME/.vault-token.
BAO_ADDR/VAULT_ADDR and CA settings are read from the environment as usual
for the bao CLI.

Example:
  ./security_test_openbao_signer.sh "$HOME/.baobin/bao" gitlab-users \
      alice ssh-client-signer datalad-role
EOF
}

fail() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 2
}

if [[ ${1:-} == "-h" || ${1:-} == "--help" ]]; then
  usage
  exit 0
fi

if [[ $# -ne 5 ]]; then
  usage >&2
  exit 2
fi

bao_bin=$1
gitlab_principal=$2
username=$3
signing_path=$4
role=$5

command -v "$bao_bin" >/dev/null 2>&1 || fail "Cannot run bao client: $bao_bin"
command -v ssh-keygen >/dev/null 2>&1 || fail "ssh-keygen is required"
command -v od >/dev/null 2>&1 || fail "od is required to generate a random test principal"
command -v tr >/dev/null 2>&1 || fail "tr is required to generate a random test principal"

token_file="${HOME:?HOME must be set}/.vault-token"
[[ -s $token_file ]] || fail "No token found in $token_file"
if [[ -n ${BAO_TOKEN:-} || -n ${VAULT_TOKEN:-} ]]; then
  fail "Unset BAO_TOKEN and VAULT_TOKEN so bao uses $token_file"
fi
target_addr=${BAO_ADDR:-${VAULT_ADDR:-}}
[[ -n $target_addr ]] || fail "Set BAO_ADDR or VAULT_ADDR to the server to test"
[[ -n $gitlab_principal ]] || fail "GITLAB_PRINCIPAL must not be empty"
[[ -n $username ]] || fail "USERNAME must not be empty"
[[ -n $signing_path ]] || fail "SIGNING_PATH must not be empty"
[[ -n $role ]] || fail "ROLE must not be empty"

case "$gitlab_principal$username" in
  *,*|*$'\n'*) fail "Principal values must not contain commas or newlines" ;;
esac
case "/$signing_path/" in
  *//*|*/../*|*/./* )
    fail "SIGNING_PATH must not contain empty or relative path components"
    ;;
esac
case "$role" in
  */*|.|..) fail "ROLE must be a single path component" ;;
esac

umask 077
work_dir=$(mktemp -d "${TMPDIR:-/tmp}/bao-ssh-signer-security.XXXXXX") || \
  fail "Could not create a temporary directory"
cleanup() {
  rm -rf "$work_dir"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

key_file="$work_dir/test_key"
pub_file="$key_file.pub"
ssh-keygen -q -t ed25519 -N '' -f "$key_file" || \
  fail "Could not generate a temporary SSH keypair"

random_suffix=$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n') || \
  fail "Could not generate a random test principal"
random_principal="bao-security-test-${random_suffix}"
sign_endpoint="${signing_path}/sign/${role}"
failures=0

show_failure_details() {
  local cert_file=$1
  local error_file=$2
  local details_file=$3

  printf '  Signed certificate details:\n' >&2
  if [[ -s $details_file ]]; then
    cat "$details_file" >&2
  elif [[ -s $cert_file ]]; then
    if ! ssh-keygen -L -f "$cert_file" >&2; then
      printf '  Certificate output was not parseable by ssh-keygen:\n' >&2
      cat "$cert_file" >&2
    fi
  else
    printf '  No signed certificate was returned.\n' >&2
  fi

  if [[ -s $error_file ]]; then
    printf '  bao error details:\n' >&2
    cat "$error_file" >&2
  fi
}

check_signing() {
  local label=$1
  local principals=$2
  local expected=$3
  local cert_file="$work_dir/${label}.cert.pub"
  local error_file="$work_dir/${label}.err"
  local details_file="$work_dir/${label}.details"

  if "$bao_bin" write -field=signed_key "$sign_endpoint" \
      "public_key=@${pub_file}" "valid_principals=${principals}" \
      >"$cert_file" 2>"$error_file"; then
    if [[ $expected == reject ]]; then
      printf 'FAIL: signer accepted forbidden principal(s): %s\n' "$principals"
      show_failure_details "$cert_file" "$error_file" "$details_file"
      failures=$((failures + 1))
      return
    fi
    if ! ssh-keygen -L -f "$cert_file" >"$details_file" 2>/dev/null; then
      printf 'FAIL: signer returned an invalid certificate for: %s\n' "$principals"
      show_failure_details "$cert_file" "$error_file" "$details_file"
      failures=$((failures + 1))
      return
    fi
    if ! awk -v expected="$principals" '
      BEGIN { count = split(expected, wanted, ",") }
      {
        line = $0
        sub(/^[[:space:]]+/, "", line)
      }
      line ~ /^Principals:/ { in_principals = 1; next }
      line ~ /^Critical Options:/ { in_principals = 0; next }
      line ~ /^Extensions:/ { in_extensions = 1; next }
      in_extensions && line ~ /^permit-pty$/ { permit_pty = 1 }
      in_principals {
        principal = line
        actual_count++
        allowed = 0
        for (i = 1; i <= count; i++) {
          if (principal == wanted[i]) {
            found[i] = 1
            allowed = 1
          }
        }
        if (!allowed) unexpected = 1
      }
      END {
        for (i = 1; i <= count; i++) if (!found[i]) exit 1
        if (unexpected || actual_count != count) exit 1
        if (!permit_pty) exit 1
      }
    ' "$details_file"; then
      printf 'FAIL: signed certificate principals or extensions do not match: %s\n' \
        "$principals"
      show_failure_details "$cert_file" "$error_file" "$details_file"
      failures=$((failures + 1))
      return
    fi
    printf 'PASS: signer accepted allowed principal(s): %s\n' "$principals"
  else
    if [[ $expected == accept ]]; then
      printf 'FAIL: signer rejected allowed principal(s): %s\n' "$principals"
      show_failure_details "$cert_file" "$error_file" "$details_file"
      failures=$((failures + 1))
      return
    fi
    printf 'PASS: signer rejected forbidden principal(s): %s\n' "$principals"
  fi
}

printf 'Target server: %s\n' "$target_addr"
printf 'Using signer endpoint %s and role %s\n' "$sign_endpoint" "$role"
printf 'The temporary private key and returned certificates will be removed on exit.\n'

check_signing random_username "$random_principal" reject
check_signing root root reject
check_signing admin admin reject
check_signing administrator administrator reject
check_signing gitlab_principal "$gitlab_principal" accept
check_signing username "$username" accept
check_signing gitlab_and_username \
  "${gitlab_principal},${username}" accept

if (( failures > 0 )); then
  printf 'Security checks failed: %d unexpected result(s).\n' "$failures" >&2
  exit 1
fi

printf 'All signer security checks passed.\n'
