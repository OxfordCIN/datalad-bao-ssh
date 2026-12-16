#!/bin/bash
set -eu

oidc_suffix="@mydomain"
required_group="datalad_users"

key_id="$1"      # oidc-<username>
sshname="$2"
principal="$3"

# Extract username by stripping prefix
case "$key_id" in
  ldap-*)
    username="${key_id#ldap-}"
    ;;
  oidc-*)
    username="${key_id#oidc-}"
    if [[ -n "$oidc_suffix" ]]; then
      username=$(printf '%s' "$username" | tr '[:upper:]' '[:lower:]')
      username="${username%"$oidc_suffix"}"
    fi
    ;;
  *)
    # Reject anything unexpected
    exit 0
    ;;
esac

if [[ "$sshname" = "$username" ]] && id -nG "$username" 2>/dev/null | grep -qw -- "$required_group"; then
  printf '%s\n' "$principal"
fi
