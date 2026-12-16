#!/bin/bash
set -eu

oidc_suffix="@mydomain"
key_id="$1"      # ldap-<username>
principal="$2"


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

# Output GitLab-compatible line
printf 'command="/opt/gitlab/embedded/service/gitlab-shell/bin/gitlab-shell username-%s",no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty %s\n' "$username" "$principal"
