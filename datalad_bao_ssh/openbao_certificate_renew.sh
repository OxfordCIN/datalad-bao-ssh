#!/bin/bash
set -euo pipefail

DEBUG="${DATALAD_BAO_SSH_DEBUG:-0}"
CACERT="${DATALAD_BAO_SSH_CA_CERT:-}"
VERSION="**VERSION**"
# OpenBao signing role
ROLE="**ROLE**"
# 'Group' principal used by GitLab to filter users
PRINCIPAL="**PRINCIPAL**"
# Certificate type, e.g. ed25519, rsa
CERTTYPE="**CERTTYPE**"
# OpenBao path that the SSH secret engine is mounted at
SIGNERPATH="**SIGNERPATH**"
# Hostname of OpenBao server
BAOHOST="**BAOHOST**"
# Port OpenBao is running on
BAOPORT="**BAOPORT**"
# OpenBao authentication type
BAOAUTH="**BAOAUTH**"
# Path to 'bao' command
BAOBIN="**BAOBIN**"
# User's OpenBao username - not used with OIDC auth
BAOUSERNAME="**BAOUSERNAME**"
# OIDC settings
# Are we using OIDC authentication
BAOOPENID="**BAOOPENID**"
# OIDC callback mode, e.g. direct
BAOCALLBACKMODE="**BAOCALLBACKMODE**"
# Suffix to strip from OIDC username
BAOUSERSUFFIX="**BAOUSERSUFFIX**"
# Don't attempt to automatically launch web browser on login
BAOSKIPBROWSER="**BAOSKIPBROWSER**"
# Present QR code in addition to text URL for OIDC login
BAOQR="**BAOQR**"

## End of configuration ##

BAOSRV="https://${BAOHOST}:${BAOPORT}"
KEYFILE="id-${CERTTYPE}-${BAOHOST//./-}"
PUBFILE="${KEYFILE}.pub"
CERTFILE="${KEYFILE}-cert.pub"
KEY="${HOME}/.ssh/${KEYFILE}"
PUB="${HOME}/.ssh/${PUBFILE}"
CERT="${HOME}/.ssh/${CERTFILE}"

log() {
    printf '[%s] %s\n' "$1" "$2" >&2
}

debug() {
    if [[ "$DEBUG" == "1" ]]; then
      log DEBUG "$*"
    fi
}

info() {
    log INFO "$*"
}

warn() {
    log WARN "$*"
}

error() {
    log ERROR "$*"
}

urlencode() {
    local s="$1"
    local out=""
    local i c hex
    for (( i=0; i<${#s}; i++ )); do
        c="${s:$i:1}"
        case "$c" in
            [a-zA-Z0-9.~_-])
                out+="$c"
                ;;
            *)
                printf -v hex '%%%02X' "'$c"
                out+="$hex"
                ;;
        esac
    done
    printf '%s\n' "$out"
}

cleanup() {
  local exit_status=$?
  trap - EXIT
  if [ -n "$tmpdir" ]; then
    rm -rf "${tmpdir}"
  fi
  exit "$exit_status"
}

certificate_expiry() {
  ssh-keygen -L -f "$CERT" \
    | awk '/Valid:/ {print $5}'
}

debug "DataLad OpenBao SSH integration version $VERSION"

if [ -f "$CERT" ]; then
  debug "Found $CERT"
  # Check key is secure
  if key_owner=$(stat -c '%u' "$KEY" 2>/dev/null); then
    key_mode=$(stat -c '%a' "$KEY" 2>/dev/null)
  else
    key_owner=$(stat -f '%u' "$KEY")
    key_mode=$(stat -f '%Lp' "$KEY")
  fi
  if [ "$key_owner" != "$EUID" ] || [ "$key_mode" != "600" ]; then
    error "Private key ${KEY} has insecure ownership/permissions"
    exit 1
  else
    expiry=$(certificate_expiry)
    if ! epoc=$(date -d "$expiry" +%s 2>/dev/null); then
      epoc=$(date -j -f "%Y-%m-%dT%H:%M:%S" "$expiry" +%s)
    fi
    now=$(date +%s)
    debug "Expiry: $expiry, Epoc: $epoc, Now: $now"
    if [ "$epoc" -gt $((now + 300)) ]; then
      debug "Certificate not expired, exiting"
      exit 0
    fi
  fi
fi

if ! command -v jq >/dev/null 2>&1; then
  error "jq command not found - this is necessary to read the bao login response"
  exit 1
fi

# Look for bao command
if command -v bao >/dev/null 2>&1 || command -v "$BAOBIN" 2>&1; then
  VAULT_ADDR="$BAOSRV"
  export VAULT_ADDR
  if [ -n "$CACERT" ]; then
    VAULT_CACERT="$CACERT"
    export VAULT_CACERT
  fi
else
  if ! command -v curl >/dev/null 2>&1; then
    error "curl command not found - this is necessary if 'bao' isn't installed"
    exit 1
  fi
  BAOBIN=""
  if [ "$BAOOPENID" = "1" ]; then
    error "Can't find the 'bao' client necessary for logins" >&2
    exit 1
  fi
fi

if [ ! -d "$HOME/.ssh" ]; then
  mkdir "$HOME/.ssh"
  chmod 0700 "$HOME/.ssh"
fi

if [ ! -w "$HOME/.ssh" ]; then
  error "Unable to write to $HOME/.ssh"
  exit 1
fi

# Attempt login
info "Logging into access control server..."
if [ -n "$CACERT" ]; then
  ca_opt=(--cacert "$CACERT")
else
  ca_opt=()
fi

if [ "$BAOOPENID" = "0" ]; then
  if [ -z "$BAOUSERNAME" ]; then
    printf "Username: " >/dev/tty
    read -r BAOUSERNAME </dev/tty
    echo ""
  fi
  printf "Passphrase: " >/dev/tty
  read -r -s PASSWORD </dev/tty
  echo ""
  username="$BAOUSERNAME"
  url_username=$(urlencode "$BAOUSERNAME")
fi

tmpdir=$(mktemp -d)
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

BAO_TOKEN_PATH="${tmpdir}/.bao-token"
export BAO_TOKEN_PATH

if [ -n "$BAOBIN" ]; then
  debug "Logging in with bao with method ${BAOAUTH}"

  bao_version=$("$BAOBIN" --version)
  IFS=. read -r major _ <<< "${bao_version#* v}"

  if [ "$major" -gt 2 ]; then
    echo "Unsupported version of 'bao' command, this might not work" > /dev/tty
    debug "Unsupported major version ${major} detected"
  fi
  if [ "$BAOOPENID" = "0" ]; then
    TOKEN=$(
      printf '%s' "$PASSWORD" |
      "$BAOBIN" write -format=json \
        "auth/${BAOAUTH}/login/${url_username}" password=- |
      jq -r '.auth.client_token'
    )
    unset PASSWORD
    if [ "$TOKEN" = "null" ] || [ -z "$TOKEN" ]; then
      error "Login failed"
      exit 1
    fi
    BAO_TOKEN="$TOKEN"
    export BAO_TOKEN
  else
    set --
    if [ "$BAOSKIPBROWSER" = "true" ]; then
      set -- "$@" skip_browser=true
    fi
    if [ "$BAOQR" = "true" ]; then
      set -- "$@" show_qr=true
    fi

    "$BAOBIN" login -method="${BAOAUTH}" -path="${BAOAUTH}" \
      role="${ROLE}" callbackmode="${BAOCALLBACKMODE}" \
      "$@" > /dev/tty
    account_name=$("$BAOBIN" token lookup -format=json |
      jq -r '.data.meta.username // .data.meta.email // empty')
    if [ -z "$account_name" ]; then
      error "Unable to get the account name from the OpenBao token metadata"
      exit 1
    fi
    if [ -n "$BAOUSERSUFFIX" ]; then
      case "$account_name" in
        *"$BAOUSERSUFFIX")
          username="${account_name%"$BAOUSERSUFFIX"}"
          ;;
        *)
          error "OpenBao account '$account_name' does not end with '$BAOUSERSUFFIX'"
          exit 1
          ;;
      esac
    else
      username="$account_name"
    fi
    if [ -z "$username" ]; then
      error "OpenBao account name is empty after removing the configured suffix"
      exit 1
    fi
  fi
else
  debug "Logging in with cURL with method ${BAOAUTH}"
  TOKEN=$(
    printf '%s' "$PASSWORD" |
    jq -R '{password:.}' |
    curl -s "${ca_opt[@]}" \
      --request PUT \
      --header "X-Vault-Request: true" \
      --data-binary @- \
      "${BAOSRV}/v1/auth/${BAOAUTH}/login/${url_username}" | jq -r '.auth.client_token')
  unset PASSWORD
  if [ "$TOKEN" = "null" ] || [ -z "$TOKEN" ]; then
    error "Login failed"
    exit 1
  fi
fi

dl_key_f="${tmpdir}/${KEYFILE}"
dl_pub_f="${tmpdir}/${PUBFILE}"
dl_cert_f="${tmpdir}/${CERTFILE}"

debug "Generating key pair"
ssh-keygen -t "${CERTTYPE}" -C "${username}@${BAOHOST}" \
    -f "$dl_key_f" -N "" -q

if [ -n "$BAOBIN" ]; then
  debug "Signing certificate with bao against $ROLE"
  if ! SIGNED_CERT=$(
    "$BAOBIN" write -field=signed_key "${SIGNERPATH}/sign/$ROLE" \
        public_key="@$dl_pub_f" \
        valid_principals="${PRINCIPAL}" \
        2>"${tmpdir}/signing.out"); then
      error "Failed to sign certificate"
      debug "$(cat ${tmpdir}/signing.out)"
      exit 1
  fi
else
  debug "Signing certificate with cURL against $ROLE"
  SIGNED_CERT=$(
    jq -n \
      --rawfile public_key "$dl_pub_f" \
      --arg valid_principals "${PRINCIPAL}" \
      '{public_key:$public_key, valid_principals:$valid_principals}' |
    curl -s "${ca_opt[@]}" \
      --config <(
      printf 'header = "X-Vault-Token: %s"\n' "$TOKEN"
      printf 'header = "X-Vault-Request: true"\n'
      printf 'url = "%s"\n' "$BAOSRV/v1/${SIGNERPATH}/sign/$ROLE"
      printf 'request = "PUT"\n'
    ) \
    --data-binary @- | \
    jq -r '.data.signed_key')
    if [ "$SIGNED_CERT" = "null" ] || [ -z "$SIGNED_CERT" ]; then
      error "Failed to setup SSH logins"
      exit 1
    fi
fi

echo "$SIGNED_CERT" > "$dl_cert_f"
chmod 0644 "${dl_cert_f}"

mv "$dl_key_f" "${KEY}" && \
  mv "$dl_cert_f" "${CERT}" && \
  mv "$dl_pub_f" "${PUB}"

info "SSH logins enabled until $(certificate_expiry)"
cleanup
