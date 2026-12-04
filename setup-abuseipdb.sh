#!/usr/bin/env bash
# Meldet von fail2ban gesperrte SSH-Angreifer an AbuseIPDB.
#
# Läuft auf dem Mac und richtet die Server per SSH ein. Der API-Schlüssel
# kommt aus Infisical und wird nie ausgegeben oder in die fail2ban-Konfiguration
# geschrieben: er liegt nur als Header-Datei (root, 600) auf dem Server und
# erscheint so auch nicht in der Prozessliste.
#
# Aufruf:  ./setup-abuseipdb.sh claude-wien claude-vps-direct claude-vps-mte
#
# Benötigt: ~/.config/christian/infisical.env (Machine Identity), jq, curl.
#
# Jeder Server hat einen eigenen AbuseIPDB-Schlüssel (in AbuseIPDB benannt
# server-<name>), in Infisical als SERVER_<NAME> im Ordner /abuseipdb (prod)
# eines Projekts "Server", das nur Admins sehen. Wo, folgt der Regel aus
# notes/geheimnisse-ablageorte (Abschnitt 4):
#   wien, vps-direct  Christians Infisical, Projekt "Server"
#   vps-mte           MTE-Infisical env.mte-bonn.de, Projekt "Server"
#   vps-hajo          Hajos Infisical env.s3-karp.de, Projekt "Server"
# Die Zugänge zu den Kunden-Instanzen liegen in Christians Infisical
# (Projekt MTE bzw. S3 Karp, Pfad /infisical, Präfix MTE_ bzw. HAJO_).
# Die Server selbst lesen Infisical nicht: jeder bekommt nur seinen Schlüssel.

set -euo pipefail

INF_PATH="/abuseipdb"

# SSH-Host -> "Instanz Schlüsselname"
quelle() {
  case "$1" in
    *wien)   echo "christian SERVER_WIEN" ;;
    *direct) echo "christian SERVER_DIRECT" ;;
    *mte)    echo "mte SERVER_MTE" ;;
    *hajo)   echo "hajo SERVER_HAJO" ;;
    *) echo "Unbekannter Host $1" >&2; return 1 ;;
  esac
}

# Geheimnisse gehen nie über Kommandozeilenargumente (sonst kurz in der Prozessliste
# sichtbar): printf ist ein Shell-Builtin, curl liest Daten und Header aus stdin bzw.
# einer Prozess-Substitution.
login() {  # $1 Domain, $2 Client-ID, $3 Secret -> Token
  printf '{"clientId":"%s","clientSecret":"%s"}' "$2" "$3" \
    | curl -sf -X POST "$1/api/v1/auth/universal-auth/login" -H 'Content-Type: application/json' --data @- \
    | jq -r .accessToken
}
auth() { printf 'Authorization: Bearer %s\n' "$1"; }
wert() {   # $1 Domain, $2 Token, $3 Projekt-ID, $4 Pfad, $5 Name -> Wert
  curl -sf -G "$1/api/v3/secrets/raw/$5" -H @<(auth "$2") \
    --data-urlencode "workspaceId=$3" --data-urlencode "environment=prod" \
    --data-urlencode "secretPath=$4" | jq -r '.secret.secretValue // empty'
}
projekt() { # $1 Domain, $2 Token, $3 Name -> Projekt-ID
  curl -sf "$1/api/v1/workspace" -H @<(auth "$2") \
    | jq -r --arg n "$3" '.workspaces[] | select(.name==$n) | .id' | head -1
}
schluessel() { # $1 Instanz, $2 Name -> Wert aus dem Projekt "Server" der Instanz
  local d t cid cs p
  case "$1" in
    christian) d="$CK_D"; t="$CK_TOK" ;;
    mte|hajo)
      local admin pre; [ "$1" = mte ] && { admin=MTE; pre=MTE_; } || { admin="S3 Karp"; pre=HAJO_; }
      p=$(projekt "$CK_D" "$CK_TOK" "$admin")
      d=$(wert "$CK_D" "$CK_TOK" "$p" /infisical "${pre}INFISICAL_DOMAIN" || true)
      [ "$1" = hajo ] && [ -z "$d" ] && d="https://env.s3-karp.de"
      d="${d%/}"; [[ "$d" == http* ]] || d="https://$d"
      cid=$(wert "$CK_D" "$CK_TOK" "$p" /infisical "${pre}INFISICAL_CLIENT_ID")
      cs=$(wert "$CK_D" "$CK_TOK" "$p" /infisical "${pre}INFISICAL_CLIENT_SECRET")
      t=$(login "$d" "$cid" "$cs") ;;
  esac
  p=$(projekt "$d" "$t" Server)
  [ -n "$p" ] || return 0
  wert "$d" "$t" "$p" "$INF_PATH" "$2" || true
}

# Eigene Server und private Netze: werden nie gesperrt und nie gemeldet.
IGNORE_IPS="127.0.0.1/8 ::1 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fd00::/8 \
152.53.67.244 152.53.116.28 89.58.12.101 159.195.4.115"

[ $# -gt 0 ] || { echo "Aufruf: $0 <ssh-host> [...]" >&2; exit 1; }

set -a; . "$HOME/.config/christian/infisical.env"; set +a
CK_D="${INFISICAL_DOMAIN%/}"; [[ "$CK_D" == http* ]] || CK_D="https://$CK_D"
CK_TOK=$(login "$CK_D" "$INFISICAL_CLIENT_ID" "$INFISICAL_CLIENT_SECRET")
for host in "$@"; do
  echo "=== $host"
  read -r INSTANZ INF_KEY < <(quelle "$host")
  API_KEY=$(schluessel "$INSTANZ" "$INF_KEY")
  [ -n "$API_KEY" ] || { echo "$INF_KEY nicht in Infisical ($INSTANZ, Server$INF_PATH) gefunden, übersprungen" >&2; continue; }
  printf 'Key: %s\n' "$API_KEY" | ssh -o BatchMode=yes "$host" '
    set -e
    umask 077
    cat > /etc/fail2ban/abuseipdb.header
    chmod 600 /etc/fail2ban/abuseipdb.header

    # Eigene Aktion: Schlüssel per Header-Datei, neutraler Kommentar ohne
    # Logzeilen (die enthielten Hostnamen und Benutzernamen des Servers).
    cat > /etc/fail2ban/action.d/abuseipdb.local <<'"'"'EOF'"'"'
[Definition]
actionban = curl -sSf --max-time 15 "https://api.abuseipdb.com/api/v2/report" -H "Accept: application/json" -H @/etc/fail2ban/abuseipdb.header --data-urlencode "comment=<abuseipdb_comment>" --data-urlencode "ip=<ip>" --data "categories=<abuseipdb_category>" >/dev/null

[Init]
abuseipdb_comment = SSH brute force, blocked by fail2ban
EOF

    jails="sshd"
    fail2ban-client -d 2>/dev/null | grep -q "\[.add., .sshd-ddos.," && jails="$jails sshd-ddos"   # nach Konfiguration, nicht nach laufendem Stand
    {
      echo "# Verwaltet von vps-config/setup-abuseipdb.sh"
      echo "[DEFAULT]"
      echo "ignoreip = '"$IGNORE_IPS"'"
      for j in $jails; do
        echo
        echo "[$j]"
        echo "action = %(action_)s"
        echo "         %(action_abuseipdb)s[abuseipdb_category=\"18,22\"]"
      done
    } > /etc/fail2ban/jail.d/zz-abuseipdb.local
    chmod 644 /etc/fail2ban/jail.d/zz-abuseipdb.local /etc/fail2ban/action.d/abuseipdb.local

    fail2ban-client -t >/dev/null
    systemctl restart fail2ban   # reload übernimmt neue Aktionen nicht
    sleep 3
    for j in $jails; do
      printf "%s: " "$j"; fail2ban-client get "$j" actions | tail -n +2 | tr "\n" " "; echo
    done
  '
done
