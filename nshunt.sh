#!/bin/sh
grep -q "$(printf '\r')" "$0" && printf '%s\n' "ERROR: $0 has Windows line endings. Fix: tr -d '\\r' < $0 > /tmp/nshunt-fixed.sh ; sh /tmp/nshunt-fixed.sh" && exit 2
# nshunt.sh - quick NetScaler compromise hunt. Prints findings only.
#
# Usage:  sh nshunt.sh            (read-only; changes nothing on the box)
#         sh nshunt.sh --share    also write an anonymised copy for sharing
#
# The output is shown on screen and saved to ./results-nshunt.txt (another
# file: NSHUNT_OUT=/path/file). Only that file and a temp dir are written.
#
#   COMPROMISE  signs that the box was (or may have been) compromised
#   ATTEMPT     attack attempts found in the logs still on the box - an
#               attempt is NOT a success; only COMPROMISE findings are
#               signs of success
#   REVIEW      unusual, needs a human look - often legitimate
#
# Exit code: 0 = no findings, 1 = findings, 2 = scan incomplete (unreadable
# logs or a check that crashed) or the report could not be saved - never
# trust "no findings" with exit 2.

VERSION=2.7

# anonymise <host>: stdin report -> copy that can leave the organisation.
# Masks the host name, internal IPs and the box's own addresses, public IPs
# outside attack findings, user names (bookmarks, admins, system users,
# crontab owners), theme names, EPA action names, URL hosts / internal
# domains outside attacker payloads, and shell-history arguments. Attack data
# (source IPs, payloads, decoded User-Agents) is kept - that is the point.
anonymise() {
	awk -v host="$1" '
	# word <s> <w> <r>: replace w where it stands alone (not inside ns.log, nsroot),
	# scanning forward so a replacement is never searched again
	function word(s, w, r,   out, i, b, a) {
		out = ""
		while ((i = index(s, w)) > 0) {
			b = (i > 1) ? substr(s, i - 1, 1) : ""; a = substr(s, i + length(w), 1)
			if (index(w, ".") ? (b !~ /[A-Za-z0-9_.-]/ && a !~ /[A-Za-z0-9_-]/) : (b !~ /[A-Za-z0-9_.\/-]/ && a !~ /[A-Za-z0-9_.\/-]/)) out = out substr(s, 1, i - 1) r
			else out = out substr(s, 1, i - 1 + length(w))
			s = substr(s, i + length(w))
		}
		return out s
	}
	function map(kind, v,   k) { if (kind == "THEME") gsub(/%20/, " ", v); k = kind SUBSEP v; if (!(k in m)) m[k] = kind "-" (++c[kind]); return m[k] }
	function priv(ip) { return ip ~ /^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|169\.254\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.)/ }
	function ips(s, keeppub,   out, ip, pre, prev) {
		out = ""
		while (match(s, /[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/)) {
			ip = substr(s, RSTART, RLENGTH); pre = substr(s, 1, RSTART - 1); s = substr(s, RSTART + RLENGTH)
			prev = substr(pre, length(pre), 1)
			# a version number (Chrome/124.0.0.0, v1.2.3.4) - but an address in a URL is masked
			if (pre !~ /(:\/\/|@)$/ && (prev ~ /[A-Za-z._-]/ || pre ~ /[A-Za-z][A-Za-z0-9_.-]*\/$/)) { out = out pre ip; continue }
			if (ip ~ /^127\./) out = out pre ip
			else if (pre ~ /(-> |<local[0-9]\.[a-z]+> +| from )$/) out = out pre (priv(ip) ? map("INTERNAL", ip) : map("PUBLIC", ip))
			else if (priv(ip)) out = out pre map("INTERNAL", ip)
			else if (keeppub) out = out pre ip
			else out = out pre map("PUBLIC", ip)
		}
		return v6(out s, keeppub)
	}
	# v6 <s> <keep-public>: the same for IPv6 (also [bracketed] in URLs). A token of
	# hex digits and colons counts only with "::" or 7 colons - not a time (07:08:40)
	function v6(s, keeppub,   out, t, pre, lt) {
		out = ""
		while (match(s, /[0-9A-Fa-f:]*:[0-9A-Fa-f:]*/)) {
			t = substr(s, RSTART, RLENGTH); pre = substr(s, 1, RSTART - 1); s = substr(s, RSTART + RLENGTH)
			if (t !~ /::/ && gsub(/:/, ":", t) < 7) { out = out pre t; continue }
			lt = tolower(t)
			if (lt == "::1" || lt == "::") out = out pre t
			else if (pre ~ /(-> |<local[0-9]\.[a-z]+> +| from )\[?$/) out = out pre ((lt ~ /^(f[cd]|fe[89ab])/) ? map("INTERNAL", lt) : map("PUBLIC", lt))
			else if (lt ~ /^(f[cd]|fe[89ab])/) out = out pre map("INTERNAL", lt)
			else if (keeppub) out = out pre t
			else out = out pre map("PUBLIC", lt)
		}
		return out s
	}
	# swap <s> <re> <pre> <post> <kind> <keep-re>: in each match of re, mask what
	# lies between the first pre and the last post characters (the name)
	function swap(s, re, n, k, kind, keep,   out, w, name) {
		out = ""
		while (match(s, re)) {
			w = substr(s, RSTART, RLENGTH); out = out substr(s, 1, RSTART - 1); s = substr(s, RSTART + RLENGTH)
			name = substr(w, n + 1, length(w) - n - k)
			out = out substr(w, 1, n) ((keep != "" && name ~ keep) ? name : map(kind, name)) substr(w, length(w) - k + 1)
		}
		return out s
	}
	NR == 1 { print "# nshunt report, ANONYMISED FOR SHARING - read it before you send it. Masked: host name,"
	          print "# internal IPs, user, theme, EPA and partition names, internal domains, shell-history arguments."
	          print "# Kept: attack sources and payloads, file paths (check them), dates, build, results." }
	/^\[(COMPROMISE|ATTEMPT|REVIEW)\]/ { lvl = substr($1, 2, length($1) - 2) }
	/^[^ \t\[]/ && !/^\[/ { lvl = "" }
	{
		l = $0
		# the host name as written, in upper and lower case, full and short (no domain)
		# the NetScaler default host name "ns" (and other very short names) is a
		# word in every command ("set ns ...") and identifies nobody: not masked
		if (host != "" && !hn && length(host) > 2 && tolower(host) !~ /^(ns|netscaler|localhost)(\.|$)/) { hs = host; sub(/\..*/, "", hs)
			HN[++hn] = host; HN[++hn] = toupper(host); HN[++hn] = tolower(host)
			HN[++hn] = hs; HN[++hn] = toupper(hs); HN[++hn] = tolower(hs) }
		# only in the header and in evidence lines (indented): never in the
		# titles and texts of nshunt, where a short name like "vpn" is a word
		if (NR == 1 || l ~ /^[ \t]/) for (j = 1; j <= hn; j++) l = word(l, HN[j], "HOST")
		# shell history: keep only the command words nshunt looked for
		if (match(l, /(sh|shell)_command=".*/)) {
			cmd = substr(l, RSTART, RLENGTH); kw = ""
			n = split("ldapsearch|openssl s_client|/flash/nsconfig/keys|F1.key|F2.key|database.php|LDAPTLS_REQCERT|cp /usr/bin/bash|del /etc/auth.conf|httpd -k restart|chmod|nsshutdown -R|kill -HUP|cli_script", K, "|")
			for (j = 1; j <= n; j++) if (index(cmd, K[j])) kw = kw (kw != "" ? ", " : "") K[j]
			l = substr(l, 1, RSTART - 1) "sh_command: " kw " (rest removed)" substr(l, RSTART + RLENGTH)
		}
		# the whole name below the bookmark folder (subfolders, single spaces)
		l = swap(l, "/var/vpn/bookmark/([^ ]| [^ (])+", 18, 0, "USER", "^pwnpzi")
		l = swap(l, "UTC  by [^ ]+ from ", 8, 6, "USER", "")
		l = swap(l, "system user [^ ]+", 12, 0, "USER", "")
		l = swap(l, "/var/cron/tabs/[^ :/]+", 15, 0, "USER", "^root$")
		l = swap(l, "/themes/[^/]+/", 8, 1, "THEME", "^(Default|RfWebUI|X1|Greenbubble|Caxton|EULA)$")
		l = swap(l, "epaAction [^ ]+", 10, 0, "EPA", "")
		l = swap(l, "vserver \"[^\"]+\"", 9, 1, "VSERVER", "")
		l = swap(l, "vserver [^ \"]+", 8, 0, "VSERVER", "")
		l = swap(l, "/partitions/[^/ ]+/", 12, 1, "PARTITION", "")
		l = swap(l, "admin partition [^ )]+", 16, 0, "PARTITION", "")
		l = swap(l, "policylabel [^ ]+", 12, 0, "LABEL", "")
		l = swap(l, "-policy \"[^\"]+\"", 9, 1, "POLICY", "")
		l = swap(l, "-policy [^ \"]+", 8, 0, "POLICY", "")
		l = swap(l, "-policyName [^ \"]+", 12, 0, "POLICY", "")
		payload = (l ~ /tried:|decoded |INDEX:|"K:/)
		if (!payload) {
			l = swap(l, "://[A-Za-z][A-Za-z0-9.-]*[A-Za-z]", 3, 0, "DOMAIN", "^(echvista\\.com|entretiensol\\.com|white-guard\\.pro|([A-Za-z0-9-]+\\.)*(pylrk\\.cc|ctrxsrv\\.com|v5v\\.in|godofthunder\\.st|botlesscucks\\.st|gettingheadfromduckysmom\\.st)|gs\\.thc\\.org|gsocket\\.io)$")
			l = swap(l, "[A-Za-z0-9-]+(\\.[A-Za-z0-9-]+)*\\.(local|lan|corp|intern|internal|intra|home|ad|priv)", 0, 0, "DOMAIN", "")
		}
		print ips(l, (lvl == "COMPROMISE" || lvl == "ATTEMPT") && !payload || payload)
	}'
}

# Save everything to the results file: run the script again as a child and
# copy its output to the screen and the file, keeping its exit code.
# Reports are written to a new private temp file next to the destination and
# then moved into place - never through an existing file, so a symlink planted
# at that name cannot make root overwrite something else.
if [ -z "${NSHUNT_CHILD:-}" ]; then
	SHARE=""; for a in "$@"; do [ "$a" = "--share" ] && SHARE=1; done
	OUT=${NSHUNT_OUT:-./results-nshunt.txt}
	case "$OUT" in /*) ;; *) OUT=$(pwd)/${OUT#./} ;; esac
	# place <tmp> <dest>: root-only permissions, then rename over the destination;
	# a symlink or directory at that name is refused, not followed
	place() {
		if [ -L "$2" ] || [ -d "$2" ]; then
			echo "ERROR: $2 is a symlink or a directory - not overwritten." >&2; rm -f "$1"; return 1
		fi
		chmod 600 "$1" && mv -f "$1" "$2"
	}
	tmp=$(umask 077; mktemp "${OUT%/*}/.results-nshunt.XXXXXX" 2>/dev/null)
	if [ -n "$tmp" ]; then
		st=$(mktemp /tmp/nshunt-rc.XXXXXX) || { rm -f "$tmp"; exit 2; }
		{ NSHUNT_CHILD=1 sh "$0" "$@" 2>&1; echo $? > "$st"; } | tee "$tmp"
		tst=$?   # tee's status: the report file could not be written (disk full ...)
		rc=$(cat "$st"); rm -f "$st"
		if [ "$tst" -ne 0 ] || [ ! -s "$tmp" ] || ! place "$tmp" "$OUT"; then
			rm -f "$tmp"
			echo "ERROR: the report could not be saved to $OUT - copy the output above." >&2
			exit 2
		fi
		echo "Saved to: $OUT"
		if [ -n "$SHARE" ]; then
			SH="${OUT%.txt}-share.txt"
			stmp=$(umask 077; mktemp "${SH%/*}/.results-nshunt-share.XXXXXX" 2>/dev/null)
			if [ -n "$stmp" ] && anonymise "$(hostname)" < "$OUT" > "$stmp" && [ -s "$stmp" ] && place "$stmp" "$SH"; then
				echo "Anonymised copy for sharing: $SH - read it before you send it."
			else
				[ -n "$stmp" ] && rm -f "$stmp"
				echo "ERROR: the anonymised copy could not be written to $SH." >&2
				exit 2
			fi
		fi
		exit "${rc:-2}"
	fi
	if [ -n "$SHARE" ]; then
		echo "ERROR: cannot write in ${OUT%/*} - --share needs a folder for the report files." >&2
		exit 2
	fi
	echo "NOTE: cannot write in ${OUT%/*} - output is shown on screen only (exit code 2)." >&2
	NOSAVE=1
fi

R=${NSHUNT_ROOT:-}   # test hook: prefix for all paths
WEB="/var/netscaler/logon /var/netscaler/gui /netscaler/ns_gui /var/vpn"

T=$(mktemp -d /tmp/nshunt.XXXXXX) || exit 2
trap 'rm -rf "$T"' EXIT INT TERM
: > "$T/count"
# Every filesystem error lands here; any line means the scan is incomplete.
E="$T/scanerr"; : > "$E"

# The checks are pipelines of awk, grep, sed, find and gzip: if one of them is
# broken, every check would come back empty and look clean. Test them first.
st_ok=1
[ "$(printf 'a b\n' | awk '{ print $2 }' 2>/dev/null)" = b ] || st_ok=awk
[ "$(printf 'x\nab\n' | grep -E 'a+b' 2>/dev/null)" = ab ] || st_ok=grep
[ "$(printf 'ab\n' | sed 's/a/c/' 2>/dev/null)" = cb ] || st_ok=sed
[ "$(printf 'z\n' | gzip -c 2>/dev/null | gzip -dc 2>/dev/null)" = z ] || st_ok=gzip
[ "$(find "$T" -name count 2>/dev/null)" = "$T/count" ] || st_ok=find
# Every other tool the checks use: NetScaler's FreeBSD is trimmed (no stat,
# no comm), so a missing one is reported and makes the scan incomplete.
for t in cat cut date env head ls mktemp mv od rm sort tail tee touch tr uniq wc xargs; do
	command -v "$t" >/dev/null 2>&1 || echo "tool '$t' is missing - the checks that use it are incomplete" >> "$E"
done
if [ "$st_ok" != 1 ]; then
	echo "ERROR: the system tool '$st_ok' does not work - no check would be reliable. Scan INCOMPLETE - aborted."
	exit 2
fi

# rd <file>: print a log, unzipped if needed. A read error makes the scan
# incomplete; being cut off by a reader that has seen enough (SIGPIPE) does not.
rd() {
	case "$1" in *.gz) gzip -dc "$1" ;; *) cat "$1" ;; esac 2>/dev/null
	rc=$?; if [ "$rc" -ne 0 ] && [ "$rc" -lt 128 ]; then echo "${1#$R}: could not be read" >> "$E"; fi
	return 0
}

dirs() { for d in $1; do [ -d "$R$d" ] && printf '%s\n' "$R$d"; done; }
# when <file> -> "2020-01-11 16:05" (ls -T works on every NetScaler; stat may be missing)
when() { ls -ldT "$1" 2>/dev/null | awk '{ m = (index("JanFebMarAprMayJunJulAugSepOctNovDec", $6) + 2) / 3
	printf "%s-%02d-%02d %s\n", $9, m, $7, substr($8, 1, 5) }'; }
# redact: mask secrets in lines printed from logs, scripts and configs -
# passwords after -w / -password / -bindpw / password= ..., and user:pass@ in URLs
redact() {
	# flags: -w <secret>, also quoted ("a b", 'a b', \"a b\" inside a logged command line)
	# (-key / -cert name files, not secrets: not masked)
	F='((^|[[:space:]"=])--?(w|bindpw|bindDnPassword|ldapBindDnPassword|password|passwd|pass|passcrypt|secret|radKey))'
	# assignments: password=, passwd=, pwd=, secret=, token= - any case
	A='(([Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd]|[Pp][Aa][Ss][Ss][Ww][Dd]|[Pp][Ww][Dd]|[Ss][Ee][Cc][Rr][Ee][Tt]|[Tt][Oo][Kk][Ee][Nn]|[Aa][Pp][Ii][_-]?[Kk][Ee][Yy])[[:space:]]*[=:][[:space:]]*)'
	sed -E \
	-e 's#(://[^/:@[:space:]]+):[^@/[:space:]]+@#\1:****@#g' \
	-e 's#(://[^/:@[:space:]"]+):[^@/[:space:]"]+$#\1:****#' \
	-e 's/(([Aa][Dd][Dd]|[Ss][Ee][Tt])[[:space:]]+system[[:space:]]+user[[:space:]]+(\\"[^"]*\\"|"[^"]*"|'"'"'[^'"'"']*'"'"'|[^[:space:]]+)[[:space:]]+)(\\"[^"]*\\"|"[^"]*"|'"'"'[^'"'"']*'"'"'|\\?"[^"]*$|'"'"'[^'"'"']*$|[^-[:space:]][^[:space:]]*)/\1********/g' \
	-e 's/((^|[[:space:]"=])(-u|-U|--user)([[:space:]]+|=)"?[^[:space:]":@\/]*(:[^[:space:]":@\/]*)?:)[^[:space:]"]+/\1****/g' \
	-e 's/([Aa]uthorization:[[:space:]]*([Bb]earer|[Bb]asic)[[:space:]]+)[^[:space:]"'"'"']+/\1****/g' \
	-e 's/((^|[^A-Za-z0-9_])(NSC_[A-Za-z0-9_]+|[A-Za-z]*SESSID|SAMLResponse|SAMLart|[Ss]ession[Ii][Dd])=)[^;&[:space:]"'"'"']+/\1****/g' \
	-e '/ldap[a-z]*[[:space:]]/s/([[:space:]]-w)([^[:space:]]+)/\1****/g' \
	-e '/(sshpass|mysql)[[:space:]]/s/([[:space:]]-p)([[:space:]]*)([^-[:space:]][^[:space:]]*)/\1\2****/g' \
	-e 's/((^|[[:space:]"=])pass:)[^[:space:]"]+/\1****/g' \
	-e "s/$F([[:space:]]+)\\\\\"[^\"]*\\\\\"/\\1\\4****/g" \
	-e "s/$F([[:space:]]+)\\\\?[\"'][^\"']*\$/\\1\\4****/" \
	-e "s/$F([[:space:]]+)\"[^\"]*\"/\\1\\4****/g" \
	-e "s/$F([[:space:]]+)'[^']*'/\\1\\4****/g" \
	-e "s/$F([[:space:]]+)[^[:space:]\"']+/\\1\\4****/g" \
	-e "s/$A\\\\\"[^\"]*\\\\\"/\\1****/g" \
	-e "s/$A\\\\?[\"'][^\"']*\$/\\1****/" \
	-e "s/$A\"[^\"]*\"/\\1****/g" \
	-e "s/$A'[^']*'/\\1****/g" \
	-e "s/$A[^&[:space:]\"']+/\\1****/g"; }
# shown <path>: the path for display, line breaks in names made visible
shown() { printf '%s' "$1" | tr '\n\r\t' '???'; }
# list: stdin paths -> "date  path"
list() { while IFS= read -r f; do printf '%s  %s\n' "$(when "$f")" "${f#$R}"; done | sort; }
# finding <level> <title> <file>: print only if the file has lines
finding() {
	[ -s "$3" ] || return 0
	echo "$1" >> "$T/count"
	echo ""
	echo "[$1] $2"
	# every line goes through the password filter, whatever check produced it
	redact < "$3" | sed 's/^/       /'
}
# Date helpers for awk programs: mins(y,m,d,h,mi) -> minutes since year 0 (UTC
# when the input is UTC), mon("Sep") -> 9, nowmins() -> current UTC time.
AWKTIME='
function dfc(y, m, d,   era, yoe, doy) { y -= (m <= 2); era = int(y / 400); yoe = y - era * 400
	doy = int((153 * (m > 2 ? m - 3 : m + 9) + 2) / 5) + d - 1
	return era * 146097 + yoe * 365 + int(yoe / 4) - int(yoe / 100) + doy }
function mins(y, m, d, h, mi) { return (dfc(y, m, d) * 24 + h) * 60 + mi }
function secs(y, m, d, h, mi, sc) { return mins(y, m, d, h, mi) * 60 + sc }
function mon(s) { return (index("JanFebMarAprMayJunJulAugSepOctNovDec", s) + 2) / 3 }
'
NOW=$(date -u +%Y%m%d%H%M)

# SAML authentication configured (default or an admin partition)? Citrix, 2 Oct
# 2026: such boxes are affected by a new, unfixed SAML issue that can run
# commands on fixed builds too (reported from 2 Oct).
SAMLCFG=""; SAMLIDP=""; FIX79=unknown; FIX406=unknown; AFF406=""; FIX263=unknown; FIX305=unknown; FIX390=unknown
for c in "$R/flash/nsconfig/ns.conf" "$R"/flash/nsconfig/partitions/*/ns.conf; do
	[ -f "$c" ] && grep -qiE '^add authentication (samlAction|samlIdPProfile) ' "$c" 2>/dev/null && SAMLCFG=1
	[ -f "$c" ] && grep -qiE '^add authentication samlIdPProfile ' "$c" 2>/dev/null && SAMLIDP=1
done

# alogs: every web access log (httpaccess.log, httpaccess-vpn.log, ...) and rotation, unzipped
alogs() {
	for f in "$R"/var/log/httpaccess*.log "$R"/var/log/httpaccess*.log.*; do
		[ -f "$f" ] && rd "$f"
	done
}
# notadmin: drop commands an admin ran - shell history lines and CLI commands
# (CMD_EXECUTED) from an admin PC; commands a script ran on the box itself
# (Remote_ip 127.0.0.1) stay. An admin blocking an attacker IP is no hit.
notadmin() { awk '!/(sh|shell)_command=/ && !(/ CMD_EXECUTED / && !/Remote_ip 127\.0\.0\.1 /)'; }
# logs [name]: every rotation of /var/log/<name> (default ns.log), unzipped
logs() {
	for f in "$R/var/log/${1:-ns.log}" "$R/var/log/${1:-ns.log}".*; do
		[ -f "$f" ] && rd "$f"
	done
}

echo "NetScaler quick hunt $VERSION - $(hostname) - $(date '+%Y-%m-%d %H:%M')"

# Running build: the booted firmware file (/flash/ns-14.1-73.37.nc) - the
# header of the saved ns.conf lags behind until "save ns config" after an
# upgrade, so it is only the fallback. The file's date is the install date.
KF=${NSHUNT_BOOTFILE:-}
[ -z "$KF" ] && [ -z "$R" ] && KF=$(sysctl -n kern.bootfile 2>/dev/null)
BUILD=$(printf '%s\n' "$KF" | sed -nE 's/.*ns-([0-9]+\.[0-9]+)-([0-9]+)\.([0-9]+).*/\1 \2 \3/p')
[ -z "$BUILD" ] && BUILD=$(head -1 "$R/flash/nsconfig/ns.conf" 2>/dev/null |
	sed -nE 's/^#NS([0-9]+\.[0-9]+) Build ([0-9]+)\.([0-9]+).*/\1 \2 \3/p')
FIXED=unknown; BINST=""; FIXUTC=""; FIXSEC=""; FIXGUESS=""
# epoch <file>: modification time in seconds (ls -T works everywhere; stat may be missing)
epoch() { [ -e "$1" ] || return 0
	# shellcheck disable=SC2046
	set -- $(ls -ldT "$1" 2>/dev/null | awk '{ print $6, $7, $8, $9 }')
	[ $# -eq 4 ] && date -j -f '%b %d %H:%M:%S %Y' "$1 $2 $3 $4" +%s 2>/dev/null; }
# last boot (UTC); NSHUNT_BOOTSEC is the test hook
bs=${NSHUNT_BOOTSEC:-}
[ -z "$bs" ] && [ -z "$R" ] && bs=$(sysctl -n kern.boottime 2>/dev/null | sed -n 's/^{ sec = \([0-9]*\),.*/\1/p')
BOOTED=""; [ -n "$bs" ] && BOOTED="$(date -u -r "$bs" '+%Y-%m-%d %H:%M' 2>/dev/null) UTC"
[ "$BOOTED" = " UTC" ] && BOOTED=""
if [ -n "$BUILD" ]; then
	# shellcheck disable=SC2086
	set -- $BUILD; REL=$1; BMA=$2; BMI=$3
	ge() { [ "$BMA" -gt "$1" ] || { [ "$BMA" -eq "$1" ] && [ "$BMI" -ge "$2" ]; }; }
	# CTX697096: 14.1-73.37, 13.1-64.23 (released as 64.24), 13.1 FIPS/NDcPP
	# 13.1-37.279; 14.1 FIPS uses its own numbering; older releases get no fix
	case "$REL" in
	14.1) if [ "$BMA" -eq 37 ]; then FIXED=unknown; elif ge 73 37; then FIXED=yes; else FIXED=no; fi ;;
	13.1) if [ "$BMA" -eq 37 ]; then { ge 37 279 && FIXED=yes; } || FIXED=no
	      elif ge 64 23; then FIXED=yes; else FIXED=no; fi ;;
	13.0|12.*|11.*|10.*) FIXED=no ;;   # end of life, no fix
	15.1) FIXED=no; PREVIEW=1 ;;        # Technology Preview: vulnerable, fix pending (bulletin)
	*)    FIXED=unknown ;;              # a release this script does not know
	esac
	# CTX697174 (CVE-2026-88779, SAML SP/IdP, Oct 2026): 14.1-73.41, 13.1-64.28,
	# 13.1 FIPS/NDcPP 13.1-37.282
	case "$REL" in
	14.1) if [ "$BMA" -eq 37 ]; then FIX79=unknown; elif ge 73 41; then FIX79=yes; else FIX79=no; fi ;;
	13.1) if [ "$BMA" -eq 37 ]; then { ge 37 282 && FIX79=yes; } || FIX79=no
	      elif ge 64 28; then FIX79=yes; else FIX79=no; fi ;;
	13.0|12.*|11.*|10.*) FIX79=no ;;
	*)    FIX79=unknown ;;
	esac
	# CTX697191 (CVE-2026-107406, critical, code execution, 8 Oct 2026): fixed in
	# 14.1-73.46, 13.1-64.29, 13.1 FIPS/NDcPP 13.1-37.283. Affected: a SAML IdP
	# before the fix; a SAML SP only on builds before the CTX697096 fix.
	case "$REL" in
	14.1) if [ "$BMA" -eq 37 ]; then FIX406=unknown; elif ge 73 46; then FIX406=yes; else FIX406=no; fi ;;
	13.1) if [ "$BMA" -eq 37 ]; then { ge 37 283 && FIX406=yes; } || FIX406=no
	      elif ge 64 29; then FIX406=yes; else FIX406=no; fi ;;
	13.0|12.*|11.*|10.*) FIX406=no ;;
	*)    FIX406=unknown ;;
	esac
	# CTX697263 ("PHP2Shell", PHP CVE-2026-109618/109619 in the management GUI
	# and NITRO, on CISA KEV): 14.1-73.49, 13.1-64.32, 13.1 FIPS/NDcPP 13.1-37.286.
	# CTX697305 (12 Nov 2026, 28 CVEs; CVE-2026-120868 needs no special
	# configuration): 14.1-73.57, 13.1-64.39, 13.1 FIPS/NDcPP 13.1-37.293.
	case "$REL" in
	14.1) if [ "$BMA" -eq 37 ]; then FIX263=unknown; FIX305=unknown
	      else { ge 73 49 && FIX263=yes; } || FIX263=no; { ge 73 57 && FIX305=yes; } || FIX305=no; fi ;;
	13.1) if [ "$BMA" -eq 37 ]; then { ge 37 286 && FIX263=yes; } || FIX263=no; { ge 37 293 && FIX305=yes; } || FIX305=no
	      else { ge 64 32 && FIX263=yes; } || FIX263=no; { ge 64 39 && FIX305=yes; } || FIX305=no; fi ;;
	13.0|12.*|11.*|10.*) FIX263=no; FIX305=no ;;
	esac
	# CTX697390 (10 Dec 2026, 12 CVEs; CVE-2026-141120 needs no special
	# configuration): 14.1-73.64, 13.1-64.43, 13.1 FIPS/NDcPP 13.1-37.296.
	case "$REL" in
	14.1) if [ "$BMA" -eq 37 ]; then FIX390=unknown; else { ge 73 64 && FIX390=yes; } || FIX390=no; fi ;;
	13.1) if [ "$BMA" -eq 37 ]; then { ge 37 296 && FIX390=yes; } || FIX390=no
	      else { ge 64 43 && FIX390=yes; } || FIX390=no; fi ;;
	13.0|12.*|11.*|10.*) FIX390=no ;;
	esac
	# When did the fixed build start RUNNING? Installing it does not protect
	# the box - the old build runs until the next boot. installns writes the
	# kernel /flash/ns-<build>.gz once (kern.bootfile omits the .gz) and
	# /var/nsinstall/installns_state_post_reboot at the first boot after it.
	# adc.version is rewritten at every GUI logon and is never used.
	kfile=""
	for x in "$R$KF" "$R$KF.gz" "$R/flash/ns-$REL-$BMA.$BMI.gz"; do
		[ -n "$KF$REL" ] && [ -f "$x" ] && { kfile=$x; break; }
	done
	inst=""; [ -n "$kfile" ] && inst=$(epoch "$kfile")
	prb=$(epoch "$R/var/nsinstall/installns_state_post_reboot")
	fixt=""; fsrc=""
	if [ -n "$inst" ]; then
		BINST="$(date -u -r "$inst" '+%Y-%m-%d %H:%M') UTC"
		# the marker of the first boot after the install, else the last boot
		# (later than or equal to the first one after the install: safe side)
		# a box deployed from the image has no upgrade record at all; the
		# kernel file then carries the image build date, not an install
		if [ -z "$prb" ] && [ -d "$R/var/nsinstall" ] && [ -z "$(ls -d "$R"/var/nsinstall/installns_state* "$R"/var/nsinstall/*build* "$R"/var/nsinstall/*"$REL-$BMA"* 2>/dev/null)" ]; then
			FRESH=1; fixt=$inst; fsrc="image date"; FIXGUESS=1
		elif [ -n "$prb" ] && [ "$prb" -ge "$inst" ]; then fixt=$prb; fsrc="first boot after the install"
		elif [ -n "$bs" ] && [ "$bs" -ge "$inst" ] && [ $((bs - inst)) -le 86400 ]; then fixt=$bs; fsrc="boot after the install"
		elif [ -n "$bs" ] && [ "$bs" -ge "$inst" ]; then fixt=$bs; fsrc="last boot - the first boot after the install may have been earlier"
		else fixt=$inst; fsrc="install time - the reboot after it is not known"; FIXGUESS=1
		fi
	else
		# no kernel file: the install marker or the folder the build was unpacked into
		d=$(ls -dt "$R"/var/nsinstall/installns_state* "$R"/var/nsinstall/*"$REL-$BMA.$BMI"* 2>/dev/null | head -1)
		if [ -n "$d" ]; then
			inst=$(epoch "$d"); BINST="$(date -u -r "$inst" '+%Y-%m-%d %H:%M') UTC"
			fixt=$inst; fsrc="install marker ${d##*/}"; FIXGUESS=1
			if [ -n "$bs" ] && [ "$bs" -ge "$inst" ] && [ $((bs - inst)) -le 86400 ]; then fixt=$bs; fsrc="boot after the install"; FIXGUESS=""
			elif [ -n "$bs" ] && [ "$inst" -gt $((bs + 300)) ]; then fixt=$bs; fsrc="last boot - ${d##*/} is newer"; FIXGUESS=""; fi
		fi
	fi
	INSTSEC=$inst
	[ -n "$fixt" ] && FIXUTC="$(date -u -r "$fixt" '+%Y-%m-%d %H:%M') UTC" && FIXSEC=$(date -u -r "$fixt" '+%Y-%m-%d %H:%M:%S')
	case "$FIXED" in
	yes) echo "Build: $REL-$BMA.$BMI - includes the fix for CVE-2026-88771/88772"
	     if [ -n "${FRESH:-}" ]; then
	         echo "       no upgrade record in /var/nsinstall: deployed with this build (image of $BINST),"
	         echo "       or the upgrade files were removed - then the time the fix started running is unknown"
	     elif [ -n "$FIXUTC" ]; then
	         echo "       fixed build running since $FIXUTC ($fsrc${BINST:+; installed $BINST})"
	     elif [ -n "$BOOTED" ]; then
	         echo "       running since the last boot, $BOOTED (install date not found)"
	     fi ;;
	no)  if [ -n "${PREVIEW:-}" ]; then
	         echo "Build: $REL-$BMA.$BMI - Technology Preview, VULNERABLE to CVE-2026-88771/88772 - no fix yet; not for production"
	     else
	         echo "Build: $REL-$BMA.$BMI - VULNERABLE to CVE-2026-88771/88772 - upgrade now (fixed: 14.1-73.37, 13.1-64.24)"
	     fi ;;
	*)   echo "Build: $REL-$BMA.$BMI - fix status unknown (FIPS numbering or a release this script does not know) - compare with the Citrix bulletin CTX697096" ;;
	esac
	# the newest bulletins apply to every box, whatever its configuration
	if [ "$FIX390" = yes ]; then echo "       includes the fixes of CTX697263 (PHP2Shell), CTX697305 (Nov 2026) and CTX697390 (Dec 2026)"
	elif [ "$FIX390" = no ]; then
		m=""; [ "$FIX263" = no ] && m="CTX697263 (PHP2Shell, management GUI, exploited), "
		[ "$FIX305" = no ] && m="${m}CTX697305 (28 CVEs), "
		echo "       VULNERABLE to ${m}CTX697390 (12 CVEs, Dec 2026) - each with a CVE that affects every configuration"
		echo "       - upgrade to 14.1-73.64 / 13.1-64.43 or later (FIPS: 14.1-73.64 FIPS, 13.1-37.296)"
	fi
	# FLASHHILL (GTIG, Dec 2026) replaces the boot loader and survives upgrades:
	# its hash, to compare with a clean box on the same build
	if [ -f "$R/flash/boot/loader" ]; then
		if command -v sha256 >/dev/null 2>&1; then lh=$(sha256 -q "$R/flash/boot/loader" 2>/dev/null)
		elif command -v sha256sum >/dev/null 2>&1; then lh=$(sha256sum "$R/flash/boot/loader" 2>/dev/null); lh=${lh%% *}
		else lh=$(shasum -a 256 "$R/flash/boot/loader" 2>/dev/null); lh=${lh%% *}; fi
		[ -n "$lh" ] && echo "       boot loader /flash/boot/loader SHA-256 $lh - compare with your other boxes (an upgrade does not always replace it)"
	fi
	# only boxes with SAML (SP or IdP) are affected by CVE-2026-88779
	if [ -n "$SAMLCFG" ]; then
		case "$FIX79" in
		yes) echo "       SAML is configured: this build includes the fix for CVE-2026-88779 (CTX697174)" ;;
		no)  echo "       SAML is configured: VULNERABLE to CVE-2026-88779 (denial of service) - upgrade (fixed: 14.1-73.41, 13.1-64.28)" ;;
		*)   echo "       SAML is configured: CVE-2026-88779 fix status unknown - compare with the Citrix bulletin CTX697174" ;;
		esac
		# CVE-2026-107406: an IdP until 73.46 / 64.29, an SP only before the CTX697096 fix
		AFF406=""; [ "$FIX406" = no ] && { [ -n "$SAMLIDP" ] || [ "$FIXED" = no ]; } && AFF406=1
		if [ "$FIX406" = yes ]; then echo "       SAML: this build includes the fix for CVE-2026-107406 (CTX697191)"
		elif [ -n "$AFF406" ]; then echo "       SAML${SAMLIDP:+ IdP}: VULNERABLE to CVE-2026-107406 (critical, code execution) - upgrade (fixed: 14.1-73.46, 13.1-64.29)"
		elif [ "$FIX406" = no ]; then echo "       SAML SP only: not affected by CVE-2026-107406 on this build (CTX697191; IdP would be)"
		else echo "       SAML is configured: CVE-2026-107406 fix status unknown - compare with the Citrix bulletin CTX697191"; fi
	fi
else
	echo "Build: unknown - check with \"show ns version\" (fixed: 14.1-73.37, 13.1-64.24${SAMLCFG:+; with SAML: 14.1-73.46, 13.1-64.29}; latest bulletin CTX697390: 14.1-73.64, 13.1-64.43)"
fi

# A corrupt or unreadable log must not look like "no findings": test every
# log up front and report the scan as incomplete if any cannot be read.
: > "$T/badlogs"
for f in "$R"/var/log/ns.log "$R"/var/log/ns.log.* "$R"/var/log/messages "$R"/var/log/messages.* \
	"$R"/var/log/httpaccess*.log "$R"/var/log/httpaccess*.log.* "$R"/var/log/httperror*.log "$R"/var/log/httperror*.log.* \
	"$R"/var/log/sh.log "$R"/var/log/sh.log.* "$R"/var/log/bash.log "$R"/var/log/bash.log.*; do
	[ -f "$f" ] || continue
	case "$f" in
	*.gz) gzip -t "$f" 2>/dev/null || echo "${f#$R}" >> "$T/badlogs" ;;
	*)    [ -r "$f" ] || echo "${f#$R}" >> "$T/badlogs" ;;
	esac
done

# --- 1. CVE-2019-19781 ("Shitrix") bookmark / template files ---------------
(
	touch -t 202001100000 "$T/a"; touch -t 202002010000 "$T/b"
	: > "$T/f"; : > "$T/f2"
	TT='\[%[^]]*(template\.new|BLOCK|readpipe|system|INCLUDE|PROCESS|PERL|USE |FOREACH|%\])'
	if [ -d "$R/var/vpn/bookmark" ]; then
		# A glob, not find | read: NetScaler names some bookmark files
		# bm_prefix_<base64 of the user>, and that base64 can end in a line break.
		for f in "$R"/var/vpn/bookmark/*.xml "$R"/var/vpn/bookmark/*/*.xml; do
			[ -f "$f" ] || continue
			why=""
			case "${f##*/}" in pwnpzi*) why="exploit file name" ;; esac
			# Template Toolkit code as the exploit wrote it ([% template.new(...) %]);
			# a bare "[%" also occurs in URL-encoded links (?q=[%22...): only REVIEW
			tt=""; grep -qE "$TT" "$f" 2>>"$E" && why="${why:+$why, }contains template code"
			[ -z "$why" ] && grep -q '\[%' "$f" 2>>"$E" && tt=1
			# ls/find only know the modification time, not when a file was created
			inwave=""; [ -n "$(find "$f" -newer "$T/a" ! -newer "$T/b")" ] && inwave=1
			if grep -q '^<user username="[^"]*" */>$' "$f" 2>>"$E"; then kind="empty bookmark stub"
			else kind="contains bookmarks"; fi
			if [ -n "$why" ]; then
				printf '%s  %s  (%s)\n' "$(when "$f")" "$(shown "${f#$R}")" "$why" >> "$T/f"
			elif [ -n "$tt" ]; then
				printf '%s  %s  (contains "[%%" but no template code - look at it)\n' "$(when "$f")" "$(shown "${f#$R}")" >> "$T/f2"
			elif [ -n "$inwave" ]; then
				printf '%s  %s  (%s)\n' "$(when "$f")" "$(shown "${f#$R}")" "$kind" >> "$T/f2"
			fi
		done
		# deeper subfolders: the exploit name or template code only
		find "$R/var/vpn/bookmark" -mindepth 3 -type f \( -name 'pwnpzi*' -o -exec grep -qE "$TT" {} \; \) -print 2>>"$E" |
			list | sed 's/$/  (exploit file name or template code, in a subfolder)/' >> "$T/f"
		sort -o "$T/f" "$T/f"; sort -o "$T/f2" "$T/f2"
	fi
	[ -d "$R/netscaler/portal/templates" ] &&
		find "$R/netscaler/portal/templates" -type f -user nobody 2>>"$E" | list >> "$T/f"
	finding COMPROMISE "CVE-2019-19781 exploit files: this box was exploited (Jan 2020 wave)" "$T/f"
	finding REVIEW "Bookmarks to look at: modified during the Jan 2020 exploitation wave (random names and empty stubs point to the exploit, real user names may be legit), or containing \"[%\"" "$T/f2"
) || { echo "[SKIPPED] check 1 (CVE-2019-19781 (Shitrix) bookmark / template files) stopped with an error (exit $?)"; echo SKIPPED >> "$T/count"; }

# --- 2. Shell commands injected through the VPN login (2026 attacks) -------
(
	# Failed logins carry the client IP. The same payload is also logged as
	# "sending login req to aaad for <...>"; those lines have no IP but catch
	# attempts that never produced a LOGIN_FAILED line.
	logs | grep -E 'LOGIN_FAILED|sending login req to aaad for <' |
		grep -E 'pitboss|NSPPE[[:space:]]*(;|%3B)|missed too many heartbeats|`|\$\{IFS\}|%24%7BIFS|\$\(|\|[ ]*sh' |
	awk '{
		d = ""; if (match($0, /[0-9][0-9]\/[0-9][0-9]\/[0-9][0-9][0-9][0-9]:[0-9][0-9]:[0-9][0-9](:[0-9][0-9])?/)) {
			s = substr($0, RSTART, RLENGTH); if (length(s) == 16) s = s ":00"
			d = substr(s, 7, 4) "-" substr(s, 1, 2) "-" substr(s, 4, 2) " " substr(s, 12, 8)
		}
		if (/LOGIN_FAILED/) {
			ip = "?"; if (match($0, /Client_ip [0-9a-fA-F.:]+/)) ip = substr($0, RSTART + 10, RLENGTH - 10)
			u = $0; sub(/.*LOGIN_FAILED [0-9]+ [0-9]+ : +User /, "", u); sub(/ - Client_ip.*/, "", u)
			lf[u] = 1; print ip "\t" d "\t" u
		} else {
			u = $0; sub(/.*sending login req to aaad for </, "", u); sub(/>, factor.*/, "", u)
			n++; ad[n] = d; au[n] = u
		}
	}
	END { for (i = 1; i <= n; i++) if (!(au[i] in lf)) print "no IP logged\t" ad[i] "\t" au[i] }' |
		sort -t "$(printf '\t')" -k2 > "$T/att"

	if [ -s "$T/att" ]; then
		# With a fixed build, mark attempts from before it was running: only those
		# could have run (ISO dates with seconds compare as strings). An attempt
		# without a readable date is never counted as "after".
		inst=""; [ "$FIXED" = yes ] && inst=$FIXSEC
		# secrets are masked in the whole payload before it is shortened below
		redact < "$T/att" > "$T/attr"
		saml=""; [ -n "$SAMLCFG" ] && [ "$FIX79" != yes ] && saml=1
		awk -F '\t' -v inst="$inst" -v saml="$saml" '
		!($1 in n) { order[++k] = $1; first[$1] = $2 }
		{ n[$1]++; if ($2 != "") last[$1] = $2; if (first[$1] == "" && $2 != "") first[$1] = $2
		  if (!seen[$1 SUBSEP $3]++) p[$1] = p[$1] "\n  tried: " substr($3, 1, 110)
		  if ($2 == "") nodate[$1] = 1
		  else { if (inst != "" && $2 < inst) before[$1] = 1
			if (saml != "" && $2 >= "2026-10-02") since[$1] = 1 } }
		END { for (i = 1; i <= k; i++) { ip = order[i]
			when = (first[ip] != "") ? substr(first[ip], 1, 16) " .. " substr(last[ip], 1, 16) " UTC" : "date unknown"
			printf "%-16s %d attempt(s)  %s%s%s%s\n", ip, n[ip], when,
				(before[ip] ? "  <- BEFORE the fixed build was running" : "") (since[ip] ? "  <- since 2 Oct: SAML attack wave (CVE-2026-88779 not fixed on this build)" : ""),
				(inst != "" && nodate[ip] ? "  <- date unknown: could be BEFORE the fix" : ""), p[ip] } }' "$T/attr" > "$T/f"
		: > "$T/injections"
		grep -q 'BEFORE the fixed build' "$T/f" && : > "$T/before-fix"
		grep -q 'date unknown: could be BEFORE' "$T/f" && : > "$T/undated"
		grep -q 'SAML attack wave (CVE-2026-88779' "$T/f" && : > "$T/saml-era"

		# Files the attacker tried to create in web folders: do they exist now?
		# Only write targets count (after > / >>, tee, -o/-O, tar c..f, the last
		# argument of cp/mv), after URL-decoding and ${IFS} -> space; paths the
		# payload only reads or lists are no evidence. One "first attempt" per file.
		awk -F '\t' '
			function urldec(s,   o, h, i) { o = ""
				while (match(s, /%[0-9A-Fa-f][0-9A-Fa-f]/)) { h = toupper(substr(s, RSTART + 1, 2))
					i = (index("0123456789ABCDEF", substr(h, 1, 1)) - 1) * 16 + index("0123456789ABCDEF", substr(h, 2, 1)) - 1
					o = o substr(s, 1, RSTART - 1) sprintf("%c", i); s = substr(s, RSTART + 3) }
				return o s }
			function out(t) { gsub(/["\047]/, "", t); sub(/[]\[{}]+$/, "", t)
				if (t ~ /^\/(var\/netscaler\/(logon|gui)|netscaler\/ns_gui|var\/vpn)\//) print t "\t" d }
			{ d = $2; x = urldec($3); gsub(/\$\{IFS[^}]*\}|\$IFS/, " ", x)
				gsub(/\$\(|`|;|\|\||&&|\||\(|\)|#/, " ; ", x); gsub(/>>?/, " & ", x); gsub(/> >/, ">>", x)
				n = split(x, w, /[ \t]+/); cmd = ""; last = ""
				for (i = 1; i <= n + 1; i++) { t = (i <= n) ? w[i] : ";"
					if (t == "") continue
					if (t == ";") { if (cmd ~ /^(cp|mv)$/ && last != "") out(last); cmd = ""; last = ""; continue }
					if (cmd == "") { cmd = t; sub(/.*\//, "", cmd); prev = t; continue }
					if (prev == ">" || prev == ">>") out(t)
					else if (cmd == "tee" && t !~ /^-/) out(t)
					else if (cmd ~ /^(curl|wget|fetch)$/ && prev ~ /^-[A-Za-z]*[oO]$/ && t != "-") out(t)
					else if (cmd == "tar" && prev ~ /^-?[a-z]*c[a-z]*f$/) out(t)
					if (t !~ /^-/ && t != ">" && t != ">>") last = t
					prev = t } }' "$T/att" |
			awk -F '\t' '!($1 in m) { m[$1] = $2; next } $2 != "" && (m[$1] == "" || $2 < m[$1]) { m[$1] = $2 }
				END { for (k in m) print k "\t" m[k] }' | sort > "$T/dropt"
		cut -f1 "$T/dropt" > "$T/drop"
		: > "$T/exists"; : > "$T/dl"; : > "$T/dlunk"
		if [ -s "$T/drop" ]; then
			# URL each file would be served under (logon -> /logon/..., GUI -> /...)
			sed -n -e 's|^/var/netscaler/logon/|/logon/|p' -e 's|^/netscaler/ns_gui/|/|p' \
				-e 's|^/var/netscaler/gui/|/|p' "$T/drop" > "$T/dropurl"
			# one pass over the access logs; only lines naming one of those URLs
			: > "$T/hits"
			[ -s "$T/dropurl" ] && alogs | grep -F -f "$T/dropurl" > "$T/hits"
			echo "Files the attacks tried to create:" >> "$T/f"
			: > "$T/existold"
			while IFS= read -r p; do
				# first attempt (UTC) that writes this file, and the file time
				first=$(awk -F '\t' -v p="$p" '$1 == p { print $2; exit }' "$T/dropt")
				fa=""; [ -n "$first" ] && fa=$(date -j -u -f '%Y-%m-%d %H:%M:%S' "$first" +%s 2>/dev/null)
				fm=""; [ -f "$R$p" ] && fm=$(epoch "$R$p")
				new=""; [ -n "$fa" ] && [ -n "$fm" ] && [ "$fm" -ge "$fa" ] && new=1
				if [ -f "$R$p" ] && [ -n "$new" ]; then
					echo "  EXISTS: $p  (changed after the attempt)" >> "$T/f"; echo "$(when "$R$p")  $p" >> "$T/exists"
				elif [ -f "$R$p" ]; then
					echo "  exists, but not changed since the attempt (or its time is unknown): $p" >> "$T/f"
					echo "$(when "$R$p")  $p  (not changed since the first attempt${first:+ $first UTC} - may be the original file)" >> "$T/existold"
				else
					echo "  not present now (never created, or removed since): $p" >> "$T/f"
				fi
				u=$(printf '%s\n' "$p" | sed -n -e 's|^/var/netscaler/logon/|/logon/|p' \
					-e 's|^/netscaler/ns_gui/|/|p' -e 's|^/var/netscaler/gui/|/|p')
				[ -n "$u" ] || continue
				# "GET /url HTTP/1.1" status size - count statuses. A 2xx only
				# counts if it came after the first attempt: the same name may
				# have been served long before (an old file, another admin).
				awk -v u="$u" -v first="$first" "$AWKTIME"'
					BEGIN { fa = -1; if (first != "") fa = secs(substr(first, 1, 4) + 0, substr(first, 6, 2) + 0,
						substr(first, 9, 2) + 0, substr(first, 12, 2) + 0, substr(first, 15, 2) + 0, substr(first, 18, 2) + 0) }
					match($0, /"[A-Z]+ [^ "]+ [^"]*" [0-9]+ [0-9-]+/) {
						split(substr($0, RSTART, RLENGTH), a, " "); path = a[2]; sub(/\?.*/, "", path)
						if (path != u) next
						if (!(a[4] in n)) order[++k] = a[4]
						n[a[4]]++
						if (a[4] ~ /^2/) { d = ""; t = -1
							if (match($0, /\[[0-9]+\/[A-Za-z]+\/[0-9]+:[0-9]+:[0-9]+:[0-9]+ [-+][0-9]+\]/)) {
								d = substr($0, RSTART + 1, RLENGTH - 2); split(d, x, /[\/: ]/)
								off = substr(x[7], 2, 2) * 60 + substr(x[7], 4, 2); if (substr(x[7], 1, 1) == "-") off = -off
								if (mon(x[2]) >= 1) t = secs(x[3] + 0, mon(x[2]), x[1] + 0, x[4] + 0, x[5] + 0, x[6] + 0) - off * 60
							}
							line = d "  " $1 "  status " a[4] ", " a[5] " bytes  " u
							if (fa < 0 || t < 0 || t == fa) print "UNK\t" line
							else if (t > fa) print "DL\t" line
							else old++
						}
					}
					END { if (k) { s = ""; for (i = 1; i <= k; i++) s = s (i > 1 ? ", " : "") "status " order[i] " x" n[order[i]]
						print "SUM\t    web requests for " u ": " s (old ? " (" old " success(es) BEFORE the first attempt - not from this attack)" : "") }
						else print "SUM\t    no web requests for " u " in the access logs still on the box" }' "$T/hits" > "$T/req"
				awk 'sub(/^SUM\t/, "")' "$T/req" >> "$T/f"
				# served after the attempt: proof only if the file is gone now or was
				# written by the attack - an untouched existing file is always served
				if [ -f "$R$p" ] && [ -z "$new" ]; then awk 'sub(/^DL\t/, "")' "$T/req" >> "$T/dlunk"
				else awk 'sub(/^DL\t/, "")' "$T/req" >> "$T/dl"; fi
				awk 'sub(/^UNK\t/, "")' "$T/req" >> "$T/dlunk"
			done < "$T/drop"
		fi
		# log reflection (Lupovis): the injection only greps a tagged script from
		# the access log and pipes it to sh - show the staged script for each tag
		sed -e 's/\${IFS[^}]*}/ /g' -e 's/\$IFS/ /g' "$T/att" | cut -f3 | grep 'grep.*/var/log/htt' |
			sed -E 's/.*grep[[:space:]]+//; s/[[:space:]]*\/var\/log\/htt.*//; s/["'"'"'\\{}]//g; s/[[:space:]]//g; s/:$//' |
			grep -E '^[A-Za-z0-9_-]{2,32}$' | sort -u > "$T/tags"
		: > "$T/staged"
		if [ -s "$T/tags" ]; then
			while IFS= read -r tg; do alogs | grep -F "\"$tg:" | sed "s|^|$tg	|"; done < "$T/tags" > "$T/staged"
			if [ -s "$T/staged" ]; then
				echo "Payload read from the access log (log reflection) - staged script for each tag:" >> "$T/f"
				awk -F '\t' 'n[$1]++ < 3 { print "  [" $1 "] " substr($0, length($1) + 2) }' "$T/staged" | redact | cut -c1-300 >> "$T/f"
			else
				echo "Payload read from the access log (log reflection, tag $(tr '\n' ' ' < "$T/tags" | sed 's/ $//')) - the staged script is not in the access logs still on the box: search your syslog / SIEM" >> "$T/f"
			fi
		fi
		# download / callback addresses in the payloads, also in staged scripts
		{ cut -f3 "$T/att"; cut -f2- "$T/staged"; } | grep -oE 'https?://[^ `;$|"<>'"'"'()]+|(^|[^0-9./])[0-9]{1,3}(\.[0-9]{1,3}){3}:[0-9]+[^ `;$|"<>'"'"'(){]*' |
			sed 's|^[^0-9h]||' | sort -u > "$T/url"
		if [ -s "$T/url" ]; then
			echo "Check firewall logs for connections from the NetScaler to:" >> "$T/f"
			sed 's/^/  /' "$T/url" >> "$T/f"
		fi
		# Everything else these IPs did on the web server (recon, downloads)
		cut -f1 "$T/att" | grep -vE '^(\?|no IP logged)$' | sort -u > "$T/ips"
		if [ -s "$T/ips" ]; then
			alogs | awk '
				NR == FNR { want[$1] = 1; order[++k] = $1; next }
				($1 in want) && match($0, /"[A-Z]+ [^ "]+ [^"]*" [0-9]+ [0-9-]+/) {
					split(substr($0, RSTART, RLENGTH), a, " "); ip = $1; st = a[4]; path = a[2]; sub(/\?.*/, "", path)
					n[ip]++; if (!((ip, st) in c)) sts[ip] = sts[ip] " " st; c[ip, st]++
					if (st ~ /^2/ && !((ip, path) in ok)) { ok[ip, path] = 1; if (m[ip]++ < 5) oks[ip] = oks[ip] "\n    " st " " path }
				}
				END { for (i = 1; i <= k; i++) { ip = order[i]; if (!n[ip]) continue
					j = split(substr(sts[ip], 2), L, " "); s = ""
					for (x = 1; x <= j; x++) s = s (x > 1 ? ", " : "") L[x] " x" c[ip, L[x]]
					printf "  %-16s %d request(s): %s%s%s\n", ip, n[ip], s, (m[ip] ? "\n    answered 2xx (login page loads and login posts are normal, anything else is not):" : ""), oks[ip]
					if (m[ip] > 5) printf "    ... %d more\n", m[ip] - 5 } }' "$T/ips" - > "$T/web"
			if [ -s "$T/web" ]; then
				echo "Web requests from these IPs (access logs still on the box):" >> "$T/f"
				cat "$T/web" >> "$T/f"
			fi
		fi
		finding ATTEMPT "Shell commands sent in the VPN login name (command injection)" "$T/f"
		finding COMPROMISE "A file the attackers tried to create EXISTS - the attack may have worked" "$T/exists"
		finding COMPROMISE "A file the attackers tried to create was served (2xx) AFTER the attempt - the attack probably worked; check size and client" "$T/dl"
		finding REVIEW "A file the attackers tried to create was served (2xx), but it may be the original file or the times could not be compared - check size and time" "$T/dlunk"
		finding REVIEW "A file the attackers tried to write exists, but was not changed since the attempt (or its time is unknown)" "$T/existold"
	fi
) || { echo "[SKIPPED] check 2 (Shell commands injected through the VPN login (2026 attacks)) stopped with an error (exit $?)"; echo SKIPPED >> "$T/count"; }

# --- 2b. Injected commands copied into /var/log/messages ------------------
(
	# The vulnerable daily check also reads /var/log/messages, so the payload
	# text lands there too. Admin CLI commands (shell_command=) are not attacks,
	# and copies of ns.log lines (some boxes log those here too) are in check 2.
	logs messages | grep -v 'shell_command=' | grep -v -E -- '-PPE-[0-9]+ : default ' |
		grep -E 'died[[:space:]]+NSPPE[[:space:]]*(;|%3B)|missed too many heartbeats[^"]*(;|%3B)|\$\{IFS\}|%24%7BIFS%7D' |
		cut -c1-200 > "$T/m"
	# Elastic rule: any pitboss packet-engine message with a shell character,
	# also URL-encoded (hand-written variants like "NSPPE&&id"). Login lines are
	# check 2's; ordinary watchdog messages have no shell characters.
	{ logs; logs messages; } | grep -v 'shell_command=' | grep -iE 'pitboss.*(nsppe|ppe|packet.*engine|core)' |
		grep -iE ';|`|\$\(|&&|\|\||%3b|%60|%7c|%24%28|%26%26|%3e|%3c' |
		grep -v -E 'LOGIN_FAILED|sending login req to aaad|AAAD RESP|Authentication is rejected' |
		grep -v -F -f "$T/m" | cut -c1-200 >> "$T/m"
	awk '!seen[$0]++' "$T/m" > "$T/m2"; mv "$T/m2" "$T/m"
	head -10 "$T/m" > "$T/f"
	n=$(wc -l < "$T/m" | tr -d ' '); [ "$n" -gt 10 ] && echo "... $((n - 10)) more" >> "$T/f"
	finding ATTEMPT "Injected commands in fake packet engine messages (/var/log/messages, ns.log)" "$T/f"
) || { echo "[SKIPPED] check 2b (Injected commands in /var/log/messages) stopped with an error (exit $?)"; echo SKIPPED >> "$T/count"; }

# --- 3. Blocked path-traversal probes carrying commands --------------------
(
	logs | grep 'Path traversal detected' | grep -iE 'curl|wget|%3b|;|\|' |
	awk '{ ip = "?"; if (match($0, /Source: [0-9a-fA-F.:]+:[0-9]+/)) { ip = substr($0, RSTART + 8, RLENGTH - 8); sub(/:[0-9]+$/, "", ip) }
		n[ip]++ } END { for (ip in n) printf "%-16s %d probe(s), blocked by the NetScaler\n", ip, n[ip] }' | sort > "$T/f"
	finding ATTEMPT "Path-traversal probes carrying commands (blocked)" "$T/f"
) || { echo "[SKIPPED] check 3 (Blocked path-traversal probes carrying commands) stopped with an error (exit $?)"; echo SKIPPED >> "$T/count"; }

# --- 4. Web shells ---------------------------------------------------------
(
	# shellcheck disable=SC2046
	set -- $(dirs "$WEB")
	: > "$T/f"
	if [ $# -gt 0 ]; then
		# Apache and PHP match these case-insensitively (x.PHP, <?PHP)
		find "$@" -type f \( -iname '*.php' -o -iname '*.php?' -o -iname '*.phtml' -o -iname '*.pl' \
			-o -iname '*.py' -o -iname '*.sh' \) ! -path '*/admin_ui/*' ! -name 'eula_upgrade.pl' 2>>"$E" | list > "$T/f"
		find "$@" -type f -exec grep -liIE '<\?(php|=)' {} + 2>>"$E" | grep -v -i -e '/admin_ui/' -e '\.php$' | list >> "$T/f"
	fi
	# webshell calls where no PHP or scripts belong (renamed .ctxs.receiver copies):
	# passthru() fed from request input. NSC_TASS is a stock cookie name - a
	# file that only mentions it needs a look, nothing more.
	: > "$T/f2"
	# shellcheck disable=SC2046
	set -- $(dirs "/var/netscaler/logon/LogonPoint/custom /var/vpn")
	[ $# -gt 0 ] && find "$@" -type f -exec grep -lE 'passthru[[:space:]]*\([^)]*\$_(GET|POST|REQUEST|COOKIE|SERVER)' {} + 2>>"$E" | list >> "$T/f"
	[ $# -gt 0 ] && find "$@" -type f -exec grep -l 'NSC_TASS' {} + 2>>"$E" | list | sed 's/$/  (mentions the NSC_TASS cookie - stock name, but used by the .ctxs.receiver web shell)/' > "$T/f2"
	sort -u -o "$T/f" "$T/f"
	# Was it used? Requests for each file in the access logs (method, status,
	# source, first and last time) - a 404 does not prove it did not run, a
	# web shell may answer 404 on purpose. One-line shells that call a request
	# parameter as a function (array_filter / call_user_func ... with $_POST)
	# are marked (field cases: uiareas/*/gnuplot.php, viewads.php).
	if [ -s "$T/f" ]; then
		sed 's/^[^ ]* [^ ]*  //' "$T/f" | sed -n -e 's|^/var/netscaler/logon/|/logon/|p' -e 's|^/netscaler/ns_gui/|/|p' \
			-e 's|^/var/netscaler/gui/|/|p' -e 's|^/var/vpn/|/vpn/|p' | sort -u > "$T/wsurl"
		alogs | awk 'NR == FNR { want[$0] = 1; o[++k] = $0; next }
			match($0, /"[A-Z]+ [^ "]+ [^"]*" [0-9]+/) { split(substr($0, RSTART + 1, RLENGTH - 1), a, " "); p = a[2]; sub(/\?.*/, "", p)
				if (!(p in want)) next
				d = ""; if (match($0, /\[[0-9]+\/[A-Za-z]+\/[0-9]+:[0-9:]+/)) d = substr($0, RSTART + 1, RLENGTH - 1)
				n[p]++; if (!(p in f)) f[p] = d; l[p] = d; ms = a[1] " " a[4]
				if (!((p, ms) in c)) mo[p] = mo[p] (mo[p] != "" ? ", " : "") ms; c[p, ms]++
				if (!((p, $1) in ip) && ni[p]++ < 5) { ip[p, $1] = 1; ips[p] = ips[p] (ips[p] != "" ? ", " : "") $1 } }
			END { for (i = 1; i <= k; i++) { p = o[i]
				if (!n[p]) { print "  no requests for " p " in the access logs still on the box"; continue }
				printf "  %d request(s) for %s (%s), %s .. %s, from %s%s\n", n[p], p, mo[p], f[p], l[p], ips[p], (ni[p] > 5 ? " and more" : "") } }' "$T/wsurl" - > "$T/wsreq"
		while IFS= read -r l; do
			x=$(printf '%s\n' "$l" | sed 's/^[^ ]* [^ ]*  //')
			if [ -f "$R$x" ] && grep -qE '(array_(filter|map|walk)|call_user_func(_array)?|usort|uasort|register_shutdown_function)[[:space:]]*\(' "$R$x" 2>/dev/null &&
			   grep -qE '\$_(POST|GET|REQUEST|COOKIE)' "$R$x" 2>/dev/null; then
				printf '%s  (calls a request parameter as a function - a web shell)\n' "$l"
			else printf '%s\n' "$l"; fi
		done < "$T/f" > "$T/f9"
		mv "$T/f9" "$T/f"
		[ -s "$T/wsreq" ] && { echo "web requests for these files (count, method and status, first .. last, source) - a 404 does not"; echo "prove it failed: web shells often answer 404 on purpose:"; cat "$T/wsreq"; } >> "$T/f"
	fi
	finding COMPROMISE "Script or PHP code in a web folder (possible web shell)" "$T/f"
	finding REVIEW "Files in custom theme / VPN folders that read the NSC_TASS cookie" "$T/f2"
) || { echo "[SKIPPED] check 4 (Web shells) stopped with an error (exit $?)"; echo SKIPPED >> "$T/count"; }

# --- 5. Files the web server created outside the bookmark store ------------
(
	# shellcheck disable=SC2046
	set -- $(dirs "/var/netscaler/logon /var/netscaler/gui /netscaler/ns_gui")
	: > "$T/f"
	[ $# -gt 0 ] && find "$@" -type f -user nobody 2>>"$E" | list > "$T/f"
	finding COMPROMISE "Files owned by 'nobody' in web folders (written by the web server)" "$T/f"
) || { echo "[SKIPPED] check 5 (Files the web server created outside the bookmark store) stopped with an error (exit $?)"; echo SKIPPED >> "$T/count"; }

# --- 6. Hidden files in web folders ----------------------------------------
(
	# shellcheck disable=SC2046
	set -- $(dirs "$WEB")
	: > "$T/f"
	: > "$T/f2"
	if [ $# -gt 0 ]; then
		# hidden files, folders and symlinks (a stock box has none here but the
		# admin GUI .htaccess); a hidden link into the config folder serves the
		# config or keys over the web
		find "$@" -name '.*' ! -name . \( -type f -o -type d -o -type l \) ! -path '*/admin_ui/*' \
			! -name '*.receiver' ! -name '*.receiver.*' ! -name '.local_journal' 2>>"$E" | while IFS= read -r f; do
			if [ -L "$f" ]; then
				t=$(ls -ld "$f" 2>/dev/null | sed 's/.* -> //')
				case "$t" in */nsconfig*|*/flash/*|*/etc/*|*/var/log*) printf '%s\n' "$f" >&3 ;; esac
				printf '%s  %s  (link to %s)\n' "$(when "$f")" "$(shown "${f#$R}")" "$t"
			elif [ -d "$f" ]; then printf '%s  %s/  (hidden folder)\n' "$(when "$f")" "$(shown "${f#$R}")"
			else printf '%s  %s\n' "$(when "$f")" "$(shown "${f#$R}")"; fi
		done 3>"$T/hl" | sort > "$T/f"
		# published web shell names (GreyNoise; SpiderLabs: LogonPoint/.local_journal;
		# Poppelgaard checker 1.10: .slap.receiver of the SAML-attack kit; Huntback.io:
		# randomly named *.receiver copies - stock has only folders named "receiver")
		find "$@" -type f \( -name '*.receiver' -o -name '*.receiver.*' -o -name '.local_journal' \) 2>>"$E" | list > "$T/f2"
	fi
	[ -s "$T/hl" ] && list < "$T/hl" | sed 's/$/  (hidden link into the config, logs or system folders)/' >> "$T/f2"
	finding COMPROMISE "Known web shell files (*.receiver such as .ctxs.receiver, .slap.receiver; .local_journal - 2026 attacks) or hidden links into the config" "$T/f2"
	finding REVIEW "Hidden files in web folders" "$T/f"
) || { echo "[SKIPPED] check 6 (Hidden files in web folders) stopped with an error (exit $?)"; echo SKIPPED >> "$T/count"; }

# --- 7. Credential stealers in login-page JavaScript / HTML ----------------
(
	# shellcheck disable=SC2046
	set -- $(dirs "/var/netscaler/logon /netscaler/ns_gui/vpn /var/netscaler/gui/vpn")
	: > "$T/f"
	if [ $# -gt 0 ]; then
		find "$@" -type f -name '*.js' ! -path '*/localization/*' ! -name 'strings*' ! -name '*culture*' 2>>"$E" |
		while IFS= read -r f; do
			# Whole file, not just the end: take every external URL with 300
			# characters of context and flag it only if a capture/send primitive
			# sits next to it. Stock Citrix code talks to localhost or relative
			# paths; libraries mention w3.org namespace URLs.
			# RS=\001 makes the whole file one record, so a call split over
			# several lines is still seen together with its URL.
			# URLs with a scheme (https://host) and protocol-relative ones in
			# quotes ("//host.tld/...")
			host=$(LC_ALL=C awk -v q="'" 'BEGIN { RS = "\001"; re = "(https?:\\/\\/|[\"" q "`]\\/\\/)[A-Za-z0-9.-]+" } {
				rest = $0; off = 0
				while (match(rest, re)) {
					pos = off + RSTART; len = RLENGTH
					h = tolower(substr($0, pos, len)); sub(/^(https?:)?[^\/]*\/\//, "", h)
					if (h !~ /\./ && h != "localhost") { off = pos + len - 1; rest = substr($0, off + 1); continue }
					off = pos + len - 1; rest = substr($0, off + 1)
					if (h ~ /^(localhost|127\.0\.0\.1|(www\.)?w3\.org)$/) continue
					st = pos - 300; if (st < 1) st = 1
					ctx = tolower(substr($0, st, len + 600))
					if (ctx ~ /passw|atob\(|btoa\(|sendbeacon|new image|fetch\(|xmlhttprequest|\.src *=/) { print h; exit }
				}
			}' "$f" 2>>"$E")
			if [ -n "$host" ]; then
				printf '%s  %s  (sends data to %s - open the file and search for it)\n' "$(when "$f")" "${f#$R}" "$host"
			fi
		done > "$T/f"
		# a <script ... src=http...> tag, also split over several lines
		find "$@" -type f \( -name '*.html' -o -name '*.htm' \) -exec awk -v q="'" '
			BEGIN { RS = "\001"; re = "<[Ss][Cc][Rr][Ii][Pp][Tt][^>]+[Ss][Rr][Cc][[:space:]]*=[[:space:]]*[\"" q "]?(https?:)?//" }
			$0 ~ re { print FILENAME }' {} + 2>>"$E" | list |
			sed 's/$/  (loads a script from an external site)/' >> "$T/f"
	fi
	finding REVIEW "Login page code that may steal passwords - open these files and look" "$T/f"
) || { echo "[SKIPPED] check 7 (Credential stealers in login-page JavaScript / HTML) stopped with an error (exit $?)"; echo SKIPPED >> "$T/count"; }

# --- 8. Unknown setuid/setgid programs -------------------------------------
(
	: > "$T/f"
	# shellcheck disable=SC2046
	set -- $(dirs "/ /var /flash")
	# a setuid/setgid bit only matters on a file that can be executed
	[ $# -gt 0 ] && find "$@" -xdev -type f \( -perm -4000 -o -perm -2000 \) \( -perm -0100 -o -perm -0010 -o -perm -0001 \) 2>>"$E" |
		sed "s|^$R||" | sort -u |
		grep -v -E '^/(bin|sbin|usr/bin|usr/sbin|usr/libexec|usr/local/bin|usr/local/sbin)/|^/netscaler/(ping6?|traceroute6?)$|^/var/configd_devno$' |
		while IFS= read -r f; do
			# NetScaler data files that carry these bits: only a program there counts
			case "$f" in /var/nslog/nslog.nextfile|/var/nslog/newnslog*|/var/run/*.pid)
				case "$f" in /var/nslog/*/*|/var/run/*/*) ;; *)
					h=$(head -c 4 "$R$f" 2>/dev/null | tr -d '\177')
					[ "$h" = ELF ] || [ "$(head -c 2 "$R$f" 2>/dev/null)" = '#!' ] || continue ;;
				esac ;;
			esac
			printf '%s  %s\n' "$(when "$R$f")" "$f"
		done > "$T/f"
	finding COMPROMISE "Unknown setuid/setgid programs (possible root backdoor)" "$T/f"
	# The system folders are skipped above because they hold the standard ones.
	# They are rebuilt from the firmware at every boot: a setuid/setgid program
	# there that changed after the boot is COMPROMISE. One that is not part of
	# standard FreeBSD is only REVIEW - NetScaler may add its own; compare with
	# a clean box on the same build.
	: > "$T/f2"; : > "$T/f3"
	[ -n "$bs" ] && touch -t "$(date -r $((bs + 900)) +%Y%m%d%H%M.%S)" "$T/booted" 2>/dev/null
	# shellcheck disable=SC2046
	set -- $(dirs "/bin /sbin /usr/bin /usr/sbin /usr/libexec /usr/local/bin /usr/local/sbin")
	# any depth; the change time (ctime) - touch can set the modification time back
	[ $# -gt 0 ] && find "$@" -type f \( -perm -4000 -o -perm -2000 \) 2>>"$E" | while IFS= read -r f; do
		if [ -f "$T/booted" ] && [ -n "$(find "$f" -cnewer "$T/booted" 2>/dev/null)" ]; then
			printf '%s  %s  (changed after the last boot)\n' "$(when "$f")" "${f#$R}" >> "$T/f3"
		else
			case "${f##*/}" in
			at|atq|atrm|batch|chfn|chpass|chsh|crontab|lock|login|lpq|lpr|lprm|opieinfo|opiepasswd|passwd|quota|\
			rlogin|rsh|su|yppasswd|ypchfn|ypchpass|ypchsh|rcp|ping|ping6|shutdown|poweroff|mksnap_ffs|authpf|ppp|\
			timedc|traceroute|traceroute6|trpt|ssh-keysign|ulog-helper|dma|dma-mbox-create|sendmail|fstat|netstat|\
			wall|write|btsockstat|lpc|procstat|w|top|dmesg|iostat|vmstat|systat|pstat|swapinfo|sockstat|ipcs|kgdb) ;;
			# shells and interpreters: check 14 reports those as COMPROMISE
			sh|bash|dash|csh|tcsh|ksh|zsh|python*|perl*|php*|nc|busybox) ;;
			*) printf '%s  %s\n' "$(when "$f")" "${f#$R}" >> "$T/f2" ;;
			esac
		fi
	done
	finding COMPROMISE "Setuid/setgid program in a system folder changed after the last boot (folders come from the firmware)" "$T/f3"
	finding REVIEW "Setuid/setgid programs in system folders that are not part of standard FreeBSD - compare with a clean box" "$T/f2"
) || { echo "[SKIPPED] check 8 (Unknown setuid/setgid programs) stopped with an error (exit $?)"; echo SKIPPED >> "$T/count"; }

# --- 9. User crontabs ------------------------------------------------------
(
	: > "$T/f"
	[ -d "$R/var/cron/tabs" ] && find "$R/var/cron/tabs" -type f 2>>"$E" | list > "$T/f"
	# system crontab lines that download from anywhere but the box itself
	[ -f "$R/etc/crontab" ] && grep -nE 'curl|wget|fetch[[:space:]]' "$R/etc/crontab" 2>>"$E" | grep -v '^[0-9]*:[[:space:]]*#' |
		# every download command on the line counts: one to localhost does not
		# hide another one to the internet
		awk '{ keep = 0; n = split($0, seg, /;|&&|\|/)
			for (i = 1; i <= n; i++) { x = seg[i]; if (x !~ /(curl|wget|fetch)/) continue
				# every argument that names a host (URL or host.tld/...) counts;
				# only exactly localhost or a 127.x address is the box itself
				# only the arguments after curl/wget/fetch; skip options, the
				# values of -o/-O/-H/-u/-d/-A/-e/-T/--output, paths, redirects.
				# Any other word names a host - also without a dot (c2/x,
				# a decimal IP); only localhost, 127.x and ::1 are the box itself.
				m = split(x, a, /[ \t"\047]+/); on = ""; skip = 0
				for (j = 1; j <= m; j++) { h = a[j]; if (h == "") continue
					if (on == "") { if (h ~ /(^|\/)(curl|wget|fetch)$/) { on = h; sub(/.*\//, "", on) } continue }
					if (skip) { skip = 0; continue }
					# options with a value: curl -o (not -O, it takes none),
					# wget -O / -o, fetch -o; -H -u -d -A -e -T for all
					v = (on == "curl") ? "o" : (on == "wget") ? "oO" : "o"
					if (h ~ /^-([HudAeTU]|-output|-header|-user|-data|-referer|-output-document)$/ ||
					    (h ~ /^-[a-zA-Z]*[oO]$/ && index(v, substr(h, length(h))))) { skip = 1; continue }
					if (h ~ /^-/ || h ~ /^\// || h ~ /[<>&]/) continue
					sub(/^[a-z]+:\/\//, "", h); sub(/^[^@\/]*@/, "", h); sub(/^\[/, "", h); sub(/\].*/, "", h)
					if (h !~ /^::1$/) sub(/[\/:].*/, "", h)
					if (h == "") continue
					if (h !~ /^(localhost|127[.][0-9]+[.][0-9]+[.][0-9]+|::1)$/) keep = 1 } }
			if (keep) print }' |
		redact | sed 's|^|/etc/crontab:|' >> "$T/f"
	finding REVIEW "Crontabs that run user jobs or downloads (attackers use these to come back)" "$T/f"
	# user cron jobs that delete or empty logs, shell history or web files:
	# trace wiping (Beazley). COMPROMISE only for a real wipe: emptying a log
	# (": >", "cat /dev/null >", truncate, a bare "> log"), rm of the logs
	# nshunt reads or of shell history, or find -delete / -exec rm on a log
	# folder without an age or name filter. A job writing its own output to a
	# log ("cmd > /var/log/x.log") and filtered clean-up only need a look.
	# NetScaler's own jobs live in /etc/crontab and are not looked at here.
	: > "$T/f2"; : > "$T/f7"; : > "$T/f8"
	[ -d "$R/var/cron/tabs" ] && for t in "$R"/var/cron/tabs/*; do
		[ -f "$t" ] || continue
		grep -nE -v '^[[:space:]]*(#|$)' "$t" 2>>"$E" |
			grep -E '(rm[[:space:]]+-|rm[[:space:]]+/|truncate|find[^|;]*-delete|find[^|;]*-exec[[:space:]]+rm|>[[:space:]]*/var/(log|nslog|core)|cat[[:space:]]+/dev/null[[:space:]]*>)' |
			grep -E '/var/log|/var/nslog|/var/core|history|/var/netscaler/logon|/netscaler/ns_gui|/var/vpn' |
			awk -v t="${t#$R}" '
			{ line = $0; c = $0; sub(/^[0-9]+:/, "", c); sub(/^[[:space:]]*@[a-z]+[[:space:]]+/, "", c)
				if (c !~ /^[[:space:]]*@/) sub(/^[[:space:]]*([^[:space:]]+[[:space:]]+){5}/, "", c)
				lv = 1; n = split(c, seg, /;|&&|\|\||\|/)
				for (i = 1; i <= n; i++) { x = seg[i]; sub(/^[[:space:]]+/, "", x)
					L = "/var/log/(ns[.]log|httpaccess|httperror|messages|sh[.]log|bash[.]log|cli[.]log|auth[.]log|notice[.]log)|/var/nslog|history"
					if (x ~ /^(:|true|cat[[:space:]]+\/dev\/null|echo[[:space:]]+-n[[:space:]]*("")?)?[[:space:]]*>[[:space:]]*\/var\/(log|nslog)/ || x ~ /^truncate[[:space:]]/) lv = 2
					else if (x ~ /^rm[[:space:]]/ && x ~ L) lv = 2
					else if (x ~ /^find[[:space:]]/ && x ~ /-delete|-exec[[:space:]]+rm/ && x ~ /\/var\/(log|nslog)|history/ && x !~ /-(m|a|c)(time|min)|-newer|-name|-iname|-size/) lv = 2 }
				print lv "\t" t ":" line }' | redact | cut -c1-200
	done > "$T/f8"
	awk 'sub(/^2\t/, "")' "$T/f8" > "$T/f2"; awk 'sub(/^1\t/, "")' "$T/f8" > "$T/f7"
	finding REVIEW "User cron jobs that write to or clean up logs, history or web files - check that they are yours" "$T/f7"
	finding COMPROMISE "User cron jobs that delete or empty logs and files (wiping traces)" "$T/f2"
) || { echo "[SKIPPED] check 9 (User crontabs) stopped with an error (exit $?)"; echo SKIPPED >> "$T/count"; }

# --- 10. Unknown programs in temp folders ----------------------------------
(
	# shellcheck disable=SC2046
	set -- $(dirs "/tmp /var/tmp /var/nstmp")
	: > "$T/f"; : > "$T/f3"
	: > "$T/tmpf"
	# cilog <file>: a CodeIgniter log - line 1 is exactly the guard block
	# "<?php defined('BASEPATH') OR exit('...'); ?>" and no PHP block follows
	cilog() { head -1 "$1" 2>/dev/null | grep -qE "^<\?php[[:space:]]+defined\([\"'](BASEPATH|SYSPATH)[\"']\)[[:space:]]+(OR|or|\|\|)[[:space:]]+(exit|die)\([^()]*\);?[[:space:]]*\?>[[:space:]]*\$" &&
		! tail -n +2 "$1" 2>/dev/null | grep -q '<?'; }
	# Every file is checked for loader / web shell code first; the allowlists
	# below only shorten the REVIEW list (an attacker can use those names too).
	[ $# -gt 0 ] && find "$@" -type f \( -perm -0100 -o -name '*.so' -o -name '*.php' -o -name '*.pl' -o -name '*.py' \) 2>>"$E" |
		sed "s|^$R||" > "$T/tmpf"
	while IFS= read -r f; do
		# The admin GUI (CodeIgniter) logs to log-YYYY-MM-DD.php files that start
		# with a "no direct access" guard - a log, not a program, even when it
		# recorded an attack payload - but only a guard line followed by plain log
		# lines: a second "<?" block after it is code, not a log entry
		case "${f##*/}" in log-[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9].php) cilog "$R$f" && continue ;; esac
		# Code run from a decoded payload or from web request input: a web
		# shell or loader. A bare eval()/exec() call alone proves neither.
		if grep -qE '(eval|exec|assert|system|shell_exec|passthru|popen)[[:space:]]*\([^)]*(base64_decode|b64decode|\$_(GET|POST|REQUEST|COOKIE|SERVER))|(base64_decode|b64decode)[[:space:]]*\([^)]*\$_(GET|POST|REQUEST|COOKIE|SERVER)' "$R$f" 2>/dev/null; then
			printf '%s  %s\n' "$(when "$R$f")" "$f" >> "$T/f3"
		fi
	done < "$T/tmpf"
	grep -v -E '^/var/tmp/(Fortville_Silicom_Intel|Mellanox|par-[^/]*)/|^/var/tmp/sum$|^/var/tmp/ns_system_backup\.pl$|^/tmp/nshunt\.' "$T/tmpf" |
		# IoC scanners you copied there: this script, Citrix's ioc-script, the
		# ctx697096 checker
		grep -v -E '^/(var/)?tmp/(.*/)?(nshunt[^/]*|ioc[-_]script[^/]*|ctx697096_check[^/]*)\.sh$|^/(var/)?tmp/(.*/)?ioc[-_]scanner[^/]*\.(tgz|tar\.gz)$' |
		# NetScaler Console Security Advisory scan scripts
		grep -v -E '^/var/tmp/(CVE-[0-9]{4}-[0-9]+-detection|[a-z_]+_vulnerability_dete[t]?ction)\.py$' |
		while IFS= read -r f; do
			# already reported as COMPROMISE
			[ -f "$T/f3" ] && awk -v f="$f" '{ sub(/^[^ ]+ [^ ]+  /, "") } $0 == f { x = 1 } END { exit !x }' "$T/f3" && continue
			case "${f##*/}" in log-[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9].php)
				if cilog "$R$f"; then
					grep -qE 'base64_decode|b64decode|\$_(GET|POST|REQUEST|COOKIE)' "$R$f" 2>/dev/null &&
						printf '%s  %s  (admin GUI log that recorded web shell / payload text)\n' "$(when "$R$f")" "$f"
					continue
				fi ;;
			esac
			if grep -qE 'eval[[:space:]]*\(|shell_exec[[:space:]]*\(|passthru[[:space:]]*\(|base64_decode[[:space:]]*\(|b64decode[[:space:]]*\(' "$R$f" 2>/dev/null; then
				printf '%s  %s  (runs dynamic code - look at it)\n' "$(when "$R$f")" "$f"
			else
				printf '%s  %s\n' "$(when "$R$f")" "$f"
			fi
		done | sort |
		# many files with the same name pattern (dates, numbers): one line each
		awk 'NF > 3 { note[++nn] = $0; next }
			{ k = $3; gsub(/[0-9]/, "#", k); if (!(k in n)) { first[k] = $1 " " $2; order[++m] = k }
			line[k, ++n[k]] = $0; last[k] = $1 " " $2 }
			END { for (i = 1; i <= m; i++) { k = order[i]
				if (n[k] > 3) printf "%s .. %s  %s  (%d files)\n", first[k], last[k], k, n[k]
				else for (j = 1; j <= n[k]; j++) print line[k, j] }
				for (i = 1; i <= nn; i++) print note[i] }' > "$T/f"
	finding REVIEW "Programs in temp folders" "$T/f"
	[ -f "$T/f3" ] && sort -o "$T/f3" "$T/f3"
	finding COMPROMISE "Scripts in temp folders that run decoded payloads or web request input (loader / web shell)" "$T/f3"
) || { echo "[SKIPPED] check 10 (Unknown programs in temp folders) stopped with an error (exit $?)"; echo SKIPPED >> "$T/count"; }

# --- 11. Web server config: PHP handlers and aliases (WHIPSHOT) ------------
(
	# the main configs plus files they pull in with Include / IncludeOptional
	: > "$T/confs"
	for c in /etc/httpd.conf /flash/nsconfig/httpd.conf /nsconfig/httpd.conf; do
		[ -f "$R$c" ] || continue
		# /nsconfig is normally a link to /flash/nsconfig: read it once
		[ "$c" = /nsconfig/httpd.conf ] && [ -f "$R/flash/nsconfig/httpd.conf" ] && continue
		printf '%s\n' "$c" >> "$T/confs"
	done
	# follow Include / IncludeOptional through included files too: absolute or
	# relative to ServerRoot (stock "/etc"), globs, and directories (all files
	# in them); a file already in the list is not read again (loops stop)
	sroot=$(sed -n -E 's/^[[:space:]]*ServerRoot[[:space:]]+"?([^"[:space:]]+)"?.*/\1/p' "$R/etc/httpd.conf" 2>/dev/null | head -1)
	[ -n "$sroot" ] || sroot=/etc
	: > "$T/read"
	while :; do
		: > "$T/inc"
		while IFS= read -r c; do
			grep -qxF "$c" "$T/read" && continue
			printf '%s\n' "$c" >> "$T/read"
			sed -n -E 's/^[[:space:]]*[Ii]nclude([Oo]ptional)?[[:space:]]+"?([^"[:space:]]+)"?.*/\2/p' "$R$c" 2>>"$E" |
				while IFS= read -r inc; do
					case "$inc" in /*) ;; *) inc="$sroot/$inc" ;; esac
					for x in "$R"$inc; do
						if [ -d "$x" ]; then for y in "$x"/*; do [ -f "$y" ] && printf '%s\n' "${y#$R}"; done
						elif [ -f "$x" ]; then printf '%s\n' "${x#$R}"; fi
					done
				done >> "$T/inc"
		done < "$T/confs"
		n0=$(wc -l < "$T/confs"); cat "$T/inc" >> "$T/confs"
		awk '!seen[$0]++' "$T/confs" > "$T/confs2"; mv "$T/confs2" "$T/confs"
		[ "$(wc -l < "$T/confs")" -eq "$n0" ] && break
	done
	while IFS= read -r c; do
		awk -v f="$c" '
			# phponly(<files...> header): its pattern names only php/phtml
			# Accepted: <Files *.php>, <Files *.phtml> and regexes like \.php$,
			# \.(php|phtml)$, ^.+\.php5$ - nothing else (".*" is a catch-all).
			function phponly(s) {
				sub(/^[ \t]*<files(match)?[ \t]+/, "", s); sub(/>[ \t]*$/, "", s); gsub(/["\t ]/, "", s); sub(/^~/, "", s)
				if (s ~ /^\*\.(php[0-9]?|phtml)$/) return 1
				return s ~ /^\^?(\.[*+])?\\\.(php[0-9]?|phtml|\((php[0-9]?|phtml)(\|(php[0-9]?|phtml))*\))\$$/
			}
			{ l = tolower($0) }
			# sections nest (<Files> inside <Directory>): keep a stack
			l ~ /^[ \t]*<(files|filesmatch|location|locationmatch|directory|directorymatch)[ \t>]/ {
				sect = l; head = $0; sub(/^[ \t]+/, "", head); stk[++dep] = sect; hst[dep] = head }
			l ~ /^[ \t]*<\/(files|filesmatch|location|locationmatch|directory|directorymatch)>/ {
				if (dep > 0) dep--; sect = (dep > 0) ? stk[dep] : ""; head = (dep > 0) ? hst[dep] : "" }
			# CGI switched on (Zscaler 16 Oct: "AddHandler cgi-script .pl" appended) -
			# stock NetScaler runs no CGI scripts (its only line is commented out)
			l ~ /^[ \t]*(addhandler|sethandler)[ \t]+"?cgi-script/ { print "HIGH\t" f ":" NR ": " $0 "  (runs scripts as CGI - stock config has this commented out)" }
			# PHP handler for anything but .php/.phtml (e.g. .deb, .sig)
			l ~ /^[ \t]*add(handler|type)[ \t]+"?(application\/x-httpd-php[0-9]?|php[0-9]?-script)"?([ \t]|$)/ {
				for (i = 3; i <= NF; i++) { e = tolower($i); gsub(/"/, "", e)
					if (e !~ /^\.?(php[0-9]?|phtml)$/) { print "HIGH\t" f ":" NR ": " $0 "  (runs non-PHP files as PHP)"; break } }
			}
			# Safe only inside <Files>/<FilesMatch> that names nothing but PHP
			# extensions: "\.(php|deb)$" still leaves "deb" after removing them.
			l ~ /^[ \t]*(sethandler|forcetype)[ \t]+"?(application\/x-httpd-php|php[0-9]?-script)/ &&
			    !(sect ~ /^[ \t]*<files(match)?[ \t]/ && phponly(sect)) {
				print "HIGH\t" f ":" NR ": " $0 (sect != "" ? "  [in " head "]" : "") "  (runs non-PHP files as PHP)" }
			# Alias onto a hidden/.sig/.deb file, or a static URL (.ico, .css, ...)
			# onto a non-static file. Stock aliases (vpns/scripts/...) map like to like.
			# Also: a web asset path (/vpn/media/, /vpn/theme/, ...) mapped into a
			# client script folder (Mandiant). RewriteRule has flags after the target.
			l ~ /^[ \t]*(alias|aliasmatch|scriptalias|scriptaliasmatch|rewriterule)[ \t]/ && NF >= 3 {
				if (l ~ /^[ \t]*rewriterule/) { src = tolower($2); tgt = tolower($3) }
				else { src = tolower($(NF - 1)); tgt = tolower($NF) }
				gsub(/"/, "", src); gsub(/"/, "", tgt)
				if (src ~ /\/vpns?\/(media|theme|themes|images|help|logon|support)\// && tgt ~ /\/vpns?\/scripts\//) {
					print "HIGH\t" f ":" NR ": " $0 "  (maps a web asset path onto a script folder)"; next }
				# Stock config uses RewriteRule to force 404s (".../build.js.gz ->
				# /some-filepath-that-does-not-exist..."), so the static-to-other
				# rule below only applies to Alias lines.
				rw = (l ~ /^[ \t]*rewriterule/)
				base = tgt; sub(/.*\//, "", base)
				if (tgt ~ /\$[0-9]/) { suf = tgt; sub(/.*\$[0-9]+/, "", suf) } else suf = tgt
				# a hidden target only when it is not the same name as the source
				# (Alias /.well-known /var/vpn/.well-known maps like to like)
				sb = src; sub(/\/$/, "", sb); sub(/.*\//, "", sb)
				if ((base ~ /^\./ && base != sb && !(base ~ /^\.well-known$/)) || suf ~ /\.(sig|deb)$/ ||
				    (!rw && src ~ /\.(ico|css|png|gif|js)/ && suf != "" && suf !~ /\.(ico|css|png|gif|js)$/ && (tgt !~ /\$[0-9]/ || suf ~ /^\./)))
					print "HIGH\t" f ":" NR ": " $0 "  (serves a disguised file)"
			}
			# Stock NetScaler ships "php_flag engine off" globally; the attackers
			# flip it to "on" (Unit 42). Inside a section it only needs a look.
			l ~ /^[ \t]*php(_admin)?_(flag|value)[ \t]+engine[ \t]+(on|1|true)/ {
				if (sect == "") print "HIGH\t" f ":" NR ": " $0 "  (PHP switched on for the whole web server - stock config has it off)"
				else print "CHECK\t" f ":" NR ": " $0 "  [in " head "]" }
			l ~ /#[ \t]*(require all denied|php_flag engine off)/ { print "CHECK\t" f ":" NR ": " $0 "  (protection commented out)" }
		' "$R$c" 2>>"$E"
	done < "$T/confs" > "$T/conf"
	# strip only the level prefix: config lines may contain tabs themselves
	awk 'sub(/^HIGH\t/, "")' "$T/conf" > "$T/f"
	awk 'sub(/^CHECK\t/, "")' "$T/conf" > "$T/f2"
	finding COMPROMISE "Web server config changed to run disguised files as PHP (web shell persistence)" "$T/f"
	finding REVIEW "Unusual PHP settings in the web server config - compare with another box on the same build" "$T/f2"
) || { echo "[SKIPPED] check 11 (Web server config) stopped with an error (exit $?)"; echo SKIPPED >> "$T/count"; }

# --- 12. Startup scripts (run at every boot, survive a reboot) -------------
(
	for s in rc.netscaler nsbefore.sh nsafter.sh; do
		c=/flash/nsconfig/$s; [ -f "$R$c" ] || c=/nsconfig/$s; [ -f "$R$c" ] || continue
		grep -nE 'python|base64|b64decode|zlib|nohup|/tmp/\.|chmod[[:space:]]+[^ ]*s|chmod[[:space:]]+0?[2-7][0-7]{3}|x-httpd-php|Alias|curl |wget |fnoc\.dptth|php\.xedni|hs/pmt/rav/|relacsten|tnioPnogoL|gifnocsn' \
			"$R$c" 2>>"$E" | redact | cut -c1-200 | sed "s|^|$c:|"
	done > "$T/f"
	# ns.conf and /etc/rc: only decoders, Python one-liners and reversed paths
	# (fnoc.dptth = httpd.conf, php.xedni = index.php, relacsten = netscaler,
	#  hs/pmt/rav/ = /var/tmp/sh, tnioPnogoL = LogonPoint, gifnocsn = nsconfig)
	for c in /flash/nsconfig/ns.conf /etc/rc; do
		[ -f "$R$c" ] || continue
		grep -niE 'python[0-9.]*[[:space:]]+-c|base64[.](b64|b85)decode|zlib[.]decompress|fnoc[.]dptth|php[.]xedni|relacsten|hs/pmt/rav/|tnioPnogoL|gifnocsn' \
			"$R$c" 2>>"$E" | redact | cut -c1-200 | sed "s|^|$c:|"
	done >> "$T/f"
	finding REVIEW "Startup scripts run loaders, downloads or permission changes at boot" "$T/f"
	# /var/python/bin/customsnmpd is a NetScaler file the attackers modified for
	# persistence (SpiderLabs). Stock it is a 7-line Python entry-point wrapper
	# (import sys / from csnmp.main import main / sys.exit(main())). Download,
	# loader or shell code in it (comments ignored) is COMPROMISE; any other line
	# that is not part of the wrapper is REVIEW - by content, not by date, which
	# can be set back.
	: > "$T/f3"; : > "$T/f4"; c=/var/python/bin/customsnmpd
	if [ -f "$R$c" ]; then
		grep -vE '^[[:space:]]*(#|$)' "$R$c" 2>>"$E" > "$T/snmp"
		if grep -qE 'curl[[:space:]]|wget[[:space:]]|fetch[[:space:]]+-|/dev/tcp/|nc[[:space:]]+-e|https?://[0-9]|/tmp/\.|/var/tmp/\.|(exec|eval)[[:space:]]*\([^)]*(b64decode|decompress|marshal|base64)|urlopen[[:space:]]*\(|urllib|socket\.socket|\.connect[[:space:]]*\(\(|pty\.spawn|subprocess|os\.(system|popen|exec)' "$T/snmp"; then
			printf '%s  %s  (contains download, loader or shell code)\n' "$(when "$R$c")" "$c" > "$T/f3"
		elif grep -vqE '^(#!.*python[0-9.]*|import (sys|re)|from csnmp\.main import main|if __name__ == .__main__.:|[[:space:]]+if sys\.argv\[0\]\.endswith\(.\.exe.\):|[[:space:]]+sys\.argv\[0\] = (sys\.argv\[0\]\[:-4\]|re\.sub\(.*sys\.argv\[0\]\))|[[:space:]]+sys\.exit\(main\(\)\))[[:space:]]*$' "$T/snmp"; then
			printf '%s  %s  (not the stock wrapper - compare with a clean box on the same build)\n' "$(when "$R$c")" "$c" > "$T/f4"
		fi
	fi
	finding COMPROMISE "customsnmpd modified to run attacker code (persistence)" "$T/f3"
	finding REVIEW "customsnmpd differs from the stock wrapper - attackers modified it for persistence" "$T/f4"
	# nsafter.sh runs after every boot (Beazley): writes into the web folders or
	# httpd.conf, setuid chmods and decoders there are persistence
	: > "$T/f2"
	for c in /flash/nsconfig/nsafter.sh /nsconfig/nsafter.sh; do
		[ -f "$R$c" ] || continue
		# a write into the web folders or httpd.conf (cp/mv/ln/install/tee, a
		# redirect, sed -i / perl -i), setuid, decoders - reading is fine
		# The destination decides: the last argument of cp/mv/ln/install, the
		# files of tee and sed -i / perl -i, a redirect target. A backup FROM a
		# web folder is not a write into it.
		awk -v W='(/var/netscaler/logon|/netscaler/ns_gui|/var/vpn|/var/netscaler/gui|httpd[.]conf)' \
			-v O='chmod[[:space:]]+[ug]?[+]?s([[:space:]]|$)|chmod[[:space:]]+0?[4-7][0-7][0-7][0-7][[:space:]]|python[0-9.]*[[:space:]]+-c|b64decode|base64[[:space:]]+-d|(^|[^a-z])nc[[:space:]]+-' '
		/^[[:space:]]*#/ { next }
		# strong: setuid, decoders, nc, or a .php/.sig/.deb/hidden file written into
		# a web folder; weak: other copies into web folders or httpd.conf (the
		# Citrix-documented way to keep customisations across reboots)
		function lvl(t,   b) { if (t !~ W) return 0; b = t; sub(/.*\//, "", b)
			return (b ~ /^\./ || tolower(b) ~ /\.(php[0-9]?|phtml|sig|deb)$/) ? 2 : 1 }
		function up(v) { if (v > hit) hit = v }
		{ hit = (tolower($0) ~ O) ? 2 : 0; n = split($0, seg, /;|&&|\|/)
			for (i = 1; i <= n; i++) { s = seg[i]; k = split(s, w, /[ \t]+/); m = 0
				for (j = 1; j <= k; j++) if (w[j] != "") a[++m] = w[j]
				if (!m) continue
				cmd = a[1]; sub(/.*\//, "", cmd)
				if (cmd ~ /^(cp|mv|ln|install)$/) { for (j = m; j > 1; j--) if (a[j] !~ /^-/) { up(lvl(a[j])); break } }
				if (cmd == "tee") for (j = 2; j <= m; j++) if (a[j] !~ /^-/) up(lvl(a[j]))
				if ((cmd == "sed" || cmd == "perl") && s ~ /[ \t]-[a-z]*i/) for (j = 2; j <= m; j++) up(lvl(a[j]))
				if (match(s, />>?[ \t]*[^ \t]+/)) { t = substr(s, RSTART, RLENGTH); sub(/^>>?[ \t]*/, "", t); gsub(/["\047]/, "", t); up(lvl(t)) }
			}
			if (hit) print hit "\t" FNR ":" $0 }' "$R$c" 2>>"$E" | redact | cut -c1-200 | sed "s|^\([12]\)	|\1	$c:|"
		break
	done > "$T/f2"
	awk 'sub(/^1\t/, "")' "$T/f2" > "$T/f5"; awk 'sub(/^2\t/, "")' "$T/f2" > "$T/f6"
	finding COMPROMISE "nsafter.sh (runs after every boot) sets setuid, decodes payloads or writes scripts / hidden files into web folders" "$T/f6"
	finding REVIEW "nsafter.sh copies files into web folders or httpd.conf at every boot (the documented way to keep customisations - check what it copies)" "$T/f5"
) || { echo "[SKIPPED] check 12 (Startup scripts) stopped with an error (exit $?)"; echo SKIPPED >> "$T/count"; }

# --- 13. Fake .deb packages in web folders (WHIPSHOT disguise) -------------
(
	# shellcheck disable=SC2046
	set -- $(dirs "$WEB")
	: > "$T/f"
	: > "$T/debbad"
	[ $# -gt 0 ] && find "$@" -type f -name '*.deb' 2>>"$E" | while IFS= read -r f; do
		# every real .deb is an ar archive and starts with "!<arch>"; text in its
		# place is a disguised file, an empty or binary one is a damaged package
		[ "$(head -c 7 "$f" 2>>"$E")" = '!<arch>' ] && continue
		if [ -s "$f" ] && grep -qI . "$f" 2>/dev/null; then printf '%s\n' "$f"; else printf '%s\n' "$f" >&3; fi
	done 3>"$T/debbad" | list > "$T/f"
	# Client-package and media folders hold compiled packages and images only
	# (Gotham, Mandiant): a script or PHP code there is a disguised web shell.
	: > "$T/f2"; : > "$T/pkgscript"
	# shellcheck disable=SC2046
	set -- $(dirs "/var/netscaler/gui/vpn/scripts/linux /netscaler/ns_gui/vpn/scripts/linux /var/netscaler/gui/vpns/scripts/vista /var/netscaler/gui/vpns/scripts/mac /netscaler/ns_gui/vpn/media")
	[ $# -gt 0 ] && find "$@" -maxdepth 1 -type f 2>>"$E" | while IFS= read -r f; do
		if [ "$(head -c 2 "$f" 2>>"$E")" = '#!' ] || grep -qIE '<\?(php|=|[[:space:]])|eval[[:space:]]*\(|base64_decode[[:space:]]*\(|shell_exec[[:space:]]*\(' "$f" 2>>"$E"; then
			printf '%s\n' "$f" >&3
		elif [ "$(head -c 7 "$f" 2>>"$E")" != '!<arch>' ] && grep -qI . "$f" 2>>"$E"; then
			case "$f" in *.xml|*.js|*.css|*.html|*.htm|*.json|*.svg|*.map|*.txt) ;; *) printf '%s\n' "$f" ;; esac
		fi
	done 3>"$T/pkgscript" | list | sed 's/$/  (text file among client packages)/' > "$T/f2"
	list < "$T/pkgscript" | sed 's/$/  (script or PHP code in a client-package folder)/' >> "$T/f"
	# PHP appended to a real package still runs once a handler is set: look
	# inside binaries too (these markers do not occur in package data by chance)
	[ $# -gt 0 ] && find "$@" -maxdepth 1 -type f -name '*.deb' -exec env LC_ALL=C grep -la -e '<?php' -e 'shell_exec(' -e 'passthru(' {} + 2>>"$E" |
		list | sed 's/$/  (package with PHP code inside)/' >> "$T/f"
	# .sig files there: a PHP web shell name (nsgclient.sig, <hex>.sig)
	[ $# -gt 0 ] && find "$@" -maxdepth 1 -type f -name '*.sig' 2>>"$E" | list |
		sed 's/$/  (.sig file - WHIPSHOT is served as <name>.sig)/' >> "$T/f2"
	# theme folder: CSS and images are normal, PHP is not
	[ -d "$R/var/vpn/theme" ] && find "$R/var/vpn/theme" -type f -exec grep -lE '<\?php|base64_decode[[:space:]]*\(|shell_exec[[:space:]]*\(' {} + 2>>"$E" | list |
		sed 's/$/  (PHP code in the VPN theme folder)/' >> "$T/f"
	sort -u -o "$T/f" "$T/f"
	finding COMPROMISE "Disguised files in web folders (fake .deb packages, scripts among client packages)" "$T/f"
	finding REVIEW "Unexpected files among the client packages - packages and images are normal, anything else is not" "$T/f2"
	list < "$T/debbad" | sed 's/$/  (empty or damaged package - not an ar archive, no text)/' > "$T/f3"
	finding REVIEW "Damaged .deb packages in web folders (empty or not a package) - restore them; compare with a clean box" "$T/f3"
) || { echo "[SKIPPED] check 13 (Fake .deb packages) stopped with an error (exit $?)"; echo SKIPPED >> "$T/count"; }

# --- 14. Shells / interpreters with setuid or setgid -----------------------
(
	# Check 8 skips the system folders; a setuid /bin/sh hides there.
	# shellcheck disable=SC2046
	set -- $(dirs "/bin /sbin /usr/bin /usr/sbin /usr/libexec /usr/local/bin /usr/local/sbin /netscaler")
	: > "$T/f"
	[ $# -gt 0 ] && find "$@" -type f \( -perm -4000 -o -perm -2000 \) \
		\( -name sh -o -name bash -o -name dash -o -name csh -o -name tcsh -o -name ksh -o -name zsh \
		-o -name 'python*' -o -name 'perl*' -o -name 'php*' -o -name nc -o -name busybox \) 2>>"$E" | list > "$T/f"
	finding COMPROMISE "Shell or interpreter with setuid/setgid bit (anyone running it gets root)" "$T/f"
) || { echo "[SKIPPED] check 14 (setuid shells) stopped with an error (exit $?)"; echo SKIPPED >> "$T/count"; }

# --- 15. SLAPSHOT tunnel (hidden Python backdoor) --------------------------
(
	for p in "$R"/tmp/.uxdport* "$R"/tmp/.uxdlock* "$R"/var/tmp/.uxdport* "$R"/var/tmp/.uxdlock*; do
		if [ -e "$p" ] || [ -L "$p" ]; then printf '%s  %s\n' "$(when "$p")" "${p#$R}"; fi
	done > "$T/f"
	# Running processes only on the live box, not on a copy.
	if [ -z "$R" ]; then
		ps axww -o user= -o pid= -o command= 2>>"$E" |
			awk '$3 ~ /(^|\/)python[0-9.]*$/ && ((/exec *\(/ && /b64decode|base64/) || /uxdport|uxdlock|UXD_IDLE_EXIT/)' |
			cut -c1-200 | sed 's/^/running: /' >> "$T/f"
		# payload process names (Gotham, Arctic Wolf); whole command tokens only
		ps axww -o user= -o pid= -o command= 2>>"$E" |
			awk '{ for (i = 3; i <= NF; i++) if ($i ~ /(^|\/)(lula|update_c[^\/]*\.pl|\.x|nsmon(\.pl)?)$/ || $i == "/var/1.py" || $i ~ /\/xd7h\//) { print; break } }' |
			cut -c1-200 | sed 's/^/running: /' >> "$T/f"
		# SLAPSHOT's idle timer lives in its environment (Mandiant); [X] keeps
		# this grep from matching itself
		ps axeww 2>/dev/null | grep 'U[X]D_IDLE_EXIT' | cut -c1-160 | sed 's/^/running: /' >> "$T/f"
		# nsmon implant: Perl listening on a TCP port 41000-41999 (Arctic Wolf)
		sockstat -4l 2>/dev/null | awk '$2 ~ /^perl/ && $6 ~ /:41[0-9][0-9][0-9]$/' | sed 's/^/listening: /' >> "$T/f"
		# SAML-attack kit (Poppelgaard checker 1.10): slapshot.py, whipd.py, .slap agent
		ps axww -o user= -o pid= -o command= 2>>"$E" | grep -E 'slapshot\.py|whipd\.py|/\.slap/' | grep -v grep |
			cut -c1-200 | sed 's/^/running: /' >> "$T/f"
		sockstat -4l 2>/dev/null | awk '$2 ~ /^python/ && $6 ~ /:99(09|10)$/' | sed 's/^/listening: /' >> "$T/f"
	fi
	# SLAPSHOT dropped as a file (Python with its idle timer and flock)
	for d in /tmp /var/tmp; do
		[ -d "$R$d" ] && find "$R$d" -maxdepth 3 -type f -size -2000k -exec grep -l 'UXD_IDLE_EXIT' {} + 2>/dev/null |
			while IFS= read -r f; do
				# Python with flock; shell scripts (IoC scanners like this one) are skipped
				case "${f##*/}" in nshunt*|results-nshunt*) continue ;; esac
				head -1 "$f" | grep -q '^#!.*/\(ba\)\{0,1\}sh' && continue
				# rule sets and IoC lists name these strings too: code only
				case "${f##*/}" in *.yar|*.yara|*.json|*.ioc|*.txt|*.csv|*.md) continue ;; esac
				grep -qE '^[[:space:]]*rule[[:space:]]+[A-Za-z0-9_]+' "$f" && continue
				grep -q 'fcntl\.flock[[:space:]]*(' "$f" && grep -qE 'os\.environ|getenv' "$f" &&
					printf '%s  %s  (SLAPSHOT code)\n' "$(when "$f")" "${f#$R}"
			done
	done >> "$T/f"
	# nsmon.pl Perl implant (Arctic Wolf): hidden folder, files, cron entry
	for p in /var/tmp/.nsmon /var/tmp/.nsmon/.cfg /var/tmp/.nsmon/.state /var/tmp/.nsmon/nsmon.pl; do
		if [ -e "$R$p" ]; then printf '%s  %s  (nsmon implant)\n' "$(when "$R$p")" "$p"; fi
	done >> "$T/f"
	# /var/tmp/.s (its socket) is too generic a name on its own: REVIEW
	: > "$T/fs"
	[ -e "$R/var/tmp/.s" ] && printf '%s  %s  (name the nsmon implant uses for its socket)\n' "$(when "$R/var/tmp/.s")" /var/tmp/.s > "$T/fs"
	for c in /etc/crontab /nsconfig/crontab /flash/nsconfig/crontab "$R"/var/cron/tabs/*; do
		case "$c" in "$R"/*) f=$c ;; *) f=$R$c ;; esac
		[ -f "$f" ] && grep -nvE '^[[:space:]]*#' "$f" 2>/dev/null | grep -E '(^|[/[:space:]])\.?nsmon(\.pl)?([[:space:]]|$)' |
			redact | cut -c1-160 | sed "s|^|${f#$R}:|; s|\$|  (nsmon cron job)|"
	done >> "$T/f"
	finding COMPROMISE "SLAPSHOT tunnel, nsmon implant or known payload process" "$T/f"
	finding REVIEW "Possible nsmon implant socket (/var/tmp/.s) - check what it is" "$T/fs"
	# SSH keys for root / nsroot (watchTowr, 6 Oct): the attackers' keys are
	# COMPROMISE; any other key needs a check (only type and comment are shown)
	: > "$T/fk"; : > "$T/fk2"
	for k in /root/.ssh/authorized_keys /flash/nsconfig/ssh/authorized_keys /flash/nsconfig/.ssh/authorized_keys; do
		[ -f "$R$k" ] || continue
		grep -vE '^[[:space:]]*(#|$)' "$R$k" 2>>"$E" | while IFS= read -r l; do
			case "$l" in
			*AAAAC3NzaC1lZDI1NTE5AAAAIByuCHWk9qsqn0xD6eO4wSOwiF8b8m6Gb+s6+nue13s3*|*AAAAB3NzaC1yc2EAAAADAQABAAABAQDCg5qES9OlsmMFLnIfWA63X2gK4VxMC4GtVeECjgIqJQQSCSDoAy6JsU3Yv9WVAUezvSCkKJ7TQYupoxmqK*)
				printf '%s  %s  (the attackers\047 SSH key - watchTowr)\n' "$(when "$R$k")" "$k" >> "$T/fk" ;;
			*)	printf '%s  %s  %s\n' "$(when "$R$k")" "$k" "$(printf '%s\n' "$l" | awk '{ for (i = 1; i <= NF; i++) if ($i ~ /^(ssh-|ecdsa-|sk-)/) { c = ""; for (j = i + 2; j <= NF; j++) c = c " " $j; print $i c; exit } }')" >> "$T/fk2" ;;
			esac
		done
	done
	if [ -z "$R" ]; then
		# the trojanized Dropbear SSH server listens on 37512 (watchTowr)
		sockstat -4l 2>/dev/null | awk '$6 ~ /:37512$/' | sed 's/^/listening: /' >> "$T/fk"
	fi
	finding COMPROMISE "SSH backdoor: the attackers' key, or the Dropbear backdoor listening on port 37512" "$T/fk"
	finding REVIEW "SSH keys that allow root / nsroot to log in - make sure each one is yours" "$T/fk2"
	# Platypus remote-access agent (TENEX): the binary hides as /netscaler.local/
	# ns_*.pl (a folder stock NetScaler does not have), its working folder is
	# /var/core/.ns-cache. Names, or the word "platypus" alone, are only REVIEW.
	# COMPROMISE needs the agent itself: its embedded signing key, at least two
	# of its specific code strings, or a client certificate from the Platypus
	# default CA (the known hash is check 23's). The key is never shown.
	: > "$T/pa"; : > "$T/pa2"
	# Binary Defense (12 Oct): the agent also as /var/tmp/.ns_<n>.pl with
	# /var/tmp/.ns_data, an ELF program named .pl, with copied time stamps
	pl=""; for f in "$R"/var/tmp/.ns_* "$R"/tmp/.ns_*; do [ -e "$f" ] && pl=1; done
	if [ -d "$R/netscaler.local" ] || [ -n "$pl" ]; then
		for f in "$R"/netscaler.local/* "$R"/var/tmp/.ns_*.pl "$R"/tmp/.ns_*.pl "$R"/var/tmp/.ns_data; do
			[ -e "$f" ] || [ -L "$f" ] || continue
			sig=0
			if [ -f "$f" ]; then
				LC_ALL=C grep -qa 'S8GEj/Ibzw/Zy9Z5u4saQyn0h59enf9Mk3J2m70tTMs=' "$f" 2>>"$E" && sig=2
				# its build (Binary Defense) - a commit hash nothing else carries
				LC_ALL=C grep -qaF -e '4b91c7db061615827f2d333bae4ffe10ddcbb199' -e '0.1.0-SNAPSHOT-4b91c7db' "$f" 2>/dev/null && sig=2
				# a compiled program disguised with a .pl name
				case "$f" in *.pl) [ "$(head -c 4 "$f" 2>/dev/null | tr -d '\177')" = ELF ] && sig=$((sig + 1)) ;; esac
				for x in 'x-protobuf-platypus' '/api/v1/agents/enroll' '/api/v1/agent/link' '_platypus-mesh._tcp' \
					'platypus-agent/public-ip-probe' 'platypus://server' 'self-persistence); do not edit'; do
					LC_ALL=C grep -qaF "$x" "$f" 2>/dev/null && sig=$((sig + 1))
				done
			fi
			if [ "$sig" -ge 2 ]; then
				printf '%s  %s  (contains Platypus agent code)\n' "$(when "$f")" "${f#$R}" >> "$T/pa"
			elif [ -f "$f" ] && LC_ALL=C grep -qai 'platypus' "$f" 2>/dev/null; then
				printf '%s  %s  (mentions Platypus - not confirmed as the agent)\n' "$(when "$f")" "${f#$R}" >> "$T/pa2"
			else
				case "${f##*/}" in
				ns_*.pl|.ns_*.pl|.ns_data) printf '%s  %s  (Platypus agent name, content not confirmed)\n' "$(when "$f")" "${f#$R}" >> "$T/pa2" ;;
				*) printf '%s  %s  (in a folder stock NetScaler does not have)\n' "$(when "$f")" "${f#$R}" >> "$T/pa2" ;;
				esac
			fi
		done
	fi
	pc="$R/var/core/.ns-cache"
	if [ -d "$pc" ]; then
		t="$T/pa2"; cert=""
		if [ -f "$pc/client.crt" ] && command -v openssl >/dev/null 2>&1; then
			cert=$(openssl x509 -noout -subject -issuer -enddate -ext subjectAltName -in "$pc/client.crt" 2>/dev/null ||
				openssl x509 -noout -subject -issuer -enddate -in "$pc/client.crt" 2>/dev/null)
			printf '%s\n' "$cert" | grep -qiE 'Platypus project default|platypus://' && t="$T/pa"
		fi
		for x in client.crt client.key agent.lock state.db; do
			[ -e "$pc/$x" ] && printf '%s  %s  (Platypus agent working file%s)\n' "$(when "$pc/$x")" "/var/core/.ns-cache/$x" \
				"$( [ "$t" = "$T/pa" ] || echo ', certificate not confirmed')" >> "$t"
		done
		[ -n "$cert" ] && printf '%s\n' "$cert" | grep -v '^[[:space:]]*$' | sed 's/^/    certificate: /' >> "$t"
	fi
	finding COMPROMISE "Platypus remote-access agent (its code or its certificate found)" "$T/pa"
	finding REVIEW "Possible Platypus agent traces (not confirmed by its code or certificate) - investigate" "$T/pa2"
) || { echo "[SKIPPED] check 15 (SLAPSHOT tunnel) stopped with an error (exit $?)"; echo SKIPPED >> "$T/count"; }

# --- 16. Web access log: web shell URLs and base64 payloads ----------------
(
	# cap <file>: at most 15 lines, 200 chars each, plus how many were left out
	cap() { n=$(wc -l < "$1" | tr -d ' '); head -15 "$1" | redact | cut -c1-200
		[ "$n" -gt 15 ] && echo "... $((n - 15)) more"; return 0; }
	# decode: base64 tokens on stdin -> "token... -> text" (skipped without openssl)
	decode() { command -v openssl >/dev/null 2>&1 || return 0
		sort -u | head -5 | while IFS= read -r x; do
			printf '  decoded %s... -> %s\n' "$(printf '%s' "$x" | cut -c1-16)" \
				"$(printf '%s' "$x" | openssl base64 -d -A 2>/dev/null | tr -c '[:print:]' '.' | cut -c1-400)"
		done; }

	# WHIPSHOT answers with a fake 404 that carries data: a 404 on a static
	# Gateway path with a multi-KB body means a web shell answered (Mandiant).
	# The stock NetScaler 404 page is a few hundred bytes.
	alogs | awk '
		match($0, /"[A-Z]+ [^ "]+ [^"]*" [0-9]+ [0-9]+/) {
			split(substr($0, RSTART, RLENGTH), a, " "); path = a[2]; sub(/\?.*/, "", path)
			if (path ~ /^\/vpns?\/(media|scripts|theme)\// && a[4] == 404 && a[5] + 0 > 5000) print }' |
		cut -c1-200 > "$T/big"
	head -10 "$T/big" > "$T/f"
	n=$(wc -l < "$T/big" | tr -d ' '); [ "$n" -gt 10 ] && echo "... $((n - 10)) more" >> "$T/f"
	finding COMPROMISE "Fake 404 answers with large bodies on Gateway media/script paths - a web shell answered" "$T/f"

	# nsginstaller64.deb is the real Linux client installer - normal downloads;
	# /vpn/media/nsgclient.ico does not exist on a stock box (GTIG: a .sig web
	# shell behind it)
	# the requested path only - not the Referer or the query string
	alogs | awk 'match($0, /"[A-Z]+ [^ "]+/) { r = substr($0, RSTART + 1, RLENGTH - 1); p = r; sub(/^[A-Z]+ /, "", p); sub(/\?.*/, "", p)
		if (p ~ /\/vpns?\/media\/nsgclient\.ico$/ || p ~ /\/[0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f]+\.(ico|sig)$/ ||
		    p ~ /\/(nsgser18|nsgsupport|nsgpackage64|nsgbuild|nsgtrust)\.deb$/ ||
		    (p ~ /\/nsginstaller[0-9]*\.deb$/ && p !~ /\/nsginstaller64\.deb$/) ||
		    p ~ /\/vpns?\/scripts\/linux\/[^ "?]*\.php$/ || r ~ /^POST \/vpns?\/(media|scripts|theme)\//) print }' > "$T/acc"
	cap "$T/acc" > "$T/f"
	[ -s "$T/f" ] && echo "(WHIPSHOT answers 404 - a 404 with a large response size means the shell ran)" >> "$T/f"
	finding ATTEMPT "Requests for web shell URLs (<hex>.ico / .sig, nsgclient.ico, known web shell .deb names, POSTs to static paths) in the web access logs" "$T/f"

	# base64 after any short tag ("INDEX:", "K:", random tags - Lupovis saw the
	# log-reflection actors use random ones), or a base64-only User-Agent
	alogs | grep -E '"(INDEX|K|[A-Za-z0-9_-]{1,16}):[A-Za-z0-9+/=]{40,}#?"|"(INDEX|K):[A-Za-z0-9+/=]{8,}|"[A-Za-z0-9+/]{40,}={0,2}"[[:space:]]*$' > "$T/ua"
	cap "$T/ua" > "$T/f"
	grep -oE '"(INDEX|K|[A-Za-z0-9_-]{1,16}):[A-Za-z0-9+/=]{8,}|"[A-Za-z0-9+/]{40,}={0,2}"[[:space:]]*$' "$T/ua" | grep -vE '^"https?:' |
		sed -e 's/^"[A-Za-z0-9_-]*://' -e 's/[" #]//g' | decode >> "$T/f"
	finding ATTEMPT "Base64 payloads sent as User-Agent (staging for the log-injection attack)" "$T/f"
	# log reflection (Lupovis, 5 Oct): a whole shell script in the User-Agent
	# after a random tag ("abc123: curl ...; cat ..."), later run by an
	# injection that greps the tag from the access log
	alogs | awk 'match($0, /" [0-9]+ [0-9-]+ "[^"]*" "[^"]*"/) { u = substr($0, RSTART, RLENGTH); sub(/.*" "/, "", u); sub(/"$/, "", u)
		if (u ~ /^[A-Za-z0-9_-]{2,32}:[ \t]*[^ ]/ && u ~ /;|\||\$\(|`|&&|\$\{/ &&
		    u ~ /(^|[^A-Za-z])(sh|curl|wget|fetch|cat|echo|tar|openssl|base64|uname|id|nc|chmod|cp|grep)([^A-Za-z]|$)/) print }' |
		redact | cut -c1-300 > "$T/uash"
	cap "$T/uash" > "$T/f"
	finding ATTEMPT "Shell scripts sent as User-Agent after a tag (log reflection: an injection later runs them from the access log)" "$T/f"

	# base64 PHP ("PD9" = "<?") inside a User-Agent: a web shell staged
	# through the access log, e.g. on GET /vpn/media/*.ico (eSentire)
	# Only in the User-Agent field, and only the PHP openings "<?php", "<?=",
	# "<? " - base64 XML ("PD94bWwg" = "<?xml") in a SAML RelayState is normal.
	alogs | awk 'match($0, /" [0-9]+ [0-9-]+ "[^"]*" "[^"]*"/) { u = substr($0, RSTART, RLENGTH); sub(/.*" "/, "", u)
		if (u ~ /(^|[^A-Za-z0-9+\/:])(PD9waH|PD89|PD8g|PD8J)[A-Za-z0-9+\/]{12,}/ && u !~ /INDEX:/) print }' > "$T/pd9"
	cap "$T/pd9" > "$T/f"
	grep -oE '(^|[^A-Za-z0-9+/:])(PD9waH|PD89|PD8g|PD8J)[A-Za-z0-9+/]{12,}={0,2}' "$T/pd9" | sed 's/^[^P]//' | decode >> "$T/f"
	finding ATTEMPT "Base64 PHP code in the User-Agent (web shell staged through the access log)" "$T/f"
) || { echo "[SKIPPED] check 16 (Web access log) stopped with an error (exit $?)"; echo SKIPPED >> "$T/count"; }

# --- 17. Recent crashes -----------------------------------------------------
(
	# shellcheck disable=SC2046
	set -- $(dirs "/var/core /var/crash")
	: > "$T/f"
	[ $# -gt 0 ] && find "$@" -type f -mtime -14 ! -name bounds ! -name minfree ! -path '*/.ns-cache/*' 2>>"$E" | list > "$T/f"
	# Packet engine crashes / DTLS failures (CVE-2026-88772, Mandiant), plus
	# nsaaad failures and Pitboss reboots. AAA crashes alone do not prove exploitation.
	# Only lines from the last 14 days, sorted by time across all rotations.
	# ns.log lines carry a GMT date; syslog-only lines (messages) have no year.
	# messages lines carry no year: only rotations changed in the last 15 days
	{ logs; for f in "$R/var/log/messages" "$R/var/log/messages".*; do
		[ -f "$f" ] && [ -n "$(find "$f" -mtime -15 2>/dev/null)" ] && rd "$f"; done; } | grep -v 'shell_command=' |
		grep -E 'ClientVersion DTLSv1\.0.*Handshake failure-Internal Error|exit with orphan rings|NOT restarting NSPPE|nsppe: PE [0-9]+ \(pid [0-9]+\) got signal|\(NSPPE-[0-9]+\),( jid [0-9]+,)? uid [0-9]+: exited on signal|nsaaad.*(unexpectedly died|EXITED with status 0x([1-9a-f]|0[0-9a-f]*[1-9a-f])|SIGNALED|maximum number of restarts|restarts \([0-9]+\))|Pitboss declaring system failure:.*nsaaad|All monitored processes have exited, rebooting' |
		awk -v now="$NOW" "$AWKTIME"'
		BEGIN { Y = substr(now, 1, 4) + 0
			N = mins(Y, substr(now, 5, 2) + 0, substr(now, 7, 2) + 0, substr(now, 9, 2) + 0, substr(now, 11, 2) + 0) }
		{ t = -1
			if (match($0, /[0-9][0-9]\/[0-9][0-9]\/[0-9][0-9][0-9][0-9]:[0-9][0-9]:[0-9][0-9]/)) { s = substr($0, RSTART, RLENGTH)
				t = mins(substr(s, 7, 4) + 0, substr(s, 1, 2) + 0, substr(s, 4, 2) + 0, substr(s, 12, 2) + 0, substr(s, 15, 2) + 0)
			} else if (mon($1) >= 1 && split($3, h, ":") >= 2) {
				t = mins(Y, mon($1), $2 + 0, h[1] + 0, h[2] + 0)
				if (t > N + 1440) t = mins(Y - 1, mon($1), $2 + 0, h[1] + 0, h[2] + 0)
			}
			if (t >= N - 14 * 1440) printf "%012d\t%s\n", t, $0 }' | sort -n | cut -f2- |
		# Pitboss writes the same message to ns.log and messages: count it once
		awk '!seen[$0]++' > "$T/crash"
	if [ -s "$T/crash" ]; then
		echo "$(wc -l < "$T/crash" | tr -d ' ') process crash / DTLS failure / Pitboss reboot log line(s) in the last 14 days, newest:" >> "$T/f"
		tail -3 "$T/crash" | cut -c1-200 | sed 's/^/  /' >> "$T/f"
		# per process: crashes, signals and the highest restart count Pitboss logged
		# ("proc nsaaad (1009) EXITED with status 0x8b" = signal 11; the SAML attack
		# was reported with 0x8a, until Pitboss gives up after 6 restarts)
		awk 'function hx(h,   i, v) { v = 0; h = tolower(h)
				for (i = 1; i <= length(h); i++) v = v * 16 + index("0123456789abcdef", substr(h, i, 1)) - 1
				return v }
			match($0, /proc [A-Za-z0-9_]+ \([0-9]+\) EXITED with status 0x[0-9a-fA-F]+/) {
				w = substr($0, RSTART, RLENGTH); split(w, a, " "); p = a[2]
				st = hx(substr(a[7], 3)); sg = (st % 128) ? "signal " (st % 128) : "exit " int(st / 256)
				if (!(p in n)) o[++k] = p; n[p]++; if (index(" " S[p] ",", " " sg ",") == 0) S[p] = S[p] (S[p] != "" ? ", " : "") sg }
			match($0, /New pid \([0-9]+\) for \([A-Za-z0-9_]+\) restarts \([0-9]+\)/) {
				w = substr($0, RSTART, RLENGTH); q = w; sub(/.* for \(/, "", q); sub(/\).*/, "", q)
				r = w; sub(/.*restarts \(/, "", r); sub(/\).*/, "", r); if (r + 0 > R[q]) R[q] = r + 0 }
			/maximum number of restarts/ { for (q in n) if (index($0, q)) G[q] = 1 }
			END { for (i = 1; i <= k; i++) { p = o[i]
				printf "  %s: %d crash(es) (%s)%s%s\n", p, n[p], S[p], (R[p] ? ", restart count up to " R[p] : ""), (G[p] ? ", Pitboss gave up restarting it" : "") } }' "$T/crash" > "$T/sum"
		[ -s "$T/sum" ] && { echo "per process:"; cat "$T/sum"; } >> "$T/f"
	fi
	finding REVIEW "Packet engine and other process crashes (core dumps, nsaaad failures, Pitboss reboots) in the last 14 days - investigate; crashes alone do not prove exploitation" "$T/f"
	# A failed DTLS handshake followed within 10 minutes by a packet engine crash
	# is how successful CVE-2026-88772 exploitation looked (Mandiant). Both log
	# files start with the box's local syslog time, so compare that.
	awk -v now="$NOW" "$AWKTIME"'
		BEGIN { Y = substr(now, 1, 4) + 0
			N = mins(Y, substr(now, 5, 2) + 0, substr(now, 7, 2) + 0, substr(now, 9, 2) + 0, substr(now, 11, 2) + 0) }
		mon($1) >= 1 && split($3, h, ":") >= 2 {
			t = mins(Y, mon($1), $2 + 0, h[1] + 0, h[2] + 0); if (t > N + 1440) t = mins(Y - 1, mon($1), $2 + 0, h[1] + 0, h[2] + 0)
			printf "%012d\t%s\n", t, $0 }' "$T/crash" | sort -n |
		awk -F '\t' '
		{ t = $1 + 0; sub(/^[^\t]*\t/, "") }
		/Handshake failure-Internal Error/ { dt = t; dl = $0; next }
		/exit with orphan rings|NOT restarting NSPPE|nsppe: PE [0-9]+ \(pid [0-9]+\) got signal|\(NSPPE-[0-9]+\),( jid [0-9]+,)? uid [0-9]+: exited on signal/ &&
		    dl != "" && t - dt <= 10 && !(dl in shown) { shown[dl] = 1; print dl; print "  -> " $0 }' | cut -c1-200 > "$T/f2"
	finding COMPROMISE "Failed DTLS handshake followed by a packet engine crash - likely successful CVE-2026-88772 exploitation" "$T/f2"
) || { echo "[SKIPPED] check 17 (Recent crashes) stopped with an error (exit $?)"; echo SKIPPED >> "$T/count"; }

# --- 18. Known attacker IP addresses ---------------------------------------
(
	# Published by Mandiant, GreyNoise, Lupovis, Gotham Technology Group, Unit 42
	# and the CVE-2025/2026 advisories. 158.94.209.12 was also seen attacking.
	IPS='45\.61\.136\.143|66\.55\.159\.67|149\.248\.21\.5|144\.126\.221\.237|107\.172\.221\.57|172\.98\.178\.104|88\.218\.105\.254|149\.28\.121\.199|80\.240\.22\.229|78\.135\.96\.136|149\.28\.29\.221|89\.36\.231\.206|91\.195\.240\.123|143\.198\.7\.94|157\.254\.167\.12|149\.104\.78\.141|138\.199\.200\.90'
	IPS="$IPS|78\\.128\\.113\\.10|138\\.28\\.234\\.38|82\\.167\\.14\\.7|154\\.217\\.251\\.226|85\\.203\\.46\\.191|62\\.133\\.62\\.80|31\\.56\\.197\\.72|64\\.94\\.85\\.67|158\\.94\\.209\\.12|23\\.27\\.143\\.20|68\\.178\\.160\\.183|5\\.188\\.206\\.226|92\\.118\\.204\\.229"
	# Unit 42 (Aug-Sep 2026 pre-disclosure activity)
	IPS="$IPS|66\\.227\\.183\\.84|77\\.83\\.199\\.39|104\\.248\\.244\\.66|162\\.33\\.178\\.9|193\\.149\\.176\\.207|216\\.245\\.184\\.164|78\\.47\\.24\\.217|139\\.180\\.152\\.138|66\\.135\\.19\\.18|167\\.99\\.111\\.203|142\\.93\\.85\\.227|104\\.248\\.74\\.206|137\\.184\\.91\\.207"
	# PitScaler.com / Arctic Wolf (30 Sep): C2, payload, exfiltration, reverse-shell
	# and IR-confirmed exploitation hosts
	# SpiderLabs / Rapid7 (Oct 1): exploitation and payload hosts
	# TENEX (Sep 30): Platypus C2 cluster
	IPS="$IPS|195\\.123\\.233\\.245|38\\.180\\.81\\.157|95\\.133\\.231\\.109|104\\.200\\.67\\.56"
	IPS="$IPS|70\\.172\\.58\\.168|162\\.243\\.36\\.88|173\\.40\\.135\\.209|47\\.230\\.224\\.154|149\\.104\\.78\\.208"
	IPS="$IPS|194\\.26\\.29\\.88|34\\.90\\.151\\.231|144\\.172\\.108\\.78|185\\.156\\.46\\.162|153\\.75\\.82\\.220|216\\.203\\.21\\.233|185\\.243\\.41\\.247|45\\.141\\.21\\.130|89\\.44\\.80\\.7|130\\.94\\.42\\.226|134\\.175\\.71\\.50|177\\.4\\.12\\.11"
	# SAML attack payload server (Beaumont, via PitScaler; Poppelgaard 1.10); Gotham
	# incident response, community and Sygnia/LevelBlue (via Poppelgaard 1.11, 2-3 Oct)
	IPS="$IPS|213\\.209\\.159\\.55|38\\.134\\.148\\.238|167\\.148\\.88\\.236|45\\.76\\.34\\.141|209\\.250\\.236\\.77|138\\.68\\.21\\.29|170\\.64\\.176\\.26"
	IPS="$IPS|139\\.162\\.83\\.159|139\\.162\\.75\\.170|207\\.148\\.105\\.57|64\\.176\\.71\\.42|91\\.199\\.163\\.55|103\\.214\\.20\\.54|109\\.136\\.126\\.142|79\\.133\\.42\\.141|146\\.70\\.199\\.53|135\\.136\\.98\\.176|170\\.64\\.143\\.206|165\\.227\\.228\\.21"
	IPS="$IPS|139\\.59\\.86\\.242|159\\.223\\.233\\.184|64\\.227\\.181\\.23|85\\.11\\.187\\.35|66\\.173\\.222\\.26|185\\.231\\.33\\.46|5\\.83\\.144\\.60|167\\.88\\.172\\.6|143\\.244\\.44\\.177|31\\.56\\.197\\.137|23\\.234\\.83\\.194|23\\.234\\.109\\.28|23\\.234\\.80\\.246"
	# Cloudflare WARP exits the actor used - shared with ordinary WARP users
	# Beazley BSL-A1216 second wave (3 Oct; 158.94.211.205 is a callback on
	# 8080) and a pitboss injection source from the field (28/29 Sep), via the
	# Poppelgaard checker 1.12
	IPS="$IPS|51\\.158\\.203\\.95|185\\.244\\.213\\.112|158\\.94\\.211\\.205|159\\.203\\.33\\.46"
	# CVE-2026-88771 injection checks against decoys (Huntback.io, 4 Oct) and
	# CVE-2026-88779 crash payloads (138.199.60.5, Gotham, 5 Oct), via the
	# Poppelgaard checker 1.13
	IPS="$IPS|138\\.199\\.60\\.5|138\\.199\\.60\\.22|138\\.199\\.60\\.36|146\\.70\\.199\\.170|146\\.70\\.211\\.157|23\\.162\\.8\\.173"
	# key-theft exfiltration server on port 8877 (Poppelgaard 1.14 field report,
	# Defused 4 Oct) and exploit delivery from the Beazley BSL-A1216 table
	# (updated 4 Oct, via PitScaler)
	IPS="$IPS|81\\.94\\.239\\.8|104\\.207\\.32\\.77|104\\.207\\.46\\.202|104\\.207\\.47\\.54"
	# watchTowr IoC list (6 Oct): exploitation sources, and the Sliver C2 server
	# 176.65.148.54 (moved here from the scanner list below)
	IPS="$IPS|176\\.65\\.148\\.54|104\\.168\\.34\\.24|104\\.234\\.140\\.124|104\\.234\\.140\\.132|141\\.98\\.212\\.82|159\\.26\\.112\\.64|165\\.22\\.100\\.102|165\\.22\\.104\\.177|185\\.135\\.77\\.63"
	IPS="$IPS|206\\.189\\.107\\.84|212\\.86\\.125\\.40|32\\.186\\.46\\.211|45\\.12\\.239\\.191|45\\.225\\.135\\.18|45\\.61\\.144\\.161|52\\.38\\.11\\.186|52\\.39\\.16\\.162|66\\.42\\.100\\.63|78\\.128\\.114\\.22"
	# 8 Oct (Poppelgaard 1.15/1.16, Lupovis): SOCRadar "NetScaler C2" 45.143.130.195,
	# 64.177.53.67 with its own stage 2 on :65533, LogonUISimple probes 23.234.80.205,
	# Huntback.io decoys (7 Oct: OOB proving, ns.conf theft, tunnel backing host, web
	# shell, log-channel C2, bot download; Tor exits only as leads), and three sources
	# moved here from the scanner list (OOB proving on decoys, also watchTowr)
	IPS="$IPS|45\\.143\\.130\\.195|64\\.177\\.53\\.67|23\\.234\\.80\\.205|194\\.54\\.83\\.22|107\\.189\\.7\\.141|109\\.71\\.252\\.97|185\\.121\\.170\\.60|185\\.243\\.218\\.225"
	IPS="$IPS|204\\.8\\.96\\.74|77\\.247\\.126\\.239|45\\.59\\.125\\.187|130\\.12\\.182\\.7|46\\.151\\.182\\.131|172\\.247\\.44\\.85|23\\.234\\.74\\.48|137\\.220\\.53\\.135"
	# Zscaler ThreatLabz (16 Oct): download server of a Rust FreeBSD implant
	# (also seen in Magento attacks - possibly shared infrastructure)
	IPS="$IPS|209\\.141\\.43\\.95"
	# Rapid7 incident analysis (19/22 Oct): nsvmd C2, .slap C2 / relay / loot
	# upload, 1.sh host, stage on :30444, payload delivery (the last two were
	# leads: GreyNoise / TENEX, now also first-hand incident response)
	IPS="$IPS|209\\.74\\.64\\.192|192\\.159\\.99\\.139|179\\.60\\.146\\.241|45\\.92\\.1\\.17|46\\.151\\.182\\.18|132\\.243\\.166\\.140|173\\.231\\.39\\.244|199\\.233\\.217\\.13"
	# the "INDEX:" log-reflection wave of November (field cases, after the fix
	# date of the boxes - so it failed there, but it is attack traffic)
	IPS="$IPS|45\\.61\\.177\\.50|45\\.61\\.177\\.69|45\\.61\\.177\\.74|45\\.61\\.177\\.89|45\\.61\\.177\\.93|45\\.61\\.177\\.105|45\\.61\\.177\\.112|45\\.61\\.177\\.116|45\\.61\\.177\\.117|45\\.61\\.177\\.178"
	IPS="$IPS|172\\.86\\.85\\.47|172\\.86\\.85\\.63|172\\.86\\.74\\.210|172\\.86\\.74\\.212|64\\.95\\.11\\.81|64\\.95\\.12\\.15|69\\.67\\.173\\.95|45\\.59\\.114\\.216|153\\.75\\.90\\.86|104\\.194\\.141\\.57|198\\.251\\.85\\.211"
	IPSN=$IPS
	IPS="$IPS|104\\.28\\.215\\.13[67]|104\\.28\\.247\\.13[67]"
	# One pass over all logs: every IPv4 address is counted once per line, and
	# the few lines naming a listed domain are kept aside. The long patterns
	# below then run on these short lists only - fast also on huge logs.
	: > "$T/domlines"
	{ logs; logs messages; alogs; } | notadmin | awk -v dl="$T/domlines" '
		{ l = $0; split("", s)
		  while (match(l, /[0-9][0-9]?[0-9]?[.][0-9][0-9]?[0-9]?[.][0-9][0-9]?[0-9]?[.][0-9][0-9]?[0-9]?/)) {
			pre = (RSTART > 1) ? substr(l, RSTART - 1, 1) : ""; nx = substr(l, RSTART + RLENGTH, 1)
			ip = substr(l, RSTART, RLENGTH); l = substr(l, RSTART + RLENGTH)
			if (pre ~ /[0-9.]/ || nx ~ /[0-9]/) continue
			if (!(ip in s)) { s[ip] = 1; c[ip]++ } }
		  if (tolower($0) ~ /echvista|entretiensol|white-guard|pylrk|ctrxsrv|v5v[.]in|godofthunder|botlesscucks|gettingheadfromduckysmom|gs[.]thc|gsocket|garyvard|hickoryusedauto|gurerasfalt|rockinroyaltykids|currydownsrvpark/) print > dl }
		END { for (ip in c) print c[ip] "\t" ip }' > "$T/ipc"
	TAB=$(printf '\t')
	grep -E "$TAB($IPS)\$" "$T/ipc" | sort -t "$TAB" -k2 |
		awk -F '\t' '{ printf "%-16s %d log line(s)%s\n", $2, $1, ($2 ~ /^104\.28\./ ? "  (Cloudflare WARP - also used by ordinary WARP users)" : "") }' > "$T/f"
	# attacker domains (IFIN, Arctic Wolf)
	cat "$T/domlines" |
		# IFIN, Arctic Wolf, TENEX (white-guard.pro resolves to the main C2 server);
		# pylrk.cc serves the payload of the SAML attack on fixed builds (Oct 2026),
		# (pyrlnk.cc, read from a screenshot, is an unregistered misspelling);
		# gs.thc.org / gsocket.io: gsocket relays; *.st: PHP2Shell (CISA SIGMA r2)
		grep -oiE '(^|[^A-Za-z0-9-])([A-Za-z0-9-]+\.)*(echvista\.com|entretiensol\.com|white-guard\.pro|pylrk\.cc|ctrxsrv\.com|v5v\.in|godofthunder\.st|botlesscucks\.st|gettingheadfromduckysmom\.st|gs\.thc\.org|gsocket\.io)\.?([^A-Za-z0-9.-]|$)' |
		grep -oiE 'echvista\.com|entretiensol\.com|white-guard\.pro|pylrk\.cc|ctrxsrv\.com|v5v\.in|godofthunder\.st|botlesscucks\.st|gettingheadfromduckysmom\.st|gs\.thc\.org|gsocket\.io' | tr 'A-Z' 'a-z' |
		sort | uniq -c | awk '{ printf "%-26s %d log line(s)  (attacker domain)\n", $2, $1 }' >> "$T/f"
	finding ATTEMPT "Known attacker IP addresses in the logs" "$T/f"
	# Domains only listed in the attackers' TLS certificate (TENEX: operator-
	# associated with moderate confidence, control not proven): a lead, no more
	cat "$T/domlines" |
		grep -oE '(^|[^A-Za-z0-9-])([A-Za-z0-9-]+\.)*(garyvard\.com|hickoryusedauto\.com|gurerasfalt\.com|rockinroyaltykids\.com|currydownsrvpark\.com)([^A-Za-z0-9.-]|$)' |
		grep -oE 'garyvard\.com|hickoryusedauto\.com|gurerasfalt\.com|rockinroyaltykids\.com|currydownsrvpark\.com' |
		sort | uniq -c | awk '{ printf "%-24s %d log line(s)\n", $2, $1 }' > "$T/f4"
	finding REVIEW "Domains from the attackers' certificate (moderate confidence, not proven to be theirs) - a lead, check the context" "$T/f4"
	# Opportunistic scanners GreyNoise tagged after the public PoC, the
	# unattributed wave TENEX saw (130.94.20.222) (via
	# PitScaler.com), and residential-proxy probe senders Gotham saw (via the
	# Poppelgaard checker 1.11): a hunting lead only.
	OPP='165\.227\.201\.112|64\.225\.103\.14|159\.65\.104\.231|142\.93\.205\.229|182\.101\.54\.57|87\.224\.84\.82|120\.28\.233\.211|149\.28\.58\.71|23\.234\.111\.22|198\.13\.159\.233|85\.221\.203\.85|46\.150\.68\.55|159\.26\.103\.184|45\.249\.89\.172|197\.52\.9\.138|180\.242\.113\.168|85\.117\.117\.248|73\.43\.85\.7|88\.180\.103\.22|194\.28\.195\.90|95\.63\.246\.50|31\.13\.192\.160|185\.170\.55\.89|104\.203\.50\.26|37\.19\.221\.171|45\.143\.167\.96|206\.232\.71\.215|130\.94\.106\.141|58\.187\.56\.89|171\.106\.10\.118|82\.24\.212\.15|178\.66\.43\.241|185\.209\.15\.246|94\.190\.77\.195|93\.177\.60\.233|68\.46\.140\.222|178\.218\.40\.232|49\.36\.107\.103|191\.37\.30\.194|72\.73\.231\.73|95\.229\.84\.239|113\.137\.102\.68|47\.243\.125\.255|47\.76\.92\.109|8\.217\.173\.25|8\.210\.67\.91|47\.239\.205\.29|47\.76\.132\.65|8\.218\.219\.56|47\.76\.102\.1|47\.76\.63\.52|8\.210\.119\.74|64\.177\.93\.71|44\.252\.255\.141|194\.242\.130\.193|125\.122\.56\.47|23\.132\.164\.35|54\.70\.59\.128|44\.226\.128\.41|4\.246\.63\.96|130\.94\.20\.222|13\.59\.243\.24|100\.40\.202\.26|114\.181\.20\.159|114\.37\.217\.107|142\.129\.220\.168|153\.66\.69\.45|173\.77\.155\.230|184\.12\.39\.60|199\.79\.241\.36|202\.60\.177\.157|204\.210\.216\.23|209\.79\.172\.70|209\.99\.184\.231|210\.252\.36\.116|24\.126\.15\.56|27\.98\.42\.70|45\.36\.42\.217|47\.227\.98\.207|66\.188\.65\.11|67\.224\.124\.236|68\.99\.0\.48|71\.163\.14\.19|71\.163\.176\.214|73\.22\.64\.16|74\.244\.147\.208|74\.99\.67\.70|76\.36\.174\.5|76\.72\.187\.172|96\.248\.121\.105|97\.205\.234\.34|98\.29\.80\.205|99\.110\.24\.72|185\.218\.86\.25|79\.141\.161\.139|216\.252\.238\.222|38\.60\.206\.53|38\.60\.212\.144|149\.102\.254\.17|130\.94\.19\.84|138\.199\.60\.[0-9]{1,3}|194\.127\.166\.(19|32|36|70|126)|185\.220\.101\.54|192\.42\.116\.(62|65|101)|185\.100\.87\.166|72\.5\.65\.111|45\.153\.212\.101|46\.233\.40\.20|46\.236\.167\.143|46\.33\.33\.95|49\.150\.197\.119|78\.190\.152\.64|81\.10\.79\.197|95\.105\.74\.172|100\.38\.125\.66|102\.213\.132\.123|102\.222\.146\.45|103\.181\.212\.245|103\.197\.249\.161|103\.83\.146\.100|111\.92\.128\.89|114\.145\.49\.215|120\.244\.160\.182|125\.62\.88\.26|154\.183\.158\.198|154\.241\.254\.9|174\.60\.63\.37|177\.52\.203\.23|183\.63\.88\.227|190\.117\.56\.56|195\.62\.37\.119|207\.48\.184\.10'
	# PLUME CASTLE (GTIG, 10 Dec 2026): its obfuscation network of hijacked
	# VoIP / NAS / router devices - a lead, ordinary owners use them too
	OPP="$OPP|104\.175\.8\.179|104\.190\.218\.248|104\.195\.140\.74|104\.33\.27\.217|104\.34\.182\.166|108\.204\.95\.81|134\.215\.20\.85|136\.25\.55\.216|136\.30\.3\.71|141\.134\.17\.224|142\.196\.99\.19|149\.75\.160\.10|162\.221\.31\.13|2\.249\.119\.198|204\.57\.248\.246|24\.113\.137\.50|50\.246\.30\.1|76\.132\.44\.17"
	# AAA command-injection attempts in ns.log (community IoC script, 5 Nov 2026) - single source
	OPP="$OPP|167\.88\.173\.157"
	# PHP2Shell (CTX697263): addresses from CISA's SIGMA rule r2 (5 Nov) - they
	# attack PHP sites everywhere, a hit on the management GUI is a lead
	OPP="$OPP|101\.133\.233\.159|103\.114\.163\.188|103\.216\.220\.92|104\.248\.145\.184|117\.55\.202\.115|130\.12\.180\.89|130\.94\.67\.235|134\.199\.154\.64|134\.209\.159\.64|135\.136\.21\.120|143\.246\.223\.124|144\.217\.161\.236|147\.182\.234\.126|15\.204\.59\.70|152\.42\.245\.8|162\.35\.99\.94|169\.58\.138\.154|172\.234\.200\.18|176\.124\.32\.170|18\.136\.195\.202|18\.225\.170\.231|185\.225\.191\.232|185\.242\.106\.140|198\.41\.83\.165|198\.41\.83\.174|2\.27\.248\.209|2\.59\.133\.151|208\.115\.245\.102|208\.115\.245\.98|208\.115\.245\.99|221\.14\.159\.134|23\.226\.136\.36|23\.27\.25\.75|3\.144\.181\.153|31\.223\.184\.166|31\.56\.53\.223|34\.146\.20\.31|37\.19\.200\.5|38\.60\.136\.217|38\.60\.206\.217|45\.198\.224\.169|45\.225\.135\.53|45\.39\.190\.176|45\.83\.180\.113|49\.43\.128\.164|77\.90\.185\.20|78\.17\.70\.38|81\.17\.100\.107|85\.11\.167\.243|85\.121\.179\.129|91\.90\.123\.25|92\.118\.112\.100|95\.217\.98\.37|95\.41\.54\.130|96\.126\.130\.81"
	grep -E "$TAB($OPP)\$" "$T/ipc" | grep -vE "$TAB($IPS)\$" | sort -t "$TAB" -k1,1rn |
		# (Zscaler ThreatLabz 16 Oct: 26 exploitation sources, mostly residential or
		# compromised hosts; 185.220.101.54, 192.42.116.x, 185.100.87.166: Tor exits seen in the ns.conf
		# theft on decoys, Huntback.io; 72.5.65.111: unverified community report;
		# 194.127.166.x: Mullvad VPN exits that polled .ctxs.receiver web shells -
		# shared with ordinary users, Team Cymru / Defused;
		# 138.199.60.x: the range the SAML attack came from, Gotham; addresses
		# listed as attackers above are not counted again here)
		awk -F '\t' '{ printf "%-16s %d log line(s)\n", $2, $1 }' > "$T/f3"
	finding ATTEMPT "Opportunistic scanners and unattributed attack waves (GreyNoise, TENEX, PHP2Shell, PLUME CASTLE relays) - hunting lead only, often residential or proxy addresses: do not block on this alone" "$T/f3"
	# Live connections (not the shared WARP addresses): from the box out to a
	# listed IP is COMPROMISE; to a service port of the box (an attack or scan
	# going on) is ATTEMPT
	: > "$T/f2"; : > "$T/f5"
	if [ -z "$R" ] && command -v netstat >/dev/null 2>&1; then
		netstat -an 2>>"$E" | grep -E "(^|[^0-9.])($IPSN)[.:][0-9]+([^0-9]|\$)" |
			awk '{ lp = $4; sub(/.*[.:]/, "", lp); print ((lp + 0 < 1024) ? "IN" : "OUT") "\t" $0 }' > "$T/ns"
		awk 'sub(/^OUT\t/, "")' "$T/ns" > "$T/f2"; awk 'sub(/^IN\t/, "")' "$T/ns" > "$T/f5"
	fi
	finding COMPROMISE "Open network connection from the NetScaler to a known attacker IP right now" "$T/f2"
	finding ATTEMPT "Connection from a known attacker IP to a service of the NetScaler right now" "$T/f5"
) || { echo "[SKIPPED] check 18 (Known attacker IP addresses) stopped with an error (exit $?)"; echo SKIPPED >> "$T/count"; }

# --- 19. Files written by the published exploit payloads -------------------
(
	: > "$T/f"
	# shellcheck disable=SC2046
	set -- $(dirs "$WEB")
	{
		# fixed names in web folders (Gotham, Deyda); short generic names (/s,
		# /tmp/sh, lula, ...) are REVIEW below - check 23 hashes those files
		for p in /var/netscaler/logon/insight-new.js /netscaler/ns_gui/admin_ui/e.txt /netscaler/ns_gui/admin_ui/log.txt \
			/var/netscaler/gui/admin_ui/e.txt /var/netscaler/gui/admin_ui/log.txt; do
			if [ -e "$R$p" ] || [ -L "$R$p" ]; then printf '%s\n' "$R$p"; fi
		done
		for d in / /tmp /var/tmp; do [ -d "$R$d" ] && find "$R$d" -maxdepth 1 \( -name 'update_c*.pl' -o -name 'update_result_*.tgz' \) 2>>"$E"; done
		# marker files of exploit tools; the public watchTowr DTLS tool writes /tmp/watchTowr
		for d in /tmp /var/tmp; do [ -d "$R$d" ] && find "$R$d" -maxdepth 1 \( -name 'wtw888*' -o -name 'watchTowr*' \) 2>>"$E"; done
		[ -d "$R/var/netscaler/logon/themes" ] && find "$R/var/netscaler/logon/themes" -maxdepth 1 -name 'wt88771*' 2>>"$E"
		# the SAML attack (2 Oct): payload saved as /v and run (Beaumont, via
		# PitScaler); its kit (Poppelgaard checker 1.10): Perl agent in
		# /nsconfig/.slap/, python helpers in /var/tmp/.ux/, logs and staging files,
		# httpd.conf backup (start lines in startup scripts: REVIEW below)
		for p in /flash/nsconfig/.slap /var/tmp/.ux /etc/httpd.conf.slap.bak /flash/nsconfig/httpd.conf.slap.bak; do
			if [ -e "$R$p" ] || [ -L "$R$p" ]; then printf '%s\n' "$R$p"; fi
		done
		for d in /tmp /var/tmp; do [ -d "$R$d" ] && find "$R$d" -maxdepth 1 \( -name '.slap*' -o -name '.s2loot*' \) 2>>"$E"; done
		# its upload staging: loot_nsconfig.tgz, loot_nshist.tgz, loot_httpd.conf,
		# loot_diag.txt (via Gotham, Poppelgaard 1.12)
		# Zscaler ThreatLabz (16 Oct): Rust FreeBSD implant fetched to /var/kw2s11
		[ -e "$R/var/kw2s11" ] && printf '%s\n' "$R/var/kw2s11"
		# Rapid7 (19/22 Oct): relay implant /nsconfig/.relay/, the nsvmd proxy agent
		# in /flash/.nsvm/ (survives upgrades), recon results vcpersist-<token>_*;
		# /tmp/sessions.log.d: proof marker (Poppelgaard 1.19)
		for p in /flash/nsconfig/.relay /flash/.nsvm /tmp/sessions.log.d; do
			if [ -e "$R$p" ] || [ -L "$R$p" ]; then printf '%s\n' "$R$p"; fi
		done
		for d in /tmp /var/tmp /flash/nsconfig /flash/nsconfig/.slap; do [ -d "$R$d" ] && find "$R$d" -maxdepth 1 -name 'vcpersist-*' 2>>"$E"; done
		# SOCRadar "NetScaler C2" polling agent (7 Oct, via Poppelgaard 1.15)
		for d in /tmp /var/tmp; do [ -d "$R$d" ] && find "$R$d" -maxdepth 1 -name '.nsagent*' 2>>"$E"; done
		# watchTowr (6 Oct): proof markers, the Sliver implant ns_helper
		for p in /var/tmp/cve88771 /var/tmp/cve88771_round2 /var/netscaler/logon/LogonPoint/ns_ctx.html \
			/var/netscaler/logon/LogonPoint/ns0e82mz.txt /var/vpn/ns_helper /flash/nsconfig/.ns_helper; do
			if [ -e "$R$p" ] || [ -L "$R$p" ]; then printf '%s\n' "$R$p"; fi
		done
		# pwn.txt (watchTowr), p2s.txt (PHP2Shell proof, CISA SIGMA r2)
		[ $# -gt 0 ] && find "$@" -type f \( -name 'pwn.txt' -o -name 'p2s.txt' \) 2>>"$E"
		# the FreeBSD Sliver implant saved as citrix3.bad (PitScaler, 3 Oct)
		for d in /tmp /var/tmp /var/core /var/netscaler /flash/nsconfig; do [ -d "$R$d" ] && find "$R$d" -maxdepth 4 -name 'citrix3.bad*' 2>>"$E"; done
		for d in /tmp /var/tmp $WEB; do [ -d "$R$d" ] && find "$R$d" -maxdepth 4 -type f \( -name 'loot_nsconfig.tgz' -o -name 'loot_nshist.tgz' \
			-o -name 'loot_httpd.conf' -o -name 'loot_diag.txt' \) 2>>"$E"; done
		for d in /flash/nsconfig /var/tmp /tmp; do [ -d "$R$d" ] && find "$R$d" -maxdepth 3 -type f \( -name 'slapshot.py' -o -name 'whipd.py' \) 2>>"$E"; done
		[ $# -gt 0 ] && find "$@" -type f \( -name 'nx_verify.html' -o -name 'nx_proof.html' -o -name 'Nx_[0-9]*.html' -o -name 'Nx_[0-9]*.php' -o -name 'Nx_[0-9]*.pl' -o -name 'c88771*' -o -name 'xua.html' \) 2>>"$E"
		# proof files of the "Nx-zD" payload (other names, same marker text)
		for d in /var/vpn/bookmark /netscaler/ns_gui/vpn /var/netscaler/gui/vpn /var/netscaler/logon/LogonPoint /netscaler/ns_gui/cgi; do
			[ -d "$R$d" ] && find "$R$d" -maxdepth 1 -type f -name '*.html' -exec grep -lE 'Nx-zD|NX-CVE-OK' {} + 2>>"$E"
		done
	} | sort -u | while IFS= read -r f; do
		if [ -f "$f" ]; then printf '%s  %s  (%s bytes)\n' "$(when "$f")" "${f#$R}" "$(wc -c < "$f" | tr -d ' ')"
		else printf '%s  %s\n' "$(when "$f")" "${f#$R}"; fi
	done > "$T/f"
	# .deb names the web shells used (Mandiant, Unit 42). Some are also names of
	# real Citrix client packages, so the name alone is only REVIEW: a fake or
	# PHP-carrying package is reported by check 13 from its content.
	: > "$T/f5"
	for d in /var/netscaler/gui/vpn/scripts/linux /netscaler/ns_gui/vpn/scripts/linux; do
		[ -d "$R$d" ] && find "$R$d" -maxdepth 1 -type f \( \( -name 'nsginstaller*.deb' ! -name 'nsginstaller64.deb' \) -o -name 'nsgclient18.deb' -o -name 'nsgclient18_32.deb' -o -name 'nsgtrust.deb' \
			-o -name 'nsgser18.deb' -o -name 'nsgsupport.deb' -o -name 'nsgpackage64.deb' -o -name 'nsgbuild.deb' \
			-o -name 'nsg64.deb' \) 2>>"$E"
	done | list | sed 's/$/  (a name the web shells used - compare its SHA-256 with a clean box)/' > "$T/f5"
	# Output of "id" (or an exploit canary) in a web folder the attacker can
	# read back = an injected command ran. In the temp folders it can just as
	# well be someone's test or diagnostic, so there it is only REVIEW.
	: > "$T/f6"
	# shellcheck disable=SC2046
	set -- $(dirs "/var/vpn /var/netscaler/logon /netscaler/ns_gui/vpn")
	[ $# -gt 0 ] && find "$@" -maxdepth 3 -type f -size -2k -exec grep -lE 'uid=[0-9]+\([a-z_]+\) gid=|NX-CVE-OK' {} + 2>>"$E" |
		list | sed 's/$/  (contains output of the id command or an exploit canary)/' >> "$T/f"
	# shellcheck disable=SC2046
	set -- $(dirs "/tmp /var/tmp")
	[ $# -gt 0 ] && find "$@" -maxdepth 3 -type f -size -2k -exec grep -lE 'uid=[0-9]+\([a-z_]+\) gid=|NX-CVE-OK' {} + 2>>"$E" |
		grep -v -e '/results-nshunt' -e '/\.results-nshunt' | list | sed 's/$/  (contains output of the id command)/' >> "$T/f6"
	# An archive disguised as a web file: how a stolen /flash/nsconfig is staged
	# for download. grep -l finds files containing a gzip/zip/tar signature
	# anywhere (one pass); each hit is then checked at the right offset.
	# shellcheck disable=SC2046
	set -- $(dirs "$WEB")
	[ $# -gt 0 ] && find "$@" -type f \( -name '*.html' -o -name '*.htm' -o -name '*.json' -o -name '*.css' \
		-o -name '*.js' -o -name '*.txt' -o ! -name '*.*' \) -size +0 -exec env LC_ALL=C grep -l \
		-e "$(printf '\037\213')" -e "$(printf 'PK\003\004')" -e ustar {} + 2>>"$E" | while IFS= read -r f; do
		m=$(head -c 4 "$f" 2>>"$E" | od -An -tx1 | tr -d ' \n')
		t=""
		case "$m" in 1f8b*) t=gzip ;; 504b0304) t=zip ;; esac
		[ -z "$t" ] && [ "$(head -c 262 "$f" 2>>"$E" | tail -c 5)" = ustar ] && t=tar
		[ -n "$t" ] && printf '%s  %s  (%s archive, %s bytes - possible stolen config)\n' "$(when "$f")" "${f#$R}" "$t" "$(wc -c < "$f" | tr -d ' ')"
	done >> "$T/f"
	finding COMPROMISE "Files written by the published exploit payloads (do not open them on the box - they may hold config data)" "$T/f"
	finding REVIEW "Client packages named like known web shells" "$T/f5"
	finding REVIEW "Output of the id command in temp folders - a test, a diagnostic or an injected command" "$T/f6"
	# short names the published payloads used (watchTowr PoC: /s, /.x, boom*,
	# wtw*; Gotham: lula, /var/1.py, /var/tmp/sh; the Sliver implant as
	# /var/tmp/.host per VirusTotal) - also ordinary names
	: > "$T/f9"
	{ for p in /.x /s /tmp/s /var/tmp/s /lula /tmp/lula /var/tmp/lula /var/1.py /var/tmp/sh /var/tmp/.host \
		/var/1 /var/walk /usr/bin/walk /tmp/walk /var/tmp/walk /var/netscaler/logon/LogonPoint/logon.js /tmp/.p /var/tmp/.p; do
		if [ -e "$R$p" ] || [ -L "$R$p" ]; then printf '%s\n' "$R$p"; fi
	  done
	  for d in /tmp /var/tmp; do [ -d "$R$d" ] && find "$R$d" -maxdepth 1 \( -name 'wtw*' -o -name 'boom*' \) ! -name 'wtw888*' 2>>"$E"; done
	  # p.txt: a proof marker of the "smash and grab" payload (watchTowr), also a common name
	  set -- $(dirs "$WEB"); [ $# -gt 0 ] && find "$@" -type f -name 'p.txt' 2>>"$E"
	  # other loot_* names: the published ones are COMPROMISE above
	  for d in /tmp /var/tmp $WEB; do [ -d "$R$d" ] && find "$R$d" -maxdepth 4 -type f -name 'loot_*' ! -name 'loot_nsconfig.tgz' \
		! -name 'loot_nshist.tgz' ! -name 'loot_httpd.conf' ! -name 'loot_diag.txt' 2>>"$E"; done
	} | list | sed 's/$/  (a name published exploit payloads used - check what it is)/' > "$T/f9"
	finding REVIEW "Files with short names that published exploit payloads used (also ordinary names)" "$T/f9"
	# /v is where the SAML attack saves its payload, but the name (or a keyword
	# in it) proves nothing: REVIEW. A known payload hash is COMPROMISE in check 23.
	: > "$T/f7"
	for p in /v /tmp/v /var/tmp/v; do [ -f "$R$p" ] && printf '%s\n' "$R$p"; done |
		list | sed 's/$/  (the name the SAML attack saves its payload under - check what it is)/' > "$T/f7"
	finding REVIEW "A file named /v (the SAML attack saves its payload as /v)" "$T/f7"
	# config or private keys copied into a web folder, under any name (Lupovis:
	# ns.conf files and SSL keys dumped into a random .css in LogonPoint). The
	# admin GUI code is skipped: its libraries name these markers as strings.
	: > "$T/f10"
	# shellcheck disable=SC2046
	set -- $(dirs "$WEB")
	[ $# -gt 0 ] && find "$@" -type f -size -20000k ! -path '*/admin_ui/*' -exec grep -lE '^-----BEGIN (RSA |EC |DSA |ENCRYPTED )?PRIVATE KEY-----|^#NS[0-9]+\.[0-9]+ Build|^set ns config |^add ns ip |^set ns hostName |^===(CONF|KEY):' {} + 2>>"$E" |
		list | sed 's/$/  (contains a private key or NetScaler config - do not open it on the box)/' > "$T/f10"
	finding COMPROMISE "Private keys or NetScaler config in a web folder - copied there to be downloaded" "$T/f10"
	# Startup scripts and crontabs that mention the SAML-attack kit: a mention
	# (echo, pgrep, a check) is not a launch - REVIEW with the line; the kit
	# files themselves are COMPROMISE above
	: > "$T/f8"
	for f in /flash/nsconfig/rc.netscaler /flash/nsconfig/nsafter.sh /flash/nsconfig/nsbefore.sh "$R"/var/cron/tabs/* /etc/crontab; do
		f=${f#$R}; [ -f "$R$f" ] || continue
		grep -nvE '^[[:space:]]*#' "$R$f" 2>/dev/null | grep -E '\.slap/|slapshot|whipd|agent\.pl|nsvmd|\.nsvm/|\.relay/' | cut -c1-160 | sed "s|^|$f:|"
	done | redact > "$T/f8"
	finding REVIEW "Startup scripts or crontabs that mention the SAML-attack kit (.slap, slapshot, whipd, agent.pl, nsvmd, .relay) - check whether they start it" "$T/f8"
) || { echo "[SKIPPED] check 19 (Exploit payload files) stopped with an error (exit $?)"; echo SKIPPED >> "$T/count"; }

# --- 20. Exploit, scanner and probe strings in the web logs ----------------
(
	# errlogs: every httperror*.log* rotation, unzipped
	# vlogs: the Gateway's own access log (httpaccess-vpn*), unzipped
	vlogs() { for f in "$R"/var/log/httpaccess-vpn*.log "$R"/var/log/httpaccess-vpn*.log.*; do
		[ -f "$f" ] && rd "$f"; done; }
	errlogs() { for f in "$R"/var/log/httperror*.log "$R"/var/log/httperror*.log.*; do
		[ -f "$f" ] && rd "$f"; done; }
	# sum <label> [noip]: stdin log lines -> "label: N line(s), status 404 x3" and
	# the client IPs. Web log lines start with the client IP, error log lines
	# say "client IP"; 127.0.0.x is the NetScaler itself forwarding the request.
	sum() { awk -v l="$1" -v noip="$2" '
		{ n++; ip = $1
		  # an address has a dot or two colons ("Dec" is all hex digits too)
		  if (ip !~ /^[0-9a-fA-F.:]+$/ || (ip !~ /\./ && ip !~ /:.*:/)) { ip = ""; if (match($0, /client [0-9a-fA-F.:]+/)) { ip = substr($0, RSTART + 7, RLENGTH - 7); sub(/:[0-9]+$/, "", ip) } }
		  if (ip ~ /^127\./) { lo++; ip = "" }
		  if (ip != "" && !(ip in s)) { s[ip]; if (++k <= 5) ips = ips (k > 1 ? ", " : "") ip }
		  if (match($0, /" [0-9][0-9][0-9] /)) { st = substr($0, RSTART + 2, 3); if (!(st in c)) so[++m] = st; c[st]++ } }
		END { if (!n) exit
			printf "%s: %d line(s)", l, n
			if (m) { printf ", status"; for (i = 1; i <= m; i++) printf "%s %s x%d", (i > 1 ? "," : ""), so[i], c[so[i]] }
			printf "\n"
			if (!noip && k) printf "    from %s%s\n", ips, (k > 5 ? " and " k - 5 " more" : "")
			if (!noip && lo) printf "    %sfrom 127.0.0.x - the NetScaler itself, this log does not show the real client\n", (k ? "also " : "") }'; }
	{
		alogs | grep -E 'httpworkbench|CVE-2026-88771-scanner|pinggy\.net|serveousercontent\.com|ddns\.1433\.eu\.org|staticship\.org|smartdnslog\.com|ArtifactChecker/|/id009\.txt|/rce\.txt|oast\.fun|dnsl\.cc|webhook\.site|dnshook\.site|Team-NetScaler-Inventory|"[A-Z]+ /nsconmsg|NX-CVE-OK|Nx-zD|nx_verify|nx_proof|/Nx_[0-9]+\.html|wtw888|ns-88771-poc|PoCbit' | sum "exploit canary / scanner strings"
		# PHP2Shell (CTX697263) exploit and scanner markers from CISA's SIGMA rule r2
		# and its public PoCs - attempts against the management GUI
		{ alogs; errlogs; } | grep -E 'B7kQpoc6|BNDRY12345|BGCTXBOUNDARY|php2shell|p2shell|p2sleak|/p2s\.txt|PWNED::|shellflow|php2scan|php-upload-progress-scan|xqsuvwz3n97wu8j3emz1axuo5y|p2s9rdme2st6guc9g0rafic|godofthunder\.st|botlesscucks\.st|gettingheadfromduckysmom\.st' |
			sum "PHP2Shell exploit / scanner markers (CTX697263, management GUI)"
		alogs | grep -E 'LogonPoint/custom/receiver(\.v[0-9]+)?\.min(\.[0-9a-f]+)?\.cssg?|/receiver\.deb[ ?"]|\.(ctxs|slap)\.receiver|"[A-Z]+ /[^ "?]*/LogonPoint/[^ "?]*[^/ "?]\.receiver([ ?.])' | sum "requests for *.receiver web shells (.ctxs.receiver, .slap.receiver, random names)"
		# the key-theft payload writes a random 6-character .css into LogonPoint and
		# fetches it (Poppelgaard 1.14 field report): 404 = failed, 200 = check it
		alogs | awk 'match($0, /"(GET|HEAD) \/logon\/LogonPoint\/[A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9]\.css[ ?]/) {
			n = substr($0, RSTART, RLENGTH); sub(/.*LogonPoint\//, "", n); sub(/\.css.*/, "", n)
			if (n ~ /[0-9]/ && n ~ /[A-Za-z]/) print }' | sum "requests for random 6-character .css files in LogonPoint (pick-up of the config / key theft - a 200 needs a look)"
		# CVE-2026-88779 probes (Lupovis): User-Agent probe/1, or a very long
		# request to the SAML endpoints - a hunting lead, not proof
		alogs | awk '/"probe\/1"/ || (/"(GET|POST|HEAD) \/(saml\/login|saml\/logout|cgi\/samlauth)/ && length($0) > 2500)' | cut -c1-400 |
			sum "SAML probes (User-Agent probe/1 or very long /saml/login, /cgi/samlauth requests - CVE-2026-88779 lead)"
		alogs | grep -E '/logon/LogonPoint/css/LogonUISimple\.html\.style\.min(\.[0-9a-fA-F]+)?\.css[ ?]' | sum "requests for the .local_journal web shell alias"
		alogs | grep -E '"[A-Z]+ /logon/insight-new\.js[ ?]' | sum "requests for insight-new.js (stolen config staged here)"
		{ alogs; logs; } | grep -iE 'platypus-agent|x-protobuf-platypus|/api/v1/agents?/(enroll|link)' | sum "Platypus agent traffic"
		alogs | grep -E 'nsepa\.deb' | grep -E '" 206 1 ' | sum "1-byte nsepa.deb probes (HTTP 206)"
		{ alogs; errlogs; } | grep -E 'vp_probe_nonexist' | sum "recon marker vp_probe_nonexist"
		# Unit 42: any request for this page is anomalous
		alogs | grep -E '"[A-Z]+ /logon/LogonPoint/Authentication/GetUserName[ ?]' | sum "requests for Authentication/GetUserName"
		# version fingerprinting: the timestamp in rdx_en.json.gz gives away the
		# build; the admin GUI stylesheet has no business on the Gateway (vpn log)
		{ alogs | grep -E '"[A-Z]+ /vpn/js/rdx/core/lang/rdx_en\.json\.gz[ ?]'
		  vlogs | grep -E '"[A-Z]+ /admin_ui/common/css/ns/ui\.css[ ?]'; } | sum "version fingerprinting (rdx_en.json.gz, admin ui.css)"
		errlogs | grep -iE '/vpns?/scripts/[^ ]*\.(deb|sig|php)|/vpn/media/[^ ]*\.ico' | sum "errors for package/icon files (web shell use)"
		logs | grep -v 'shell_command=' | grep -E 'scanner-probe' | sum "scanner-probe login attempts" noip
		# payload strings (Arctic Wolf), web shell header names (Mandiant) and the
		# Unit 42 web shell login token
		# + Poppelgaard 1.11/1.12: setuid shell, forced reboot, NSX markers, the SAML
		# attack's /t/<hex> download path, the Platypus agent install and token
		# + Rapid7 (19/22 Oct): the nsvmd installer r.sh?k=, chflags uchg (locks
		# implant files against deletion), nsvmd -sni c.v5v.in
		pl='r[.]sh[?]k=|chflags[[:space:]]+uchg|-sni[[:space:]]+c[.]v5v|xd7h/|nsmon|update_c08937|update_result_|/dev/tcp/|nc[[:space:]]+-e[[:space:]]|base64[[:space:]]+-w0|exec-ok|HTTP_X_UX|HTTP_NSC_(LDAP|CLIENTTYPE)|e826d7ddf3c85920|chmod[[:space:]]+[+]?6555|nsshutdown[^a-z]{1,8}-R|;#[[:space:]]*NSX[0-9a-fA-F]|:443/t/[0-9a-f]{6}|/api/v1/install/|AGENT_TOKEN|plt_[a-z0-9]{12,}[.]|--data-binary[[:space:]]*@|:8877/|:8899/s/|src=agent|[.]oob[.][0-9]+[.][0-9]+[.]|:65533/s|i77AMHeTM1Z7892K|/files/kw2-freebsd|"(fefypa|fdylo9):'
		{ alogs; errlogs; } | grep -E "$pl" | sum "payload strings / web shell header names"
		{ logs; logs messages; } | notadmin | grep -E "$pl" | sum "payload strings in ns.log / messages" noip
		# attack payloads in requests to the login pages (Deyda) - still visible
		# after ns.log has rotated; normal logins are not matched
		{ alogs; errlogs; } | grep -iE '(/nf/auth/doAuthentication\.do|/cgi/login|/p/u/doLogon\.do|/logon/LogonPoint/tmindex\.html|/logon/LogonPoint/Authentication/GetUserName)[^[:cntrl:]]*(pitboss|NSPPE|PPE unexpectedly died|missed too many heartbeats|%3B|%60|\$\{IFS\}|curl[[:space:]]|wget[[:space:]]|fetch[[:space:]])' |
			sum "attack payloads in login-page requests"
		# the same injection sent on any other path or in the User-Agent (Huntback.io:
		# 14 of 1,069 injections, including an ns.conf copy)
		alogs | grep -iE '(pitboss|PPE unexpectedly died|missed too many heartbeats)[^"]*(\$\{IFS|`|\$\(|;|\|[[:space:]]*sh)' |
			grep -viE '(/nf/auth/doAuthentication\.do|/cgi/login|/p/u/doLogon\.do|/logon/LogonPoint/tmindex\.html|/logon/LogonPoint/Authentication/GetUserName)' |
			sum "injection text in other web requests (any path or User-Agent)"
	} > "$T/f"
	finding ATTEMPT "Exploit, scanner and probe strings in the logs (the box was found and tested)" "$T/f"
	# Requests for names the attackers used that are also ordinary or ambiguous:
	# a short archive URL (Rapid7) and package names that real clients may use too
	{
		alogs | grep -E '"[A-Z]+ /vpn/c[ ?]' | sum "requests for /vpn/c (a config archive was staged there)"
		alogs | grep -E '"[A-Z]+ /vpns?/scripts/linux/(nsgclient18|nsgclient18_32|nsg64)\.deb[ ?]' | sum "requests for nsgclient18[_32].deb / nsg64.deb (web shell names, also real package names)"
	} > "$T/f5"
	finding REVIEW "Requests for files the attackers staged or used - check status, size and client" "$T/f5"
	# PHP errors raised while running a file with a non-PHP extension: PHP
	# executed it, so a handler for that extension was active (Mandiant).
	errlogs | grep -E 'PHP (Parse|Fatal|Warning|Notice|Deprecated)' |
		grep -iE ' in /[^ ]+\.(deb|sig|rpm|tgz|sh|so|dat|ico|png|gif|jpg|css|js|html?|txt)( |:|$)' | cut -c1-200 > "$T/pe"
	head -10 "$T/pe" > "$T/f4"
	n=$(wc -l < "$T/pe" | tr -d ' '); [ "$n" -gt 10 ] && echo "... $((n - 10)) more" >> "$T/f4"
	finding COMPROMISE "PHP ran a file with a non-PHP extension (web server error log)" "$T/f4"
	# PHP2Shell (CTX697263) crashes PHP's memory handling before any script runs:
	# "Allowed memory size ... in Unknown on line 0" and crash traces naming
	# pDestructor / zif_system (CISA SIGMA r2). Other faults can cause the first.
	errlogs | grep -E 'PHP Fatal error:.*Allowed memory.* in Unknown|pDestructor|zif_system' | cut -c1-200 > "$T/pe"
	head -10 "$T/pe" > "$T/f7"
	n=$(wc -l < "$T/pe" | tr -d ' '); [ "$n" -gt 10 ] && echo "... $((n - 10)) more" >> "$T/f7"
	finding REVIEW "PHP errors that PHP2Shell exploitation causes (CTX697263) - other faults can cause them too; check the time and the build" "$T/f7"
	# The exploit canary served = the injected command ran (the file never
	# exists on a clean box). xua.html / c88771.json are timed against the
	# attempt in check 2 instead.
	alogs | grep -E '"[A-Z]+ /[^ "?]*/(nx_verify|nx_proof|Nx_[0-9]+)\.html[ ?][^"]*" 2[0-9][0-9] ' | cut -c1-200 > "$T/can"
	head -10 "$T/can" > "$T/f3"
	n=$(wc -l < "$T/can" | tr -d ' '); [ "$n" -gt 10 ] && echo "... $((n - 10)) more" >> "$T/f3"
	finding COMPROMISE "An exploit proof file (nx_verify.html, nx_proof.html, Nx_<n>.html) was served (2xx) - an injected command ran on this box" "$T/f3"
	alogs | grep -E 'HeadlessChrome' | sum "HeadlessChrome requests" > "$T/f2"
	finding REVIEW "Headless browser automation against the Gateway (may be your own monitoring)" "$T/f2"
) || { echo "[SKIPPED] check 20 (Exploit and probe strings) stopped with an error (exit $?)"; echo SKIPPED >> "$T/count"; }

# --- 21. Shell history: LDAP credential and key theft ---------------------
(
	# The NetScaler logs every shell command. The patterns use [x] brackets so
	# this script's own logged commands never match them; searches run with
	# grep/awk (by you or other scanners) are skipped too.
	# oldest rotation first (sh.log.9.gz ... sh.log.0.gz, sh.log), so the newest
	# lines come last and are the ones shown
	for b in sh bash; do
		ls "$R/var/log/$b.log".* 2>/dev/null | awk '{ n = $0; sub(/.*\.log\./, "", n); sub(/\..*/, "", n); print n + 0 "\t" $0 }' |
			sort -rn | cut -f2-
		echo "$R/var/log/$b.log"
	done | while IFS= read -r f; do [ -f "$f" ] && rd "$f"; done |
		grep -E 'l[d]apsearch|o[p]enssl[[:space:]]+s_client|/flash/nsconfig/k[e]ys|F[12][.]k[e]y|d[a]tabase[.]php|L[D]APTLS_REQCERT|c[p][[:space:]]+/usr/bin/bash|d[e]l[[:space:]]+/etc/auth[.]conf|h[t]tpd[[:space:]]+-k[[:space:]]+restart|c[h]mod[[:space:]]+[ug]?[+]s|n[s]shutdown[[:space:]]+-R|c[h]mod[[:space:]]+(-[A-Za-z]+[[:space:]]+)*([ugoa]*[+=][rwxXt]*s|0?[2-7][0-7]{3}[[:space:]])|k[i]ll[[:space:]]+-HUP[^"]*httpd|n[s]_monuploadd_err[.]pl[^"|]*-WR' |
		# a search alone (grep/awk/sed with nothing chained) is someone looking
		# (a "|" inside the search pattern is fine; ; && ` $( -exec or a pipe into
		# a shell or interpreter chain a real command)
		awk '{ c = $0; if (match(c, /(sh|shell)_command="/)) c = substr(c, RSTART + RLENGTH)
			if (c ~ /^[[:space:]]*(z?[ef]?grep|awk|sed)[[:space:]]/ &&
			    c !~ /;|&&|`|\$\(|-exec|\|[[:space:]]*(sh|bash|perl|python[0-9.]*|php)([[:space:]]|"|$)/) next
			print }' | redact | cut -c1-200 > "$T/h"
	# the NetScaler CLI "reboot" runs "nsshutdown -R -D ..." - normal, but check the time
	sed 's/\(nsshutdown -R -D .*\)$/\1  (a reboot from the CLI looks like this - match it with your change records)/' "$T/h" > "$T/h2" && mv "$T/h2" "$T/h"
	n=$(wc -l < "$T/h" | tr -d ' ')
	# reboots first, so other commands are not pushed out of the last 10
	{ grep 'a reboot from the CLI' "$T/h"; grep -v 'a reboot from the CLI' "$T/h"; } > "$T/h2" && mv "$T/h2" "$T/h"
	{ [ "$n" -gt 10 ] && echo "... $((n - 10)) more line(s) not shown"; tail -10 "$T/h"; } > "$T/f"
	finding REVIEW "Shell commands that read credentials or keys, restart the web server, set setuid, force a reboot or run ns_monuploadd_err.pl -WR by hand - check who ran them" "$T/f"
) || { echo "[SKIPPED] check 21 (Shell history) stopped with an error (exit $?)"; echo SKIPPED >> "$T/count"; }

# --- 22. Admin accounts added, EPA checks removed (config-only payload) ----
(
	# A 2026 payload needs no web shell: through cli_script.sh it adds a system
	# user, sets every epaAction to -defaultEPAGroup NO_AUTH, unbinds the EPA
	# policies, dumps the running config to /var/tmp/c1.txt / c2.txt (and the
	# policy labels to labels.txt) and saves the config.
	: > "$T/f"; : > "$T/f2"
	# Running-config dumps left in the temp folders: they hold password hashes
	# and encrypted secrets. The payload's own names are COMPROMISE.
	for d in /tmp /var/tmp; do
		[ -d "$R$d" ] || continue
		find "$R$d" -maxdepth 1 -type f -size +0 2>>"$E" | while IFS= read -r f; do
			# results-nshunt*, nshunt*; .shrun.cache is NetScaler's own "show running" cache
			case "${f##*/}" in results-nshunt*|nshunt*|.shrun.cache) continue ;; esac
			grep -qE '^#NS[0-9]+\.[0-9]+ Build|^(add|set) (ns ip|ns config|system user|ns hostName) ' "$f" 2>/dev/null || continue
			# c1.txt / c2.txt are the payload's names, but also names admins use
			# to compare configs: one trace only (see below)
			case "${f##*/}" in
			c1.txt|c2.txt) printf '%s  %s  (running config dump - name used by the payload)\n' "$(when "$f")" "${f#$R}" ;;
			*) printf '%s  %s  (running config dump)\n' "$(when "$f")" "${f#$R}" >> "$T/f2" ;;
			esac
		done >> "$T/f"
	done
	dsig=0; [ -s "$T/f" ] && dsig=1
	if [ -s "$T/f" ] && [ -f "$R/var/tmp/labels.txt" ]; then
		printf '%s  %s  (policy label dump - written by the same payload)\n' "$(when "$R/var/tmp/labels.txt")" /var/tmp/labels.txt >> "$T/f"
		dsig=2
	fi

	# Commands the NetScaler logged (ns.log CMD_EXECUTED): who added or bound
	# a system user, switched EPA failures to NO_AUTH or unbound EPA policies.
	logs | grep 'CMD_EXECUTED' |
		grep -E 'Command "(add system user|bind system user|set authentication epaAction([^"\\]|\\.)*NO_AUTH|unbind (authentication vserver|authentication policylabel|vpn vserver) ([^"\\]|\\.)*-polic)' |
		awk '{ u = ""; if (match($0, /User [^ ]+/)) u = substr($0, RSTART + 5, RLENGTH - 5)
			ip = ""; if (match($0, /Remote_ip [0-9a-fA-F.:]+/)) ip = substr($0, RSTART + 10, RLENGTH - 10)
			d = ""; if (match($0, /[0-9][0-9]\/[0-9][0-9]\/[0-9][0-9][0-9][0-9]:[0-9][0-9]:[0-9][0-9]/)) {
				s = substr($0, RSTART, RLENGTH); d = substr(s, 7, 4) "-" substr(s, 1, 2) "-" substr(s, 4, 2) " " substr(s, 12, 5) " UTC" }
			# the command, with \" (quoted names) kept whole; the positional
			# password of "add/set system user" is masked by redact below
			c = ""; if (match($0, /Command "([^"\\]|\\.)*"/)) { c = substr($0, RSTART + 9, RLENGTH - 10); gsub(/\\"/, "\"", c) }
			printf "%s  by %s from %s%s: %s\n", d, (u != "" ? u : "?"), (ip != "" ? ip : "?"),
				(ip ~ /^127\./ ? " (the box itself - a script)" : ""), c }' | redact | cut -c1-220 > "$T/cmd"
	# The source decides: GUI, SSH and NITRO commands carry the admin PC's IP,
	# while a script on the box (cli_script.sh / nscli, like the payload) logs
	# 127.0.0.1. A script adding admins or letting EPA failures through is the
	# payload; the same commands from an admin PC only need confirming.
	# Admins also run cli_script.sh on the shell, so one such command alone is
	# REVIEW. COMPROMISE needs two of the payload's traces together: a script
	# adding/binding an admin, a script switching EPA to NO_AUTH, the c1/c2 dumps.
	sig=$dsig
	grep -qE '\(the box itself - a script\): (add|bind) system user' "$T/cmd" && sig=$((sig + 1))
	grep -qE '\(the box itself - a script\): .*NO_AUTH' "$T/cmd" && sig=$((sig + 1))
	# the c1/c2 dumps: COMPROMISE together with another trace, else REVIEW
	if [ "$sig" -ge 2 ]; then
		finding COMPROMISE "Config dumps written by the admin-account payload (c1.txt / c2.txt) - the config was read and changed" "$T/f"
	else
		cat "$T/f" >> "$T/f2"
	fi
	finding REVIEW "Running config copies in temp folders (they contain password hashes and secrets - delete when done)" "$T/f2"
	if [ "$sig" -ge 2 ]; then
		grep -E '\(the box itself - a script\): ((add|bind) system user|.*NO_AUTH)' "$T/cmd" > "$T/cmdhi"
		grep -v -E '\(the box itself - a script\): ((add|bind) system user|.*NO_AUTH)' "$T/cmd" > "$T/cmdlo"
	else
		: > "$T/cmdhi"; cp "$T/cmd" "$T/cmdlo"
	fi
	for x in cmdhi cmdlo; do
		n=$(wc -l < "$T/$x" | tr -d ' ')
		{ [ "$n" -gt 15 ] && echo "... $((n - 15)) older line(s) not shown"; tail -15 "$T/$x"; } > "$T/$x.f"
	done
	finding COMPROMISE "A script on the box added admin accounts and let EPA failures through or dumped the config (a 2026 payload) - check the accounts below" "$T/cmdhi.f"
	finding REVIEW "Admin accounts created, EPA failures let through, or policies unbound from Gateway / authentication vservers (EPA, SAML mitigation) - make sure the admin shown did this" "$T/cmdlo.f"

	# Saved config: EPA failures let through, and admin accounts that are not
	# in a copy from before the campaign. "save ns config" rotates only
	# ns.conf.0-4 (days); upgrades leave ns.conf.NS<old build>. Baseline: the
	# newest copy older than Aug 1 2026 (first recon Aug 21), else the oldest.
	: > "$T/f4"
	c=/flash/nsconfig/ns.conf
	if [ -f "$R$c" ]; then
		grep -nE '^(add|set) authentication epaAction [^ ]+ .*-defaultEPAGroup NO_AUTH' "$R$c" 2>>"$E" |
			cut -c1-160 | sed "s|^|$c:|; s|\$|  (EPA failures let through)|" >> "$T/f4"
		touch -t 202608010000 "$T/campaign"
		old=""
		for x in "$R$c".[0-9]* "$R$c".NS* "$R$c".bak*; do [ -f "$x" ] && printf '%s\n' "$x"; done > "$T/copies"
		if [ -s "$T/copies" ]; then
			# shellcheck disable=SC2046
			old=$(find $(cat "$T/copies") ! -newer "$T/campaign" 2>/dev/null | xargs ls -t 2>/dev/null | head -1)
			[ -z "$old" ] && old=$(xargs ls -t < "$T/copies" 2>/dev/null | tail -1)
		fi
		# users (quoted names whole) and their admin bindings, per config file
		users() { awk '/^(add|bind) system user / { s = $0; sub(/^[a-z]+ system user +/, "", s); q = substr(s, 1, 1)
				if ((q == "\"" || q == "\047") && (e = index(substr(s, 2), q))) { u = substr(s, 1, e + 1); r = substr(s, e + 2) }
				else { u = s; sub(/ .*/, "", u); r = substr(s, length(u) + 1) }
				if ($1 == "add") print "U\t" u; else { split(r, w, " "); if (tolower(w[1]) ~ /^(superuser|sysadmin)$/) print "A\t" u "\t" w[1] } }' "$1" 2>/dev/null | sort -u; }
		users "$R$c" > "$T/unow"
		# Compare with the baseline copy; it should be from before the campaign.
		# If it is newer (or missing), the attacker's account may already be in
		# it: then every admin account is listed as well.
		: > "$T/uold"; of=""
		[ -n "$old" ] && users "$old" > "$T/uold" && of="${old#$R} ($(when "$old"))"
		pre=""; [ -n "$old" ] && [ -z "$(find "$old" -newer "$T/campaign" 2>/dev/null)" ] && pre=1
		awk -F '\t' -v o="$T/uold" -v of="$of" -v pre="$pre" 'FILENAME == o { old[$0]; if ($1 == "U") ou[$2]; next }
			$1 == "A" { adm[$2] = $3; ao[++a] = $2 }
			of != "" && !($0 in old) { if ($1 == "U") nu[++k] = $2; else if ($2 in ou) pr[++m] = $2 "\t" $3 }
			END { for (i = 1; i <= k; i++) { print "system user " nu[i] (nu[i] in adm ? " (bound to " adm[nu[i]] ")" : "") " - added after " of; done[nu[i]] }
				for (i = 1; i <= m; i++) { split(pr[i], x, "\t"); print "system user " x[1] " - bound to " x[2] " after " of; done[x[1]] }
				if (!pre) for (i = 1; i <= a; i++) if (!(ao[i] in done)) { done[ao[i]]
					print "system user " ao[i] " - bound to " adm[ao[i]] "  (no saved config from before Aug 2026 to compare with - check every admin account)" } }' "$T/uold" "$T/unow" >> "$T/f4"
	fi
	finding REVIEW "Saved config: new system users or EPA failures let through - make sure an admin did this" "$T/f4"
	# the update_c08937.pl payload creates the admin account sec_monitor (SpiderLabs)
	# or gw_health (watchTowr, 6 Oct)
	: > "$T/f5"
	# print only the command words - the saved line carries the password hash
	[ -f "$R$c" ] && awk -v f="$c" '/^(add|bind) system user (sec_monitor|gw_health)( |$)/ {
		printf "%s:%d: %s %s %s %s%s  (account created by a published payload)\n", f, NR, $1, $2, $3, $4, ($1 == "bind" ? " " $5 : "") }' "$R$c" 2>>"$E" >> "$T/f5"
	grep -E 'system user (sec_monitor|gw_health)( |$)' "$T/cmd" >> "$T/f5"
	finding COMPROMISE "Admin account sec_monitor or gw_health - created by the update_c08937.pl payload" "$T/f5"
) || { echo "[SKIPPED] check 22 (Admin accounts and EPA) stopped with an error (exit $?)"; echo SKIPPED >> "$T/count"; }

# --- 23. Known web shell / payload files by hash and by code -------------
(
	: > "$T/f"; : > "$T/f2"
	# sha256 <file>: FreeBSD has sha256, other systems sha256sum / shasum
	# the hash tool's own exit status counts (no pipeline that would hide it)
	if command -v sha256 >/dev/null 2>&1; then h256() { sha256 -q "$1"; }
	elif command -v sha256sum >/dev/null 2>&1; then h256() { o=$(sha256sum "$1") || return 1; printf '%s\n' "${o%% *}"; }
	else h256() { o=$(shasum -a 256 "$1") || return 1; printf '%s\n' "${o%% *}"; }; fi
	# GreyNoise, IFIN, eSentire (.ico/.deb), Arctic Wolf (/xd7h/x, nsmon.pl,
	# initial payload, update_c08937.pl, Platypus agent), Unit 42 (nsg64.deb,
	# staged payload, decoded script). Hashes change per victim: the code
	# markers below matter more. SAML attack (2 Oct, via PitScaler / Poppelgaard
	# 1.10, single-source): kit dropper, Perl payload, Sliver download script.
	# Via Gotham / Poppelgaard 1.12 (3 Oct): the /v script, kit generations 2
	# and 3, chisel, Sliver implants (FreeBSD Sliver 0188b0eb: PitScaler, Expel).
	# watchTowr (6 Oct): Sliver ns_helper, update_c08937.pl and its web shell,
	# the SSH backdoor dropper /var/1 and binary /var/walk, /usr/bin/walk.
	# CISA SIGMA rule r1 (13 Oct, 8 file hashes) and Gotham kit hashes (via
	# Poppelgaard 1.15/1.16). Rapid7 (19/22 Oct): 1.sh, 17447d.sh, 2.sh / r.sh,
	# the scanner vc / scanner-freebsd-amd64 and the proxy agent nsvmd. PHP2Shell
	# files from CISA's SIGMA rule r2 (5 Nov).
	H="6f5a2a452a7901323abd21879c6cecccb47c06aeeaccb1b467212f3b11e4b1e7 ed082f744f035035900f67edf438f2f7d0528ac501234f63d476d65273cdb9a1
	5ea5ea61e9062822bee3f66ef5ff47c217178d9e31936ad6daf10c5dfae44d12 7add390ceee4a1373211b3e340451b34f08965fc4d805f94c9b8cebdc0775774
	73b74309f4728d169cc9edfb2767c5aadd75d39b62de93c935a86c777d2646bc 9c7bf01d2c2cb31a3609d27c1bc9abc60d86e37b7f9908547e0c75fb18b99aab
	57f9f30c50240fd48d761de7961a430cdebf2c084a36bc76d376a1ce8e6dfa9d 974b69782fdf5d67b97cfd508465939e44ee10798dbcc1e82b92d78776bad938
	927c7fbef2e620c1ce482c3ed67ebf53da97693c1d6c7552c77aec84ba982cf8 ae22ef2517b5c0fb47f78745b9cb5260acee0e751b89bcd354640ff8bc8d29ec
	1bd314b661396c7086f6367fbbb48025e03ca2de69c073d53a8b0a38aa5fbb7d 79c65fa04541032e251fa4796b97800374b63c7982593dd1a2e0db605d429186
	e9fe43968c6c0955300e3bc4d7fb0b05a18570b4733aaf4f5c6f7f09be5a242c c98aee75c5e199c9b5527984ce48675d665963f7cab8ce9f2e82465de6b58727
	72cff13fcba75504485e94fa6bfc5e9363e860f49efdba68feb583148eec38f2 b9b0a4380db462c706597bd3e6a08d4d99fcbbf0919d63eb99b488d396c8ce63
	c2f5532f3209dce0bd30ead47a2616a74ce8170324ef68dfd59acac3f5f1da34
	74da9485815ee124e2ebe155dbcfb758b54bd97760956998abf64838c865f78b ec6d42cc99e3c7870dc11606643e8b296e4aadafaf886f05506e1f515aa55eee
	12b15fe585a21d33eeb863fc5a246596225a77185a314d55de3c980bbe11e9c0 83307fb218b557a0a1cab46e094b038f9b795d2d02bd04ac7ce4e0d3eb4ec8c3
	b9bc8d87ef77f63082445f5664e02a84db568f6d8147e077b97dc15df9f2a36b 12ff1448594844ffe072674e4da36c2bb92bce19bfdf494bcae0542ce6e1731a
	d04663bdab3183c94381d19eec7af59f90890497d5ad95c7af1c00d0fe8901dc 0a7f88a74e82725e8ceaf9aa0b25b43c43105ff7653b29a0cbba94ce40b04447
	602b859d38c02c559f62e5c6f7ba30265b2ffd7faf528a3b0151727c7a1dc2d3 899299dcaa6531e450cfc844f7948bc3180c6cbebc43cf751e65ee261f6732cd
	84f23d964ab636c81d95c3185f06a2ec628a9762dc767131d775500caf8dda0a 0188b0eba4b01c4fb838df9d1d76c76d7f1dc22897e25161975b606c134c1027
	6c8929c6bc1ad59c4742d2671b797a08e36b8f3ec6ab479afc08bec62a3c2657 0e9e1a1644c0f445fe20735f6ab56e0ba61c9e51d76c34e14e729a9db9d78bf1
	c0ebf54be0aeddd5b953df8a60bff7fc88d571e948405c24f6b5d6c1aa17558a 6caf647ec5a440739b7ef073ccf30463ace79a17c9195eb528ea826c4c0000c4
	530fb1522dc0a023bc3412d576c52a553933d302ed445475501acf8e7cfea46b
	04db3fc44c81886844ef47949d7f352953a6bf1be4866be1fb3e7e12c452e3ac 2d2c2f6842982f7e1cb894ce915d39f2a9861009c7ecb1b90da803f2c3c608f4
	38b7c597c3f33f2caa2b2de9873f15cf9cb9984b0eacb801ef4b654a96ba9bd0 89b64bd45478e53299f9c422cbba40fac3ac0712b551b85185e38203f7f984c6
	b30cade420a761371c1fa7f67a8b35a5ad2fd5aecd382c460849c5eaf82dc542 be5832f3993ff63a36100b2f7b89c8d385e20dd9d72876700e7ade9fb9e6d4cb
	e8e7a154961c68ba4f3781df40dfe676f168f5cf9184836a07df171992c3e87b f9a7f2a585cc9b5138be417dd2b546dcf39ab4853e143525b1405c2c56ecd757
	be559fb34104b8ce491082276084e76736f5a5ec6b8d05fe31adc60ec063e447 dc07e82e31f874c386e74bb5882c269a3d33a774a7b9772b11830bf6d33bfc7e
	9f792058552da5cbbb08693694d31a31d360be8402a3c9d41584d34e3b569be7 cd6b7acea0bdbcf8b6e8b2e62ea710ab3d9e59111202ac7a733d109c27c948fd
	6774bfed99da38cec82e721de4bd64a67db7840efadcc71e7df02eb6f0a03c44 a0ba4e1ad622d9c3d950b4156d4430812d05bee216ab22c3804a9f7a80535556
	56a892d80096a9db4ca473a9c3109729c60a5ba901d6ba65948bdb1f4a6fb186 8e8b9532ce40eacfe1b4cf2b11241878b70b910aabd90b453b1460df19b51a4d
	eaf0086237879bbaac00a5874c0e2ff84deede1ba10e6b706e2288fd3a31cdde ffe052fc50271e7739d458b155df790438776032bfd125b974735e1dd9c0b138
	0c5486f06620e26e316f4b33f318b0d646d5e1133789331aa2fed012360d1486 267a3c8ed021a0a52c29bf076617a0dfd5cd5285202b8d0bd9ad0712110ccae8
	e2529d4afa39ae4db2eb05d5176317c906289abf09660c75bdeec43e54c55aa3 150ae88f0999032e2a6113501d6082f54a3ed98d02427b21a96e773a27d7bf16
	40caf199ca1ebe056a74427f8e9db06c66899e33ae09c0ec2769ec70bf6dd8e7 27d926a6708d6769d97d065e7a5a860ab496eab272c03d1cebc55ec71b954fa2
	1485e14e0f62bc94664eec341cabd275dad7d30b1d496c40ec340c9a0d9f0ba8 535b9e298defd3449ba2b10b9828925d3ce344872dcbd9470c0e8db20f0aae83
	6f84cc354b785157983efa8f4b674d2e1d6c3331017f29ff8d51bc43668d4b0f 2d692ee6dcb41c249c55881897b7dec0550b92963e07fccdb11ad655601977c3
	66bcbc8c2b9d847a1e976e57972e10eac98e9b894cbf30510bff1e8d63efb81f 1c93ea48fa7ff886a6d81e44869dd7962309e95d01c1561df362b0b18007a562
	9c15dc5a510bf2e8a16c846e61fa35c50ef733b72d4e47b6e8307498a398443c c1e81cfbaf7e4cccad7d7f43c1a624b791ba1b7f1d176e224455138604837b4c
	5e99d6023dce9bb18d845a37fcdbc7ea574fdb20ab8d888ec54c695382d46036"
	SELFH=$(h256 "$0" 2>/dev/null)
	# names with a line break cannot be read line by line (NetScaler's own
	# bm_prefix_<base64> bookmarks have them); they are left out of the hashing
	NL=$(printf '\n_'); NL=${NL%_}
	PLACES="/var/netscaler/logon/LogonPoint/custom /var/vpn /var/netscaler/gui/vpn/scripts /var/netscaler/gui/vpns/scripts /netscaler/ns_gui/vpn/scripts /netscaler/ns_gui/vpn/media"
	{
		# shellcheck disable=SC2046
		set -- $(dirs "$PLACES"); [ $# -gt 0 ] && find "$@" -type f -size -2000k ! -name "*$NL*" 2>>"$E"
		# shellcheck disable=SC2046
		set -- $(dirs "/tmp /var/tmp"); [ $# -gt 0 ] && find "$@" -maxdepth 3 -type f -size -2000k ! -name "*$NL*" 2>>"$E"
		# shellcheck disable=SC2046
		set -- $(dirs "/ /var"); [ $# -gt 0 ] && find "$@" -maxdepth 1 -type f -size -2000k ! -name "*$NL*" 2>>"$E"
		# compiled implants (Sliver, chisel: 5-10 MB) at the top of these folders
		# shellcheck disable=SC2046
		set -- $(dirs "/ /var /tmp /var/tmp"); [ $# -gt 0 ] && find "$@" -maxdepth 1 -type f -size +1999k -size -20480k ! -name "*$NL*" 2>>"$E"
		# the SSH backdoor binary (watchTowr) outside the folders above
		[ -f "$R/usr/bin/walk" ] && printf '%s\n' "$R/usr/bin/walk"
		# the Platypus agent's folder: a compiled agent is larger than 2 MB
		[ -d "$R/netscaler.local" ] && find "$R/netscaler.local" -type f ! -name "*$NL*" 2>>"$E"
	} | grep -v -E '/\.?results-nshunt[^/]*\.txt$' | while IFS= read -r f; do
		if ! x=$(h256 "$f" 2>>"$E") || [ -z "$x" ]; then echo "${f#$R}: could not be hashed" >> "$E"; continue; fi
		# this script itself (by its hash - a payload may be named nshunt.*)
		[ "$x" = "$SELFH" ] && continue
		case " $(echo $H) " in *" $x "*) [ -n "$x" ] && printf '%s  %s  (known web shell / payload SHA-256)\n' "$(when "$f")" "${f#$R}" ;; esac
	done > "$T/f"
	# Code markers where packages and theme files live:
	#  WHIPSHOT: commands from HTTP_X_UX*, or eval/base64 on HTTP_NSC_CLIENTTYPE/LDAP
	#  (NetScaler's own ns_gui PHP uses NSC_ headers and is not searched here);
	#  Unit 42 .deb web shell: its RC4 key, passphrase, login token, SUID helper
	# shellcheck disable=SC2046
	set -- $(dirs "$PLACES")
	if [ $# -gt 0 ]; then
		# (+ CISA SIGMA 13 Oct: two web shell code strings; GTIG: WHIPSHOT's <FATO> marker)
		# the Unit 42 web shell strings count in code only (PHP, a script, a
		# program or a package) - notes and IoC lists name them too
		find "$@" -type f -size -2000k -exec env LC_ALL=C grep -laF -e '7489a0f93c67fa5cdaeb4b921d90594d' \
			-e 'Rhfajaf1H992' -e 'e826d7ddf3c85920' -e '.ns_suidcmd' \
			-e 'http_response_code(404);eval(base64_decode($_SERVER[' -e 'e4d909c290d0fb1ca068ffaddf22cbd0' -e '<FATO>' {} + 2>>"$E" |
			while IFS= read -r f; do
				h=$(head -c 7 "$f" 2>/dev/null | tr -d '\177')
				if LC_ALL=C grep -qaE '<\?php|<\?=' "$f" || [ "$(head -c 2 "$f" 2>/dev/null)" = '#!' ] || [ "$h" = '!<arch>' ] || [ "${h#ELF}" != "$h" ]
				then printf '%s\n' "$f"; else printf '%s\n' "$f" >> "$T/xux"; fi
			done
		# WHIPSHOT's header name counts where code reads it ($_SERVER, getenv, <?php)
		find "$@" -type f -size -2000k -exec env LC_ALL=C grep -la 'HTTP_X_UX' {} + 2>>"$E" |
			while IFS= read -r f; do
				if LC_ALL=C grep -qaE '<\?php|<\?=|\$_SERVER\[[^]]*HTTP_X_UX|getenv[[:space:]]*\([^)]*HTTP_X_UX' "$f"; then printf '%s\n' "$f"; else printf '%s\n' "$f" >> "$T/xux"; fi
			done
		find "$@" -type f -size -2000k -exec env LC_ALL=C grep -laE 'HTTP_NSC_(CLIENTTYPE|LDAP)' {} + 2>>"$E" |
			while IFS= read -r f; do LC_ALL=C grep -qaE '(eval|base64_decode|assert|system|passthru|shell_exec)[[:space:]]*\(' "$f" && printf '%s\n' "$f"; done
	fi | sort -u | list | sed 's/$/  (web shell code: WHIPSHOT headers or the Unit 42 web shell)/' >> "$T/f"
	finding COMPROMISE "Known web shells and payloads (by SHA-256 or by their code)" "$T/f"
	# the vulnerable ns_monuploadd_err.pl (14.1-66.59 / 72.61) on a fixed build:
	# put back after the upgrade, or the upgrade did not replace it
	: > "$T/f6"
	if [ "$FIXED" = yes ] && [ -f "$R/netscaler/ns_monuploadd_err.pl" ]; then
		[ "$(h256 "$R/netscaler/ns_monuploadd_err.pl" 2>/dev/null)" = fb7f574a4c185fa8e520c47280939ce22899243a0083ee7120b7300c43baca29 ] &&
			printf '%s  %s  (the vulnerable copy from 14.1-66.59 / 72.61 on a fixed build)\n' "$(when "$R/netscaler/ns_monuploadd_err.pl")" /netscaler/ns_monuploadd_err.pl > "$T/f6"
	fi
	finding REVIEW "Vulnerable ns_monuploadd_err.pl on a fixed build - was it put back after the upgrade? compare with a clean box" "$T/f6"
	[ -f "$T/xux" ] && sort -u "$T/xux" | list > "$T/f3" && finding REVIEW "Known web shells and payloads: their names or keys (HTTP_X_UX, Unit 42 web shell) in a file without code - notes or IoC lists? open the file" "$T/f3"
	# PHP / XHTML under /var/netscaler outside the management GUI, websocketd and
	# the web folders checked above (Deyda): compare with a clean box
	[ -d "$R/var/netscaler" ] && find "$R/var/netscaler" -type f \( -name '*.php' -o -name '*.xhtml' \) \
		! -path "$R/var/netscaler/gui/*" ! -path "$R/var/netscaler/logon/*" ! -path "$R/var/netscaler/websocketd/*" 2>>"$E" |
		head -50 | while IFS= read -r f; do
			if grep -qE 'eval[[:space:]]*\(|system[[:space:]]*\(|passthru[[:space:]]*\(|base64_decode[[:space:]]*\(' "$f" 2>/dev/null; then
				printf '%s  %s  (web shell-like code)\n' "$(when "$f")" "${f#$R}"
			else printf '%s  %s\n' "$(when "$f")" "${f#$R}"; fi
		done > "$T/f2"
	finding REVIEW "PHP / XHTML files under /var/netscaler outside the GUI - compare with a clean box on the same build" "$T/f2"
) || { echo "[SKIPPED] check 23 (Known web shells by hash and code) stopped with an error (exit $?)"; echo SKIPPED >> "$T/count"; }

# --- 24. CVE-2026-88778: Enhanced ISN Generation (a config change) ---------
(
	# TCP initial sequence numbers can be predicted unless Enhanced ISN
	# Generation is enabled - the upgrade alone does not fix it. It applies when
	# a TCP-type virtual server exists, and is set per admin partition. Only the
	# saved config is read: run "save ns config" first if you changed it live.
	: > "$T/f"
	types='HTTP|SSL|SSL_BRIDGE|TCP|SSL_TCP|FTP|NNTP|RTSP|RDP|DNS_TCP|DOT|SIP_TCP|SIP_SSL|DIAMETER|SSL_DIAMETER|MYSQL|MSSQL|ORACLE|SMPP|MQTT|MQTT_TLS|MONGO|MONGO_TLS|PROXY|SSL_PROXY|USER_TCP|USER_SSL_TCP'
	for c in "$R/flash/nsconfig/ns.conf" "$R"/flash/nsconfig/partitions/*/ns.conf; do
		[ -f "$c" ] || continue
		# CLI names may be unquoted, double-quoted, or single-quoted.
		grep -qiE "^add [a-z]+ vserver (\"[^\"]+\"|'[^']+'|[^\"'[:space:]]+) ($types)( |\$)" "$c" 2>>"$E" || continue
		grep -qiE '^set ns tcpParam .*-enhancedISNgeneration ENABLED' "$c" 2>>"$E" && continue
		case "$c" in
		*/partitions/*) p=${c%/ns.conf}; printf '%s  (admin partition %s)\n' "${c#$R}" "${p##*/}" ;;
		*) printf '%s  (default partition)\n' "${c#$R}" ;;
		esac
	done > "$T/f"
	if [ -s "$T/f" ]; then
		{ echo "fix (in each partition listed): set ns tcpparam -enhancedISNgeneration ENABLED ; save ns config"
		  echo "check: show ns tcpparam | grep \"Enhanced ISN Generation\""; } >> "$T/f"
	fi
	finding REVIEW "CVE-2026-88778: Enhanced ISN Generation is not enabled - this one needs a config change, the upgrade does not fix it" "$T/f"
) || { echo "[SKIPPED] check 24 (Enhanced ISN Generation) stopped with an error (exit $?)"; echo SKIPPED >> "$T/count"; }

# --- 25. SAML: CVE-2026-88779 / CVE-2026-107406 fixed, or the stopgap -----
(
	# CTX697174 (Oct 3, 2026): a memory overflow in SAML handling, denial of
	# service, attacked in the wild. Affected: a config with "add authentication
	# samlAction" (SP) or "add authentication samlIdPProfile" (IdP) on a build
	# before 14.1-73.41 / 13.1-64.28. A fixed build needs nothing more here.
	# Until the upgrade: Citrix's Global Deny List signatures (NetScaler Console,
	# not in ns.conf), or a responder policy from Citrix support for the SAML
	# endpoints that must be bound to EVERY VPN and authentication vserver; an
	# older version did not cover /saml/login. Recognised here as a responder policy that drops or resets
	# requests to /cgi/samlauth (and /saml/login), bound to the vserver with
	# -type AAA_REQUEST. Responder policies do nothing while the Responder
	# feature is off (a field case, via the Poppelgaard checker 1.11).
	# Saved config, per partition.
	: > "$T/f8"; : > "$T/f9"
	# CVE-2026-107406 (CTX697191): a SAML IdP until 14.1-73.46 / 13.1-64.29,
	# an SP only before the CTX697096 fix - nothing to do when neither applies
	[ "$FIX79" = yes ] && { [ "$FIX406" = yes ] || { [ "$FIX406" = no ] && [ -z "$AFF406" ]; }; } && exit 0
	V=""; [ "$FIX79" = no ] && V="CVE-2026-88779 (denial of service)"
	[ -n "$AFF406" ] && V="${V:+$V and }CVE-2026-107406 (critical, code execution)"
	for c in "$R/flash/nsconfig/ns.conf" "$R"/flash/nsconfig/partitions/*/ns.conf; do
		[ -f "$c" ] || continue
		grep -qiE '^add authentication (samlAction|samlIdPProfile) ' "$c" 2>>"$E" || continue
		case "$c" in
		*/partitions/*) p=${c%/ns.conf}; where="admin partition ${p##*/}" ;;
		*) where="default partition" ;;
		esac
		awk -v where="$where" '
		# tok: the first word of s, "double" or \047single\047 quoted names whole;
		# the rest goes to REST
		function tok(s,   t, q, e) { sub(/^ +/, "", s); q = substr(s, 1, 1)
			if ((q == "\"" || q == "\047") && (e = index(substr(s, 2), q))) { t = substr(s, 2, e - 1); REST = substr(s, e + 2) }
			else { match(s, /^[^ ]*/); t = substr(s, 1, RLENGTH); REST = substr(s, RLENGTH + 1) }
			return t }
		# names with spaces are shown "quoted" (the --share copy masks them whole)
		function shown(v,   k) { k = index(v, " vserver ") + 8; return index(substr(v, k + 1), " ") ? substr(v, 1, k) "\"" substr(v, k + 1) "\"" : v }
		{ l = tolower($0); s = $0; sub(/^[^ ]+ +[^ ]+ +[^ ]+ +/, "", s) }
		l ~ /^add (vpn|authentication) vserver / { v = $2 " vserver " tok(s); if (!(v in V)) { V[v] = 1; O[++n] = v } }
		# the mitigation: a responder policy that drops or resets requests whose
		# path equals one of the SAML endpoints (the quoted path in the rule, not
		# any text containing it). The rest of the rule cannot be checked here.
		l ~ /^add responder policy / && index(l, "\\\"/cgi/samlauth\\\"") && l ~ /" +(drop|reset)( |$)/ {
			P[tok(s)] = index(l, "\\\"/saml/login\\\"") ? 2 : 1 }
		l ~ /^bind responder global / { G[tok(s)] = 1 }
		l ~ /^enable ns feature / && l ~ / responder( |$)/ { RF = 1 }
		# vserver bindings count only at the AAA request bind point (-type AAA_REQUEST)
		l ~ /^bind (vpn|authentication) vserver / { v = $2 " vserver " tok(s); r = REST
			if (match(r, / -[Pp]olicy(Name)? +/)) { b = tok(substr(r, RSTART + RLENGTH)); ty = "(none)"
				if (match(tolower(r), / -type +[a-z_]+/)) { ty = substr(r, RSTART, RLENGTH); sub(/^ -type +/, "", ty) }
				if (toupper(ty) == "AAA_REQUEST") B[v, b] = 1; else W[v, b] = ty } }
		END { if (n && !RF) { printf "Responder feature is not enabled - responder policies do nothing  (%s)\n", where; exit }
			for (i = 1; i <= n; i++) { best = 0; wt = ""; gl = 0
				for (p in P) { if (((O[i], p) in B) && P[p] > best) { best = P[p]; bp[O[i]] = "-policy " (index(p, " ") ? "\"" p "\"" : p) }
					if ((O[i], p) in W) wt = W[O[i], p]; if ((p in G) && P[p] > gl) gl = P[p] }
				if (best == 2) { printf "ok\t%s  - bound: %s  (%s)\n", shown(O[i]), bp[O[i]], where; continue }
				if (best == 1) printf "%s  - older version of the policy only - replace it with the current one  (%s)\n", shown(O[i]), where
				else if (wt != "") printf "%s  - policy bound with -type %s, it has to be -type AAA_REQUEST  (%s)\n", shown(O[i]), wt, where
				else if (gl) printf "%s  - policy only bound globally, not to this vserver as Citrix describes  (%s)\n", shown(O[i]), where
				else printf "%s  - not protected  (%s)\n", shown(O[i]), where } }' "$c" 2>>"$E"
	done > "$T/f0"
	# vservers with a recognised policy: the rule itself cannot be verified here
	grep "^ok$(printf '\t')" "$T/f0" | cut -f2- > "$T/f9"; grep -v "^ok$(printf '\t')" "$T/f0" > "$T/f"
	if [ -s "$T/f9" ]; then
		{ echo "nshunt recognises the policy only by the SAML paths it names and its DROP action; it"
		  echo "cannot check that the rule works. Compare it with the one from Citrix support:"
		  echo "  show responder policy <name>"; } >> "$T/f9"
	fi
	if [ -s "$T/f0" ]; then
		grep -q 'Responder feature is not enabled' "$T/f" && echo "enable it: enable ns feature RESPONDER ; save ns config" >> "$T/f"
		{ [ -s "$T/f" ] && echo "Responder policy status (one of the stopgaps - see below):"
		  cat "$T/f"
		  if [ -n "$V" ]; then echo "SAML${SAMLIDP:+ (IdP)} is configured and this build ($REL-$BMA.$BMI) is affected by $V."
		  else echo "SAML is configured; the fix status for CVE-2026-88779 / CVE-2026-107406 is unknown (build not"
		       echo "identified) - check it with \"show ns version\" against CTX697174 and CTX697191."; fi
		  echo "Upgrade: 14.1-73.46, 13.1-64.29 (FIPS: 14.1-73.46 FIPS, 13.1-37.283) or later - fixes both,"
		  echo "also after the CTX697096 / CTX697174 upgrades. Stopgaps Citrix named for CVE-2026-88779: the"
		  echo "Global Deny List signatures (NetScaler Console, virtual patching; check: stat denylist"
		  echo "global AAA_REQUEST) or the responder policy from Citrix support, bound to EVERY VPN and"
		  echo "authentication virtual server (-type AAA_REQUEST). Citrix names no stopgap for CVE-2026-107406."; } > "$T/f8"
	fi
	if [ -n "$V" ]; then
		finding REVIEW "SAML: this build is affected by $V - upgrade to 14.1-73.46 / 13.1-64.29" "$T/f8"
	else
		finding REVIEW "SAML (CVE-2026-88779 / CVE-2026-107406): fix status unknown - check the build (show ns version)" "$T/f8"
	fi
	finding REVIEW "SAML stopgap: a responder policy is bound, its rule is not verified - compare it with Citrix's" "$T/f9"
) || { echo "[SKIPPED] check 25 (SAML responder policy) stopped with an error (exit $?)"; echo SKIPPED >> "$T/count"; }

# --- 26. Newest bulletins: CTX697263 (PHP2Shell), CTX697305, CTX697390 --
(
	# All three apply to every box, whatever its configuration: PHP2Shell is in
	# the management GUI and NITRO (NSIP, management SNIPs, CLIP), exploited and
	# on CISA KEV since 26 Oct 2026; CTX697305 (12 Nov 2026, 28 CVEs) has
	# CVE-2026-120868 and CTX697390 (10 Dec 2026, 12 CVEs) CVE-2026-141120, which
	# need no special configuration. No exploitation of CTX697305 or CTX697390
	# was known when they were published.
	: > "$T/f"
	[ "$FIX390" = no ] || exit 0
	b305=""; [ "$FIX305" = no ] && b305=1
	{ echo "This build ($REL-$BMA.$BMI) is missing:"
	  if [ "$FIX263" = no ]; then
		echo "  CTX697263 - PHP2Shell (PHP CVE-2026-109618 / 109619, CVSS 9.2) in the management GUI and NITRO,"
		echo "              exploited in the wild (CISA KEV); fixed in 14.1-73.49 / 13.1-64.32 / 13.1-37.286."
		echo "              Until the upgrade: allow management access only from admin networks"
		echo "              (add ns acl ..., CTX228148) - never expose the NSIP, management SNIPs or CLIP."
	  fi
	  [ -n "$b305" ] && echo "  CTX697305 - 28 CVEs (Nov 2026, CVSS up to 9.5); fixed in 14.1-73.57 / 13.1-64.39 / 13.1-37.293."
	  echo "  CTX697390 - 12 CVEs (Dec 2026, CVSS up to 9.4); fixed in 14.1-73.64 / 13.1-64.43 / 13.1-37.296."
	  echo "Upgrade: 14.1-73.64 / 13.1-64.43 or later (FIPS: 14.1-73.64 FIPS, 13.1-FIPS/NDcPP 13.1-37.296)."; } > "$T/f"
	# Which CVEs of the bulletins this configuration is also exposed to, by the
	# preconditions Citrix lists (saved config, per partition). Only a guide for
	# priorities: CVE-2026-141120 (and 120868) alone need the upgrade.
	for c in "$R/flash/nsconfig/ns.conf" "$R"/flash/nsconfig/partitions/*/ns.conf; do
		[ -f "$c" ] || continue
		case "$c" in
		*/partitions/*) p=${c%/ns.conf}; where="admin partition ${p##*/}" ;;
		*) where="default partition" ;;
		esac
		awk -v where="$where" -v b305="$b305" '
		function tok(s,   t, q, e) { sub(/^ +/, "", s); q = substr(s, 1, 1)
			if ((q == "\"" || q == "\047") && (e = index(substr(s, 2), q))) { t = substr(s, 2, e - 1); REST = substr(s, e + 2) }
			else { match(s, /^[^ ]*/); t = substr(s, 1, RLENGTH); REST = substr(s, RLENGTH + 1) }
			return t }
		function hit(k) { N[k]++ }
		{ l = tolower($0) }
		# virtual servers: type and HTTP profile
		l ~ /^add (lb|cs|vpn|authentication|cr) vserver / { s = $0; sub(/^[^ ]+ +[^ ]+ +[^ ]+ +/, "", s); nm = tok(s)
			ty = toupper(tok(REST)); kind = tolower($2); r = " " tolower(REST) " "
			if (kind == "vpn" || kind == "authentication") { hit("gw"); hit("gw390") }
			if (kind == "lb" || kind == "cs") hit("lbcs")
			if (ty ~ /^(SSL|SSL_TCP|SSL_DIAMETER|SSL_FIX|SSL_PROXY|SSL_PUSH|USER_SSL_TCP|SIP_SSL|MONGO_TLS|MQTT_TLS|DOT|HTTP_QUIC)$/ || ((kind == "lb" || kind == "vpn") && ty == "DTLS") || r ~ / -dtls on /) hit("ssl390")
			if (((kind == "lb" || kind == "cs") && ty ~ /^(HTTP|SSL|SSL_BRIDGE|TCP|SSL_TCP|FTP|NNTP|RTSP|RDP|DNS_TCP|DOT|SIP_TCP|SIP_SSL|DIAMETER|SSL_DIAMETER|MYSQL|MSSQL|ORACLE|SMPP|MQTT|MQTT_TLS|MONGO|MONGO_TLS|PROXY|SSL_PROXY|USER_TCP|USER_SSL_TCP|HTTP_QUIC)$/) || (kind == "vpn" && ty == "SSL")) hit("http390")
			if (kind == "cr" && ty == "HDX") hit("hdx")
			if ((kind == "lb" || kind == "cs") && ty == "SMPP") hit("smpp")
			if (kind == "lb" && ty == "PUSH") hit("push")
			if (kind == "lb" && ty == "RTSP") hit("rtsp")
			if (kind == "lb" && (ty == "DIAMETER" || ty == "SIP_TCP" || ty == "MQTT" || ty == "RADIUS")) hit("diam")
			if ((kind == "lb" || kind == "cs") && ty == "HTTP_QUIC") hit("quic")
			doh = (ty == "SSL" && r ~ / -dnsoverhttps enabled /)
			if ((kind == "lb" || kind == "cs") && doh) hit("doh")
			if ((kind == "lb" || kind == "cs") && (ty == "DNS" || ty == "DNS_TCP" || ty == "DOT" || doh)) DP = 1
			if (kind == "lb" || kind == "cs" || kind == "vpn") if (ty == "HTTP" || ty == "SSL") {
				hp = ""; if (match(r, / -httpprofilename +[^ ]+/)) { hp = substr(r, RSTART, RLENGTH); sub(/^ -httpprofilename +/, "", hp); gsub(/"/, "", hp) }
				V[++nv] = hp } }
		l ~ /^(add|set) ns httpprofile / && l ~ / -http2 enabled( |$)/ { s = $0; sub(/^[^ ]+ +[^ ]+ +[^ ]+ +/, "", s); H2[tolower(tok(s))] = 1 }
		l ~ /^set dns parameter / && l ~ / -recursion enabled( |$)/ { REC = 1 }
		l ~ /^(add|set) dns profile / && l ~ / -recursiveresolution enabled( |$)/ { REC = 1 }
		l ~ /^add lsn group / && l ~ / -rtspalg enabled( |$)/ { hit("rtsp"); hit("lbcs") }
		l ~ /^add lsn group / && l ~ / -sipalg enabled( |$)/ { hit("sipdns"); hit("lbcs") }
		# CTX697390 preconditions
		l ~ /^add service .* adns(_tcp|_doh|_dot)? / { hit("lbcs") }
		l ~ /^add (service [^ ]+ [^ ]+|servicegroup [^ ]+) (ssl|ssl_tcp|ssl_diameter|ssl_fix|user_ssl_tcp|sip_ssl|logstream_ssl|mongo_tls|mqtt_tls|dot|adns_dot|adns_doh|http_quic|dtls) / { hit("ssl390") }
		l ~ /^(add|set) ssl profile .* -sslinterception enabled/ || l ~ /^add ns encryptionkey / || l ~ /[.](decrypt|encrypt)[(]/ { hit("ssl390") }
		l ~ /^bind ((vpn|cs|cr) vserver |appflow global).* -type ica_req(uest|_default|_override)/ { hit("ssl390") }
		(l ~ /^enable ns feature / && l ~ / lsn( |$)/) || l ~ /^set lldp param .* -mode (transceiver|transmitter|receiver)/ || l ~ /^set interface .* -lldpmode (transceiver|transmitter|receiver)/ ||
			l ~ /^set ns dhcpparams .* -dhcpclient on/ || l ~ /^add lb wlm / || l ~ /^add (iptunnel|ip6tunnel|vxlan|netbridge) / || l ~ /^set ipv6 .* -natprefix / ||
			l ~ /^add lsn (pool|client|group) / || l ~ /^add ha node [1-9]/ { hit("feat") }
		l ~ /^add cluster instance / { CL = 1 }
		l ~ /^add netprofile .* -srcip [0-9a-f]*:[0-9a-f:]* .*-td [1-9]/ { NP = 1 }
		l ~ /^add (wasm module|feo policy|contentinspection policy) / || (l ~ /^enable ns feature / && l ~ / (ic|sslvpn|aaa)( |$)/) || l ~ /-enablehaobjpersist|-invalobjects/ { hit("expr") }
		l ~ /^(add|set) [a-z]+ (policy|action|expression|policylabel) / && l ~ /"[^"]*(^|[^a-z_])(tcp|udp|mssql|auth_keyid|xpath|xml_decrypt|urlset)([^a-z_]|$)/ { hit("expr") }
		l ~ /^add gslb site / { hit("gslbsite") }
		l ~ /^(add|set) dns profile / && l ~ / -dnsanswerseclogging enabled( |$)/ { hit("sipdns") }
		l ~ /^add authentication samlaction / { hit("saml") }
		l ~ /^add authentication webauthaction / { hit("webauth") }
		l ~ /^add authentication emailaction / { hit("email"); hit("kba") }
		l ~ /^add authentication ldapaction / && l ~ / -kbattribute / { hit("kba") }
		l ~ /^add authentication certaction / { hit("cert") }
		l ~ /^add authentication epaaction / || l ~ /^add aaa preauthenticationpolicy / || (l ~ /^(set vpn parameter|add vpn sessionaction) / && l ~ / -clientsecurity /) { hit("epa") }
		index(l, "b64decode") { hit("b64") }
		# AppFW protections Citrix names; a NONE action is off
		l ~ /^(add|set) appfw profile / { n = split(l, w, / +/)
			for (i = 4; i < n; i++) if (w[i] ~ /^-(apispec|grpcaction|signatures|postbodylimitsignature|xml(dos|format|validation|wsi|sqlinjection|xss|attachment|soapfault)action|infercontenttypexmlpayloadaction|fieldconsistencyaction|sqlinjectionaction|fieldformataction|starturlaction|excludefileuploadfromchecks|sessionlessurlclosure|starturlclosure)$/ && w[i + 1] != "none" && w[i + 1] != "off" && w[i + 1] != "\"\"") { hit("appfw"); hit("appfw390"); break } }
		# GSLB: Metric Exchange is on unless disabled
		l ~ /^add gslb site / && l !~ / -metricexchange disabled( |$)/ { hit("gslb") }
		l ~ /^set gslb parameter / && l ~ / -automaticconfigsync enabled( |$)/ { hit("gslb") }
		l ~ /^add gslb vserver / && l ~ / -lbmethod staticproximity( |$)/ { hit("gslb") }
		l ~ /^add responder policy / && index(l, "matches_location(") { hit("gslb") }
		l ~ /^(add|set) ssl profile / && l ~ / -encryptedclienthello enabled( |$)/ { hit("ssl") }
		l ~ /^add (ssl )?hsmkey / && l ~ / -hsmtype safenet( |$)/ { hit("ssl") }
		END {
			if (REC && DP) hit("dnsrec")
			if (CL && NP) hit("feat")
			for (i = 1; i <= nv; i++) if ((V[i] == "" && H2["nshttp_default_profile"]) || (V[i] != "" && H2[tolower(V[i])])) hit("h2")
			split("gw hdx epa email kba saml webauth cert b64 h2 appfw smpp dnsrec doh push rtsp diam gslb sipdns quic ssl", K, " ")
			split("gw390 lbcs feat ssl390 http390 expr gslbsite appfw390", K9, " ")
			L["gw390"] = "CVE-2026-141111 (9.3) - Gateway or AAA virtual server"
			L["lbcs"] = "CVE-2026-141112 (9.3) - LB or CS virtual server, ADNS service, or SIP / RTSP ALG on an LSN group"
			L["feat"] = "CVE-2026-141113 (9.3) - LSN, NAT64, IP tunnel / VXLAN, DHCP client, LLDP, WLM, HA or cluster net profile"
			L["ssl390"] = "CVE-2026-141115 (8.7) - SSL / DTLS virtual server or service, SSL interception, encryption keys or ICA policies"
			L["http390"] = "CVE-2026-141117 (8.7) - HTTP, SSL, TCP or similar LB / CS / VPN virtual server"
			L["expr"] = "CVE-2026-141118 (8.7) - policy expressions (TCP, UDP, XPATH, URLSET, ...), WASM, IC, SSL VPN or AAA"
			L["gslbsite"] = "CVE-2026-141116 (8.7) - GSLB site"
			L["appfw390"] = "CVE-2026-141119 (8.3) - AppFW / API security profile with affected protections"
			for (i = 1; i in K9; i++) if (N[K9[i]]) printf "390\t  %s  (%s: %d)\n", L[K9[i]], where, N[K9[i]]
			L["gw"] = "CVE-2026-107412 (9.5), 120864 (9.3), 111342, 111333 - Gateway or AAA virtual server"
			L["hdx"] = "CVE-2026-120864 (9.3) - CR virtual server of type HDX"
			L["epa"] = "CVE-2026-111334 (9.3) - Endpoint Analysis (EPA)"
			L["email"] = "CVE-2026-107415 (9.3) - Email OTP (emailAction)"
			L["kba"] = "CVE-2026-111340 (8.7) - KBA (ldapAction -KBAttribute or emailAction)"
			L["saml"] = "CVE-2026-107413 (8.7) - SAML action"
			L["webauth"] = "CVE-2026-107414 (8.7) - WebAuth action"
			L["cert"] = "CVE-2026-111341 (8.7) - client certificate authentication (certAction)"
			L["b64"] = "CVE-2026-111337 (8.7) - B64DECODE in a policy expression"
			L["h2"] = "CVE-2026-111336 (8.3) - HTTP/2 enabled in the HTTP profile of a virtual server"
			L["appfw"] = "CVE-2026-111339 (6.9) - AppFW profile with XML, signature, API or related protections"
			L["smpp"] = "CVE-2026-107407 (9.3) - SMPP virtual server"
			L["dnsrec"] = "CVE-2026-107408 (9.3) - DNS load balancing with recursive resolution"
			L["doh"] = "CVE-2026-107409 (9.3) - DNS over HTTPS (DoH) virtual server"
			L["push"] = "CVE-2026-107410 (9.3) - PUSH virtual server"
			L["rtsp"] = "CVE-2026-107411 (8.7) - RTSP virtual server or RTSP ALG"
			L["diam"] = "CVE-2026-120860 (8.7) - DIAMETER, SIP_TCP, MQTT or RADIUS virtual server"
			L["gslb"] = "CVE-2026-120861 (8.7) - GSLB (Metric Exchange, static proximity, config sync, geolocation policy)"
			L["sipdns"] = "CVE-2026-120862 (8.7) - SIP ALG on an LSN group or DNS answer-section logging"
			L["quic"] = "CVE-2026-120865 (8.7) - HTTP_QUIC virtual server"
			L["ssl"] = "CVE-2026-120867 (8.7) - TLS 1.3 Encrypted Client Hello or SafeNet HSM key"
			if (b305) for (i = 1; i in K; i++) if (N[K[i]]) printf "305\t  %s  (%s: %d)\n", L[K[i]], where, N[K[i]] }' "$c" 2>>"$E"
	done > "$T/f3"
	# dynamic routing (ZebOS.conf): BGP without TCP-MD5 (CVE-2026-120866);
	# OSPFv3 without IPsec, IS-IS clear-text or RIP MD5 auth (CVE-2026-141114)
	if [ -f "$R/flash/nsconfig/ZebOS.conf" ] && grep -qiE '^enable ns feature .* (bgp|ospf|rip|isis)( |$)' "$R/flash/nsconfig/ns.conf" 2>>"$E"; then
		awk -v b305="$b305" '{ l = tolower($0) }
			l ~ /^ *neighbor [^ ]+ remote-as / { split(l, w, / +/); n = (w[1] == "" ? w[3] : w[2]); NB[n] = 1 }
			l ~ /^ *neighbor [^ ]+ password / { split(l, w, / +/); n = (w[1] == "" ? w[3] : w[2]); PW[n] = 1 }
			l ~ /^ *(router ipv6 ospf|ipv6 router ospf|router ospf6)/ { O6 = 1 }
			l ~ /ipsec spi / { IP6 = 1 }
			l ~ /^ *router isis/ { IS = 1 }
			l ~ /(area-password|domain-password|authentication mode text)/ { ISA = 1 }
			l ~ /ip rip authentication mode md5/ { RM = 1 }
			END { for (n in NB) if (!(n in PW)) k++
				if (k && b305) printf "305\t  CVE-2026-120866 (7.7) - BGP neighbor without TCP-MD5 password  (ZebOS.conf: %d)\n", k
				if ((O6 && !IP6) || (IS && ISA) || RM) printf "390\t  CVE-2026-141114 (7.7) - dynamic routing: OSPFv3 without IPsec, IS-IS clear-text or RIP MD5 authentication  (ZebOS.conf)\n" }' \
			"$R/flash/nsconfig/ZebOS.conf" 2>>"$E" >> "$T/f3"
	fi
	TAB=$(printf '\t')
	{ echo "Every configuration: CVE-2026-141120 (8.8)${b305:+, CVE-2026-120868 (9.3)}; if the management interface"
	  echo "can be reached from untrusted networks: CVE-2026-141121 (8.7)${b305:+, CVE-2026-120863 (8.7)}."
	  if grep -q "^390$TAB" "$T/f3"; then
		echo "CTX697390 - this configuration is also exposed to (Citrix's preconditions, saved config; count of matching entries):"
		grep "^390$TAB" "$T/f3" | cut -f2-
	  else echo "CTX697390 - none of the configuration-dependent CVEs matches the saved config."; fi
	  if [ -n "$b305" ]; then
		if grep -q "^305$TAB" "$T/f3"; then echo "CTX697305 - this configuration is also exposed to:"; grep "^305$TAB" "$T/f3" | cut -f2-
		else echo "CTX697305 - none of the configuration-dependent CVEs matches the saved config."; fi
	  fi
	  echo "Only the saved config is read: run save ns config first if you changed it live."
	  if [ -n "$b305" ]; then
		echo "CVE-2026-111338: until the upgrade, /var/log/httperror.log can hold authentication material"
		echo "after a logout - treat it, and support bundles that contain it, as sensitive."
	  fi; } >> "$T/f"
	if [ "$FIX263" = no ]; then
		finding REVIEW "Build is affected by PHP2Shell (CTX697263, exploited), CTX697305 and CTX697390 - upgrade to 14.1-73.64 / 13.1-64.43" "$T/f"
	elif [ -n "$b305" ]; then
		finding REVIEW "Build is affected by CTX697305 and CTX697390 (40 CVEs, CVSS up to 9.5) - upgrade to 14.1-73.64 / 13.1-64.43" "$T/f"
	else
		finding REVIEW "Build is affected by CTX697390 (12 CVEs, CVSS up to 9.4) - upgrade to 14.1-73.64 / 13.1-64.43" "$T/f"
	fi
) || { echo "[SKIPPED] check 26 (newest bulletins) stopped with an error (exit $?)"; echo SKIPPED >> "$T/count"; }

# --- 27. FLASHHILL bootkit, WINDHILL and header-keyed login bypass ---------
(
	# GTIG / Mandiant (10 Dec 2026, PLUME CASTLE): FLASHHILL replaces
	# /flash/boot/loader and patches the RAM root on every boot: a PHP web shell
	# (LogonPoint/Logon.htm or gui/vpn/mtmedia.html), a setuid copy of sh
	# (/var/python/bin/sh or pyrs), PHP lines in httpd.conf commented out, an
	# AddType for .htm / .html, /flash/nsconfig/.sigchk.disabled, and SMOKEHILL
	# as /usr/bin/tar, which puts the bootkit back during an upgrade
	# (/flash/boot/loader.bak). WINDHILL: the Apache module mod_auth_main.so
	# (authnx_module). Upgrades and "clear ns config full" do not remove them.
	: > "$T/f"; : > "$T/f2"; : > "$T/f4"; : > "$T/f5"
	# GTIG's YARA byte patterns, matched on a one-line hex dump
	FH='ba1400000089c889d631d2f7f68a4415[0-9a-f]{2}300419413b4d[0-9a-f]{2}75'
	FO='5589e556538b75088b5d0c5356e8[0-9a-f]{8}5356e8[0-9a-f]{8}5356e8[0-9a-f]{8}5356e8[0-9a-f]{8}83c420895d0c8975088d65f85b5ec9e9'
	FT='5589e557565383ec[0-9a-f]{2}c645f0[0-9a-f]{2}c645f1[0-9a-f]{2}c645f2[0-9a-f]{2}c645f3[0-9a-f]{2}8d7d[0-9a-f]{2}be[0-9a-f]{8}fcb9[0-9a-f]{2}000000f3a5a46a048d45f050e8[0-9a-f]{8}6a[0-9a-f]{2}8d45[0-9a-f]{2}50e8'
	FF='5589e557565383ec[0-9a-f]{2}8d7d[0-9a-f]{2}be[0-9a-f]{8}fca5a5a5a566a5a48d7d[0-9a-f]{2}be[0-9a-f]{8}a5a5a5a566a5c645f1[0-9a-f]{2}c645f2[0-9a-f]{2}c645f3[0-9a-f]{2}6a138d45[0-9a-f]{2}50e8[0-9a-f]{8}6a128d45[0-9a-f]{2}50e8[0-9a-f]{8}6a038d45f150e8'
	FP='5589e557565383ec[0-9a-f]{2}8d7d[0-9a-f]{2}be[0-9a-f]{8}fca5a5a5a566a5a4c645f1[0-9a-f]{2}c645f2[0-9a-f]{2}c645f3[0-9a-f]{2}6a138d5d[0-9a-f]{2}53e8[0-9a-f]{8}6a038d45f150e8'
	SM='85f67e[0-9a-f]{2}89f631c949b8cdcccccccccccccc4889c849f7e048c1ea024883e2fc488d049248f7d88a8401[0-9a-f]{8}30040f48ffc14839ce75'
	hx() { od -An -tx1 -v "$1" 2>>"$E" | tr -d ' \n' > "$T/hx"; }
	for f in "$R"/flash/boot/loader*; do
		[ -f "$f" ] && [ "$(wc -c < "$f" | tr -d ' ')" -lt 1048576 ] || continue
		hx "$f"; grep -qE "$FH" "$T/hx" 2>>"$E" || continue
		n=0; for p in "$FO" "$FT" "$FF" "$FP"; do grep -qE "$p" "$T/hx" 2>>"$E" && n=$((n + 1)); done
		[ "$n" -ge 2 ] && printf '%s  %s  (FLASHHILL bootkit code, GTIG rule)\n' "$(when "$f")" "${f#$R}"
	done >> "$T/f"
	[ -f "$R/flash/boot/loader.bak" ] && ! grep -q 'loader\.bak' "$T/f" &&
		printf '%s  /flash/boot/loader.bak  (SMOKEHILL keeps the bootkit here during an upgrade)\n' "$(when "$R/flash/boot/loader.bak")" >> "$T/f2"
	# SMOKEHILL in place of /usr/bin/tar (in RAM): the names it watches for, or its XOR routine
	t="$R/usr/bin/tar"; hit=""
	if [ -f "$t" ] && [ "$(wc -c < "$t" | tr -d ' ')" -lt 5242880 ]; then
		if LC_ALL=C grep -q -e '/flash/boot/loader.bak' -e 'bootloader.tgz' "$t" 2>>"$E"; then hit=1
		else hx "$t"; grep -qE "$SM" "$T/hx" 2>>"$E" && hit=1; fi
		[ -n "$hit" ] && printf '%s  /usr/bin/tar  (SMOKEHILL: restores the bootkit after every upgrade)\n' "$(when "$t")" >> "$T/f"
	fi
	# code FLASHHILL writes over the comments of the startup scripts in RAM
	for f in /netscaler/nsstart.sh /netscaler/nsstartpe.sh; do
		[ -f "$R$f" ] || continue
		grep -nE '\.sigchk\.disabled|/var/python/bin/(pyrs|sh)([^a-z]|$)|x-httpd-php|mtmedia\.html|LogonPoint/Logon\.htm' "$R$f" 2>>"$E" |
			cut -c1-160 | sed "s|^|$f:|; s|\$|  (FLASHHILL code in the startup script)|"
	done >> "$T/f"
	# the web shell it drops, and the setuid shell
	for p in /var/netscaler/logon/LogonPoint/Logon.htm /var/netscaler/gui/vpn/mtmedia.html; do
		[ -f "$R$p" ] || continue
		if grep -qiE '<[?](php|=)|openssl_decrypt|eval[(]' "$R$p" 2>>"$E"; then
			printf '%s  %s  (FLASHHILL web shell - PHP code)\n' "$(when "$R$p")" "$p" >> "$T/f"
		else printf '%s  %s  (a name the FLASHHILL web shell uses)\n' "$(when "$R$p")" "$p" >> "$T/f2"; fi
	done
	[ -e "$R/var/python/bin/pyrs" ] && printf '%s  /var/python/bin/pyrs  (FLASHHILL root shell)\n' "$(when "$R/var/python/bin/pyrs")" >> "$T/f"
	if [ -f "$R/var/python/bin/sh" ]; then
		if [ -u "$R/var/python/bin/sh" ]; then printf '%s  /var/python/bin/sh  (setuid - FLASHHILL root shell)\n' "$(when "$R/var/python/bin/sh")" >> "$T/f"
		else printf '%s  /var/python/bin/sh  (FLASHHILL copies its root shell here)\n' "$(when "$R/var/python/bin/sh")" >> "$T/f2"; fi
	fi
	[ -e "$R/flash/nsconfig/.sigchk.disabled" ] &&
		printf '%s  /flash/nsconfig/.sigchk.disabled  (build signature checks turned off - FLASHHILL creates it)\n' "$(when "$R/flash/nsconfig/.sigchk.disabled")" >> "$T/f2"
	# WINDHILL: the module file, or httpd.conf loading it
	for d in /netscaler /usr/local /var/netscaler /var/vpn /var/tmp /tmp /flash/nsconfig; do
		[ -d "$R$d" ] && find "$R$d" -type f \( -name 'mod_auth_main.so' -o -name '*.so' -size -2048k \) -exec grep -l 'authnx_module' {} + 2>>"$E"
	done | sort -u | list | sed 's/$/  (WINDHILL Apache backdoor module)/' >> "$T/f"
	for c in /etc/httpd.conf /flash/nsconfig/httpd.conf; do
		[ -f "$R$c" ] || continue
		grep -nE 'authnx_module|mod_auth_main\.so' "$R$c" 2>>"$E" | cut -c1-160 | sed "s|^|$c:|; s|\$|  (loads the WINDHILL module)|" >> "$T/f"
		# PHP switched back on: the comment sign FLASHHILL puts in front of the line
		grep -nE '^[[:space:]]*#[[:space:]]*php_flag[[:space:]]+engine[[:space:]]+off' "$R$c" 2>>"$E" | cut -c1-120 |
			sed "s|^|$c:|; s|\$|  (PHP engine switched back on)|" >> "$T/f2"
		awk -v c="$c" 'index($0, "<FilesMatch") && index($0, ".php") { fm = 1 }
			fm && /^[[:space:]]*#[[:space:]]*Require all denied/ { printf "%s:%d:%s  (PHP access block commented out)\n", c, NR, $0 }
			index($0, "</FilesMatch>") { fm = 0 }' "$R$c" 2>>"$E" | cut -c1-160 >> "$T/f2"
	done
	finding COMPROMISE "FLASHHILL bootkit / WINDHILL (PLUME CASTLE, GTIG Dec 2026) - an upgrade or config reset does NOT remove it: rebuild the box (CTX694799)" "$T/f"
	finding REVIEW "Possible FLASHHILL traces - compare with a clean box on the same build" "$T/f2"
	# login / MFA bypass keyed to a secret request header (GTIG: Sec-Fetch-VpnAuth
	# on a CS policy, Sec-Fetch-Vpnmfa on an authentication policy), also in
	# config backups, so a restore does not bring them back
	for c in "$R"/flash/nsconfig/ns.conf* "$R"/flash/nsconfig/partitions/*/ns.conf*; do
		[ -f "$c" ] || continue
		grep -niE 'sec-fetch-vpn(auth|mfa)' "$c" 2>>"$E" | cut -c1-200 | sed "s|^|${c#$R}:|" >> "$T/f4"
		grep -niE '^add (cs|authentication) policy .*HTTP\.REQ\.HEADER\(\\"[^"\\]+\\"\)\.EQ\(\\"[^"\\]{12,}\\"\)' "$c" 2>>"$E" |
			grep -viE 'sec-fetch-vpn(auth|mfa)' | cut -c1-200 | sed "s|^|${c#$R}:|" >> "$T/f5"
	done
	finding COMPROMISE "Login / MFA bypass policies keyed to the PLUME CASTLE headers (Sec-Fetch-VpnAuth, Sec-Fetch-Vpnmfa) - remove them, also from backups and the HA peer" "$T/f4"
	finding REVIEW "CS or authentication policies that only check a request header for a fixed value - PLUME CASTLE bypassed login and MFA this way; check that they are yours" "$T/f5"
) || { echo "[SKIPPED] check 27 (FLASHHILL bootkit) stopped with an error (exit $?)"; echo SKIPPED >> "$T/count"; }

# --- Summary ---------------------------------------------------------------
nb=0; for f in "$R"/var/vpn/bookmark/*.xml "$R"/var/vpn/bookmark/*/*.xml; do [ -f "$f" ] && nb=$((nb + 1)); done
nl=$(ls "$R"/var/log/ns.log* 2>/dev/null | wc -l | tr -d ' ')
na=$(ls "$R"/var/log/httpaccess*.log* 2>/dev/null | wc -l | tr -d ' ')
old=$(ls "$R"/var/log/ns.log.*.gz 2>/dev/null | sort -t. -k3 -n | tail -1)
[ -n "$old" ] && old=$(gzip -dc "$old" 2>/dev/null | head -1 | awk '{ print $1, $2 }')
h=$(grep -c '^COMPROMISE$' "$T/count"); a=$(grep -c '^ATTEMPT$' "$T/count"); c=$(grep -c '^REVIEW$' "$T/count")
echo ""
if [ $((h + a + c)) -eq 0 ]; then
	echo "RESULT: no findings."
else
	echo "RESULT: $h COMPROMISE, $a ATTEMPT, $c REVIEW."
	echo "        (number of [COMPROMISE] / [ATTEMPT] / [REVIEW] blocks above - each block is one"
	echo "        kind of evidence, not an IP address or an attempt; see the lines in each block)"
fi
nbad=$(wc -l < "$T/badlogs" | tr -d ' '); sk=$(grep -c SKIPPED "$T/count")
awk '!seen[$0]++' "$E" > "$E.u"; mv "$E.u" "$E"; nerr=$(wc -l < "$E" | tr -d ' ')
echo "Scanned: $nb bookmark files in /var/vpn/bookmark, $nl ns.log files, $na web access log files ($nbad unreadable)."
if [ "$nbad" -gt 0 ] || [ "$sk" -gt 0 ] || [ "$nerr" -gt 0 ]; then
	echo "WARNING: scan INCOMPLETE - $nbad unreadable log(s), $sk crashed check(s), $nerr file system error(s)."
	[ "$nbad" -gt 0 ] && sed 's/^/  unreadable: /' "$T/badlogs"
	[ "$nerr" -gt 0 ] && head -5 "$E" | sed "${R:+s|$R||g;} s/^/  error: /"
fi
echo "Log checks only see logs still on the box${old:+ (back to $old)}; older attacks need your syslog server."
# Some boxes log 127.0.0.2 (the NetScaler itself) instead of the client in the
# web access logs; then every check by IP in those logs is blind.
set -- $(alogs | head -3000 | awk '{ n++; if ($1 !~ /^127\./) e++ } END { print n + 0, e + 0 }')
if [ "${1:-0}" -gt 0 ] && [ "${2:-0}" -eq 0 ]; then
	echo "Note: the web access logs record 127.0.0.2 (the NetScaler) instead of client IPs - checks by IP in"
	echo "      those logs cannot see who sent a request; ns.log has the real Client_ip, the firewall the rest."
fi
echo ""
echo "What this means:"
if [ "$h" -gt 0 ]; then
	echo "  COMPROMISE - signs that the box WAS compromised. Treat it as compromised:"
	echo "               do not reboot or upgrade yet, copy /var/log and the listed"
	echo "               files off the box, check the HA peer, then rebuild it and"
	echo "               change nsroot, LDAP/RADIUS bind passwords and certificate"
	echo "               keys (Citrix CTX694799)."
fi
if [ "$a" -gt 0 ]; then
	if [ "$h" -eq 0 ]; then
		echo "  ATTEMPT    - the box was attacked, but these are only ATTEMPTS found in"
		echo "               the logs. 0 COMPROMISE means no sign that any attempt"
		echo "               succeeded. Check your firewall logs for connections to the"
		echo "               listed IPs and URLs."
		case "$FIXED" in
		yes) if [ -f "$T/before-fix" ]; then
		         echo "               The fixed build runs since $FIXUTC, but some"
		         echo "               attempts came BEFORE that (marked above) - those could have"
		         echo "               run. Check what they tried and whether it left traces."
		     elif [ -f "$T/undated" ]; then
		         echo "               The fixed build runs since $FIXUTC, but some attempts"
		         echo "               have no readable date (marked above) - they could have come"
		         echo "               before it. Check them in your SIEM."
		     elif [ -n "$FIXUTC" ] && [ -f "$T/injections" ] && [ -n "$FIXGUESS" ]; then
		         echo "               The fixed build was installed $FIXUTC and the injections"
		         echo "               above came later. The reboot time is unknown; the old build"
		         echo "               kept running until reboot. Verify when the new build started."
		     elif [ -n "$FIXUTC" ] && [ -f "$T/injections" ]; then
		         echo "               The fixed build runs since $FIXUTC: the command"
		         echo "               injections above all came later. Their outcome is not established."
		     elif [ -n "$FIXUTC" ]; then
		         echo "               The fixed build runs since $FIXUTC: attempts"
		         echo "               after that have no established outcome from these logs alone."
		     else
		         echo "               The box runs a fixed build; when it started running is unknown."
		         echo "               Check attempt times and outcomes against your SIEM."
		     fi
		     echo "               This build includes fixes for CVE-2026-88771/88772. Build status"
		     echo "               does not rule out other vulnerabilities or prior compromise." ;;
		no)  echo "               The box runs a VULNERABLE build: an attempt may have worked"
		     echo "               without leaving a trace nshunt knows. Upgrade now." ;;
		*)   echo "               Make sure the box runs a fixed build (show ns version)." ;;
		esac
		# whatever the build: the new SAML issue has no fix yet
		if [ -f "$T/saml-era" ]; then
			echo "               Attempts since 2 Oct are marked: they came with the SAML attack"
			echo "               wave (CVE-2026-88779), which this build is not fixed for. Citrix"
			echo "               rates it as denial of service; upgrade to 14.1-73.41 / 13.1-64.28."
		fi
	else
		echo "  ATTEMPT    - attack attempts in the logs (on their own not proof of success);"
		echo "               together with the COMPROMISE findings they show when and"
		echo "               how the box was compromised."
	fi
fi
if [ "$c" -gt 0 ]; then
	echo "  REVIEW     - unusual things that are often legitimate. Have an admin look"
	echo "               at each one; if unsure, compare with the HA peer or another"
	echo "               box on the same build."
fi
if [ "$nbad" -gt 0 ] || [ "$sk" -gt 0 ] || [ "$nerr" -gt 0 ]; then
	echo "  INCOMPLETE - some logs or folders could not be read (see WARNING above), so"
	echo "               findings there may be missing. Fix that and run the scan again."
fi
if [ $((h + a + c)) -eq 0 ]; then
	echo "  None of the known signs of attack or compromise were found. That does not"
	echo "  prove the box is clean - only these specific indicators were checked."
fi
if [ "$nbad" -gt 0 ] || [ "$sk" -gt 0 ] || [ "$nerr" -gt 0 ] || [ -n "${NOSAVE:-}" ]; then exit 2; fi
[ $((h + a + c)) -gt 0 ] && exit 1
exit 0
