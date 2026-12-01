#!/usr/bin/env bash
# Assembles the four Credits websites for deployment.
#
#   scripts/build-sites.sh            # all four
#   scripts/build-sites.sh com net    # just these
#
# Each site in web/<tld>/ is copied to target/sites/<tld>/ with web/shared/ copied in as
# shared/, because every page loads its stylesheet, fonts and logo from /shared/ on its own
# domain. Source-only files (READMEs, the .org generator's src/ and tools/, the header/footer
# snippet) are left out, and a _headers file adds the security headers Cloudflare Pages serves
# with every page. The output is static: upload a folder to any static host, or let
# .github/workflows/sites.yml publish it.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
out="$root/target/sites"
sites=("$@")
[ ${#sites[@]} -eq 0 ] && sites=(com org dev net)

for site in "${sites[@]}"; do
  src="$root/web/$site"
  dst="$out/$site"
  [ -d "$src" ] || { echo "no such site: web/$site" >&2; exit 1; }

  rm -rf "$dst"
  mkdir -p "$dst"
  cp -R "$src/." "$dst/"
  rm -rf "$dst/README.md" "$dst/src" "$dst/tools"

  cp -R "$root/web/shared" "$dst/shared"
  rm -f "$dst/shared/partials.html"

  # Pages set their own Content-Security-Policy in a <meta> tag. These headers add what a
  # <meta> tag can't: no framing by other sites, no MIME sniffing, no referrer, and HTTPS only.
  cat > "$dst/_headers" <<'EOF'
/*
  Content-Security-Policy: frame-ancestors 'none'
  X-Content-Type-Options: nosniff
  Referrer-Policy: no-referrer
  Strict-Transport-Security: max-age=31536000; includeSubDomains
  Permissions-Policy: camera=(), microphone=(), geolocation=(), interest-cohort=()
EOF

  # Every internal link must resolve inside the built site, the way a browser resolves it on the
  # live domain: relative to the page's URL, with ".." stopping at the site root (so the
  # "../shared/" the pages use in the repository becomes /shared/).
  missing=0
  while IFS= read -r -d '' page; do
    urldir="/$(dirname "${page#"$dst"/}")"
    while IFS= read -r ref; do
      case "$ref" in
        http:*|https:*|mailto:*|data:*|\#*|"") continue ;;
      esac
      path="${ref%%[#?]*}"
      [ -z "$path" ] && continue
      if [ "${path#/}" != "$path" ]; then url="$path"; else url="$urldir/$path"; fi
      target="$dst$(realpath -m -s "$url")"
      [ -d "$target" ] && target="$target/index.html"
      if [ ! -e "$target" ]; then
        echo "  $site: ${page#$dst/} links to missing $ref" >&2
        missing=1
      fi
    done < <(grep -oE '[[:space:]](href|src)="[^"]*"' "$page" | sed -E 's/^[[:space:]](href|src)="//; s/"$//')
  done < <(find "$dst" -name '*.html' -print0)
  if [ "$missing" -ne 0 ]; then
    echo "web/$site has broken links; fix them before deploying" >&2
    exit 1
  fi

  count=$(find "$dst" -type f | wc -l | tr -d ' ')
  size=$(du -sh "$dst" | cut -f1)
  echo "built target/sites/$site: $count files, $size"
done
