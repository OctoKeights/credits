#!/usr/bin/perl
# Builds the xcr-credits.com pages: each src/*.html (a few "key: value" lines, "---", then the
# page body) gets the shared head, header and footer, and {{tokens}} are expanded:
#   {{root}} {{shared}}        relative paths to the site root and to web/shared/
#   {{i:name}}                 an inline Phosphor icon (regular weight) from src/icons/
#   {{shot:name|alt|class}}    a light and a dark app screenshot from img/ in a phone frame
#   {{fnav:x}} {{hnav:x}}      the Features / Help sidebars; {{fnext:x}} {{hnext:x}} next/previous
#   {{in-app}} {{desktop-only}} {{practice}}   status chips
#
#   perl web/com/tools/build.pl            # writes web/com/**/index.html
#
# Icons come from src/icons/. To add one, set PHOSPHOR_DIR to a copy of
# @phosphor-icons/core's assets/regular and the build copies the new icon into src/icons/.
use strict;
use warnings;
use utf8;
use open qw(:std :encoding(UTF-8));
use File::Basename qw(dirname);
use File::Copy qw(copy);

my $out = dirname(dirname(__FILE__));
$out =~ s{\\}{/}g;
my $src = "$out/src";
my $icons = "$src/icons";

my %iconcache;
sub icon {
    my ($name) = @_;
    unless (exists $iconcache{$name}) {
        my $f = "$icons/$name.svg";
        if (!-e $f && $ENV{PHOSPHOR_DIR} && -e "$ENV{PHOSPHOR_DIR}/$name.svg") {
            copy("$ENV{PHOSPHOR_DIR}/$name.svg", $f) or die "copy $name: $!";
        }
        open my $fh, '<', $f or die "no icon $name (set PHOSPHOR_DIR to add it)";
        local $/;
        my $s = <$fh>;
        close $fh;
        $s =~ /<svg[^>]*>(.*)<\/svg>/s or die "bad icon $name";
        $iconcache{$name} = $1;
    }
    return qq{<svg viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false">$iconcache{$name}</svg>};
}

my @features = (
    [ 'pay',       'Pay',                 'paper-plane-tilt' ],
    [ 'trade',     'Trade',               'arrows-left-right' ],
    [ 'grow',      'Grow',                'plant' ],
    [ 'together',  'Together',            'users-three' ],
    [ 'ownership', 'Ownership',           'seal-check' ],
    [ 'family',    'Family and recovery', 'users' ],
    [ 'security',  'Security',            'shield-check' ],
);
my @help = (
    [ 'getting-started', 'Getting started',      'book-open' ],
    [ 'backup',          'Backup and restore',   'key' ],
    [ 'fees',            'Fees',                 'receipt' ],
    [ 'scams',           'Safety and scams',     'shield-warning' ],
    [ 'troubleshooting', 'Troubleshooting',      'first-aid' ],
);

sub sidenav {
    my ($root, $section, $list, $current, $label, $title) = @_;
    my $h = qq{<nav class="docs-nav" aria-label="$label">\n  <h2>$title</h2>\n  <ul>\n};
    my $overview = $section eq 'features' ? 'All features' : 'Help centre home';
    my $ocur = $current eq '' ? ' aria-current="page"' : '';
    $h .= qq{    <li><a href="${root}$section/"$ocur>} . icon($section eq 'features' ? 'squares-four' : 'lifebuoy') . qq{$overview</a></li>\n};
    for my $it (@$list) {
        my ($slug, $name, $ic) = @$it;
        my $cur = $slug eq $current ? ' aria-current="page"' : '';
        $h .= qq{    <li><a href="${root}$section/$slug/"$cur>} . icon($ic) . qq{$name</a></li>\n};
    }
    $h .= qq{  </ul>\n};
    if ($section eq 'help') {
        $h .= qq{  <h2>More</h2>\n  <ul>\n    <li><a href="${root}safety/">} . icon('shield-check') . qq{Safety</a></li>\n    <li><a href="${root}help/#contact">} . icon('chat-circle-dots') . qq{Contact</a></li>\n  </ul>\n};
    } else {
        $h .= qq{  <h2>More</h2>\n  <ul>\n    <li><a href="${root}safety/">} . icon('shield-check') . qq{Safety</a></li>\n    <li><a href="${root}download/">} . icon('download-simple') . qq{Download</a></li>\n  </ul>\n};
    }
    $h .= qq{</nav>};
    return $h;
}

sub nextprev {
    my ($root, $section, $list, $current) = @_;
    my $i = 0;
    $i++ while $i < @$list && $list->[$i][0] ne $current;
    die "nextprev $current" if $i >= @$list;
    my $h = qq{<nav class="next-prev" aria-label="More pages">\n};
    if ($i > 0) {
        my ($s, $n) = @{ $list->[ $i - 1 ] };
        $h .= qq{  <a href="${root}$section/$s/"><span class="caption">Previous</span><strong>$n</strong></a>\n};
    } else {
        $h .= qq{  <span></span>\n};
    }
    if ($i < $#$list) {
        my ($s, $n) = @{ $list->[ $i + 1 ] };
        $h .= qq{  <a class="next" href="${root}$section/$s/"><span class="caption">Next</span><strong>$n</strong></a>\n};
    }
    $h .= qq{</nav>};
    return $h;
}

my @nav = ([ 'features', 'Features', 'squares-four' ], [ 'download', 'Download', 'download-simple' ], [ 'safety', 'Safety', 'shield-check' ], [ 'help', 'Help', 'lifebuoy' ]);

# {{shot:name|alt|class|height}}: img/name-light.webp and img/name-dark.webp (540 px wide), in a
# phone frame (class "device", the default) or a card ("screen-crop"). Only the current theme's
# picture shows; both are lazy except in the hero ("eager" in the class list).
sub shot {
    my ($root, $spec) = @_;
    my ($name, $alt, $class, $h) = split /\|/, $spec;
    die "shot $name: no alt text" unless defined $alt && length $alt;
    die "shot $name: missing image" unless -e "$out/img/$name-light.webp" && -e "$out/img/$name-dark.webp";
    $class //= 'device';
    $h ||= 1171;
    my $eager = $class =~ s/\s*\beager\b//;
    my $light = $eager ? '' : ' loading="lazy"';
    $alt =~ s/"/&quot;/g;
    return qq{<figure class="$class">}
      . qq{<img class="only-light" src="${root}img/$name-light.webp" width="540" height="$h" alt="$alt"$light decoding="async">}
      . qq{<img class="only-dark" src="${root}img/$name-dark.webp" width="540" height="$h" alt="$alt" loading="lazy" decoding="async">}
      . qq{</figure>};
}

sub expand {
    my ($s, $root, $shared) = @_;
    $s =~ s/\{\{shot:([^}]+)\}\}/shot($root, $1)/ge;
    $s =~ s/\{\{root\}\}/$root/g;
    $s =~ s/\{\{shared\}\}/$shared/g;
    $s =~ s/\{\{in-app\}\}/'<span class="chip success">' . icon('check-circle') . 'In the app<\/span>'/ge;
    $s =~ s/\{\{soon\}\}/'<span class="chip info">' . icon('clock') . 'Coming soon<\/span>'/ge;
    $s =~ s/\{\{desktop-only\}\}/'<span class="chip">' . icon('desktop') . 'Desktop<\/span>'/ge;
    $s =~ s/\{\{practice\}\}/'<span class="chip warning">' . icon('flask') . 'Practice network only<\/span>'/ge;
    $s =~ s/\{\{fnav:([a-z-]*)\}\}/sidenav($root, 'features', \@features, $1, 'Features', 'Features')/ge;
    $s =~ s/\{\{hnav:([a-z-]*)\}\}/sidenav($root, 'help', \@help, $1, 'Help topics', 'Help topics')/ge;
    $s =~ s/\{\{fnext:([a-z-]+)\}\}/nextprev($root, 'features', \@features, $1)/ge;
    $s =~ s/\{\{hnext:([a-z-]+)\}\}/nextprev($root, 'help', \@help, $1)/ge;
    $s =~ s/\{\{i:([a-z0-9-]+)\}\}/icon($1)/ge;
    die "unexpanded token: $1" if $s =~ /(\{\{[^}]*\}\})/;
    return $s;
}

opendir my $dh, $src or die;
my @files = sort grep { /\.html$/ } readdir $dh;
closedir $dh;

for my $file (@files) {
    open my $fh, '<', "$src/$file" or die;
    local $/;
    my $raw = <$fh>;
    close $fh;
    my ($head, $body) = split /\n---\n/, $raw, 2;
    my %m;
    for (split /\n/, $head) { $m{$1} = $2 if /^(\w+):\s*(.*)$/; }
    my $path = $m{path} or die "$file: no path";
    my $depth = () = $path =~ m{/}g;
    my $root = $depth == 0 ? './' : ('../' x $depth);
    my $shared = ('../' x ($depth + 1)) . 'shared/';
    my $section = $m{nav} // '';
    my $title = $m{title} eq 'Credits' ? 'Credits: private, instant digital cash' : "$m{title} · Credits";

    my $navlinks = '';
    my $menulinks = '';
    for my $n (@nav) {
        my ($slug, $name, $ic) = @$n;
        my $cur = '';
        if ($slug eq $section) { $cur = $path eq "$slug/index.html" ? ' aria-current="page"' : ' aria-current="true"'; }
        $navlinks .= qq{        <a href="${root}$slug/"$cur>$name</a>\n};
        $menulinks .= qq{            <a href="${root}$slug/"$cur>} . icon($ic) . qq{$name</a>\n};
    }
    my $homecur = $path eq 'index.html' ? ' aria-current="page"' : '';

    my $page = <<"HTML";
<!doctype html>
<html lang="en-GB">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="default-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'none'">
  <meta name="referrer" content="no-referrer">
  <title>$title</title>
  <meta name="description" content="$m{description}">
  <meta name="color-scheme" content="light dark">
  <meta name="theme-color" content="#094d8e">
  <link rel="icon" href="${shared}logo.svg" type="image/svg+xml">
  <link rel="preload" href="${shared}fonts/InterVariable.woff2" as="font" type="font/woff2" crossorigin>
  <link rel="stylesheet" href="${shared}credits.css">
  <link rel="stylesheet" href="${root}site.css">
  <script src="${shared}theme.js"></script>
  <script src="${root}site.js" defer></script>
</head>
<body>
  <a class="skip-link" href="#main">Skip to content</a>

  <nav class="site-switcher" aria-label="Credits sites">
    <div class="container">
      <a href="https://xcr-credits.com/" aria-current="true">Product</a>
      <a href="https://xcr-credits.org/">Project</a>
      <a href="https://xcr-credits.dev/">Developers</a>
      <a href="https://xcr-credits.net/">Network</a>
    </div>
  </nav>

  <header class="site-header">
    <div class="container">
      <a class="brand" href="${root}"$homecur>
        <img src="${shared}logo.svg" alt="" width="28" height="28">
        <span>Credits</span><span class="site-name">Product</span>
      </a>
      <nav class="site-nav" aria-label="Main">
$navlinks      </nav>
      <div class="header-actions">
        <button class="icon-btn" type="button" data-theme-toggle aria-pressed="false" aria-label="Dark theme" title="Dark theme">
          @{[icon('circle-half')]}
        </button>
        <a class="btn btn-primary btn-sm btn-get" href="${root}download/">Get Credits</a>
        <details class="menu">
          <summary aria-label="Menu" title="Menu">@{[icon('list')]}</summary>
          <nav class="menu-panel" aria-label="Main (menu)">
$menulinks          </nav>
        </details>
      </div>
    </div>
  </header>

  <main id="main" tabindex="-1">
@{[expand($body, $root, $shared)]}
  </main>

  <footer class="site-footer">
    <div class="container">
      <div class="footer-grid">
        <div>
          <a class="brand" href="${root}"><img src="${shared}logo.svg" alt="" width="28" height="28"><span>Credits</span></a>
          <p class="muted brand-blurb">Private, instant digital cash. Today the apps run on the practice network; the main network launches on 1 January 2027.</p>
        </div>
        <div>
          <h2>This site</h2>
          <ul>
            <li><a href="${root}features/">Features</a></li>
            <li><a href="${root}download/">Download</a></li>
            <li><a href="${root}safety/">Safety</a></li>
            <li><a href="${root}help/">Help centre</a></li>
          </ul>
        </div>
        <div>
          <h2>Credits sites</h2>
          <ul>
            <li><a href="https://xcr-credits.com/">Product</a></li>
            <li><a href="https://xcr-credits.org/">Project</a></li>
            <li><a href="https://xcr-credits.dev/">Developers</a></li>
            <li><a href="https://xcr-credits.net/">Network</a></li>
          </ul>
        </div>
        <div>
          <h2>Trust</h2>
          <ul>
            <li><a href="https://xcr-credits.org/security/">Report a security issue</a></li>
            <li><a href="https://xcr-credits.org/licence/">Licence</a></li>
            <li><a href="https://xcr-credits.org/brand/">Brand</a></li>
            <li><a href="https://github.com/xcr-org/xcr-credits">Source code</a></li>
          </ul>
        </div>
      </div>
      <p class="legal">© 2026 Credits contributors. Software under AGPL-3.0-or-later. No trackers, no cookies. Inter and JetBrains Mono fonts under the SIL Open Font Licence; icons from Phosphor (MIT). <a href="${root}licences/">Third-party licences</a>.</p>
    </div>
  </footer>
</body>
</html>
HTML
    my $dest = "$out/$path";
    (my $dir = $dest) =~ s{/[^/]+$}{};
    system('mkdir', '-p', $dir) == 0 or die;
    open my $oh, '>', $dest or die "$dest: $!";
    print $oh $page;
    close $oh;
    printf "%-40s %6d bytes\n", $path, length($page);
}
