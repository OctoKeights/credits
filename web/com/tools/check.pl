#!/usr/bin/perl
# Structural HTML checks for web/com: tag balance and nesting, duplicate ids, idrefs, local links
# and fragments, heading order, inline styles/scripts (CSP), external resources.
#   perl web/com/tools/check.pl web/com
use strict;
use warnings;
use File::Find;
use File::Basename;
use File::Spec;

my $root = shift or die;
my @pages;
find(sub { $File::Find::prune = 1 if $_ eq 'src' || $_ eq 'tools'; push @pages, $File::Find::name if /\.html$/ }, $root);
my %void = map { $_ => 1 } qw(area base br col embed hr img input link meta source track wbr path circle rect line stop polyline polygon ellipse use);
my %ids_by_file;
my $errors = 0;
sub err { print "ERROR $_[0]: $_[1]\n"; $errors++; }

for my $f (@pages) {
    open my $fh, '<:encoding(UTF-8)', $f or die;
    local $/;
    my $html = <$fh>;
    close $fh;
    (my $scan = $html) =~ s/<!--.*?-->//gs;
    $scan =~ s{<(pre|code)\b[^>]*>.*?</\1>}{ my $m=$&; $m =~ s/[^<>]//g if 0; $m }gse;
    my @stack;
    my %ids;
    while ($scan =~ /<(\/?)([a-zA-Z][a-zA-Z0-9-]*)((?:[^>"']|"[^"]*"|'[^']*')*)>/g) {
        my ($close, $tag, $attrs) = ($1, lc $2, $3);
        next if $tag eq 'html' && !$close && 0;
        if (!$close) {
            while ($attrs =~ /\bid="([^"]*)"/g) { err($f, "duplicate id $1") if $ids{$1}++; }
            err($f, "inline style on <$tag>") if $attrs =~ /\sstyle=/;
            err($f, "inline handler on <$tag>") if $attrs =~ /\son[a-z]+=/;
            err($f, "img without alt") if $tag eq 'img' && $attrs !~ /\balt=/;
            my $top0 = $stack[-1] // "";
            my %block = map { $_ => 1 } qw(address article aside blockquote details dialog div dl fieldset figcaption figure footer form h1 h2 h3 h4 h5 h6 header hr main nav ol p pre section table ul);
            err($f, "<$tag> inside <p>") if $block{$tag} && grep { $_ eq 'p' } @stack;
            err($f, "<li> outside a list (in <$stack[-1]>)") if $tag eq 'li' && $top0 !~ /^(ul|ol|menu)$/;
            err($f, "<$tag> inside <a>") if $tag =~ /^(a|button|details|summary)$/ && grep { $_ eq 'a' } @stack;
            err($f, "<$tag> inside <button>") if $tag =~ /^(a|button)$/ && grep { $_ eq 'button' } @stack;
            err($f, "summary not first in details") if $tag eq 'summary' && $top0 ne "details";
            err($f, "block <$tag> inside inline <$stack[-1]>") if $block{$tag} && $top0 =~ /^(span|code|strong|em|label|summary|small)$/;
            next if $void{$tag} || $attrs =~ m{/\s*$};
            push @stack, $tag;
        } else {
            next if $void{$tag};
            my $top = pop @stack;
            if (!defined $top || $top ne $tag) {
                err($f, "mismatched </$tag>, open was <" . ($top // 'none') . "> near: " . substr($scan, pos($scan) - 80, 120));
                last;
            }
        }
    }
    err($f, "unclosed: @stack") if @stack && $stack[0] ne 'html';
    $ids_by_file{$f} = \%ids;
    $html =~ /<script>/ and err($f, 'inline script');
    $html =~ /<h1\b/ or err($f, 'no h1');
    my $h1 = () = $html =~ /<h1\b/g;
    err($f, "$h1 h1s") if $h1 > 1;
    # heading order
    my $last = 0;
    while ($html =~ /<h([1-6])\b/g) { my $l = $1; err($f, "heading jumps h$last -> h$l") if $last && $l > $last + 1; $last = $l; }
    # external resource loads (not links)
    while ($html =~ /<(?:script|link|img|source|iframe)\b[^>]*\b(?:src|href)="(https?:[^"]*)"/g) { err($f, "external resource $1"); }
}

for my $f (@pages) {
    open my $fh, '<:encoding(UTF-8)', $f or die;
    local $/;
    my $html = <$fh>;
    close $fh;
    my $ids = $ids_by_file{$f};
    while ($html =~ /aria-(?:labelledby|describedby|controls)="([^"]*)"/g) { for (split ' ', $1) { err($f, "idref $_ missing") unless $ids->{$_}; } }
    while ($html =~ /\shref="([^"]*)"/g) {
        my $h = $1;
        next if $h =~ /^(https?:|mailto:)/;
        my ($path, $frag) = split /#/, $h, 2;
        my $target = $f;
        if ($path ne '') {
            $target = File::Spec->rel2abs($path, dirname($f));
            $target .= '/index.html' if $path =~ m{/$} || $path eq '.';
            $target = File::Spec->canonpath($target); 1 while $target =~ s{/(?!\.\./)[^/]+/\.\./}{/};
            # links above web/com go to web/shared (deployed: /shared)
            unless (-e $target) { err($f, "broken link $h"); next; }
        }
        if (defined $frag && $frag ne '' && $target =~ /\.html$/) {
            my $tids = $ids_by_file{ (grep { File::Spec->canonpath($_) eq File::Spec->canonpath($target) } keys %ids_by_file)[0] // '' };
            err($f, "broken fragment $h") unless $tids && $tids->{$frag};
        }
    }
}
print "checked " . scalar(@pages) . " pages, $errors errors\n";
exit($errors ? 1 : 0);
