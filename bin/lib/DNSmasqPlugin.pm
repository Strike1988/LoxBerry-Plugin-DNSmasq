package DNSmasqPlugin;
# Configuration handling of the LoxBerry DNSmasq plugin (runs as user loxberry).
#
# The only source of the configuration are three files in the plugin's config
# folder:
#   dnsmasq.conf   settings, in the file format of dnsmasq
#   hosts          own DNS entries, in the format of a hosts file
#   settings.ini   plugin switches (ENABLED, SORT_BY_IP)
#
# The web interface shows known lines as form fields. Saving changes only the
# lines whose value changed: unknown lines, comments and the order stay.
#
# These files are only DATA. dnsmasq never reads them: the root-owned helper
# (sbin/dnsmasq-root) checks every line and writes root-owned copies.
# Nothing in this file is executed as root.
use strict;
use warnings;
use Fcntl qw(O_RDONLY O_WRONLY O_CREAT O_EXCL O_NOFOLLOW O_NONBLOCK);
use JSON::PP ();
use Socket qw(inet_pton AF_INET AF_INET6);

our $VERSION = '2026.12.20';

our $CONF     = 'dnsmasq.conf';
our $HOSTS    = 'hosts';
our $SETTINGS = 'settings.ini';
my $MAX_SIZE  = 262144;            # same limit as in the root helper
my $OFF       = '#off:';           # keeps the DHCP range while DHCP is switched off

# form field => dnsmasq option without value
my %FLAGS = (
    no_hosts => 'no-hosts', no_resolv => 'no-resolv', no_poll => 'no-poll',
    bogus_priv => 'bogus-priv', domain_needed => 'domain-needed',
    expand_hosts => 'expand-hosts', log_queries => 'log-queries',
    authoritative => 'dhcp-authoritative',
);
my @FLAG_ORDER = qw(no_hosts no_resolv no_poll bogus_priv domain_needed expand_hosts log_queries authoritative);
my %FLAG_OF = reverse %FLAGS;
my %DHCP_LIST = (router => 'router', 3 => 'router', 'dns-server' => 'dns', 6 => 'dns', 'ntp-server' => 'ntp', 42 => 'ntp');
my %DHCP_NAME = (router => 'router', dns => 'dns-server', ntp => 'ntp-server');

my $HOSTNAME_RE = qr/\A[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*\z/;
my $LABEL_RE    = qr/\A[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\z/;
my $MAC_RE      = qr/\A[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}\z/;
my $TIME_RE     = qr/\A(?:[0-9]{1,6}[smhdw]?|infinite)\z/;
my $IFACE_RE    = qr/\A[A-Za-z0-9._:*-]{1,16}\z/;

sub _bool { return $_[0] ? JSON::PP::true : JSON::PP::false; }
sub _trim { my $s = shift; $s = '' unless defined $s; $s =~ s/\A\s+//; $s =~ s/\s+\z//; return $s; }
sub _is_ip {
    my ($ip, $v6ok) = @_;
    return 0 unless defined $ip && $ip =~ /\A[0-9A-Fa-f.:]+\z/;
    return 1 if $ip =~ /\A[0-9.]+\z/ && defined inet_pton(AF_INET, $ip) && $ip !~ /(?:^|\.)0[0-9]/;
    return 1 if $v6ok && $ip =~ /:/ && defined inet_pton(AF_INET6, $ip);
    return 0;
}

# Structure the web interface works with (also the values of a fresh installation)
sub defaults {
    return {
        MAIN => { enabled => JSON::PP::false, sort_by_ip => JSON::PP::true },
        DNS  => {
            domain => '', local_domain => JSON::PP::true, upstream => [],
            interfaces => [], cache_size => '',
            no_hosts => JSON::PP::true, no_resolv => JSON::PP::true, no_poll => JSON::PP::true,
            bogus_priv => JSON::PP::true, domain_needed => JSON::PP::true, expand_hosts => JSON::PP::true,
            log_queries => JSON::PP::false,
        },
        DHCP => {
            enabled => JSON::PP::false, range_start => '', range_end => '', lease_time => '12h',
            router => '', dns_servers => [], ntp_servers => [], authoritative => JSON::PP::true,
            static => [],
        },
        HOSTS => [],
        EXTRA => '',
    };
}

sub default_conf {
    return join('', map { "$_\n" } qw(no-hosts no-resolv no-poll bogus-priv domain-needed expand-hosts dhcp-authoritative));
}

# Adds missing keys of $def to $cfg (one level of sections deep).
sub merge_defaults {
    my ($cfg, $def) = @_;
    $cfg = {} unless ref $cfg eq 'HASH';
    for my $k (keys %$def) {
        if (!exists $cfg->{$k}) { $cfg->{$k} = $def->{$k}; }
        elsif (ref $def->{$k} eq 'HASH' && ref $cfg->{$k} eq 'HASH') {
            for my $kk (keys %{ $def->{$k} }) { $cfg->{$k}{$kk} = $def->{$k}{$kk} unless exists $cfg->{$k}{$kk}; }
        }
    }
    return $cfg;
}

# --- Files -------------------------------------------------------------------

# Returns (content, undef), (undef, undef) if there is no such file, or
# (undef, reason). Symbolic links and special files are never followed.
sub read_file {
    my ($path) = @_;
    return (undef, undef) unless -e $path || -l $path;
    return (undef, 'config_symlink') if -l $path || !-f _;
    my $flags = O_RDONLY;
    $flags |= O_NOFOLLOW | O_NONBLOCK if $^O eq 'linux';
    sysopen(my $fh, $path, $flags) or return (undef, 'config_unreadable');
    binmode $fh;
    local $/;
    my $d = <$fh>;
    close $fh;
    $d = '' unless defined $d;
    return (undef, 'config_too_large') if length($d) > $MAX_SIZE;
    return ($d, undef);
}

sub write_file {
    my ($path, $content) = @_;
    my ($dir, $name) = $path =~ m{\A(.*)/([^/]+)\z};
    my $tmp = "$dir/.$name.$$";
    unlink $tmp;
    sysopen(my $o, $tmp, O_WRONLY | O_CREAT | O_EXCL, 0644) or return 0;
    binmode $o;
    print $o $content;
    close($o) or return 0;
    chmod 0644, $tmp;
    return rename($tmp, $path);
}

# --- Lines -------------------------------------------------------------------

# Splits a file into lines. "raw" and "eol" are the bytes of the file, "text" is
# the decoded line (UTF-8, or Latin-1 for old files).
sub _lines {
    my ($content) = @_;
    my @items;
    while ($content =~ /\G([^\n]*?)(\r?\n|\z)/gc) {
        my ($raw, $eol) = ($1, $2);
        last if $raw eq '' && $eol eq '';
        my $text = $raw;
        utf8::decode($text);
        push @items, { raw => $raw, eol => $eol, text => $text };
    }
    return \@items;
}

# Splits a line into option, value and trailing comment.
sub _option {
    my ($line) = @_;
    my $comment = '';
    $comment = $1 if $line =~ s/(\s+#.*)\z//s;
    $line = _trim($line);
    my ($k, $v) = $line =~ /\A([^=]*?)\s*=\s*(.*)\z/s ? ($1, $2) : ($line, undef);
    return ($k, $v, $comment);
}

sub _parts { return map { _trim($_) } split /,/, $_[0], -1; }

# Fields of a plain "dhcp-range=start,end[,time]", else nothing.
sub _plain_range {
    my ($v) = @_;
    my @p = _parts($v);
    return unless @p == 2 || @p == 3;
    return if grep { /[:=\s#]/ } @p;
    return if grep { /\A(?:static|proxy|constructor|slaac|off-link|ra-.*)\z/ } @p[0, 1];
    return if @p == 3 && $p[2] =~ /\./;            # netmask, not a lease time
    return ($p[0], $p[1], defined $p[2] ? $p[2] : '');
}

# Fields of a plain "dhcp-host=" line (MAC, optional IPv4, name, time), else nothing.
sub _plain_host {
    my ($v) = @_;
    my %h = (mac => '', ip => '', name => '', lease_time => '');
    for my $p (_parts($v)) {
        my $k = $p =~ $MAC_RE ? 'mac'
              : $p =~ /\A[0-9]{1,3}(?:\.[0-9]{1,3}){3}\z/ ? 'ip'
              : $p =~ $TIME_RE ? 'lease_time'
              : $p =~ $LABEL_RE && $p ne 'ignore' ? 'name' : undef;
        return unless defined $k && $h{$k} eq '';
        $h{$k} = $p;
    }
    return $h{mac} eq '' ? () : (\%h);
}

sub _host_key { my ($h) = @_; return join('|', map { _trim($h->{$_}) } qw(mac ip name lease_time)); }

# Parses dnsmasq.conf: every line gets a "kind" (which form field it belongs to).
# Lines without a field are "extra" (shown as advanced options) or "blank".
sub parse_conf {
    my ($content) = @_;
    my $items = _lines(defined $content ? $content : '');
    my $domain = '';
    for my $it (@$items) {
        my $t = _trim($it->{text});
        $it->{kind} = 'extra';
        if ($t eq '') { $it->{kind} = 'blank'; next; }
        if (index($t, $OFF) == 0) {
            my ($k, $v, $c) = _option(substr($t, length $OFF));
            if ($k eq 'dhcp-range' && defined $v && (my @r = _plain_range($v))) {
                @$it{qw(kind range comment)} = ('range_off', \@r, $c);
            }
            next;
        }
        next if $t =~ /\A#/;
        my ($k, $v, $c) = _option($t);
        $it->{comment} = $c;
        if (!defined $v) {
            @$it{qw(kind value)} = ("flag:$FLAG_OF{$k}", 1) if $FLAG_OF{$k};
        }
        elsif ($k eq 'domain' && $v =~ $HOSTNAME_RE) { @$it{qw(kind value)} = ('domain', $v); $domain = $v; }
        elsif ($k eq 'local') { $it->{local} = $v; }
        elsif ($k eq 'server' && $v =~ /\A[^\/#@,\s]+\z/) { @$it{qw(kind value)} = ('upstream', $v); }
        elsif ($k eq 'interface' && $v =~ /\A[^,\s]+\z/) { @$it{qw(kind value)} = ('interface', $v); }
        elsif ($k eq 'cache-size' && $v =~ /\A[^,\s]+\z/) { @$it{qw(kind value)} = ('cache', $v); }
        elsif ($k eq 'dhcp-range') {
            my @r = _plain_range($v);
            @$it{qw(kind range)} = ('range', \@r) if @r;
        }
        elsif ($k eq 'dhcp-option') {
            my ($name, @values) = _parts($v);
            $name = defined $name ? $name : '';
            $name =~ s/\Aoption://;
            @$it{qw(kind value)} = ($DHCP_LIST{$name}, join(',', @values)) if $DHCP_LIST{$name} && @values && !grep { $_ eq '' } @values;
        }
        elsif ($k eq 'dhcp-host') {
            my ($h) = _plain_host($v);
            @$it{qw(kind host)} = ('static', $h) if $h;
        }
    }
    my (%seen_range);
    for my $it (@$items) {
        if (defined $it->{local} && $domain ne '' && $it->{local} eq "/$domain/") { @$it{qw(kind value)} = ('local', $it->{local}); }
        # only the first plain range has form fields, further ones are advanced options
        if ($it->{kind} eq 'range') { $it->{kind} = 'extra' if $seen_range{on}++; }
    }
    # without an active range the last switched-off one fills the fields
    my @off = grep { $_->{kind} eq 'range_off' } @$items;
    pop @off unless $seen_range{on};
    $_->{kind} = 'extra' for @off;
    return $items;
}

sub parse_hosts {
    my ($content) = @_;
    my $items = _lines(defined $content ? $content : '');
    for my $it (@$items) {
        my $line = $it->{text};
        my $comment = '';
        $comment = $1 if $line =~ s/((?:\A|\s+)#.*)\z//s;
        my ($ip, @names) = split ' ', $line;
        if (defined $ip) { @$it{qw(kind host comment)} = ('host', { ip => $ip, names => join(' ', @names) }, $comment); }
        else { $it->{kind} = 'other'; }
    }
    return $items;
}

# Builds the structure for the web interface from the parsed files.
sub config_from {
    my ($conf, $hosts, $set) = @_;
    my $c = defaults();
    $c->{MAIN}{enabled}    = _bool($set->{ENABLED});
    $c->{MAIN}{sort_by_ip} = _bool(defined $set->{SORT_BY_IP} ? $set->{SORT_BY_IP} : 1);
    my %by;
    push @{ $by{ $_->{kind} } }, $_ for @$conf;
    for my $f (@FLAG_ORDER) {
        my $sec = $f eq 'authoritative' ? 'DHCP' : 'DNS';
        $c->{$sec}{$f} = _bool($by{"flag:$f"});
    }
    my $last = sub { return $by{ $_[0] } ? $by{ $_[0] }[-1]{value} : ''; };
    $c->{DNS}{domain}       = $last->('domain');
    $c->{DNS}{local_domain} = _bool($c->{DNS}{domain} eq '' || $by{local});
    $c->{DNS}{upstream}     = [ map { $_->{value} } @{ $by{upstream} || [] } ];
    $c->{DNS}{interfaces}   = [ map { $_->{value} } @{ $by{interface} || [] } ];
    $c->{DNS}{cache_size}   = $last->('cache');
    my ($range) = (@{ $by{range} || [] }, @{ $by{range_off} || [] });
    $c->{DHCP}{enabled} = _bool($by{range});
    @{ $c->{DHCP} }{qw(range_start range_end lease_time)} = @{ $range->{range} } if $range;
    $c->{DHCP}{router}      = $last->('router');
    $c->{DHCP}{dns_servers} = [ split /,/, $last->('dns') ];
    $c->{DHCP}{ntp_servers} = [ split /,/, $last->('ntp') ];
    $c->{DHCP}{static}      = [ map { +{ %{ $_->{host} } } } @{ $by{static} || [] } ];
    $c->{HOSTS}             = [ map { +{ %{ $_->{host} } } } grep { $_->{kind} eq 'host' } @$hosts ];
    $c->{EXTRA}             = join("\n", map { $_->{text} } @{ $by{extra} || [] });
    return $c;
}

# --- Merging the form into the existing lines ---------------------------------

# Longest common subsequence of two key lists: returns index pairs. Equal lines at
# the start and the end are matched directly, so that large block lists stay fast.
sub _lcs {
    my ($x, $y) = @_;
    my $head = 0;
    $head++ while $head < @$x && $head < @$y && $x->[$head] eq $y->[$head];
    my $tail = 0;
    $tail++ while $tail < @$x - $head && $tail < @$y - $head && $x->[ $#$x - $tail ] eq $y->[ $#$y - $tail ];
    my @a = @$x[ $head .. $#$x - $tail ];
    my @b = @$y[ $head .. $#$y - $tail ];
    my @middle = @a * @b > 250_000 ? _match_in_order(\@a, \@b) : _lcs_table(\@a, \@b);
    return ((map { [ $_, $_ ] } 0 .. $head - 1),
            (map { [ $_->[0] + $head, $_->[1] + $head ] } @middle),
            (map { [ @$x - $_, @$y - $_ ] } reverse 1 .. $tail));
}

# For very large changes: match each new key with its next occurrence.
sub _match_in_order {
    my ($a, $b) = @_;
    my %at;
    push @{ $at{ $a->[$_] } }, $_ for 0 .. $#$a;
    my (@pairs, $last);
    $last = -1;
    for my $j (0 .. $#$b) {
        my $list = $at{ $b->[$j] } or next;
        shift @$list while @$list && $list->[0] <= $last;
        next unless @$list;
        $last = shift @$list;
        push @pairs, [ $last, $j ];
    }
    return @pairs;
}

sub _lcs_table {
    my ($a, $b) = @_;
    my @len;
    $len[$_][ scalar @$b ] = 0 for 0 .. @$a;
    $len[ scalar @$a ][$_] = 0 for 0 .. @$b;
    for (my $i = $#$a; $i >= 0; $i--) {
        for (my $j = $#$b; $j >= 0; $j--) {
            $len[$i][$j] = $a->[$i] eq $b->[$j] ? $len[$i + 1][$j + 1] + 1
                : $len[$i + 1][$j] >= $len[$i][$j + 1] ? $len[$i + 1][$j] : $len[$i][$j + 1];
        }
    }
    my (@pairs, $i, $j);
    ($i, $j) = (0, 0);
    while ($i < @$a && $j < @$b) {
        if ($a->[$i] eq $b->[$j]) { push @pairs, [ $i++, $j++ ]; }
        elsif ($len[$i + 1][$j] >= $len[$i][$j + 1]) { $i++; }
        else { $j++; }
    }
    return @pairs;
}

# A list field: unchanged entries keep their line, changed ones are replaced in
# place, new ones follow their predecessor. $new = [ [key, sub($comment) => text] ]
sub _merge_list {
    my ($items, $kind, $new, $append) = @_;
    my @old = grep { $_->{kind} eq $kind } @$items;
    my @pairs = _lcs([ map { $_->{key} } @old ], [ map { $_->[0] } @$new ]);
    my ($i, $j, $anchor) = (0, 0, undef);
    for my $p (@pairs, [ scalar @old, scalar @$new ]) {
        my ($pi, $pj) = @$p;
        while ($i < $pi && $j < $pj) {
            $old[$i]{new} = $new->[$j]->[1]->($old[$i]{comment} || '');
            $anchor = $old[$i];
            $i++; $j++;
        }
        $old[$i++]{deleted} = 1 while $i < $pi;
        while ($j < $pj) {
            my $text = $new->[$j++]->[1]->('');
            if ($anchor) { push @{ $anchor->{after} }, $text; }
            elsif ($pi < @old) { push @{ $old[$pi]{before} }, $text; }
            else { push @$append, $text; }
        }
        $anchor = $old[$pi] if $pi < @old;
        $i = $pi + 1; $j = $pj + 1;
    }
    return;
}

# A field with one value: the last line wins (as in dnsmasq). Only if the value
# changes, that line is replaced and earlier ones of the same option are removed.
sub _merge_single {
    my ($items, $kind, $value, $line, $append) = @_;
    my @old = grep { $_->{kind} eq $kind } @$items;
    return if @old && $value ne '' && $old[-1]{value} eq $value;
    my $last = pop @old;
    $_->{deleted} = 1 for @old;
    if ($value eq '') { $last->{deleted} = 1 if $last; }
    elsif ($last) { $last->{new} = $line . ($last->{comment} || ''); }
    else { push @$append, $line; }
    return;
}

sub _render {
    my ($items, $append, $original) = @_;
    my $eol = $original =~ /\r\n/ ? "\r\n" : "\n";
    my @out;
    my $add = sub { my ($t) = @_; utf8::encode($t); push @out, [ $t, $eol ]; };
    for my $it (@$items) {
        $add->($_) for @{ $it->{before} || [] };
        if (defined $it->{new}) { my $t = $it->{new}; utf8::encode($t); push @out, [ $t, $it->{eol} ]; }
        elsif (!$it->{deleted}) { push @out, [ $it->{raw}, $it->{eol} ]; }
        $add->($_) for @{ $it->{after} || [] };
    }
    $add->($_) for @$append;
    for my $i (0 .. $#out - 1) { $out[$i][1] = $eol if $out[$i][1] eq ''; }
    return join('', map { @$_ } @out);
}

# Returns the new content of dnsmasq.conf. If no value changed it is the old one.
sub merge_conf {
    my ($content, $c) = @_;
    $content = '' unless defined $content;
    my $items = parse_conf($content);
    my $old = config_from($items, [], {});
    my ($dns, $dhcp) = ($c->{DNS}, $c->{DHCP});
    my @append;

    for my $f (@FLAG_ORDER) {
        my $sec = $f eq 'authoritative' ? 'DHCP' : 'DNS';
        my @have = grep { $_->{kind} eq "flag:$f" } @$items;
        if ($c->{$sec}{$f}) { push @append, $FLAGS{$f} unless @have; }
        else { $_->{deleted} = 1 for @have; }
    }

    my $domain = _trim($dns->{domain});
    _merge_single($items, 'domain', $domain, "domain=$domain", \@append);
    my $local = $domain ne '' && $dns->{local_domain} ? "/$domain/" : '';
    _merge_single($items, 'local', $local, "local=$local", \@append);

    for my $list (['upstream', 'server', $dns->{upstream}], ['interface', 'interface', $dns->{interfaces}]) {
        my ($kind, $opt, $values) = @$list;
        $_->{key} = $_->{value} for grep { $_->{kind} eq $kind } @$items;
        my @new = map { my $v = $_; [ $v, sub { return "$opt=$v$_[0]" } ] } grep { $_ ne '' } map { _trim($_) } @{ $values || [] };
        _merge_list($items, $kind, \@new, \@append);
    }

    my $cache = _trim($dns->{cache_size});
    _merge_single($items, 'cache', $cache, "cache-size=$cache", \@append);

    # DHCP range: switched off means "commented out with a marker", not lost
    my @want = map { _trim($dhcp->{$_}) } qw(range_start range_end lease_time);
    my $on = $dhcp->{enabled} ? 1 : 0;
    my @have = map { _trim($old->{DHCP}{$_}) } qw(range_start range_end lease_time);
    my ($field) = ((grep { $_->{kind} eq 'range' } @$items), (grep { $_->{kind} eq 'range_off' } @$items));
    my $line = ($on ? '' : $OFF) . 'dhcp-range=' . join(',', @want[0, 1], $want[2] ne '' ? $want[2] : ());
    my $wanted = $on || $want[0] ne '' || $want[1] ne '';
    if ($field) {
        my $same = $on == ($field->{kind} eq 'range' ? 1 : 0) && "@want[0,1] $want[2]" eq "@have[0,1] $have[2]";
        if (!$wanted) { $field->{deleted} = 1; }
        elsif (!$same) { $field->{new} = $line . ($field->{comment} || ''); }
    }
    elsif ($wanted) { push @append, $line; }

    my $router = join(',', grep { $_ ne '' } map { _trim($_) } split /,/, _trim($dhcp->{router}));
    my %value = (
        router => $router,
        dns => join(',', grep { $_ ne '' } map { _trim($_) } @{ $dhcp->{dns_servers} || [] }),
        ntp => join(',', grep { $_ ne '' } map { _trim($_) } @{ $dhcp->{ntp_servers} || [] }),
    );
    for my $k (qw(router dns ntp)) {
        _merge_single($items, $k, $value{$k}, "dhcp-option=option:$DHCP_NAME{$k},$value{$k}", \@append);
    }

    $_->{key} = _host_key($_->{host}) for grep { $_->{kind} eq 'static' } @$items;
    my @static = map {
        my $h = $_;
        [ _host_key($h), sub { return 'dhcp-host=' . join(',', grep { $_ ne '' } map { _trim($h->{$_}) } qw(mac ip name lease_time)) . $_[0] } ]
    } grep { _host_key($_) ne '|||' } @{ $dhcp->{static} || [] };
    _merge_list($items, 'static', \@static, \@append);

    $_->{key} = _trim($_->{text}) for grep { $_->{kind} eq 'extra' } @$items;
    my @extra = map { my $l = $_; $l =~ s/\r\z//; [ _trim($l), sub { return $l } ] }
        grep { _trim($_) ne '' } split /\n/, (defined $c->{EXTRA} ? $c->{EXTRA} : '');
    _merge_list($items, 'extra', \@extra, \@append);

    return _render($items, \@append, $content);
}

sub merge_hosts {
    my ($content, $rows) = @_;
    $content = '' unless defined $content;
    my $items = parse_hosts($content);
    my $key = sub { return join('|', _trim($_[0]{ip}), join(' ', split ' ', _trim($_[0]{names}))); };
    $_->{key} = $key->($_->{host}) for grep { $_->{kind} eq 'host' } @$items;
    my @new = map {
        my $h = $_;
        [ $key->($h), sub { return join(' ', _trim($h->{ip}), split(' ', _trim($h->{names}))) . $_[0] } ]
    } grep { $key->($_) ne '|' } @{ $rows || [] };
    my @append;
    _merge_list($items, 'host', \@new, \@append);
    return _render($items, \@append, $content);
}

# --- Check of the form values (the root helper checks every line again) ---------
sub check_form {
    my ($c) = @_;
    my @err;
    my $e = sub { push @err, { field => $_[0], reason => $_[1], (defined $_[2] ? (value => $_[2]) : ()) } };
    for my $s (qw(MAIN DNS DHCP)) {
        return [ { field => $s, reason => 'invalid_value' } ] unless ref $c->{$s} eq 'HASH';
    }
    my ($dns, $dhcp) = ($c->{DNS}, $c->{DHCP});
    for my $l (['DNS.upstream', $dns->{upstream}], ['DNS.interfaces', $dns->{interfaces}], ['DHCP.dns_servers', $dhcp->{dns_servers}],
               ['DHCP.ntp_servers', $dhcp->{ntp_servers}], ['DHCP.static', $dhcp->{static}], ['HOSTS', $c->{HOSTS}]) {
        return [ { field => $l->[0], reason => 'invalid_value' } ] unless ref $l->[1] eq 'ARRAY';
    }
    return [ { field => 'EXTRA', reason => 'invalid_value' } ] if ref $c->{EXTRA};

    my $domain = _trim($dns->{domain});
    $e->('DNS.domain', 'invalid_hostname', $domain) unless $domain eq '' || $domain =~ $HOSTNAME_RE;
    my $i = 0;
    for my $s (@{ $dns->{upstream} }) { $i++; $e->("DNS.upstream[$i]", 'invalid_ip', $s) unless _trim($s) eq '' || _is_ip(_trim($s), 1); }
    for my $s (@{ $dns->{interfaces} }) { $e->('DNS.interfaces', 'invalid_interface', $s) unless _trim($s) eq '' || _trim($s) =~ $IFACE_RE; }
    my $cache = _trim($dns->{cache_size});
    $e->('DNS.cache_size', 'invalid_number', $cache) unless $cache =~ /\A[0-9]{0,5}\z/;

    my ($rs, $re, $lt) = map { _trim($dhcp->{$_}) } qw(range_start range_end lease_time);
    if ($dhcp->{enabled} || $rs ne '' || $re ne '') {
        $e->('DHCP.range_start', 'invalid_ip', $rs) unless _is_ip($rs, 0);
        $e->('DHCP.range_end',   'invalid_ip', $re) unless _is_ip($re, 0);
        $e->('DHCP.lease_time',  'invalid_time', $lt) unless $lt eq '' || $lt =~ $TIME_RE;
    }
    for my $f (['router', [ split /,/, _trim($dhcp->{router}) ]], ['dns_servers', $dhcp->{dns_servers}], ['ntp_servers', $dhcp->{ntp_servers}]) {
        for my $ip (@{ $f->[1] }) { $e->("DHCP.$f->[0]", 'invalid_ip', $ip) unless _trim($ip) eq '' || _is_ip(_trim($ip), 0); }
    }
    my $n = 0;
    for my $s (@{ $dhcp->{static} }) {
        $n++;
        unless (ref $s eq 'HASH') { $e->("DHCP.static[$n]", 'invalid_value'); next; }
        next if _host_key($s) eq '|||';
        my ($mac, $ip, $name, $t) = map { _trim($s->{$_}) } qw(mac ip name lease_time);
        $e->("DHCP.static[$n].mac", 'invalid_mac', $mac) unless $mac =~ $MAC_RE;
        $e->("DHCP.static[$n].ip", 'invalid_ip', $ip) unless $ip eq '' || _is_ip($ip, 0);
        $e->("DHCP.static[$n].name", 'invalid_hostname', $name)
            unless $name eq '' || ($name =~ $LABEL_RE && $name !~ $TIME_RE && $name ne 'ignore');
        $e->("DHCP.static[$n].lease_time", 'invalid_time', $t) unless $t eq '' || $t =~ $TIME_RE;
    }
    $n = 0;
    for my $row (@{ $c->{HOSTS} }) {
        $n++;
        unless (ref $row eq 'HASH') { $e->("HOSTS[$n]", 'invalid_value'); next; }
        my ($ip, @names) = (_trim($row->{ip}), split(' ', _trim($row->{names})));
        next if $ip eq '' && !@names;
        $e->("HOSTS[$n].ip", 'invalid_ip', $ip) unless _is_ip($ip, 1);
        my @bad = grep { $_ !~ $HOSTNAME_RE } @names;
        $e->("HOSTS[$n].names", 'invalid_hostname', defined $bad[0] ? $bad[0] : '') if @bad || !@names;
    }
    return \@err;
}

# --- settings.ini ------------------------------------------------------------

sub parse_settings {
    my ($content) = @_;
    my %s;
    for my $line (split /\n/, defined $content ? $content : '') {
        $s{$1} = $2 if $line =~ /\A\s*([A-Z_]+)\s*=\s*([^\r\n]*?)\s*\z/;
    }
    return { ENABLED => ($s{ENABLED} || '') eq '1' ? 1 : 0, SORT_BY_IP => ($s{SORT_BY_IP} // '1') eq '0' ? 0 : 1,
             MIGRATED => ($s{MIGRATED} || '') eq '1' ? 1 : 0 };
}

sub render_settings {
    my ($s) = @_;
    return "# Settings of the LoxBerry DNSmasq plugin\n"
        . "ENABLED=" . ($s->{ENABLED} ? 1 : 0) . "\n"
        . "SORT_BY_IP=" . ($s->{SORT_BY_IP} ? 1 : 0) . "\n"
        . ($s->{MIGRATED} ? "MIGRATED=1\n" : '');
}

sub settings {
    my ($dir) = @_;
    my ($raw) = read_file("$dir/$SETTINGS");
    return parse_settings($raw);
}

# --- Load, save, reset --------------------------------------------------------

sub _read_all {
    my ($dir) = @_;
    my %f;
    for my $name ($CONF, $HOSTS, $SETTINGS) {
        my ($raw, $err) = read_file("$dir/$name");
        return (undef, $err, $name) if $err;
        $f{$name} = defined $raw ? $raw : '';
    }
    return (\%f);
}

# Returns (config) or (undef, reason, file). Creates missing files first.
sub load {
    my ($dir) = @_;
    my (undef, $err, $file) = migrate($dir);
    return (undef, $err, $file) if $err;
    my ($f, $rerr, $rfile) = _read_all($dir);
    return (undef, $rerr, $rfile) unless $f;
    return (config_from(parse_conf($f->{$CONF}), parse_hosts($f->{$HOSTS}), parse_settings($f->{$SETTINGS})));
}

# Writes the changed files. Returns undef or (reason, file).
sub save {
    my ($dir, $cfg) = @_;
    my ($f, $err, $file) = _read_all($dir);
    return ($err, $file) unless $f;
    my $set = parse_settings($f->{$SETTINGS});
    my %new = (
        $CONF     => merge_conf($f->{$CONF}, $cfg),
        $HOSTS    => merge_hosts($f->{$HOSTS}, $cfg->{HOSTS}),
        $SETTINGS => render_settings({ ENABLED => $cfg->{MAIN}{enabled}, SORT_BY_IP => $cfg->{MAIN}{sort_by_ip}, MIGRATED => $set->{MIGRATED} }),
    );
    for my $name ($CONF, $HOSTS, $SETTINGS) {
        return ('config_too_large', $name) if length($new{$name}) > $MAX_SIZE;
    }
    for my $name ($CONF, $HOSTS, $SETTINGS) {
        next if -e "$dir/$name" && $new{$name} eq $f->{$name};
        return ('save_failed', $name) unless write_file("$dir/$name", $new{$name});
    }
    return;
}

# Replaces all own settings with the defaults (plugin and DHCP off).
sub reset_config {
    my ($dir) = @_;
    my $set = settings($dir);
    my %new = ($CONF => default_conf(), $HOSTS => '', $SETTINGS => render_settings({ SORT_BY_IP => $set->{SORT_BY_IP} }));
    for my $name ($CONF, $HOSTS, $SETTINGS) {
        return ('save_failed', $name) unless write_file("$dir/$name", $new{$name});
    }
    return;
}

sub clear_migrated {
    my ($dir) = @_;
    my $s = settings($dir);
    return unless $s->{MIGRATED};
    $s->{MIGRATED} = 0;
    write_file("$dir/$SETTINGS", render_settings($s));
    return;
}

# --- Takeover of older configurations ----------------------------------------

sub _clean { my $v = _trim($_[0]); $v =~ s/[\x00-\x1f\x7f\x{85}\x{2028}\x{2029}]/ /g; return $v; }
sub _list { my ($l) = @_; return grep { $_ ne '' } map { _clean($_) } ref $l eq 'ARRAY' ? @$l : (); }

# pluginconfig.json (intermediate versions) -> (dnsmasq.conf, hosts, settings)
sub from_json {
    my ($j) = @_;
    my $c = merge_defaults($j, defaults());
    my ($dns, $dhcp) = map { ref $c->{$_} eq 'HASH' ? $c->{$_} : {} } qw(DNS DHCP);
    my $on = sub { return $_[0] && $_[0] ne 'false'; };
    my @l;
    for my $f (grep { $_ ne 'authoritative' } @FLAG_ORDER) { push @l, $FLAGS{$f} if $on->($dns->{$f}); }
    push @l, 'log-dhcp' if $on->($dns->{log_dhcp}) || $on->($dhcp->{log});
    my $domain = _clean($dns->{domain});
    if ($domain ne '') {
        push @l, "domain=$domain";
        push @l, "local=/$domain/" if $on->($dns->{local_domain});
    }
    push @l, map { "server=$_" } _list($dns->{upstream});
    push @l, map { "interface=$_" } _list($dns->{interfaces});
    push @l, "cache-size=" . _clean($dns->{cache_size}) if _clean($dns->{cache_size}) ne '';
    my ($rs, $re, $lt) = map { _clean($dhcp->{$_}) } qw(range_start range_end lease_time);
    if ($on->($dhcp->{enabled}) || $rs ne '' || $re ne '') {
        push @l, ($on->($dhcp->{enabled}) ? '' : $OFF) . 'dhcp-range=' . join(',', $rs, $re, $lt ne '' ? $lt : '12h');
    }
    push @l, 'dhcp-authoritative' if $on->($dhcp->{authoritative});
    push @l, "dhcp-option=option:router," . _clean($dhcp->{router}) if _clean($dhcp->{router}) ne '';
    for my $p (['dns_servers', 'dns-server'], ['ntp_servers', 'ntp-server']) {
        my @ips = _list($dhcp->{ $p->[0] });
        push @l, "dhcp-option=option:$p->[1]," . join(',', @ips) if @ips;
    }
    for my $s (grep { ref $_ eq 'HASH' } @{ ref $dhcp->{static} eq 'ARRAY' ? $dhcp->{static} : [] }) {
        my @f = grep { $_ ne '' } map { _clean($s->{$_}) } qw(mac ip name lease_time);
        push @l, 'dhcp-host=' . join(',', @f) if @f;
    }
    my $extra = ref $c->{EXTRA} ? '' : (defined $c->{EXTRA} ? $c->{EXTRA} : '');
    push @l, map { my $x = $_; $x =~ s/\r\z//; $x } split /\n/, $extra;
    my @h;
    for my $row (grep { ref $_ eq 'HASH' } @{ ref $c->{HOSTS} eq 'ARRAY' ? $c->{HOSTS} : [] }) {
        my @f = grep { $_ ne '' } map { _clean($row->{$_}) } qw(ip names);
        push @h, join(' ', @f) if @f;
    }
    my ($conf, $hosts) = map { my $t = join('', map { "$_\n" } @$_); utf8::encode($t); $t } \@l, \@h;
    my $main = ref $c->{MAIN} eq 'HASH' ? $c->{MAIN} : {};
    return ($conf, $hosts, { ENABLED => $on->($main->{enabled}), SORT_BY_IP => $on->($main->{sort_by_ip}), MIGRATED => 1 });
}

# DNSmasq*.cfg (plugin versions before 2026): the files already have the format of
# dnsmasq and are taken over line by line. Lines the old plugin imported from the
# system's /etc/dnsmasq.conf are kept as comments.
sub from_legacy {
    my ($main, $dm, $hosts) = @_;
    my %set = (ENABLED => 0, SORT_BY_IP => 1, MIGRATED => 1);
    if (defined $main) {
        $set{ENABLED}    = $1 =~ /\Aon\z/i ? 1 : 0 if $main =~ /^\s*DNSMASQ_USE\s*=\s*"?([A-Za-z]+)"?/m;
        $set{SORT_BY_IP} = $1 =~ /\Aon\z/i ? 1 : 0 if $main =~ /^\s*SORT_BY_IP\s*=\s*"?([A-Za-z]+)"?/m;
    }
    my $conf = default_conf();
    if (defined $dm) {
        ($conf = $dm) =~ s/^([ \t]*(?:conf-dir|conf-file|user|group|pid-file|dhcp-leasefile|log-facility|addn-hosts|resolv-file)[ \t]*=)/#not taken over: $1/mg;
    }
    return ($conf, defined $hosts ? $hosts : '', \%set);
}

# Creates the missing files from the newest older configuration (or defaults).
# Existing files are never changed, old files are never deleted, so it can run
# any number of times. Returns (source) or (undef, reason, file).
sub migrate {
    my ($dir) = @_;
    my @missing = grep { !-e "$dir/$_" && !-l "$dir/$_" } ($CONF, $HOSTS, $SETTINGS);
    return ('none') unless @missing;

    my ($source, $conf, $hosts, $set);
    # an old file that exists but cannot be read must not be replaced by defaults
    for my $name (qw(pluginconfig.json DNSmasq.cfg DNSmasq_dnsmasq.cfg DNSmasq_hosts.cfg)) {
        my (undef, $err) = read_file("$dir/$name");
        return (undef, $err, $name) if $err;
    }
    my ($raw) = read_file("$dir/pluginconfig.json");
    if (defined $raw) {
        my $j = eval { JSON::PP->new->utf8->decode($raw) } || eval { JSON::PP->new->latin1->decode($raw) };
        if (ref $j eq 'HASH') { $source = 'json'; ($conf, $hosts, $set) = from_json($j); }
        else { warn "DNSmasq: pluginconfig.json is damaged and was not taken over\n"; }
    }
    if (!$source) {
        my @old = map { (read_file("$dir/$_"))[0] } qw(DNSmasq.cfg DNSmasq_dnsmasq.cfg DNSmasq_hosts.cfg);
        if (grep { defined } @old) { $source = 'legacy'; ($conf, $hosts, $set) = from_legacy(@old); }
    }
    if (!$source) { ($source, $conf, $hosts, $set) = ('defaults', default_conf(), '', { SORT_BY_IP => 1 }); }

    my %new = ($CONF => $conf, $HOSTS => $hosts, $SETTINGS => render_settings($set));
    for my $name ($CONF, $HOSTS, $SETTINGS) {          # settings.ini last
        next unless grep { $_ eq $name } @missing;
        return (undef, 'save_failed', $name) unless write_file("$dir/$name", $new{$name});
    }
    return ($source);
}

# --- Files of other plugins in /etc/dnsmasq.d (read only) ----------------------
sub foreign_files {
    my ($confdir) = @_;
    opendir(my $d, $confdir) or return [];
    my @names = sort grep { !/\A\./ && $_ ne 'loxberry-dnsmasq.conf' && $_ ne 'dnsmasq_plugin.conf' } readdir $d;
    closedir $d;
    my @files;
    for my $name (@names) {
        last if @files >= 20;
        my ($raw, $err) = read_file("$confdir/$name");
        next unless defined $raw || $err;
        my $text = defined $raw ? substr($raw, 0, 16384) : '';
        utf8::decode($text);
        my $n = $name;
        utf8::decode($n);
        push @files, { name => $n, text => $text, readable => _bool(!$err), truncated => _bool(defined $raw && length($raw) > 16384) };
    }
    return \@files;
}

1;
