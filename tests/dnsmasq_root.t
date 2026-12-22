#!/usr/bin/perl
# Offline tests for the DNSmasq plugin: root helper (validation, whitelist, config
# generation), configuration migration, templates/language files and the scripts
# that run as root. Nothing here executes a root sub-command; no network access.
# Run: perl tests/dnsmasq_root.t
use strict;
use warnings;
use Test::More;
use FindBin;
use File::Temp qw(tempdir);
use JSON::PP ();

my $root = "$FindBin::Bin/..";
sub read_file { my ($p) = @_; open(my $fh, '<', $p) or die "Cannot read $p: $!"; local $/; my $d = <$fh>; $d =~ s/\r//g; return $d; }

# --- Load the helper (it does not run main when loaded) --------------------------
{ package main; do "$root/sbin/dnsmasq-root" or die "load helper: $@ $!"; }
ok(defined &main::build, 'helper loads without running');

# --- Whitelist (free-text options) -------------------------------------------------
my ($ok, $rej) = main::check_conf(<<'CFG');
no-hosts 
bogus-priv
# comment
server=1.1.1.1#53
dhcp-host=11:22:33:44:55:66,example,30m              #.222
address=/weather.loxone.com/192.168.1.5
CFG
is_deeply($ok, ['no-hosts', 'bogus-priv', 'server=1.1.1.1#53', 'dhcp-host=11:22:33:44:55:66,example,30m',
                'address=/weather.loxone.com/192.168.1.5'], 'whitelist: valid lines kept, comments removed');
is(scalar @$rej, 0, 'whitelist: nothing rejected');

for my $bad ('dhcp-script=/opt/loxberry/x.sh', 'dhcp-luascript=/x.lua', 'conf-file=/opt/loxberry/config/x',
             'conf-dir=/opt/loxberry/config', 'user=root', 'group=root', 'log-facility=/etc/passwd',
             'pid-file=/etc/x', 'dhcp-leasefile=/etc/x', 'addn-hosts=/etc/shadow', 'hostsdir=/x',
             'resolv-file=/x', 'dhcp-hostsfile=/x', 'dhcp-optsfile=/x', 'enable-tftp', 'tftp-root=/',
             'read-ethers', 'dhcp-script = /x', 'dhcp-script', 'no-hosts=1', 'domain=',
             'server=1.1.1.1;id', 'server=$(id)', 'server=`id`', 'address=/a/b\\c', 'server="x"',
             "dhcp-script\t=\t/x") {
    my ($o, $r) = main::check_conf("$bad\n");
    is_deeply($o, [], "rejected: $bad");
    is(scalar @$r, 1, "reported: $bad");
}
# dnsmasq splits lines longer than 1024 bytes: the tail would become an option of its own
{
    my $head = 'txt-record=a,';
    my ($o, $r) = main::check_conf($head . ('x' x (1024 - length $head)) . "dhcp-script=/tmp/evil\n");
    is_deeply($o, [], 'long line: not accepted');
    is($r->[0]{reason}, 'line_too_long', 'long line: reported');
    ($o) = main::check_conf($head . ('x' x (1000 - length $head)) . "\n");
    is(scalar @$o, 1, 'line of 1000 bytes: accepted');
}
($ok, $rej) = main::check_conf("no-hosts\ndhcp-script=/x\nbogus-priv\n");
is_deeply($ok, ['no-hosts', 'bogus-priv'], 'mixed: only the bad line is dropped');
is($rej->[0]{line}, 2, 'mixed: line number reported');
is($rej->[0]{option}, 'dhcp-script', 'mixed: option name reported');

# --- Values of allowed options ---------------------------------------------------------
unshift @INC, "$root/bin/lib";
require DNSmasqPlugin;
for my $line (split ' ', <<'LINES') {
    domain=home.lan domain=home.lan,192.168.1.0/24,local server=1.1.1.1 server=1.1.1.1#53 server=/home.lan/192.168.1.1
    server=/home.lan/ server=192.168.1.1@eth0 local=/home.lan/ address=/a.example/192.168.1.5 address=/#/ address=/ads.example/
    rev-server=192.168.1.0/24,192.168.1.1 interface=eth0 interface=tun* listen-address=127.0.0.1,::1 cache-size=300
    dhcp-range=192.168.1.100,192.168.1.200,12h dhcp-range=set:guest,192.168.2.10,192.168.2.20,255.255.255.0,1d
    dhcp-range=net:x,192.168.3.10,192.168.3.20 dhcp-option=net:x,3,192.168.3.1
    dhcp-range=192.168.1.0,static dhcp-range=::,constructor:eth0,ra-names
    dhcp-option=option:router,192.168.1.1 dhcp-option=3 dhcp-option=tag:guest,6,192.168.2.1,192.168.2.2
    dhcp-host=aa:bb:cc:dd:ee:ff,192.168.1.50,printer,infinite dhcp-host=id:01:02,set:x,host_1 dhcp-host=aa:bb:cc:*:*:*,ignore
    alias=1.2.3.0,6.7.8.0,255.255.255.0 bogus-nxdomain=64.94.110.11 cname=www.home.lan,nas.home.lan
LINES
    my ($o, $r, $e) = main::check_conf("$line\n");
    is_deeply([ $o, $r, $e ], [ [$line], [], [] ], "accepted: $line");
}
for my $case (
    ['domain=bad_domain;id', undef], ['domain=bad_domain', 'invalid_hostname'], ['server=999.1.1.1', 'invalid_ip'],
    ['server=/x/abc', 'invalid_ip'], ['address=1.2.3.4', 'invalid_value'], ['cache-size=1x', 'invalid_number'],
    ['interface=eth0 eth1', 'invalid_interface'], ['dhcp-range=999.1.1.1,192.168.1.2,12h', 'invalid_ip'],
    ['dhcp-range=192.168.1.1,192.168.1.2,soon', 'invalid_time'], ['dhcp-option=option:router,1.1.1', 'invalid_ip'],
    ['dhcp-option=router', 'invalid_value'], ['dhcp-host=aa:bb:cc:dd:ee:gg,192.168.1.5', 'invalid_mac'],
    ['dhcp-host=aa:bb:cc:dd:ee:ff,192.168.1.999', 'invalid_ip'], ['listen-address=abc', 'invalid_ip'],
) {
    my ($line, $reason) = @$case;
    my ($o, $r, $e) = main::check_conf("$line\n");
    is_deeply($o, [], "not accepted: $line");
    is($e->[0]{reason}, $reason, "error $reason: $line") if $reason;
    is($e->[0]{field}, 'dnsmasq.conf:1', "line number: $line") if $reason;
}

# --- Attempts to get past the whitelist ---------------------------------------------
my @bypass = (
    ' dhcp-script=/x', "\tdhcp-script\t=\t/x", "\x{0b}dhcp-script=/x", 'DHCP-SCRIPT=/x', '--dhcp-script=/x', 'dhcp-script=/x # no-hosts',
    'no-hosts dhcp-script=/x', 'no-hosts,dhcp-script=/x', 'server=1.1.1.1 dhcp-script=/x', 'txt-record=a,"b" ',
    'txt-record=a,b\\', "no-hosts\x00dhcp-script=/x", "no-hosts\rdhcp-script=/x", "no-hosts\x0cdhcp-script=/x",
    "no-hosts\x{1b}[2J", "conf-file\xc2\xa0=/x", "\xef\xbb\xbfdhcp-script=/x", "server=1.1.1.1\xe2\x80\xa8dhcp-script=/x",
    "dhcp-scr\xc4\xb1pt=/x", 'txt-record=a,' . ('x' x 1011) . 'dhcp-script=/x', ('x' x 5000),
    'no-hosts' . (' ' x 3000) . 'dhcp-script=/x', 'conf-file=', '=x', 'conf-file',
);
for my $i (0 .. $#bypass) {
    my ($o) = main::check_conf("$bypass[$i]\n");
    is_deeply([ grep { /script|conf-|[^\x20-\x7e]/ || length > 1000 } @$o ], [], "bypass attempt $i");
}
{
    # line continuation does not exist: every physical line is checked on its own
    my ($o, $r) = main::check_conf("no-hosts \\\ndhcp-script=/x\ntxt-record=a,\\\nconf-file=/x\n");
    is_deeply($o, [], 'continuation: nothing accepted');
    is(scalar @$r, 4, 'continuation: every line reported');
    ($o) = main::check_conf("#" . ('x' x 3000) . "dhcp-script=/x\nno-hosts # " . ('y' x 3000) . "dhcp-script=/x\n");
    is_deeply($o, ['no-hosts'], 'long comments are not copied');
    ($o, $r) = main::check_conf("cache-size=100\ncache-size=200\ndhcp-script=/a\ndhcp-script=/b\n");
    is_deeply([ scalar @$o, scalar @$r ], [ 2, 2 ], 'duplicate keys are checked one by one');
}

# --- hosts file ------------------------------------------------------------------------
{
    my ($h, $e) = main::check_hosts("# own\n192.168.1.10  nas nas.home.lan # disk\n\nfd00::1 v6\n");
    is_deeply($h, ['192.168.1.10 nas nas.home.lan', 'fd00::1 v6'], 'hosts: accepted');
    is_deeply($e, [], 'hosts: no errors');
    ($h, $e) = main::check_hosts("1.2.3 x\n192.168.1.1 bad_name\n192.168.1.2\n192.168.1.3 " . ('a' x 1200) . "\n192.168.1.4 a\x01b\n");
    is_deeply($h, [], 'hosts: bad lines not accepted');
    is_deeply([ map { "$_->{field} $_->{reason}" } @$e ], [ 'hosts:1 invalid_ip', 'hosts:2 invalid_hostname', 'hosts:3 invalid_hostname',
        'hosts:4 line_too_long', 'hosts:5 invalid_hostname' ], 'hosts: line numbers and reasons');
}
my $b = main::build("domain=home.lan\ndhcp-script=/tmp/evil\n", "192.168.1.10 nas\n");
my $conf = main::render_conf($b);
like($conf, qr{^dhcp-leasefile=/var/lib/dnsmasq-loxberry/dnsmasq\.leases$}m, 'build: lease file in root-owned folder');
like($conf, qr{^addn-hosts=/etc/dnsmasq-loxberry/hosts$}m, 'build: hosts file in root-owned folder');
unlike($conf, qr/dhcp-script/, 'build: dhcp-script never reaches the config');

# --- Round trip: load and save unchanged gives the same bytes ----------------------------
sub slurp_raw { my ($p) = @_; open(my $fh, '<:raw', $p) or return undef; local $/; return scalar <$fh>; }
sub put_file { my ($p, $c) = @_; open(my $o, '>:raw', $p) or die "$p: $!"; print $o $c; close $o; }
sub via_json { my ($c) = @_; my $j = JSON::PP->new->utf8->canonical; return $j->decode($j->encode($c)); }
my $sample = <<'CONF';
# Kopfzeile mit Umlaut: für das Büro
  no-hosts   # trailing comment

bogus-priv
bogus-priv
domain=old.lan
domain=home.lan
local=/home.lan/
local=/other/
server = 1.1.1.1
server=/corp.lan/10.0.0.1
dhcp-option=option:router,192.168.1.1 # gateway
dhcp-option=tag:guest,3,192.168.2.1
server=9.9.9.9
dhcp-range=192.168.1.100,192.168.1.200,12h
dhcp-range=set:guest,192.168.2.10,192.168.2.20,1h
dhcp-host=aa:bb:cc:dd:ee:ff,printer,192.168.1.50              #.222
cache-size=300
dhcp-script=/tmp/evil
something unknown
CONF
my $sample_hosts = "# own entries\n192.168.1.10   nas\tnas.home.lan  # disk\n\n192.168.1.11 tv\n";
my %variants = (
    'LF'                   => [ $sample, $sample_hosts ],
    'CRLF'                 => [ map { (my $x = $_) =~ s/\n/\r\n/g; $x } $sample, $sample_hosts ],
    'no final newline'     => [ map { (my $x = $_) =~ s/\n\z//; $x } $sample, $sample_hosts ],
    'Latin-1 comment'      => [ "# B\xfcro\nno-hosts\n", "# B\xfcro\n" ],
    'switched-off DHCP'    => [ "#off:dhcp-range=192.168.1.100,192.168.1.200\ndhcp-authoritative\n", '' ],
    'two ranges, both off' => [ "#off:dhcp-range=10.0.0.1,10.0.0.2\n#off:dhcp-range=10.0.1.1,10.0.1.2,1h # b\n", '' ],
    'empty files'          => [ '', '' ],
);
for my $name (sort keys %variants) {
    my ($c, $h) = @{ $variants{$name} };
    my $d = tempdir(CLEANUP => 1);
    put_file("$d/dnsmasq.conf", $c);
    put_file("$d/hosts", $h);
    put_file("$d/settings.ini", "ENABLED=1\nSORT_BY_IP=0\n");
    my ($cfg) = DNSmasqPlugin::load($d);
    my $ui = via_json($cfg);
    is_deeply(DNSmasqPlugin::merge_conf($c, $ui), $c, "round trip $name: dnsmasq.conf unchanged");
    is_deeply(DNSmasqPlugin::merge_hosts($h, $ui->{HOSTS}), $h, "round trip $name: hosts unchanged");
}
{
    my $d = tempdir(CLEANUP => 1);
    put_file("$d/dnsmasq.conf", $sample);
    put_file("$d/hosts", $sample_hosts);
    put_file("$d/settings.ini", "# hand written\nENABLED=1\n");
    my ($cfg) = DNSmasqPlugin::load($d);
    is($cfg->{DNS}{domain}, 'home.lan', 'fields: last domain wins');
    ok($cfg->{DNS}{local_domain}, 'fields: local domain');
    is_deeply($cfg->{DNS}{upstream}, [ '1.1.1.1', '9.9.9.9' ], 'fields: upstream');
    is($cfg->{DHCP}{router}, '192.168.1.1', 'fields: router');
    is($cfg->{DHCP}{static}[0]{ip}, '192.168.1.50', 'fields: static lease in any order');
    like($cfg->{EXTRA}, qr{^local=/other/$}m, 'extra: other local=');
    like($cfg->{EXTRA}, qr{^dhcp-range=set:guest}m, 'extra: tagged range');
    like($cfg->{EXTRA}, qr{^something unknown$}m, 'extra: unknown line');
    my @r = DNSmasqPlugin::save($d, via_json($cfg));
    is_deeply(\@r, [], 'save unchanged: ok');
    is(slurp_raw("$d/dnsmasq.conf"), $sample, 'save unchanged: same dnsmasq.conf');
    is(slurp_raw("$d/hosts"), $sample_hosts, 'save unchanged: same hosts');

    my $expect = sub {
        my ($name, $change, $from, $to) = @_;
        my $c = via_json($cfg);
        $change->($c);
        (my $want = $sample) =~ s/\Q$from\E/$to/ or die "test $name: $from";
        is(DNSmasqPlugin::merge_conf($sample, $c), $want, "change: $name");
    };
    $expect->('router, comment kept', sub { $_[0]{DHCP}{router} = '192.168.1.254' },
        'router,192.168.1.1 # gateway', 'router,192.168.1.254 # gateway');
    $expect->('upstream replaced in place', sub { $_[0]{DNS}{upstream}[0] = '8.8.8.8' }, "server = 1.1.1.1\n", "server=8.8.8.8\n");
    $expect->('upstream added after the previous one', sub { splice @{ $_[0]{DNS}{upstream} }, 1, 0, '8.8.8.8' },
        "server = 1.1.1.1\n", "server = 1.1.1.1\nserver=8.8.8.8\n");
    $expect->('upstream removed', sub { shift @{ $_[0]{DNS}{upstream} } }, "server = 1.1.1.1\n", '');
    $expect->('domain and its local line', sub { $_[0]{DNS}{domain} = 'new.lan' },
        "domain=old.lan\ndomain=home.lan\nlocal=/home.lan/\n", "domain=new.lan\nlocal=/new.lan/\n");
    $expect->('flag off removes all lines of it', sub { $_[0]{DNS}{bogus_priv} = JSON::PP::false }, "bogus-priv\nbogus-priv\n", '');
    $expect->('flag on is appended', sub { $_[0]{DNS}{log_queries} = JSON::PP::true }, "unknown\n", "unknown\nlog-queries\n");
    $expect->('DHCP off keeps the range', sub { $_[0]{DHCP}{enabled} = JSON::PP::false },
        'dhcp-range=192.168.1.100', '#off:dhcp-range=192.168.1.100');
    $expect->('static lease changed, comment kept', sub { $_[0]{DHCP}{static}[0]{ip} = '192.168.1.51' },
        'ff,printer,192.168.1.50              #.222', 'ff,192.168.1.51,printer              #.222');
    $expect->('one advanced line changed', sub { $_[0]{EXTRA} =~ s/something unknown/filterwin2k/ }, 'something unknown', 'filterwin2k');
    $expect->('advanced line removed', sub { $_[0]{EXTRA} =~ s/^dhcp-script=.*\n//m }, "dhcp-script=/tmp/evil\n", '');
    my $c = via_json($cfg);
    $c->{HOSTS}[1]{names} = 'tv box';
    is(DNSmasqPlugin::merge_hosts($sample_hosts, $c->{HOSTS}), "# own entries\n192.168.1.10   nas\tnas.home.lan  # disk\n\n192.168.1.11 tv box\n", 'change: one hosts line');

    # switching DHCP off and on again restores the file
    $c = via_json($cfg);
    $c->{DHCP}{enabled} = JSON::PP::false;
    my $off = DNSmasqPlugin::merge_conf($sample, $c);
    $c->{DHCP}{enabled} = JSON::PP::true;
    is(DNSmasqPlugin::merge_conf($off, $c), $sample, 'DHCP off and on: same file');

    # form check: nothing is written for wrong input
    for my $case (
        [ 'DNS.domain', sub { $_[0]{DNS}{domain} = "a\ndhcp-script=/x" } ], [ 'DNS.upstream[1]', sub { $_[0]{DNS}{upstream} = ['1.1.1.1;rm'] } ],
        [ 'DHCP.range_start', sub { $_[0]{DHCP}{range_start} = '999.1.1.1' } ], [ 'DHCP.lease_time', sub { $_[0]{DHCP}{lease_time} = '12h,x' } ],
        [ 'DHCP.router', sub { $_[0]{DHCP}{router} = '1.1.1' } ], [ 'DHCP.static[1].mac', sub { $_[0]{DHCP}{static}[0]{mac} = 'zz' } ],
        [ 'DHCP.static[1].name', sub { $_[0]{DHCP}{static}[0]{name} = 'a,b' } ], [ 'HOSTS[1].ip', sub { $_[0]{HOSTS}[0]{ip} = '1.2.3' } ],
        [ 'HOSTS[1].names', sub { $_[0]{HOSTS}[0]{names} = 'a #b' } ], [ 'DNS.cache_size', sub { $_[0]{DNS}{cache_size} = '1;x' } ],
        [ 'DNS.interfaces', sub { $_[0]{DNS}{interfaces} = ['eth0/x'] } ], [ 'HOSTS', sub { $_[0]{HOSTS} = 'x' } ],
    ) {
        my $bad = via_json($cfg);
        $case->[1]->($bad);
        ok((grep { $_->{field} eq $case->[0] } @{ DNSmasqPlugin::check_form($bad) }), "form: error for $case->[0]");
    }
    is_deeply(DNSmasqPlugin::check_form(via_json($cfg)), [], 'form: the loaded sample has no errors');
}

# --- Large block lists stay fast and keep their order -----------------------------------
{
    my $big = join('', map { "address=/ad$_.example/\n" } 1 .. 8000);
    my $d = tempdir(CLEANUP => 1);
    put_file("$d/dnsmasq.conf", $big);
    my ($cfg) = DNSmasqPlugin::load($d);
    my $t = time;
    my $c = via_json($cfg);
    is(DNSmasqPlugin::merge_conf($big, $c), $big, 'big file: unchanged');
    $c->{EXTRA} =~ s{ad2\.example}{first.example};
    $c->{EXTRA} =~ s{ad7999\.example}{last.example};
    (my $want = $big) =~ s{ad2\.example}{first.example};
    $want =~ s{ad7999\.example}{last.example};
    ok(DNSmasqPlugin::merge_conf($big, $c) eq $want, 'big file: two changes far apart');
    ok(time - $t < 20, 'big file: fast enough');
}

# --- Fresh installation and reset ---------------------------------------------------------
{
    my $d = tempdir(CLEANUP => 1);
    my ($cfg) = DNSmasqPlugin::load($d);
    ok(!$cfg->{MAIN}{enabled}, 'fresh: disabled');
    is(slurp_raw("$d/dnsmasq.conf"), DNSmasqPlugin::default_conf(), 'fresh: default dnsmasq.conf');
    ok(-f "$d/hosts" && -f "$d/settings.ini" && !-e "$d/pluginconfig.json", 'fresh: hosts and settings.ini, no JSON');
    my @w = main::check_conf(slurp_raw("$d/dnsmasq.conf"));
    is_deeply([ @w[1, 2] ], [ [], [] ], 'fresh: defaults pass the helper');
    put_file("$d/dnsmasq.conf", "domain=x.lan\n");
    put_file("$d/settings.ini", "ENABLED=1\nSORT_BY_IP=0\n");
    is_deeply([ DNSmasqPlugin::reset_config($d) ], [], 'reset: ok');
    is(slurp_raw("$d/dnsmasq.conf"), DNSmasqPlugin::default_conf(), 'reset: defaults');
    is_deeply(DNSmasqPlugin::settings($d), { ENABLED => 0, SORT_BY_IP => 0, MIGRATED => 0 }, 'reset: disabled, sorting kept');
}

# --- Missing nmap: notice only, no error ------------------------------------------------
{
    no warnings qw(redefine once);
    my $text = "no-hosts\ndhcp-range=192.168.1.100,192.168.1.200,12h\n";
    local *main::load_config = sub { return ({ 'dnsmasq.conf' => $text, hosts => '' }, undef) };
    local *main::have_nmap = sub { return 0 };
    my $r = main::cmd_apply('unused', 1);
    ok($r->{ok}, 'nmap missing: not an error');
    ok((grep { $_ eq 'dhcp_probe_unavailable' } @{ $r->{messages} }), 'nmap missing with DHCP: reported');
    local *main::have_nmap = sub { return 1 };
    $r = main::cmd_apply('unused', 1);
    ok(!(grep { $_ eq 'dhcp_probe_unavailable' } @{ $r->{messages} }), 'nmap present: no notice');
    local *main::have_nmap = sub { return 0 };
    $text = "no-hosts\n";
    $r = main::cmd_apply('unused', 1);
    ok(!(grep { $_ eq 'dhcp_probe_unavailable' } @{ $r->{messages} }), 'nmap missing without DHCP: no notice');
}

# --- Helper command line (non-root: refuses) ------------------------------------------
sub run_helper { my $o = `perl '$root/sbin/dnsmasq-root' @_ 2>&1`; return ($? >> 8, $o); }
my ($rc) = run_helper();
is($rc, 64, 'no command: usage');
($rc) = run_helper('rm -rf /');
is($rc, 64, 'unknown command: usage');
($rc) = run_helper('apply', 'extra');
is($rc, 64, 'extra argument: usage');
SKIP: {
    skip 'running as root, would execute the command', 2 if $> == 0;
    ($rc) = run_helper('apply');
    is($rc, 77, 'apply as non-root: refused (77)');
    ($rc) = run_helper('remove');
    is($rc, 77, 'remove as non-root: refused (77)');
}

# --- Takeover of the old configuration (DNSmasq*.cfg) --------------------------------
my $dir = tempdir(CLEANUP => 1);
sub put { my ($n, $c) = @_; put_file("$dir/$n", $c); }
my $old_main = "CONTROL_PORT=50003\nDNSMASQ_USE=on\nSORT_BY_IP=off\n";
my $old_conf = <<'OLD';
no-hosts 
no-resolv  
bogus-priv
domain=woersty
server=192.168.178.1
local=/woersty/
expand-hosts

# comment of the user
dhcp-range=192.168.178.2,192.168.178.253,30m
dhcp-option=option:router,192.168.178.1
dhcp-option=option:ntp-server,130.149.7.7
dhcp-host=11:22:33:44:55:66,example,30m              #.222
dhcp-host=aa:bb:cc:dd:ee:ff,192.168.178.40
dhcp-script=/opt/loxberry/evil.sh
conf-dir=/etc/dnsmasq.d/,*.conf
user=dnsmasq
OLD
my $old_hosts = "192.168.178.222 example\n# c\n192.168.178.223 a b # x\n";
put('DNSmasq.cfg', $old_main); put('DNSmasq_dnsmasq.cfg', $old_conf); put('DNSmasq_hosts.cfg', $old_hosts);
is((DNSmasqPlugin::migrate($dir))[0], 'legacy', 'legacy: taken over');
(my $want = $old_conf) =~ s/^(conf-dir|user)=/#not taken over: $1=/mg;
is(slurp_raw("$dir/dnsmasq.conf"), $want, 'legacy: every line kept, system lines as comments');
is(slurp_raw("$dir/hosts"), $old_hosts, 'legacy: hosts file kept as it is');
is_deeply(DNSmasqPlugin::settings($dir), { ENABLED => 1, SORT_BY_IP => 0, MIGRATED => 1 }, 'legacy: switches');
is_deeply([ map { slurp_raw("$dir/$_") } qw(DNSmasq.cfg DNSmasq_dnsmasq.cfg DNSmasq_hosts.cfg) ], [ $old_main, $old_conf, $old_hosts ], 'legacy: old files untouched');
my ($m) = DNSmasqPlugin::load($dir);
is($m->{DNS}{domain}, 'woersty', 'legacy: domain');
is($m->{DHCP}{range_start}, '192.168.178.2', 'legacy: dhcp range');
is(scalar @{ $m->{DHCP}{static} }, 2, 'legacy: static leases');
is_deeply($m->{HOSTS}[1], { ip => '192.168.178.223', names => 'a b' }, 'legacy: hosts');
my $mb = main::build(slurp_raw("$dir/dnsmasq.conf"), slurp_raw("$dir/hosts"));
is_deeply($mb->{errors}, [], 'legacy: result passes the helper');
is_deeply([ map { $_->{option} } @{ $mb->{rejected} } ], ['dhcp-script'], 'legacy: only dhcp-script is rejected');
put('dnsmasq.conf', "no-hosts\n");
is((DNSmasqPlugin::migrate($dir))[0], 'none', 'legacy: second run does nothing');
is(slurp_raw("$dir/dnsmasq.conf"), "no-hosts\n", 'legacy: later changes are not overwritten');
unlink "$dir/hosts";
is((DNSmasqPlugin::migrate($dir))[0], 'legacy', 'legacy: interrupted run is completed');
is_deeply([ slurp_raw("$dir/dnsmasq.conf"), slurp_raw("$dir/hosts") ], [ "no-hosts\n", $old_hosts ], 'legacy: only the missing file is written');

# --- Takeover of pluginconfig.json (intermediate versions), newer than the .cfg files -----------
{
    $dir = tempdir(CLEANUP => 1);
    my $old = DNSmasqPlugin::defaults();
    $old->{MAIN}{enabled} = JSON::PP::true;
    $old->{DNS}{domain} = 'home.lan';
    $old->{DNS}{upstream} = ['1.1.1.1', '192.168.1.1'];
    $old->{DNS}{cache_size} = '300';
    $old->{DHCP} = { %{ $old->{DHCP} }, enabled => JSON::PP::true, range_start => '192.168.1.100', range_end => '192.168.1.200',
        router => '192.168.1.1', dns_servers => ['192.168.1.2', '192.168.1.3'],
        static => [ { mac => 'aa:bb:cc:dd:ee:ff', ip => '192.168.1.50', name => 'printer', lease_time => '' } ] };
    $old->{HOSTS} = [ { ip => '192.168.1.10', names => 'nas nas.home.lan' } ];
    $old->{EXTRA} = "# B\x{fc}ro\nfilterwin2k\ndhcp-script=/tmp/evil";
    my $raw = JSON::PP->new->utf8->canonical->pretty->encode($old);
    put('pluginconfig.json', $raw); put('DNSmasq.cfg', $old_main); put('DNSmasq_dnsmasq.cfg', $old_conf);
    is((DNSmasqPlugin::migrate($dir))[0], 'json', 'json: taken over, not the older .cfg files');
    is(slurp_raw("$dir/pluginconfig.json"), $raw, 'json: old file untouched');
    my ($c) = DNSmasqPlugin::load($dir);
    for my $k (qw(domain upstream cache_size)) { is_deeply($c->{DNS}{$k}, $old->{DNS}{$k}, "json: DNS.$k"); }
    for my $k (qw(enabled range_start range_end lease_time router dns_servers static)) { is_deeply($c->{DHCP}{$k}, $old->{DHCP}{$k}, "json: DHCP.$k"); }
    is_deeply($c->{HOSTS}, $old->{HOSTS}, 'json: hosts');
    is($c->{EXTRA}, $old->{EXTRA}, 'json: advanced options with comment and umlaut');
    ok($c->{MAIN}{enabled}, 'json: enabled');
    my $jb = main::build(slurp_raw("$dir/dnsmasq.conf"), slurp_raw("$dir/hosts"));
    is_deeply($jb->{errors}, [], 'json: result passes the helper');
    is(scalar @{ $jb->{rejected} }, 1, 'json: dhcp-script rejected');
    my $conf1 = slurp_raw("$dir/dnsmasq.conf");
    is((DNSmasqPlugin::migrate($dir))[0], 'none', 'json: repeatable');
    is(slurp_raw("$dir/dnsmasq.conf"), $conf1, 'json: unchanged by second run');

    # an old file that cannot be read is an error, not a reason to write defaults
    if ($^O eq 'linux') {
        my $u = tempdir(CLEANUP => 1);
        symlink('/nonexistent', "$u/pluginconfig.json") or die;
        my @r = DNSmasqPlugin::migrate($u);
        is_deeply(\@r, [ undef, 'config_symlink', 'pluginconfig.json' ], 'json as link: error');
        ok(!-e "$u/dnsmasq.conf", 'json as link: nothing written');
    }

    # a damaged JSON falls back to the older files; an injected newline gives no option
    $dir = tempdir(CLEANUP => 1);
    put('pluginconfig.json', '{ broken'); put('DNSmasq_dnsmasq.cfg', $old_conf);
    { local $SIG{__WARN__} = sub {}; is((DNSmasqPlugin::migrate($dir))[0], 'legacy', 'json damaged: .cfg files used'); }
    my ($conf) = DNSmasqPlugin::from_json({ DHCP => { static => [ { mac => 'aa:bb:cc:dd:ee:ff', name => "x\ndhcp-script=/x" } ] } });
    unlike($conf, qr/^dhcp-script/m, 'json: line break in a value does not make a new line');
}
{
    my $d = tempdir(CLEANUP => 1);
    put_file("$d/DNSmasq.cfg", $old_main);
    my $out = `perl '$root/bin/migrate.pl' '$d' 2>&1`;
    is($? >> 8, 0, 'migrate.pl: ok');
    ok(-f "$d/dnsmasq.conf" && -f "$d/settings.ini", 'migrate.pl: files written');
}

# --- Symbolic links in the config folder ------------------------------------------------------
SKIP: {
    skip 'needs Linux', 14 unless $^O eq 'linux';
    my $d = tempdir(CLEANUP => 1);
    chmod 0755, $d;
    put_file("$d/secret", "no-hosts\nENABLED=1\n");
    chmod 0644, "$d/secret";
    for my $name (qw(dnsmasq.conf hosts settings.ini)) {
        my $cfg = tempdir(DIR => $d);
        chmod 0755, $cfg;
        symlink("$d/secret", "$cfg/$name") or die;
        my (undef, $reason, $file) = DNSmasqPlugin::load($cfg);
        is_deeply([ $reason, $file ], [ 'config_symlink', $name ], "plugin refuses a linked $name");
        is(slurp_raw("$d/secret"), "no-hosts\nENABLED=1\n", "linked $name: target unchanged");
    }
    no warnings qw(redefine once);
    local *main::read_command = do {
        my @orig = main::read_command('F', 1);
        my $code = $orig[6];
        sub { return ('/usr/bin/perl', '-e', $code, '--', @_) };
    };
    is_deeply([ (main::read_command('F', 1))[-2, -1] ], [ 'F', 1 ], 'helper reader: file and limit are arguments');
    symlink("$d/secret", "$d/dnsmasq.conf") or die;
    is_deeply([ main::read_as_lbuser("$d/dnsmasq.conf") ], [ undef, 'config_symlink' ], 'helper refuses a link');
    is_deeply([ main::read_as_lbuser("$d/secret") ], [ "no-hosts\nENABLED=1\n", undef ], 'helper reads a regular file');
    put_file("$d/big", 'x' x 300000);
    is_deeply([ main::read_as_lbuser("$d/big") ], [ undef, 'config_too_large' ], 'helper refuses a huge file');
    system('mkfifo', "$d/fifo");
    is_deeply([ main::read_as_lbuser("$d/fifo") ], [ undef, 'config_symlink' ], 'helper does not hang on a FIFO');
    my $l = tempdir(CLEANUP => 1);
    symlink("$d/secret", "$l/settings.ini") or die;
    ok(!main::plugin_enabled($l), 'boot: a linked settings.ini does not enable the plugin');
    symlink("$d/secret", "$l/dnsmasq.conf") or die;
    is_deeply((main::load_config($l))[1], { field => 'dnsmasq.conf', reason => 'config_symlink' }, 'helper: linked dnsmasq.conf is an error');
}
like(join(' ', main::read_command('F', 1)), qr{^/sbin/runuser -u loxberry -- /usr/bin/perl}, 'helper reads as user loxberry, not as root');

# --- Files of other plugins are only read ----------------------------------------------------
{
    my $d = tempdir(CLEANUP => 1);
    put_file("$d/weather4lox.conf", "address=/x/1.2.3.4 <script>\n");
    put_file("$d/loxberry-dnsmasq.conf", "own\n");
    my $f = DNSmasqPlugin::foreign_files($d);
    is_deeply([ map { $_->{name} } @$f ], ['weather4lox.conf'], 'others: own file is not listed');
    is($f->[0]{text}, "address=/x/1.2.3.4 <script>\n", 'others: content as data');
    like(read_file("$root/webfrontend/html/dnsmasq.js"), qr/el\("pre", \{\}, f\.readable/, 'others: written as text, not as HTML');
}

# --- Coexistence with Weather4Lox (/etc/dnsmasq.d/weather4lox.conf) ---------------------------
{
    my $d = tempdir(CLEANUP => 1);
    local %main::P = (%main::P, confdir => "$d/dnsmasq.d", conffile => "$d/dnsmasq.d/loxberry-dnsmasq.conf",
        hostsdir => "$d/h", hostsfile => "$d/h/hosts", statedir => "$d/s", leasefile => "$d/s/l", status => "$d/s/st",
        w4lconf => "$d/dnsmasq.d/weather4lox.conf");
    mkdir "$d/dnsmasq.d"; mkdir "$d/h";
    for my $f ($main::P{conffile}, $main::P{hostsfile}, $main::P{w4lconf}) { open(my $o, '>', $f) or die; print $o "x\n"; close $o; }
    my $target = "$d/legacy.cfg";
    open(my $legacy, '>', $target) or die;
    print $legacy "local=/home.test/\n";
    close $legacy;
    my $link = "$d/dnsmasq.d/dnsmasq_plugin.conf";
    symlink($target, $link) or die;
    no warnings "once";
    local $main::DRY_SERVICES = 1;
    my $r = main::cmd_stop();
    is($r->{errors}[0]{reason}, 'weather4lox_stop_blocked', 'stop: rejected while Weather4Lox needs it');
    ok(-f $main::P{conffile} && -f $main::P{hostsfile} && -l $link, 'blocked stop leaves configuration intact');
    unlink $main::P{w4lconf};
    $r = main::cmd_stop();
    is_deeply($r->{messages}, ['stopped'], 'stop: dnsmasq is stopped if Weather4Lox is not there');
    ok(-f $main::P{conffile} && -f $main::P{hostsfile} && -l $link, 'successful stop leaves configuration intact');
    is(main::cmd_restart()->{errors}[0]{reason}, 'legacy_config_present', 'restart does not load the old symlink');
    open(my $w4l, '>', $main::P{w4lconf}) or die;
    close $w4l;
    $r = main::cmd_deactivate();
    is_deeply($r->{messages}, ['deactivated'], 'deactivation is distinct from stopping');
    ok(!-e $main::P{conffile} && !-e $main::P{hostsfile}, 'deactivate withdraws only generated files');
    ok(!-l $link && -f $target, 'deactivate removes the old link and keeps its target');
    $r = main::cmd_remove();
    ok(-f $main::P{w4lconf}, 'remove (uninstall): weather4lox.conf is not removed');

    is_deeply([main::test_args_full()], ['dnsmasq', '--test', "--conf-dir=$d/dnsmasq.d,*.conf"],
        'dnsmasq --test reads the conf directory explicitly (Debian passes it only via /etc/default/dnsmasq)');
    like(join(' ', main::test_args_own()), qr{--conf-file=\Q$d\E/dnsmasq\.d/loxberry-dnsmasq\.conf$}, 'own file is tested alone');
    SKIP: {
        skip 'needs a POSIX shell', 8 if $^O eq 'MSWin32';
        # fake dnsmasq: "bad" file in the conf dir makes the full test fail, the own file alone is fine
        my $bin = tempdir(CLEANUP => 1);
        open(my $o, '>', "$bin/dnsmasq") or die;
        print $o "#!/bin/sh\ncase \"\$*\" in *--conf-dir=*) [ -e '$d/dnsmasq.d/zz-bad.conf' ] && { echo 'bad option at line 1 of zz-bad.conf'; exit 1; };; esac\ncase \"\$*\" in *--conf-file=*) grep -q bogus '$main::P{conffile}' && exit 1;; esac\nexit 0\n";
        close $o; chmod 0755, "$bin/dnsmasq";
        local $ENV{PATH} = "$bin:$ENV{PATH}";
        my ($rc, $out, $own) = main::test_dnsmasq();
        is($rc, 0, 'test_dnsmasq: ok if all files are fine');
        is_deeply(main::cmd_restart()->{messages}, ['restarted'], 'restart works with a valid configuration');
        open($o, '>', "$d/dnsmasq.d/zz-bad.conf") or die; print $o "x\n"; close $o;
        ($rc, $out, $own) = main::test_dnsmasq();
        isnt($rc, 0, 'test_dnsmasq: another file in the conf directory makes it fail');
        like($out, qr/zz-bad\.conf/, 'test_dnsmasq: output names the file');
        is($own, 1, 'test_dnsmasq: own file is reported as fine');
        is(main::cmd_restart()->{errors}[0]{reason}, 'restart_config_invalid', 'restart refuses an invalid configuration');
        open($o, '>', $main::P{conffile}) or die; print $o "bogus\n"; close $o;
        ($rc, $out, $own) = main::test_dnsmasq();
        isnt($rc, 0, 'test_dnsmasq: fails with own bad file');
        is($own, 0, 'test_dnsmasq: own file is reported as bad');
    }
}

# --- sudoers: exactly one rule, only the helper -----------------------------------------
my @rules = grep { !/^\s*(#|$)/ } split /\n/, read_file("$root/sudoers/sudoers");
is(scalar @rules, 1, 'sudoers: exactly one active rule');
like($rules[0], qr{^%loxberry ALL = NOPASSWD: REPLACELBHOMEDIR/sbin/plugins/dnsmasq/dnsmasq-root$}, 'sudoers: only the helper');

# --- Scripts run as root must not touch loxberry-writable code -------------------------------
my $daemon = read_file("$root/daemon/daemon");
unlike($daemon, qr/REPLACELBPCONFIGDIR|REPLACELBPLOGDIR|REPLACELBPHTMLAUTHDIR|REPLACELBPBINDIR|modify\.me/, 'daemon: no plugin folder access as root');
my $uninstall = read_file("$root/uninstall/uninstall");
unlike($uninstall, qr/REPLACELBPHTMLAUTHDIR|REPLACELBPCONFIGDIR|REPLACELBPBINDIR|kill -9/, 'uninstall: no plugin folder code as root');
my $postroot = read_file("$root/postroot.sh");
unlike($postroot, qr/REPLACELBPBINDIR|REPLACELBPHTMLAUTHDIR/, 'postroot: no plugin folder code as root');
ok(!-e "$root/dpkg/apt", 'installer: no early APT reinstall');
for my $legacy (qw(DNSmasq.cfg DNSmasq_dnsmasq.cfg DNSmasq_hosts.cfg)) {
    ok(!-e "$root/config/$legacy", "installer: no bundled legacy config $legacy");
}
my $cgi = read_file("$root/webfrontend/htmlauth/index.cgi");
unlike($cgi, qr{service dnsmasq|systemctl (?:stop|start|restart)}, 'cgi: root actions only via helper');
like($cgi, qr{HTTP_X_REQUESTED_WITH}, 'cgi: save needs POST and the request header');
like($cgi, qr/\$q->url_param\('action'\)/, 'cgi: routes JSON POSTs by the query string');
unlike($cgi, qr/\$log->LOG(?!START\b|END\b)\w+/, 'cgi: uses LoxBerry logging methods, not procedural LOG helpers');

# --- postroot.sh on upgrade: old control server is stopped, dnsmasq is left running -----------
SKIP: {
    skip 'needs Linux with bash', 4 unless $^O eq 'linux';
    my $t = tempdir(CLEANUP => 1);
    mkdir "$t/$_" for qw(bin home pkg pkg/sbin);
    my $stub = sub { open(my $o, '>', "$t/bin/$_[0]") or die; print $o "#!/bin/sh\n$_[1]\n"; close $o; chmod 0755, "$t/bin/$_[0]"; };
    $stub->('dpkg-query', "printf installed");
    # "install -d" creates nothing below the real system; the helper copy is a logging stub
    $stub->('install', "for a; do last=\$a; done\ncase \"\$*\" in *\" -d \"*|-d\\ *) mkdir -p \"\$last\";; *) printf '#!/bin/sh\\necho helper \$* >> $t/calls\\n' > \"\$last\"; chmod 755 \"\$last\";; esac");
    $stub->($_, "echo $_ \"\$*\" >> $t/calls") for qw(pkill systemctl service apt-get);
    (my $script = read_file("$root/postroot.sh")) =~ s{/usr/bin/pkill}{pkill}g;
    open(my $o, '>', "$t/postroot.sh") or die; print $o $script; close $o;
    open($o, '>', "$t/pkg/sbin/dnsmasq-root") or die; close $o;
    system("PATH='$t/bin':\"\$PATH\" bash '$t/postroot.sh' x dnsmasq dnsmasq 1 '$t/home' '$t/pkg' >/dev/null 2>&1");
    is($? >> 8, 0, 'postroot: runs through');
    my $calls = -f "$t/calls" ? read_file("$t/calls") : '';
    like($calls, qr{^pkill -f dnsmasq/bin/server_control\.pl$}m, 'postroot: old control server is stopped');
    like($calls, qr{^helper legacy$}m, 'postroot: only the legacy cleanup of the helper is run');
    unlike($calls, qr{^(?:systemctl|service|apt-get)|helper (?:apply|boot|restart|stop|deactivate)}m, 'postroot: dnsmasq is not restarted or stopped');
}

# --- Templates and language files ------------------------------------------------------------
sub lang_keys {
    my ($f) = @_;
    my (%k, $sec);
    for my $l (split /\n/, read_file($f)) {
        if ($l =~ /^\[(\w+)\]/) { $sec = $1; next; }
        if ($l =~ /^([A-Za-z0-9_]+)=(.*)$/ && defined $sec) { $k{"$sec.$1"} = $2; }
    }
    return \%k;
}
my $en = lang_keys("$root/templates/lang/language_en.ini");
my $de = lang_keys("$root/templates/lang/language_de.ini");
is_deeply([sort keys %$en], [sort keys %$de], 'language: German and English have the same keys');
is_deeply([grep { $en->{$_} eq '' || $de->{$_} eq '' } sort keys %$en], [], 'language: no empty texts');
my $tpl = read_file("$root/templates/settings.html");
my %used = map { $_ => 1 } $tpl =~ /<TMPL_VAR\s+(UI\.[A-Z0-9_]+)>/g;
is_deeply([grep { !exists $en->{$_} } sort keys %used], [], 'template: all UI texts exist in the language files');
my $js = read_file("$root/webfrontend/html/dnsmasq.js");
my %jsused = map { $_ => 1 } grep { !/_$/ } $js =~ /\btr\("([A-Za-z0-9_]+)"/g;   # "ERR_" + reason is built at runtime
is_deeply([grep { !exists $en->{"JS.$_"} } sort keys %jsused], [], 'js: all texts exist in the language files');
# every error reason the helper and the CGI can produce has a text
for my $r (qw(invalid_hostname invalid_ip invalid_time invalid_mac invalid_interface invalid_number config_unreadable
              config_symlink config_too_large invalid_value line_too_long empty_configuration mkdir_failed write_failed dnsmasq_test_failed dnsmasq_test_failed_other start_failed
              helper_failed forbidden_characters option_not_allowed forbidden invalid_json save_failed internal_error request_failed
              http_error unexpected_response server_unreachable
              stop_failed weather4lox_stop_blocked legacy_config_present restart_config_invalid)) {
    ok(exists $en->{"JS.ERR_$r"}, "language: text for reason $r");
}
ok(exists $en->{"JS.MSG_$_"}, "language: text for message $_") for qw(other_dhcp_server dhcp_probe_unavailable);
ok(-e "$root/webfrontend/html/dnsmasq.css", 'css exists');
my %ids = map { $_ => 1 } $tpl =~ /\bid="([A-Za-z0-9_]+)"/g;
my %jsids = map { $_ => 1 } $js =~ /\$\("([A-Za-z0-9_]+)"\)/g;
is_deeply([grep { !exists $ids{$_} } sort keys %jsids], [], 'js: every element id used exists in the template');
my $ifs = () = $tpl =~ /<TMPL_IF /g; my $endifs = () = $tpl =~ /<\/TMPL_IF>/g;
is($ifs, $endifs, 'template: TMPL_IF blocks are balanced');

# --- Shell/Perl syntax ---------------------------------------------------------------------------
for my $f ('daemon/daemon', 'uninstall/uninstall', 'postroot.sh', 'postinstall.sh', 'postupgrade.sh', 'preupgrade.sh') {
    system("bash -n '$root/$f'");
    is($? >> 8, 0, "bash -n $f");
}
ok(!-e "$root/webfrontend/htmlauth/bin/server_control.pl", 'not shipped: the old control server');
for my $f ('sbin/dnsmasq-root', 'bin/lib/DNSmasqPlugin.pm', 'bin/migrate.pl') {
    system("perl -I'$root/bin/lib' -c '$root/$f' >" . ($^O eq 'MSWin32' ? 'NUL' : '/dev/null') . " 2>&1");
    is($? >> 8, 0, "perl -c $f");
}
SKIP: {
    skip 'node not available', 1 unless system('node --version >/dev/null 2>&1') == 0;
    system("cd '$root' && node -e \"new Function(require('fs').readFileSync('webfrontend/html/dnsmasq.js','utf8'))\"");
    is($? >> 8, 0, 'dnsmasq.js: syntax');
}

done_testing();
