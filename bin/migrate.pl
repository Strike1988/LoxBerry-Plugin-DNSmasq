#!/usr/bin/perl
# Takes over an older DNSmasq plugin configuration (pluginconfig.json or
# DNSmasq*.cfg) into dnsmasq.conf, hosts and settings.ini. Called by
# postupgrade.sh as user loxberry. Existing and old files are not changed.
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/lib";
use DNSmasqPlugin;

my $dir = shift @ARGV or die "Usage: $0 <config dir>\n";
my ($source, $reason, $file) = DNSmasqPlugin::migrate($dir);
if (!defined $source) { print "<ERROR> Configuration was not taken over: $reason ($file)\n"; exit 1; }
my %text = (
    none     => 'Configuration is up to date, nothing to do',
    json     => 'pluginconfig.json taken over into dnsmasq.conf, hosts and settings.ini',
    legacy   => 'Old configuration (DNSmasq*.cfg) taken over into dnsmasq.conf, hosts and settings.ini',
    defaults => 'No old configuration found, defaults written',
);
print "$text{$source}\n";
exit 0;
