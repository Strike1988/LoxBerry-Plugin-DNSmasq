#!/usr/bin/perl
# LoxBerry DNSmasq plugin - web interface (runs as user loxberry)
#
# The page itself is static HTML (templates/settings.html + html/dnsmasq.js). Data
# goes through this script (?action=load|save|reset|status|leases|restart|stop). Everything that needs
# root is done by the root-owned helper via sudo, which checks the configuration.
use strict;
use warnings;
use CGI;
use HTML::Template;
use JSON::PP ();
use LoxBerry::System;
use LoxBerry::Web;
use LoxBerry::Log;
use lib "$LoxBerry::System::lbpbindir/lib";
use DNSmasqPlugin;

our (%L, %navbar);
my $q          = CGI->new;
my $action     = $q->url_param('action') // '';
my $helper     = "$lbhomedir/sbin/plugins/dnsmasq/dnsmasq-root";
my $leasefile  = "/var/lib/dnsmasq-loxberry/dnsmasq.leases";
my $statusfile = "/var/lib/dnsmasq-loxberry/status.json";
my $json       = JSON::PP->new->utf8->canonical;
my $confdir    = "/etc/dnsmasq.d";

# Language strings (needed for the log messages, too)
%L = LoxBerry::System::readlanguage("language.ini");

##########################################################################
# AJAX actions (JSON)
##########################################################################
if ($action ne '') {
	my $body = eval { $json->encode(handle_action()) };
	my %status;
	if ($@) {
		warn "DNSmasq CGI ($action): $@";
		$body = '{"error":"internal_error"}';
		$status{-status} = '500 Internal Server Error';
	}
	print $q->header(-type => 'application/json', -charset => 'utf-8', -cache_control => 'no-store', %status);
	print $body;
	exit;
}

##########################################################################
# Page
##########################################################################
my $form = defined $q->param('form') ? $q->param('form') : 'main';
$form = 'main' unless $form =~ /^(?:main|leases|log)$/;

my $template = HTML::Template->new(
	filename          => "$lbptemplatedir/settings.html",
	global_vars       => 1,
	loop_context_vars => 1,
	die_on_bad_params => 0,
	associate         => $q,
);
%L = LoxBerry::System::readlanguage($template, "language.ini");

$navbar{10}{Name} = $L{'UI.NAV_SETTINGS'};
$navbar{10}{URL}  = 'index.cgi';
$navbar{10}{active} = 1 if $form eq 'main';
$navbar{20}{Name} = $L{'UI.NAV_LEASES'};
$navbar{20}{URL}  = 'index.cgi?form=leases';
$navbar{20}{active} = 1 if $form eq 'leases';
$navbar{90}{Name} = $L{'UI.NAV_LOG'};
$navbar{90}{URL}  = 'index.cgi?form=log';
$navbar{90}{active} = 1 if $form eq 'log';

# Texts for the JavaScript part
my %i18n;
for my $k (keys %L) { $i18n{$1} = $L{$k} if $k =~ /^JS\.(.+)$/; }
(my $i18n_json = JSON::PP->new->canonical->encode(\%i18n)) =~ s{</}{<\\/}g;

$template->param(
	PLUGINDIR  => $lbpplugindir,
	FORM_NAME  => $form,
	FORM_MAIN  => $form eq 'main',
	FORM_LEASES => $form eq 'leases',
	FORM_LOG   => $form eq 'log',
	I18N_JSON  => $i18n_json,
);
if ($form eq 'log') {
	my $list = eval { LoxBerry::Web::loglist_html() };
	$template->param(LOGLIST => defined $list ? $list : '');
}

# LoxBerry 4 has the design system (no jQuery Mobile needed); older versions do not.
my $has_ds = -e "$lbhomedir/webfrontend/html/system/css/components.css" ? 1 : 0;
if ($has_ds) { LoxBerry::Web::lbheader($L{'UI.TITLE'}, "https://wiki.loxberry.de/plugins/dnsmasq/start", "help.html", "nojqm"); }
else         { LoxBerry::Web::lbheader($L{'UI.TITLE'}, "https://wiki.loxberry.de/plugins/dnsmasq/start", "help.html"); }
print $template->output();
LoxBerry::Web::lbfooter();
exit;

##########################################################################
# Subroutines
##########################################################################

# Runs the root helper via sudo (list form, no shell). Returns the report hashref.
sub run_helper {
	my ($cmd, $log) = @_;
	return { ok => 0, errors => [{ field => 'system', reason => 'invalid_command' }] } unless $cmd =~ /\A(?:check|apply|deactivate|restart|stop)\z/;
	my $pid = open(my $ph, "-|");
	return { ok => 0, errors => [{ field => 'system', reason => 'fork_failed' }] } unless defined $pid;
	if ($pid == 0) {
		open(STDERR, ">&", \*STDOUT);
		exec("/usr/bin/sudo", "-n", $helper, $cmd) or exit 127;
	}
	my $out = do { local $/; <$ph> };
	close($ph);
	my $report = eval { $json->decode(defined $out ? (split /\n/, $out)[-1] // '{}' : '{}') };
	if (ref $report ne 'HASH') {
		$log->ERR($L{'LOG.HELPER_FAILED'} . " (" . ($out // '') . ")") if $log;
		return { ok => 0, errors => [{ field => 'system', reason => 'helper_failed', value => substr($out // '', 0, 200) }] };
	}
	return $report;
}

# The language texts are UTF-8 bytes, the report contains characters.
sub bytes_of { my $s = shift // ''; utf8::encode($s) if utf8::is_utf8($s); return $s; }

sub log_report {
	my ($log, $report) = @_;
	for my $e (@{ $report->{errors} || [] }) {
		$log->ERR($L{'LOG.CONFIG_ERROR'} . " " . bytes_of($e->{field}) . ": " . bytes_of($e->{reason}) . (defined $e->{value} ? " (" . bytes_of($e->{value}) . ")" : ''));
	}
	for my $r (@{ $report->{rejected} || [] }) {
		$log->WARN($L{'LOG.LINE_REJECTED'} . " " . $r->{line} . ": " . bytes_of($r->{text}));
	}
	$log->OK($L{'LOG.APPLY_OK'}) if $report->{ok};
}

sub service_active { return system("/bin/systemctl", "is-active", "--quiet", "dnsmasq") == 0 ? 1 : 0; }

sub service_autostart {
	open(my $fh, '-|', '/bin/systemctl', 'show', '-p', 'UnitFileState', '--value', 'dnsmasq') or return '';
	my $state = <$fh> // '';
	close($fh) or return '';
	chomp $state;
	return $state;
}

sub config_error {
	my ($reason, $file) = @_;
	return { ok => 0, errors => [{ field => $file, reason => $reason }] };
}

sub handle_action {
	if ($action eq 'status') {
		return {
			active => service_active() ? JSON::PP::true : JSON::PP::false,
			enabled => DNSmasqPlugin::settings($lbpconfigdir)->{ENABLED} ? JSON::PP::true : JSON::PP::false,
			autostart => service_autostart(),
			plugin_config => -f "$confdir/loxberry-dnsmasq.conf" ? JSON::PP::true : JSON::PP::false,
			legacy_config => -l "$confdir/dnsmasq_plugin.conf" ? JSON::PP::true : JSON::PP::false,
			weather4lox => -f "$confdir/weather4lox.conf" ? JSON::PP::true : JSON::PP::false,
			last_apply => last_apply(),
		};
	}

	if ($action eq 'load') {
		my $others = DNSmasqPlugin::foreign_files($confdir);
		my ($cfg, $reason, $file) = DNSmasqPlugin::load($lbpconfigdir);
		return { report => config_error($reason, $file), others => $others } unless $cfg;
		my $migrated = DNSmasqPlugin::settings($lbpconfigdir)->{MIGRATED};
		DNSmasqPlugin::clear_migrated($lbpconfigdir) if $migrated;
		my $report = run_helper('check', undef);
		return { config => $cfg, report => $report, others => $others, migrated => $migrated ? JSON::PP::true : JSON::PP::false };
	}

	if ($action eq 'leases') {
		my @leases;
		my $available = 0;
		if (open(my $fh, '<', $leasefile)) {
			$available = 1;
			while (my $line = <$fh>) {
				chomp $line;
				my ($exp, $mac, $ip, $name) = split / /, $line;
				next unless defined $ip && $ip =~ /^[0-9A-Fa-f.:]+$/ && ($exp // '') =~ /^\d+$/;
				$name = '' if !defined $name || $name eq '*';
				push @leases, { expires => $exp + 0, mac => $mac, ip => $ip, name => $name };
			}
			close $fh;
		}
		return { leases => \@leases, available => $available ? JSON::PP::true : JSON::PP::false,
		         sort_by_ip => DNSmasqPlugin::settings($lbpconfigdir)->{SORT_BY_IP} ? JSON::PP::true : JSON::PP::false };
	}

	if ($action =~ /\A(?:save|reset|restart|stop)\z/) {
		# Only POST with the header set by our JavaScript (simple protection against cross-site requests)
		return { report => { ok => 0, errors => [{ field => 'request', reason => 'forbidden' }] } }
			unless ($ENV{REQUEST_METHOD} // '') eq 'POST' && ($ENV{HTTP_X_REQUESTED_WITH} // '') eq 'XMLHttpRequest';
		return { report => run_helper($action, undef) } if $action eq 'restart' || $action eq 'stop';

		my ($cfg, $reason, $file) = DNSmasqPlugin::load($lbpconfigdir);
		# Reset also repairs a configuration that cannot be read (e.g. a symlink)
		return { report => config_error($reason, $file) } unless $cfg || $action eq 'reset';
		my $new;
		if ($action eq 'save') {
			my $req = eval { $json->decode($q->param('POSTDATA') // '') };
			return { report => { ok => 0, errors => [{ field => 'request', reason => 'invalid_json' }] } }
				unless ref $req eq 'HASH' && ref $req->{config} eq 'HASH';
			$new = DNSmasqPlugin::merge_defaults($req->{config}, $cfg);
			my $errors = DNSmasqPlugin::check_form($new);
			# nothing is written, the input stays in the form
			return { report => { ok => 0, errors => $errors } } if @$errors;
		}
		my $log = LoxBerry::Log->new(name => 'DNSmasq', addtime => 1, append => 1);
		$log->LOGSTART($L{'LOG.SAVE_START'});
		my ($failed, $failed_file) = $action eq 'save'
			? DNSmasqPlugin::save($lbpconfigdir, $new)
			: DNSmasqPlugin::reset_config($lbpconfigdir);
		if ($failed) {
			$log->ERR($L{'LOG.SAVE_FAILED'} . " (" . $failed_file . ": " . $failed . ")");
			$log->LOGEND();
			return { report => config_error($failed, $failed_file) };
		}
		$log->INF($L{'LOG.SAVED'});
		($cfg, $reason, $file) = DNSmasqPlugin::load($lbpconfigdir);
		return { report => config_error($reason, $file) } unless $cfg;
		my $enabled = $cfg->{MAIN}{enabled} ? 1 : 0;
		$log->INF($enabled ? $L{'LOG.APPLYING'} : $L{'LOG.DEACTIVATING'});
		my $report = run_helper($enabled ? 'apply' : 'deactivate', $log);
		log_report($log, $report);
		$log->LOGEND();
		return { report => $report, config => $cfg };
	}

	sub last_apply {
		open(my $fh, '<', $statusfile) or return undef;
		my $raw = do { local $/; <$fh> };
		close($fh);
		my $r = eval { $json->decode($raw // '') };
		return undef unless ref $r eq 'HASH' && ($r->{command} // '') =~ /\A(?:apply|deactivate|boot)\z/ && $r->{time};
		return { time => $r->{time}, ok => $r->{ok} ? JSON::PP::true : JSON::PP::false };
	}

	return { error => 'unknown_action' };
}
