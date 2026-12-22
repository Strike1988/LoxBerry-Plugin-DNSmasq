#!/bin/sh

echo "<INFO> Copy back existing config files"
if ! cp -v -r /tmp/REPLACELBPPLUGINDIR/* REPLACELBPCONFIGDIR/; then
	echo "<ERROR> Could not restore the configuration. It is kept in /tmp/REPLACELBPPLUGINDIR"
	exit 1
fi

echo "<INFO> Take over an older configuration into dnsmasq.conf, hosts and settings.ini"
/usr/bin/perl REPLACELBPBINDIR/migrate.pl REPLACELBPCONFIGDIR || exit 1

echo "<INFO> Remove temporary folders"
rm -rf /tmp/REPLACELBPPLUGINDIR

exit 0
