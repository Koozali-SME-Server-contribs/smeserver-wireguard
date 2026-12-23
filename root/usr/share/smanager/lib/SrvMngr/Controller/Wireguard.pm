package SrvMngr::Controller::Wireguard;

#----------------------------------------------------------------------
# heading       : VPN
# description   : Wireguard
# navigation    : 6500 100
#
# name : wireguard,  method : get,  url : /wireguard,   ctlact : wireguard#main
# name : wireguardd, method : post, url : /wireguard,   ctlact : wireguard#do_display
# name : wireguardu, method : post, url : /wireguard2,  ctlact : wireguard#do_action
# name : wireguardr, method : get,  url : /wireguard2,  ctlact : wireguard#do_display
#
# routes : end
#----------------------------------------------------------------------
use strict;
use warnings;
use Mojo::Base 'Mojolicious::Controller';
use Locale::gettext;
use SrvMngr::I18N;
use SrvMngr qw( theme_list init_session is_normal_password );
use esmith::ConfigDB::UTF8;
use esmith::NetworksDB::UTF8;
use Net::IP;
use IPC::Open2;
use MIME::Base64;
my $adb;
my $cdb;
my $wdb;
my $ndb;

sub main {
    my $c = shift;
    $c->app->log->info($c->log_req);
    my %wrg_datas = ();
    $wdb = esmith::ConfigDB::UTF8->open('wireguard') || esmith::ConfigDB::UTF8->create('wireguard');
    my $title = $c->l('wrg_FORM_TITLE');
    $wrg_datas{'trt'} = 'LST';
    $cdb = esmith::ConfigDB::UTF8->open() || die "Couldn't open config DB\n";
    my $wg = $cdb->get('wg-quick@wg0');
    $wrg_datas{'wgpub'}   = $wg->prop('public');
    $wrg_datas{'wgip'}    = $wg->prop('ip');
    $wrg_datas{'wgmask'}  = $wg->prop('mask');
    $wrg_datas{'wgport'}  = $wg->prop('UDPPort');
    $wrg_datas{'sstatus'} = $wg->prop('status');
    my @wgstatus = `/usr/bin/wg show wg0 dump`;
    my $type     = 'wg0';
    my @wgconf   = $wdb->get_all_by_prop(type => $type);
    $c->stash(
        title     => $title,
        wrg_datas => \%wrg_datas,
        wgstatus  => \@wgstatus,
        wgconf    => \@wgconf
    );
    $c->render(template => 'wireguard');
} ## end sub main

sub do_display {
    my $c = shift;
    $c->app->log->info($c->log_req);
    my $rt        = $c->current_route;
    my $trt       = ($c->param('trt') || '');
    my $wgconf    = $c->param('Wgconf') || '';
    my %wrg_datas = ();
    my $title     = $c->l('wrg_FORM_TITLE');
    my $modul     = '';
    $adb = esmith::AccountsDB::UTF8->open()          || die "Couldn't open accounts DB\ndb";
    $cdb = esmith::ConfigDB::UTF8->open()            || die "Couldn't open config DB\n";
    $wdb = esmith::ConfigDB::UTF8->open('wireguard') || esmith::ConfigDB::UTF8->create('wireguard');

    #$ndb = esmith::NetworksDB->open_ro || die "Error opening networks DB\n";
    $wrg_datas{'trt'} = $trt;

    if ($trt eq 'QRC') {
        $wrg_datas{'wgconf'} = $wgconf;
    }

    if ($trt eq 'MOD') {
        $wrg_datas{'wgconf'} = $wgconf;
        my $rec = $wdb->get($wgconf);

        if ($rec) {
            $wrg_datas{'info'}       = $rec->prop('info')       || '';
            $wrg_datas{'allowedips'} = $rec->prop('allowedips') || '';
            $wrg_datas{'private'}    = $rec->prop('private')    || '';
            $wrg_datas{'public'}     = $rec->prop('public')     || '';
            $wrg_datas{'account'}    = $rec->prop('user')       || '';
            $wrg_datas{'status'}     = $rec->prop('status')     || '';
            $wrg_datas{'dns'}        = $rec->prop('dns')        || '';
            $wrg_datas{'psk'}        = $rec->prop('presharedkey') || '';
            $wrg_datas{'defaultallowedips'} =
                $cdb->get('wg-quick@wg0')->prop('AllowedIPs') || '0.0.0.0/0';
        } ## end if ($rec)
    } ## end if ($trt eq 'MOD')

    if ($trt eq 'REM') {
        $wrg_datas{'wgconf'} = $wgconf;
        my $rec = $wdb->get($wgconf);
        $wrg_datas{'wgcomment'} = $rec->prop('info') || '';
    }

    if ($trt eq 'NEW') {
        $wrg_datas{'PskGenerate'} = 1;
        # nothing more for a new client
    }

    if ($trt eq 'UPD') {
        update_form_datas( $c, \%wrg_datas );
    } ## end if ($trt eq 'UPD')

    if ($trt eq 'LST') {
        my @wgss = $adb->wgss();
        $c->stash(wgss => \@wgss);
    }
    $c->stash(title => $title, modul => $modul, wrg_datas => \%wrg_datas);
    $c->render(template => 'wireguard');
} ## end sub do_display

sub do_action {
    my $c = shift;
    $c->app->log->info($c->log_req);
    my $rt        = $c->current_route;
    my $trt       = ($c->param('trt') || '');
    my %wrg_datas = ();
    my $title     = $c->l('wrg_FORM_TITLE');
    $wrg_datas{'trt'} = $trt;
    my $result = '';
    my $res    = '';
    $adb = esmith::AccountsDB::UTF8->open()          || die "Couldn't open accounts DB\ndb";
    $cdb = esmith::ConfigDB::UTF8->open()            || die "Couldn't open config DB\n";
    $wdb = esmith::ConfigDB::UTF8->open('wireguard') || esmith::ConfigDB::UTF8->create('wireguard');
    $ndb = esmith::NetworksDB->open_ro         || die "Error opening networks DB\n";

    # keep the general configuration form complete on error re-render
    if ($trt eq 'UPD') {
        update_form_datas( $c, \%wrg_datas );
    }

    if ($trt eq 'QRC') {

        #	NEVER
    }

    if ($trt eq 'LST') {

        #	NEVER
    }

    if ($trt eq 'MOD') {
        $wrg_datas{'wgconf'} = $c->param('Wgconf');

        # controls
        $res = 'OK';    # no controls here...
        $result .= $res unless $res eq 'OK';

        if (!$result) {
            $res = performModifyClient($c);
            $result .= $res unless $res eq 'OK';

            if (!$result) {
                $result = $c->l('wrg_SUCCESSFULLY_MODIFIED_CONF');
            }
        } ## end if (!$result)
    } ## end if ($trt eq 'MOD')

    if ($trt eq 'REM') {
        if ($c->param("cancel")) {
            $c->stash(error => $c->l('wrg_CANCELLED'));
            $c->redirect_to('/wireguard');
        }

        # controls
        $res = 'OK';    # no controls here...
        $result .= $res unless $res eq 'OK';

        if (!$result) {
            $res = performRemoveClient($c);
            $result .= $res unless $res eq 'OK';

            if (!$result) {
                $result = $c->l('wrg_SUCCESSFULLY_REMOVED_CONF');
            }
        } ## end if (!$result)
    } ## end if ($trt eq 'REM')

    if ($trt eq 'NEW') {

        # controls
        $res = 'OK';    # no controls here...
        $result .= $res unless $res eq 'OK';

        if (!$result) {
            $res = performCreateClient($c);
            $result .= $res unless $res eq 'OK';

            if (!$result) {
                $result = $c->l('wrg_SUCCESSFULLY_ADDED_CONF');
            }
        } ## end if (!$result)
    } ## end if ($trt eq 'NEW')

    if ($trt eq 'UPD') {

        # controls
        $res = 'OK';    # no controls here...
        $result .= $res unless $res eq 'OK';

        if (!$result) {
            $res = performUpdateConfig($c);
            $result .= $res unless $res eq 'OK';

            if (!$result) {
                $result = $c->l('wrg_SUCCESSFULLY_UPDATED_CONF');
            }
        } ## end if (!$result)
    } ## end if ($trt eq 'UPD')

    # common parts
    if ($res ne 'OK') {
        $c->stash(error => $result);
        $c->stash(title => $title, wrg_datas => \%wrg_datas);
        return $c->render('wireguard');
    }

    #force reload as successfull (for Main)
    $wdb = esmith::ConfigDB::UTF8->open('wireguard');
    my $message = "'Wireguard' update ($trt) DONE";
    $c->app->log->info($message);
    $c->flash(success => $result);
    $c->redirect_to('/wireguard');
} ## end sub do_action

# action for 'MOD'
sub performModifyClient {
    my $c          = shift;
    my $msg        = "OK";
    my $wgacc      = $c->param('Wgconf');
    my $account    = $c->param('Account');
    my $private    = $c->param('Private') || '';
    my $public     = $c->param('Public')  || '';
    my $info       = $c->param('Info');
    my $status     = $c->param('Status')     || 'disabled';
    my $allowedips = $c->param('Allowedips') || '';
    my $dns        = $c->param('DNS')        || '';
    my $psk        = $c->param('PresharedKey') || '';

    #todo validate fields
    # Untaint info and account before use in system()
    ($info) = $info =~ /([A-Za-z0-9_\-. ]+)/;

    #	trim both ends
    $info =~ s/^ +| +$//g;
    ($account) = $account =~ /([A-Za-z0-9_-]+)/;
    return $c->l('wrg_ERROR_FIELD_CONTENT') unless ($account and $info);

    if ( $c->param('PskGenerate') ) {
        $psk = `/usr/bin/wg genpsk`;
        chomp $psk;
    }
    return $c->l('wrg_ERROR_PSK_INVALID')
        if $psk ne '' && $psk !~ m{^[A-Za-z0-9+/]{43}=$};
    return $c->l('wrg_ERROR_DNS_INVALID')
        if $dns ne '' && $dns !~ /^(\d{1,3}\.){3}\d{1,3}$/;

    my %props = (
        'user'         => $account,
        'private'      => $private,
        'public'       => $public,
        'info'         => $info,
        'status'       => $status,
        'allowedips'   => $allowedips,
        'dns'          => $dns,
        'presharedkey' => $psk
    );
    $wdb->get($wgacc)->merge_props(%props)
        or $msg = "Error occurred while modifying pseudonym in database.";

    # Untaint before use in system()
    ($wgacc) = ($wgacc =~ /(\d+\.+\d+\.+\d+\.+\d+\.+\/\d+\.+)/);
    system("/sbin/e-smith/signal-event", "wireguard-user-modify", "$wgacc",) == 0
        or $msg = "Error occurred while modifying wirequard account.";
    return "$msg";
} ## end sub performModifyClient

# action for 'NEW'
sub performCreateClient {
    my $c        = shift;
    my $username = $c->param('Account');
    my $info     = $c->param('Info');
    my $psk      = $c->param('PresharedKey') || '';

    # Untaint info and account before use in system()
    ($info) = $info =~ /([A-Za-z0-9_\-. ]+)/;

    #	trim both ends
    $info =~ s/^ +| +$//g;
    ($username) = $username =~ /([A-Za-z0-9_-]+)/;
    return $c->l('wrg_ERROR_FIELD_CONTENT') unless ($username and $info);

    if ( $c->param('PskGenerate') ) {
        $psk = `/usr/bin/wg genpsk`;
        chomp $psk;
    }
    return $c->l('wrg_ERROR_PSK_INVALID')
        if $psk ne '' && $psk !~ m{^[A-Za-z0-9+/]{43}=$};

    #get username
    my $user = $adb->get($username)                                                or return "$username does not exist";
    return $c->l('wrg_ERROR_WRONG_ACCT_TYPE') unless $user->prop("type") eq "user" or $user->key eq "admin";
    $username = $user->key;

    # remember existing records to spot the one created by the event
    $wdb = esmith::ConfigDB::UTF8->open('wireguard') || esmith::ConfigDB::UTF8->create('wireguard');
    my %before = map { $_->key => 1 } $wdb->get_all_by_prop( type => 'wg0' );

    # execute the event wireguard-user-create username info
    unless (system("/sbin/e-smith/signal-event", "wireguard-user-create", "$username", "$info") == 0) {
        return $c->l('wrg_ERROR_OCCURED');
    }

    if ( $psk ne '' ) {

        # the event wrote to the db on disk: reopen it before reading
        $wdb = esmith::ConfigDB::UTF8->open('wireguard');
        my ($rec) = grep { !$before{ $_->key } } $wdb->get_all_by_prop( user => $username );
        if ($rec) {
            $rec->set_prop( presharedkey => $psk );

            # expand templates and restart wg-quick with the preshared key
            system("/sbin/e-smith/signal-event", "wireguard-user-modify") == 0
                or return $c->l('wrg_ERROR_OCCURED');
        }
    }
    return 'OK';
} ## end sub performCreateClient

# action for 'UPD'
sub performUpdateConfig {
    my $c       = shift;
    my $msg     = "OK";
    my $ip       = $c->param('Ip');
    my $mask     = $c->param('Mask');
    my $private  = $c->param('Private');
    my $public   = $c->param('Public');
    my $status   = $c->param('Status');
    my $endpoint = $c->param('Endpoint') || '';
    my $dns      = $c->param('DNS')      || '';
    my $dnsmode  = $c->param('DNSMode')  || 'allowedips';

    return $c->l('wrg_ERROR_ENDPOINT_INVALID')
        if $endpoint ne '' && $endpoint !~ /^[A-Za-z0-9][A-Za-z0-9.-]*$/;
    return $c->l('wrg_ERROR_DNS_INVALID')
        if $dns ne '' && $dns !~ /^(\d{1,3}\.){3}\d{1,3}$/;
    $dnsmode = 'allowedips' unless $dnsmode eq 'always';

    # default AllowedIPs: multi-selection stored as a comma separated list,
    # an empty selection falls back to 0.0.0.0/0 when read
    my @raw_allowed = @{ $c->every_param('DefaultAllowedips') };
    my @defallowed;
    my $has_all_traffic = 0;

    for my $item (@raw_allowed) {
        for my $a (split /,/, $item) {
            $a =~ s/^\s+|\s+$//g;
            next if $a eq '';

            return $c->l('wrg_ERROR_ALLOWEDIPS_INVALID')
                unless $a =~ m{^\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}$};

            if ($a eq '0.0.0.0/0') {
                $has_all_traffic = 1;
                last;
            }
            push @defallowed, $a;
        }
        last if $has_all_traffic;
    }

    my $default_allowed = $has_all_traffic ? '' : join( ',', @defallowed );

    unless (defined $private) {
        $private = `/usr/bin/wg genkey`;
        ($private) = ($private =~ /(\w+)/);
        $public = `/usr/bin/echo $private | /usr/bin/wg pubkey`;
    }

    # we get number of entries in wireguard db
    my @num = $wdb->get_all_by_prop(type => "wg0");

    if (scalar @num > 0) {

        # we get current values
        my $pprivate = $cdb->get('wg-quick@wg0')->prop('private');
        my $ppublic  = $cdb->get('wg-quick@wg0')->prop('public');
        my $pip      = $cdb->get('wg-quick@wg0')->prop('ip');
        my $pmask    = $cdb->get('wg-quick@wg0')->prop('mask');

        # if  # entries >0 and private  |public | ip is chnaged then we push an error and stop
        if ($pprivate ne $private || $ppublic ne $public || $pip ne $ip || $mask ne $pmask) {
            return $c->l('wrg_CLIENTS_ALREADY_CONFIGURED');
        }
    } ## end if (scalar @num > 0)

    # Test Ip is inside CIDR
    if (!test_for_private_ip($ip, $mask)) {
        $msg = "IP must be in private range";
    }

    #todo validate fields
    my %props = (
        'ip'      => $ip,
        'mask'    => $mask,
        'private' => $private,
        'public'  => $public,
        'status'  => $status,
        'Endpoint' => $endpoint,
        'DNS'      => $dns,
        'DNSMode'  => $dnsmode,
    );


    my $wg_rec = $cdb->get('wg-quick@wg0');

    $props{'DNS'}        = $dns             if $dns ne '';
    $props{'AllowedIPs'} = $default_allowed if $default_allowed ne '';

    if ($wg_rec->merge_props(%props)) {
        $wg_rec->delete_prop('DNS')        if $dns eq '';
        $wg_rec->delete_prop('AllowedIPs') if $default_allowed eq '';
    }
    else {
        $msg = "Error occurred while modifying server details.";
    }

    if ($msg eq "OK") {

        # Untaint before use in system()
        ($ip) = ($ip =~ /(\d+\.+\d+\.+\d+\.+\d+\.+\/\d+\.+)/);
        system("/sbin/e-smith/signal-event", "wireguard-conf-modify", "$ip",) == 0
            or $msg = "Error occurred while modifying wireguard conf.";
    } ## end if ($msg eq "OK")
    return "$msg";
} ## end sub performUpdateConfig

# action for 'REM'
sub performRemoveClient {
    my ($c) = @_;
    my $conf = $c->param('Wgconf');

    if ($c->param("remove")) {
        unless ($wdb->get($conf)->delete()) {
            return $c->l('wrg_ERROR_OCCURED');
        }

        unless (system("/sbin/e-smith/signal-event", "wireguard-user-delete") == 0) {
            return $c->l('wrg_ERROR_OCCURED');
        }
        return 'OK';
    } ## end if ($c->param("remove"...))
    return $c->l('wrg_CANCELLED');
} ## end sub performRemoveClient

# called from templates
sub get_existing_accounts {
    my $c                = shift;
    my @existingAccounts = ('admin');

    foreach my $account ($adb->get_all_by_prop(type => 'user')) {
        push @existingAccounts, $account->key;
    }
    return \@existingAccounts;
} ## end sub get_existing_accounts

# called from templates
sub get_wgs_info {
    my ($c, $attr, $data) = @_;
    return undef if (not defined $attr or not defined $data);
    my $value;
    $value = $wdb->get("$data")->prop('info') if ($attr eq 'info' and $wdb->get("$data"));
    $value = $wdb->get("$data")->prop('user') if ($attr eq 'user' and $wdb->get("$data"));
    return $value;
} ## end sub get_wgs_info

# called from templates
sub get_conf_info {
    my ($c, $ipacc) = @_;
    ##my $ipacc = $c->param('Wgconf');
    #untaint
    ($ipacc) = $ipacc =~ /(\d+\.\d+\.\d+\.\d+\/\d+)/;

    #get from db
    # return if does not exist
    my $acc = $wdb->get($ipacc) or return undef;

    # return if current user is not admin or the user
    return undef unless $c->is_admin;

    return build_client_config( $cdb, $acc );
} ## end sub get_conf_info

# Build the wg-quick client configuration of a wireguard db record.
# Shared with the Wireguardvpn user panel.
sub build_client_config {
    my ($cdb, $acc) = @_;
    my $key        = $acc->key;
    my $info       = $acc->prop('info');
    my $private    = $acc->prop('private');
    my $psk        = $acc->prop('presharedkey') || '';
    my $wg0        = $cdb->get('wg-quick@wg0');
    my $ServPublic = $wg0->prop('public');
    my $Port       = $wg0->prop('UDPPort');
    # a blank client setup uses the global default, itself 0.0.0.0/0 if unset
    my $allowedips = $acc->prop('allowedips') || $wg0->prop('AllowedIPs') || '0.0.0.0/0';

    # Endpoint: a manually configured IP or domain overrides the
    # external interface address in the client configuration
    my $Endpoint = $wg0->prop('Endpoint') || '';
    if ( $Endpoint eq '' ) {

        #here we guess wan IP
        # are we server-gateway mode ? so external lan, should do
        # else we should guess from an external service
        $Endpoint = $cdb->get('ExternalInterface')->prop('IPAddress');
        $Endpoint = get_internet_ip_address() unless defined $Endpoint;
    }

    #DNS: the per-client setup overrides the global one, which itself
    # overrides the internal interface address. Push policy is global:
    # only when AllowedIPs = 0.0.0.0/0 (default) or at all times.
    my $dnsmode  = $wg0->prop('DNSMode') || 'allowedips';
    my $push_dns = ( $dnsmode eq 'always' ) || ( $allowedips =~ m{0\.0\.0\.0/0} );
    my $dns_server = $acc->prop('dns') || $wg0->prop('DNS') || '';
    $dns_server = $cdb->get('InternalInterface')->prop('IPAddress') if $dns_server eq '';

    my @fulltext = (
        "#configuration for $key $info",
        '[Interface]',
        "PrivateKey = $private",
        "Address = $key"
    );
    push @fulltext, "DNS = $dns_server" if $push_dns && $dns_server ne '';
    push @fulltext,
        '',
        '[Peer]',
        "PublicKey = $ServPublic",
        "AllowedIPs = $allowedips",
        "Endpoint = $Endpoint:$Port";
    push @fulltext, "PresharedKey = $psk" if $psk ne '';
    push @fulltext,'';
    return \@fulltext;
} ## end sub build_client_config

# fill the general configuration form datas (UPD), shared by display and action
sub update_form_datas {
    my ($c, $d) = @_;
    my $wg = $cdb->get('wg-quick@wg0');
    $d->{'ip'}       = $wg->prop('ip');
    $d->{'mask'}     = $wg->prop('mask');
    $d->{'private'}  = $wg->prop('private');
    $d->{'public'}   = $wg->prop('public');
    $d->{'status'}   = $wg->prop('status');
    $d->{'endpoint'} = $wg->prop('Endpoint') || '';
    $d->{'dns'}      = $wg->prop('DNS')      || '';
    $d->{'dnsmode'}  = $wg->prop('DNSMode')  || 'allowedips';
    $d->{'defaultallowedips'} = $wg->prop('AllowedIPs') || '0.0.0.0/0';
    $d->{'allowedips_options'} = allowedips_options($c);
} ## end sub update_form_datas

# options for the default AllowedIPs multi-select: all traffic + local networks
sub allowedips_options {
    my $c = shift;
    my @options = ( [ '0.0.0.0/0', $c->l('wrg_ALLOWEDIPS_ALL') ] );
    my $ndb = esmith::NetworksDB::UTF8->open_ro;
    if ($ndb) {
        for my $net ( $ndb->get_all_by_prop( type => 'network' ) ) {
            my $mask = $net->prop('Mask') || '';
            my $cidr = $net->key;
            if ( $mask ne '' ) {
                # Mask is stored as a dotted netmask: wireguard expects CIDR bits
                my $ip = NetAddr::IP->new( $net->key, $mask );
                $cidr = $ip->cidr if $ip;
            }
            push @options, [ $cidr, $cidr ];
        }
    }
    return \@options;
}

sub __allowedips_options {
    use NetAddr::IP;
    my $c = shift;
    my @options = [ '0.0.0.0/0', $c->l('wrg_ALLOWEDIPS_ALL') ];
    my $ndb = esmith::NetworksDB::UTF8->open_ro;
    if ($ndb) {
        for my $net ( $ndb->get_all_by_prop( type => 'network' ) ) {
            my $mask = $net->prop('Mask') || '';
            my $cidr = $net->key;
            if ( $mask ne '' ) {

                # Mask is stored as a dotted netmask: wireguard expects CIDR bits
                my $ip = NetAddr::IP->new( $net->key . "/$mask" );
                $cidr .= '/' . $ip->prefix if $ip;
            }
            push @options, [ $cidr, $cidr ];
        }
    }
    return \@options;
} ## end sub allowedips_options

# called from templates
sub get_conf_qr {
    my ($c, $fulltext, $type) = @_;
    return '' unless defined $fulltext && length $fulltext;

    my ($qrfh, $in);
    my $pid = eval {
        open2( $qrfh, $in, '/usr/bin/qrencode', '-t', 'PNG', '-o', '-' );
    };
    return '' if $@ || !$pid;

    print {$in} $fulltext;
    close $in;

    binmode $qrfh;
    my $png = do { local $/; <$qrfh> };
    close $qrfh;
    waitpid( $pid, 0 );

    return MIME::Base64::encode_base64( $png || '', '' );
}

sub get_internet_ip_address {

    #we could use DNS to do this faster but some provider will block DNS
    #dig +short myip.opendns.com @resolver1.opendns.com
    #also resolver1.opendns.com resolver2.opendns.com resolver3.opendns.com
    #here a list of available site with https
    use Net::DNS;
    use LWP::Simple;
    my $timeout   = 1;
    my @httpslist = qw(
        checkip.amazonaws.com
        myexternalip.com/raw
        ifconfig.me/
        icanhazip.com/
        ident.me/
        tnx.nl/ip
        ipecho.net/plain
        wgetip.com/
        ip.tyk.nu/
        bot.whatismyipaddress.com/
        ipof.in/txt
        l2.io/ip
        eth0.me/ );
    my @dns = (
        [ 'myip.opendns.com',        'resolver1.opendns.com', 'A' ],
        [ 'myip.opendns.com',        'resolver2.opendns.com', 'A' ],
        [ 'myip.opendns.com',        'resolver3.opendns.com', 'A' ],
        [ 'myip.opendns.com',        'resolver4.opendns.com', 'A' ],
        [ 'whoami.akamai.net',       'ns1-1.akamaitech.net',  'A' ],
        [ 'o-o.myaddr.l.google.com', 'ns1.google.com',        'TXT' ]
    );
    my $ip;

    #foreach my $i ( 0 .. $#dns) {
    # dns calls; test only one random...
    my $i   = rand(@httpslist);
    my $res = Net::DNS::Resolver->new(
        nameservers => [ $dns[$i][1] ],
        udp_timeout => $timeout,
        tcp_timeout => $timeout
    );
    my $reply = $res->search($dns[$i][0], $dns[$i][2]);

    if ($reply) {
        foreach my $rr ($reply->answer) {
            $ip = $rr->txtdata if $rr->can("txtdata");
            $ip = $rr->address if $rr->can("address");

            # untaint, dns output is tainted
            ($ip) = $ip =~ /(\d+\.\d+\.\d+\.\d+)/;
            return $ip if $ip =~ /(\d+\.\d+\.\d+\.\d+)/;
        } ## end foreach my $rr ($reply->answer)
    } else {
        warn "query failed: ", $res->errorstring, "\n";
    }

    #}
    # https calls
    my $ii = 0;
    my $service;

    while ($ii < 5) {
        $service = $httpslist[ rand(@httpslist) ];
        $ip      = (get "https://$service");
        chomp $ip;
        $ii++;
        last if $ip =~ /(\d+\.\d+\.\d+\.\d+)/;
    } ## end while ($ii < 5)

    # not needed but in case, untaint
    ($ip) = $ip =~ /(\d+\.\d+\.\d+\.\d+)/;
    return $ip;
} ## end sub get_internet_ip_address

sub test_for_private_ip {
    use NetAddr::IP;
    $_ = shift;
    my $mask = shift;
    return unless /(\d+\.\d+\.\d+\.\d+)/;
    my $iprange = NetAddr::IP->new($1, "$mask");
    return unless $iprange;
    return ($iprange->first()->is_rfc1918() and $iprange->last()->is_rfc1918());
} ## end sub test_for_private_ip
1
__END__
