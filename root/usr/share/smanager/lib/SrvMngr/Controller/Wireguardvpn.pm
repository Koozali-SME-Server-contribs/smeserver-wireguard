package SrvMngr::Controller::Wireguardvpn;

#----------------------------------------------------------------------
# heading     : Current User
# description : VPN Client Profiles (Wireguard)
# navigation  : 6000 6500
# menu        : U
#
# routes : start
#----------------------------------------------------------------------
# name : wireguardvpn,  method : get, url : /wireguardvpn,        ctlact : wireguardvpn#main
# name : wireguardvpnc, method : get, url : /wireguardvpn/config, ctlact : wireguardvpn#do_display
#
# routes : end
#----------------------------------------------------------------------
use strict;
use warnings;
use Mojo::Base 'Mojolicious::Controller';
use Locale::gettext;
use SrvMngr::I18N;
use SrvMngr qw( theme_list init_session );
use esmith::ConfigDB::UTF8;
my $cdb;
my $wdb;

sub main {
    my $c = shift;
    $c->app->log->info($c->log_req);
    $cdb = esmith::ConfigDB::UTF8->open()            || die "Couldn't open config DB\n";
    $wdb = esmith::ConfigDB::UTF8->open('wireguard') || esmith::ConfigDB::UTF8->create('wireguard');

    # only the configurations owned by the current user are listed
    my $username = $c->session->{username} || '';
    my @configs  = $wdb->get_all_by_prop( user => $username );

    my %wgv_datas = ( trt => 'LST' );
    $c->stash(
        title              => $c->l('wgv_FORM_TITLE'),
        wgv_datas          => \%wgv_datas,
        configs            => \@configs,
        default_allowedips => ($cdb->get('wg-quick@wg0')->prop('AllowedIPs') || '0.0.0.0/0')
    );
    $c->render(template => 'wireguardvpn');
} ## end sub main

sub do_display {
    my $c = shift;
    $c->app->log->info($c->log_req);
    $cdb = esmith::ConfigDB::UTF8->open()            || die "Couldn't open config DB\n";
    $wdb = esmith::ConfigDB::UTF8->open('wireguard') || esmith::ConfigDB::UTF8->create('wireguard');

    my $username = $c->session->{username} || '';
    my $key      = $c->param('key') || '';
    ($key) = $key =~ m{(\d+\.\d+\.\d+\.\d+/\d+)};

    my $rec = ( $key ne '' ) ? $wdb->get($key) : undef;

    # a configuration is only displayed to its owner
    if ( !$rec || ( $rec->prop('user') || '' ) ne $username ) {
        $c->flash( error => $c->l('wgv_ERROR_NOT_FOUND') );
        return $c->redirect_to('/smanager/wireguardvpn');
    }

    require SrvMngr::Controller::Wireguard;
    my $lines    = SrvMngr::Controller::Wireguard::build_client_config( $cdb, $rec );
    my $fulltext = join( "\n", @$lines );
    my $qr       = SrvMngr::Controller::Wireguard::get_conf_qr( $c, $fulltext );

    my %wgv_datas = (
        trt  => 'QRC',
        key  => $key,
        info => $rec->prop('info') || ''
    );
    $c->stash(
        title     => $c->l('wgv_FORM_TITLE'),
        wgv_datas => \%wgv_datas,
        fulltext  => $fulltext,
        qr        => $qr
    );
    $c->render(template => 'wireguardvpn');
} ## end sub do_display

1;
__END__
