<?php
// AdiosPanel webmail (Roundcube) settings, installed as
// /etc/roundcube/config.inc.php. Mail is read over IMAP and sent through
// Postfix's submission port with the mailbox's own login, as any mail app.

include_once '/etc/roundcube/debian-db-roundcube.php';
$config = [];
if (isset($dbtype) && $dbtype === 'sqlite3') {
    $config['db_dsnw'] = "sqlite:///$basepath/$dbname?mode=0640";
}

$config['imap_host'] = 'localhost:143';
// Postfix lets nobody send without logging in, not even this server.
$config['smtp_host'] = 'tls://localhost:587';
$config['smtp_user'] = '%u';
$config['smtp_pass'] = '%p';
// These connections never leave the server; the certificate names the
// server's hostname, not localhost.
$config['smtp_conn_options'] = ['ssl' => ['verify_peer' => false, 'verify_peer_name' => false]];

$config['plugins'] = ['managesieve', 'archive', 'zipdownload'];
$config['managesieve_host'] = 'tls://localhost';
$config['managesieve_port'] = 4190;
$config['managesieve_conn_options'] = ['ssl' => ['verify_peer' => false, 'verify_peer_name' => false]];

$config['product_name'] = 'Webmail';
$config['support_url'] = '';
$config['des_key'] = '@DES_KEY@';
$config['enable_installer'] = false;
$config['ip_check'] = true;
$config['login_autocomplete'] = 0;
$config['session_lifetime'] = 30;
$config['max_message_size'] = '25M';
$config['temp_dir'] = '/var/lib/roundcube/temp/';
$config['log_dir'] = '/var/log/roundcube/';
