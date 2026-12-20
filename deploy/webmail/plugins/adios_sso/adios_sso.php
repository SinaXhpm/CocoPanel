<?php

/**
 * Single sign-on from AdiosPanel into webmail.
 *
 * The panel does not know a mailbox's password, only Dovecot's hash of it,
 * so it cannot log the mailbox in. It asks adios-agent for a ticket
 * instead. The agent leaves the address and one server-wide master
 * password in a file this user, and only this user, can read, and sends
 * the browser here with the ticket's name in the query string. This plugin
 * reads that file once, deletes it, and logs in as "<address>*adios-sso",
 * which Dovecot accepts as the mailbox itself.
 *
 * The browser only ever carries the ticket's name. The name is random, is
 * good for one login, and stops working after half a minute.
 */
class adios_sso extends rcube_plugin
{
    /** Where adios-agent leaves tickets. Nothing else may write here. */
    private const TICKET_DIR = '/run/adios-webmail-sso';

    /** A ticket older than this is ignored and thrown away. */
    private const TICKET_TTL = 30;

    public $task = 'login|logout';

    /** @var array|null the mailbox a redeemed ticket named */
    private $claim = null;

    public function init()
    {
        $this->add_hook('startup', [$this, 'startup']);
        $this->add_hook('authenticate', [$this, 'authenticate']);
    }

    /**
     * Turns a ticket in the query string into a login attempt, so that
     * Roundcube's own login handling does the rest.
     */
    public function startup($args)
    {
        $rcmail = rcmail::get_instance();
        if ($rcmail->user && $rcmail->user->ID) {
            return $args;                      // already signed in
        }
        $ticket = rcube_utils::get_input_string('_adios_sso', rcube_utils::INPUT_GET);
        if ($ticket === null || $ticket === '') {
            return $args;
        }
        $claim = $this->redeem($ticket);
        if ($claim === null) {
            return $args;                      // show the ordinary login page
        }
        $this->claim = $claim;
        $args['action'] = 'login';
        return $args;
    }

    /**
     * Hands Roundcube the master login for the mailbox the ticket named.
     * Roundcube then opens the IMAP session with it as usual.
     */
    public function authenticate($args)
    {
        if (empty($this->claim)) {
            return $args;
        }
        $args['user'] = $this->claim['address'] . '*adios-sso';
        $args['pass'] = $this->claim['password'];
        $args['host'] = rcmail::get_instance()->config->get('default_host');
        $args['cookiecheck'] = false;
        $args['valid'] = true;
        $this->claim = null;
        return $args;
    }

    /** The mailbox and password a ticket stands for, or null. */
    private function redeem($ticket)
    {
        // The name becomes a path, so only the agent's own form is taken.
        if (!preg_match('/\A[0-9a-f]{64}\z/', $ticket)) {
            return null;
        }
        $path = self::TICKET_DIR . '/' . $ticket;
        $written = @filemtime($path);
        $body = @file_get_contents($path);
        // Used up whether or not it turns out to be readable, so that a
        // ticket cannot be tried twice.
        @unlink($path);
        if ($body === false || $written === false) {
            return null;
        }
        if (time() - $written > self::TICKET_TTL) {
            return null;
        }
        $lines = explode("\n", $body);
        if (count($lines) < 2) {
            return null;
        }
        [$address, $password] = $lines;
        if (!preg_match('/\A[^\s*@]+@[a-z0-9.-]+\z/', $address)
            || !preg_match('/\A[0-9a-f]{32,128}\z/', $password)) {
            return null;
        }
        return ['address' => $address, 'password' => $password];
    }
}
