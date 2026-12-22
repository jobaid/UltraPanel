<?php
// Written by panel-agent. Changes here are lost.
//
// Single sign-on from the control panel. The agent writes a one-time token, valid for a
// minute, to a folder only Roundcube's PHP user can read; the panel sends the browser here
// with it. Every other login is refused: this Roundcube signs in to IMAP and SMTP as the
// master user, so a login form would let any password in.
class ultrapanel_sso extends rcube_plugin
{
    public $task = 'login|logout';

    /** @var string|null the mailbox whose token was claimed in this request */
    private $address = null;

    public function init()
    {
        $this->add_hook('startup', [$this, 'startup']);
        $this->add_hook('authenticate', [$this, 'authenticate']);
    }

    public function startup($args)
    {
        $token = isset($_GET['ultrapanel_sso']) ? (string) $_GET['ultrapanel_sso'] : '';
        if ($token !== '' && $args['task'] === 'login') {
            $this->address = self::claim(rcmail::get_instance()->config->get('ultrapanel_sso_dir'), $token, time());
            if ($this->address !== null) {
                $args['action'] = 'login';
            }
        }
        return $args;
    }

    public function authenticate($args)
    {
        if ($this->address === null) {
            $args['abort'] = true;
            $args['error'] = 'Open webmail from the control panel.';
            return $args;
        }
        $args['user'] = $this->address;
        $args['pass'] = 'sso'; // not used: IMAP and SMTP sign in as the master user for this address
        $args['cookiecheck'] = false;
        $args['valid'] = true;
        return $args;
    }

    /**
     * claim reads and removes a token file. Whoever removes it first wins, so a token works
     * once. It returns the mailbox address, or null.
     */
    public static function claim($dir, $token, $now)
    {
        if (!is_string($dir) || $dir === '' || !preg_match('/^[A-Za-z0-9_-]{43}$/', $token)) {
            return null;
        }
        $file = $dir . '/' . $token;
        $data = @file_get_contents($file);
        if ($data === false || !@unlink($file)) {
            return null;
        }
        $lines = explode("\n", $data);
        if (count($lines) < 2 || !ctype_digit($lines[1]) || (int) $lines[1] < $now) {
            return null;
        }
        return filter_var($lines[0], FILTER_VALIDATE_EMAIL) !== false ? $lines[0] : null;
    }
}
