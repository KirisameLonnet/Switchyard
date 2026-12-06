<?php
use OPNsense\Core\Config;
use OPNsense\Unbound\Unbound;
require_once '/usr/local/etc/inc/config.inc';
$config = Config::getInstance();
$config->lock();
try {
    $resolver = new Unbound();
    $resolver->general->enabled = '1';
    $resolver->general->port = '53';
    $resolver->general->active_interface = '';
    $resolver->general->dnssec = '0';
    foreach ($resolver->dots->dot->iterateItems() as $id => $entry) {
        if ((string)$entry->description === 'Switchyard temporary DNS port 53 test') {
            $resolver->dots->dot->del($id);
        }
    }
    if ($argv[1] === 'add') {
        $entry = $resolver->dots->dot->add();
        $entry->enabled = '1';
        $entry->type = 'forward';
        $entry->domain = 'route.example.net';
        $entry->server = '10.66.20.1';
        $entry->port = '5353';
        $entry->forward_tcp_upstream = '0';
        $entry->forward_first = '0';
        $entry->description = 'Switchyard temporary DNS port 53 test';
    }
    $validation = $resolver->performValidation();
    if (count($validation) !== 0) {
        throw new RuntimeException((string)$validation[0]);
    }
    $resolver->serializeToConfig();
    $config->save();
} finally {
    $config->unlock();
}
