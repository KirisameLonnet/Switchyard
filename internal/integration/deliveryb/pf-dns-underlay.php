<?php
$path = '/conf/config.xml';
$x = simplexml_load_file($path);
foreach ($x->OPNsense->wireguard->client->clients->client as $peer) {
    if ((string)$peer->name === 'Dorm site') $peer->tunneladdress = '0.0.0.0/0,::/0';
    if ((string)$peer->name === 'WG client 1') $peer->tunneladdress = '10.66.20.11/32,fd00:66:20::11/128';
}
foreach ($x->OPNsense->wireguard->server->servers->server as $server) {
    if ((string)$server->name === 'Dorm site') $server->tunneladdress = '10.65.0.2/30,fd00:65::2/64';
    if ((string)$server->name === 'Client access') $server->tunneladdress = '10.66.20.1/24,fd00:66:20::1/64';
}
$gw = $x->OPNsense->Gateways->addChild('gateway_item');
$gw->addAttribute('uuid','b1936d84-5b1c-4bad-8e6a-0dc9b5b8fab6');
foreach (['name'=>'LAB_DORM6','interface'=>'opt2','gateway'=>'fd00:65::1','ipprotocol'=>'inet6','disabled'=>'0','defaultgw'=>'0','monitor_disable'=>'1','far_gw'=>'1','priority'=>'30'] as $key=>$value) $gw->addChild($key,$value);
foreach (['opt2','opt3'] as $interface) {
    $r = $x->filter->addChild('rule');
    $r->type='pass'; $r->interface=$interface; $r->ipprotocol='inet6'; $r->statetype='keep state';
    $r->descr='Existing fixture IPv6 local handling'; $r->source->any=''; $r->destination->any='';
}
exit($x->asXML($path) ? 0 : 1);
