<?php
$path = '/conf/config.xml';
$config = simplexml_load_file($path);
if ($config === false) exit(1);
if (!isset($config->OPNsense)) $config->addChild('OPNsense');
$opnsense = $config->OPNsense;
if (!isset($opnsense->Firewall)) $opnsense->addChild('Firewall');
if (!isset($opnsense->Firewall->Filter)) $opnsense->Firewall->addChild('Filter')->addAttribute('version', '1.0.0');
$filter = $opnsense->Firewall->Filter;
if (!isset($filter->rules)) $filter->addChild('rules');
foreach ($filter->rules->rule as $existing) {
    if (str_starts_with((string)$existing->description, 'switchyard:')) exit(2);
}
if (!isset($opnsense->Gateways)) $opnsense->addChild('Gateways')->addAttribute('version', '1.0.0');
foreach ($config->gateways->gateway_item as $legacy) {
    $name = (string)$legacy->name;
    foreach ($opnsense->Gateways->gateway_item as $current) {
        if ((string)$current->name === $name) continue 2;
    }
    $row = $opnsense->Gateways->addChild('gateway_item');
    $row->addAttribute('uuid', $name === 'LAB_DORM' ? 'faa65ea9-dc35-463d-8578-f48b24f805d4' : 'fdfd5a58-bf8d-44b3-ac91-7daed6d65100');
    foreach ($legacy->children() as $key => $value) $row->addChild($key, (string)$value);
}
$row = $filter->rules->addChild('rule');
$row->addAttribute('uuid', '12345678-1234-4678-9234-123456789abc');
foreach (['description'=>'switchyard:reverse_lab:lease','sequence'=>'10000','enabled'=>'0','action'=>'block','quick'=>'1','interface'=>'lan','interfacenot'=>'0','direction'=>'in','ipprotocol'=>'inet','protocol'=>'any','source_net'=>'10.64.20.15/32','source_not'=>'0','destination_net'=>'any','destination_not'=>'0','statetype'=>'none'] as $key=>$value) $row->addChild($key,$value);
exit($config->asXML($path) ? 0 : 1);
