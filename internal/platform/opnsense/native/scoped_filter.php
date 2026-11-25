<?php

declare(strict_types=1);

use OPNsense\Core\Config;
use OPNsense\Firewall\Filter;

// This helper is a local native model primitive. Activation and proof of the
// active PF rules belong to the node transaction, outside this helper.
function scopedFilter(array $arguments): array
{
    $count = count($arguments);
    $operation = $arguments[1] ?? '';
    $uuid = $arguments[2] ?? '';
    $lease = $arguments[3] ?? '';
    if (!(($operation === 'read' && $count === 4) || ($operation === 'set' && $count === 9)
            || ($operation === 'observe' && $count === 5 && scopedNativeID($arguments[4])))
        || !preg_match('/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/D', $uuid)
        || !preg_match('/^[a-zA-Z0-9_-]{1,64}$/D', $lease)) {
        return ['status' => 'invalid-request'];
    }
    $config = Config::getInstance();
    $config->lock();
    try {
        $root = $config->object();
        $rows = $root->xpath("./OPNsense/Firewall/Filter/rules/rule[@uuid='$uuid']");
        if (!is_array($rows) || count($rows) !== 1) {
            return ['status' => 'unknown-rule'];
        }
        $row = $rows[0];
        if ((string)$row->description !== 'switchyard:' . $lease) {
            return ['status' => 'ownership-conflict'];
        }
        $interface = (string)$row->interface;
        $family = (string)$row->ipprotocol;
        if (count($row->gateway) !== 1 || (string)$row->action !== 'pass'
            || (string)$row->enabled !== '1' || (string)$row->quick !== '1' || (string)$row->direction !== 'in'
            || (string)$row->interfacenot !== '0' || (string)$row->source_not !== '0' || (string)$row->destination_not !== '0'
            || !preg_match('/^[a-zA-Z0-9_-]{1,32}$/D', $interface) || !isset($root->interfaces->{$interface})
            || !in_array((string)$row->protocol, ['TCP', 'UDP'], true)
            || !scopedHost((string)$row->source_net, $family) || !scopedHost((string)$row->destination_net, $family)) {
            return ['status' => 'unsupported-rule'];
        }
        $gateway = (string)$row->gateway;
        $unchanged = clone $row;
        unset($unchanged->gateway);
        $xml = $unchanged->asXML();
        if (!is_string($xml)) {
            return ['status' => 'unavailable'];
        }
        $digest = hash('sha256', $xml);
        $snapshot = ['uuid' => $uuid, 'lease' => $lease, 'digest' => $digest, 'gateway' => $gateway];
        if ($operation === 'read') {
            return ['status' => 'observed', 'rule' => $snapshot];
        }
        if ($operation === 'observe') {
            return scopedFilterObservation($root, $row, $snapshot, $arguments[4]);
        }

        [, , , , $expectedDigest, $previous, $next, $outInterface, $nextHop] = $arguments;
        if (!preg_match('/^[a-f0-9]{64}$/D', $expectedDigest)
            || !scopedNativeID($previous) || !scopedNativeID($next) || !scopedNativeID($outInterface)
            || !scopedHost($nextHop, $family)) {
            return ['status' => 'invalid-request'];
        }
        if (!hash_equals($digest, $expectedDigest) || ($gateway !== $previous && $gateway !== $next)) {
            return ['status' => 'rule-conflict'];
        }
        if (!scopedGateway($root, $next, $family, $outInterface, $nextHop)) {
            return ['status' => 'gateway-conflict'];
        }
        if ($gateway === $next) {
            return ['status' => 'already-current', 'rule' => $snapshot];
        }

        // Use the vendor model to validate the field, then commit only that
        // leaf through Config. Saving the whole Filter model also synchronizes
        // legacy NAT settings, which are outside this operation's scope.
        $model = new Filter();
        $reference = "rules.rule.$uuid.gateway";
        $field = $model->getNodeByReference($reference);
        if ($field === null || $field->getValue() !== $gateway
            || !$model->setNodeByReference($reference, $next) || $field->getValue() !== $next
            || count($model->performValidation()) !== 0) {
            return ['status' => 'unsupported-gateway'];
        }
        $row->gateway = $next;
        $config->save();
        $snapshot['gateway'] = $next;
        return ['status' => 'saved', 'rule' => $snapshot];
    } finally {
        $config->unlock();
    }
}

function scopedFilterObservation(SimpleXMLElement $root, SimpleXMLElement $row, array $base, string $target): array
{
    $family = (string)$row->ipprotocol;
    $interface = (string)$row->interface;
    $device = (string)$root->interfaces->{$interface}->if;
    $sequence = (string)$row->sequence;
    $port = (string)$row->destination_port;
    if (!scopedNativeID($device) || !preg_match('/^[1-9][0-9]{0,5}$/D', $sequence)
        || !preg_match('/^[1-9][0-9]{0,4}$/D', $port) || (int)$port > 65535
        || (string)$row->source_port !== '' || (string)$row->statetype !== 'keep'
        || (string)$row->sched !== '' || (string)$row->{'divert-to'} !== '') {
        return ['status' => 'unsupported-rule'];
    }
    $current = scopedGatewayDetails($root, $base['gateway'], $family);
    $desired = scopedGatewayDetails($root, $target, $family);
    if ($current === null || $desired === null) {
        return ['status' => 'gateway-conflict'];
    }
    return ['status' => 'observed', 'observation' => [
        'uuid' => $base['uuid'], 'lease' => $base['lease'], 'modelDigest' => $base['digest'],
        'family' => $family, 'interfaceKey' => $interface, 'device' => $device, 'sequence' => (int)$sequence,
        'protocol' => strtolower((string)$row->protocol), 'source' => (string)$row->source_net,
        'destination' => (string)$row->destination_net, 'destinationPort' => (int)$port,
        'currentGateway' => $current, 'targetGateway' => $desired,
    ]];
}

function scopedHost(string $value, string $family): bool
{
    $flag = match ($family) {
        'inet' => FILTER_FLAG_IPV4,
        'inet6' => FILTER_FLAG_IPV6,
        default => 0,
    };
    return $flag !== 0 && filter_var($value, FILTER_VALIDATE_IP, $flag) !== false;
}

function scopedNativeID(string $value): bool
{
    return preg_match('/^[a-zA-Z0-9_-]{1,32}$/D', $value) === 1;
}

function scopedGateway(SimpleXMLElement $root, string $name, string $family, string $interface, string $hop): bool
{
    $entry = scopedGatewayEntry($root, $name, $family);
    return $entry !== null && (string)$entry->interface === $interface
        && inet_pton((string)$entry->gateway) === inet_pton($hop);
}

function scopedGatewayDetails(SimpleXMLElement $root, string $name, string $family): ?array
{
    $row = scopedGatewayEntry($root, $name, $family);
    if ($row === null) {
        return null;
    }
    $interface = (string)$row->interface;
    $device = (string)$root->interfaces->{$interface}->if;
    return scopedNativeID($device) ? ['name' => $name, 'interfaceKey' => $interface, 'device' => $device,
        'nextHop' => (string)$row->gateway] : null;
}

function scopedGatewayEntry(SimpleXMLElement $root, string $name, string $family): ?SimpleXMLElement
{
    if (!scopedNativeID($name)) {
        return null;
    }
    $rows = $root->xpath("./OPNsense/Gateways/gateway_item[name='$name']");
    if (!is_array($rows) || count($rows) !== 1) {
        return null;
    }
    $row = $rows[0];
    $interface = (string)$row->interface;
    $hop = (string)$row->gateway;
    if ((string)$row->disabled !== '0' || (string)$row->force_down === '1' || (string)$row->ipprotocol !== $family
        || !scopedNativeID($interface) || !isset($root->interfaces->{$interface}) || !scopedHost($hop, $family)) {
        return null;
    }
    return $row;
}

$privileged = false;
try {
    // The supported image does not ship the PHP POSIX extension.
    $privileged = PHP_SAPI === 'cli' && PHP_OS_FAMILY === 'BSD'
        && trim((string)shell_exec('/usr/bin/id -u')) === '0';
    if (!$privileged
        || trim((string)shell_exec('/usr/local/sbin/opnsense-version')) !== 'OPNsense 26.1.11_10 (amd64)') {
        $result = ['status' => 'unsupported-platform'];
    } else {
        require_once('/usr/local/opnsense/mvc/script/load_phalcon.php');
        $result = scopedFilter($argv);
    }
} catch (Throwable $error) {
    if ($privileged) {
        fwrite(STDERR, $error::class . ' at ' . basename($error->getFile()) . ':' . $error->getLine() . PHP_EOL);
    }
    $result = ['status' => 'unavailable'];
}
echo json_encode($result, JSON_THROW_ON_ERROR) . PHP_EOL;
exit(in_array($result['status'], ['observed', 'saved', 'already-current'], true) ? 0 : 1);
