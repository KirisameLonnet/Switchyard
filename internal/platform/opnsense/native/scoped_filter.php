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
    if ((!scopedRuleIdentity($uuid, $lease) || !(($operation === 'read' && $count === 4) || ($operation === 'set' && $count === 9)
            || ($operation === 'observe' && $count === 5 && scopedNativeID($arguments[4]))
            || ($operation === 'observe-guard' && $count === 6 && scopedNativeID($arguments[4]) && in_array($arguments[5], ['0', '1'], true))))
        && !(in_array($operation, ['prepare-batch', 'set-batch', 'set-guarded-batch'], true) && $count === 3)) {
        return ['status' => 'invalid-request'];
    }
    $config = Config::getInstance();
    $config->lock();
    try {
        $root = $config->object();
        if (in_array($operation, ['prepare-batch', 'set-batch', 'set-guarded-batch'], true)) {
            $guarded = $operation === 'set-guarded-batch';
            $changes = scopedBatchInput($arguments[2], $guarded);
            return $changes === null ? ['status' => 'invalid-request'] : scopedFilterBatch($config, $root, $changes, $operation !== 'prepare-batch', $guarded);
        }
        if ($operation === 'set') {
            [, , , , $digest, $previous, $next, $outInterface, $nextHop] = $arguments;
            $result = scopedFilterBatch($config, $root, [compact('uuid', 'lease', 'digest', 'previous', 'next', 'outInterface', 'nextHop')], true);
            if (isset($result['rules'])) {
                return ['status' => $result['status'], 'rule' => $result['rules'][0]];
            }
            return $result;
        }
        $observed = scopedReadOwnedRule($root, $uuid, $lease, $operation === 'observe-guard' ? $arguments[5] : '1');
        if ($observed['status'] !== 'observed') {
            return $observed;
        }
        if ($operation === 'read') {
            return ['status' => 'observed', 'rule' => $observed['rule']];
        }
        return scopedFilterObservation($root, $observed['row'], $observed['rule'], $arguments[4]);
    } finally {
        $config->unlock();
    }
}

function scopedRuleIdentity(string $uuid, string $lease): bool
{
    return preg_match('/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/D', $uuid) === 1
        && preg_match('/^[a-zA-Z0-9_-]{1,64}$/D', $lease) === 1;
}

function scopedReadOwnedRule(SimpleXMLElement $root, string $uuid, string $lease, string $enabled = '1'): array
{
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
        || (string)$row->enabled !== $enabled || (string)$row->quick !== '1' || (string)$row->direction !== 'in'
        || (string)$row->interfacenot !== '0' || (string)$row->source_not !== '0' || (string)$row->destination_not !== '0'
        || !scopedNativeID($interface) || !isset($root->interfaces->{$interface})
        || !in_array((string)$row->protocol, ['TCP', 'UDP'], true)
        || !scopedHost((string)$row->source_net, $family) || !scopedHost((string)$row->destination_net, $family)) {
        return ['status' => 'unsupported-rule'];
    }
    $unchanged = clone $row;
    // Guard observations compare every original leaf except the separately
    // fenced enabled bit and the already scoped gateway leaf.
    $unchanged->enabled = '1';
    unset($unchanged->gateway);
    $xml = $unchanged->asXML();
    if (!is_string($xml)) {
        return ['status' => 'unavailable'];
    }
    return ['status' => 'observed', 'row' => $row, 'rule' => [
        'uuid' => $uuid, 'lease' => $lease, 'digest' => hash('sha256', $xml), 'gateway' => (string)$row->gateway,
    ]];
}

function scopedBatchInput(string $raw, bool $guarded): ?array
{
    if (strlen($raw) > 64 * 1024) {
        return null;
    }
    try {
        $changes = json_decode($raw, true, 4, JSON_THROW_ON_ERROR);
    } catch (JsonException) {
        return null;
    }
    if (!is_array($changes) || !array_is_list($changes) || count($changes) < 1 || count($changes) > 128) {
        return null;
    }
    $fields = ['uuid', 'lease', 'digest', 'previous', 'next', 'outInterface', 'nextHop'];
    if ($guarded) {
        $fields = array_merge($fields, ['previousInterface', 'previousDevice', 'previousHop', 'targetDevice']);
    }
    $seen = [];
    foreach ($changes as $change) {
        if (!is_array($change) || count($change) !== count($fields)) {
            return null;
        }
        foreach ($fields as $field) {
            if (!isset($change[$field]) || !is_string($change[$field])) {
                return null;
            }
        }
        if (!scopedRuleIdentity($change['uuid'], $change['lease']) || isset($seen[$change['uuid']])) {
            return null;
        }
        $seen[$change['uuid']] = true;
    }
    return $changes;
}

function scopedFilterBatch(Config $config, SimpleXMLElement $root, array $changes, bool $save, bool $guarded = false): array
{
    $updates = [];
    $snapshots = [];
    $observations = [];
    $alreadyCurrent = 0;
    foreach ($changes as $change) {
        $uuid = $change['uuid'];
        $previous = $change['previous'];
        $next = $change['next'];
        $outInterface = $change['outInterface'];
        $nextHop = $change['nextHop'];
        $observed = scopedReadOwnedRule($root, $uuid, $change['lease']);
        if ($observed['status'] !== 'observed') {
            return $observed;
        }
        $row = $observed['row'];
        $snapshot = $observed['rule'];
        $gateway = $snapshot['gateway'];
        $family = (string)$row->ipprotocol;
        if (!preg_match('/^[a-f0-9]{64}$/D', $change['digest'])
            || !scopedNativeID($previous) || !scopedNativeID($next) || !scopedNativeID($outInterface)
            || !scopedHost($nextHop, $family)) {
            return ['status' => 'invalid-request'];
        }
        if (!hash_equals($snapshot['digest'], $change['digest']) || ($gateway !== $previous && $gateway !== $next)) {
            return ['status' => 'rule-conflict'];
        }
        if (!scopedGateway($root, $next, $family, $outInterface, $nextHop)) {
            return ['status' => 'gateway-conflict'];
        }
        if ($guarded) {
            $oldGateway = scopedGatewayDetails($root, $previous, $family);
            $newGateway = scopedGatewayDetails($root, $next, $family);
            if ($oldGateway === null || $newGateway === null || $oldGateway['interfaceKey'] !== $change['previousInterface']
                || $oldGateway['device'] !== $change['previousDevice'] || $newGateway['device'] !== $change['targetDevice']
                || !scopedHost($change['previousHop'], $family) || inet_pton($oldGateway['nextHop']) !== inet_pton($change['previousHop'])) {
                return ['status' => 'gateway-conflict'];
            }
        }
        if (!$save) {
            $observation = scopedFilterObservation($root, $row, $snapshot, $next);
            if ($observation['status'] !== 'observed') {
                return $observation;
            }
            $observations[] = $observation['observation'];
        }
        $snapshot['gateway'] = $next;
        $snapshots[] = $snapshot;
        if ($gateway !== $next) {
            $updates[] = [$row, "rules.rule.$uuid.gateway", $gateway, $next];
        } elseif ($previous !== $next) {
            $alreadyCurrent++;
        }
    }
    if ($updates === []) {
        if (!$save) {
            return ['status' => 'prepared', 'observations' => $observations];
        }
        return ['status' => 'already-current', 'rules' => $snapshots];
    }
    // A partial after-state is external drift, since the model saves the
    // complete batch under one native lock.
    if ($alreadyCurrent !== 0) {
        return ['status' => 'rule-conflict'];
    }
    $model = new Filter();
    foreach ($updates as [, $reference, $gateway, $next]) {
        $field = $model->getNodeByReference($reference);
        if ($field === null || $field->getValue() !== $gateway
            || !$model->setNodeByReference($reference, $next) || $field->getValue() !== $next) {
            return ['status' => 'unsupported-gateway'];
        }
    }
    if (count($model->performValidation()) !== 0) {
        return ['status' => 'unsupported-gateway'];
    }
    if (!$save) {
        return ['status' => 'prepared', 'observations' => $observations];
    }
    // Copy only the validated gateway leaves. Saving the whole Filter model
    // would synchronize unrelated legacy NAT configuration.
    foreach ($updates as [$row, , , $next]) {
        $row->gateway = $next;
    }
    $config->save();
    return ['status' => 'saved', 'rules' => $snapshots];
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

function scopedApplyRequest(string $nonce, bool $guard = false): array
{
    if (!preg_match('/^[a-f0-9]{48}$/D', $nonce)) {
        return ['status' => 'invalid-request'];
    }
    $directory = '/conf/switchyard';
    $dir = @lstat($directory);
    $file = $directory . '/gateway-request-' . $nonce . '.json';
    $info = @lstat($file);
    if ($dir === false || $dir['uid'] !== 0 || ($dir['mode'] & 0170077) !== 0040000
        || $info === false || $info['uid'] !== 0 || $info['nlink'] !== 1 || ($info['mode'] & 0170077) !== 0100000
        || $info['size'] < 1 || $info['size'] > 64 * 1024) {
        return ['status' => 'unavailable'];
    }
    $raw = @file_get_contents($file, false, null, 0, 64 * 1024 + 1);
    if (!is_string($raw) || strlen($raw) !== $info['size'] || !@unlink($file)) {
        return ['status' => 'unavailable'];
    }
    if (!$guard) {
        return scopedFilter(['scoped_filter', 'set-guarded-batch', $raw]);
    }
    return scopedGuardBatch($raw);
}

// Change only the enabled leaves of the exact leased passes. The batch is
// compared and saved under the vendor lock; gateway and predicate edits are
// conflicts, including a partially applied batch.
function scopedGuardBatch(string $raw): array
{
    $changes = json_decode($raw, true, 4, JSON_THROW_ON_ERROR);
    $fields = ['uuid', 'lease', 'digest', 'gateway', 'interfaceKey', 'device', 'nextHop', 'previousEnabled', 'enabled'];
    if (!is_array($changes) || !array_is_list($changes) || count($changes) < 1 || count($changes) > 128) {
        return ['status' => 'invalid-request'];
    }
    $config = Config::getInstance();
    $config->lock();
    try {
        $root = $config->object();
        $seen = $updates = $snapshots = [];
        $currentCount = 0;
        $side = null;
        foreach ($changes as $change) {
            if (!is_array($change) || count($change) !== count($fields)) {
                return ['status' => 'invalid-request'];
            }
            foreach ($fields as $field) {
                if (!isset($change[$field]) || !is_string($change[$field])) {
                    return ['status' => 'invalid-request'];
                }
            }
            $uuid = $change['uuid'];
            if (!scopedRuleIdentity($uuid, $change['lease']) || isset($seen[$uuid])
                || !preg_match('/^[a-f0-9]{64}$/D', $change['digest'])
                || !in_array($change['enabled'], ['0', '1'], true) || !in_array($change['previousEnabled'], ['0', '1'], true)
                || $change['enabled'] === $change['previousEnabled'] || $side !== null && $side !== $change['enabled']) {
                return ['status' => 'invalid-request'];
            }
            $seen[$uuid] = true;
            $side = $change['enabled'];
            $rows = $root->xpath("./OPNsense/Firewall/Filter/rules/rule[@uuid='$uuid']");
            if (!is_array($rows) || count($rows) !== 1 || !in_array((string)$rows[0]->enabled, ['0', '1'], true)) {
                return ['status' => 'rule-conflict'];
            }
            $enabled = (string)$rows[0]->enabled;
            $owned = scopedReadOwnedRule($root, $uuid, $change['lease'], $enabled);
            if ($owned['status'] !== 'observed') {
                return $owned;
            }
            $row = $owned['row'];
            $snapshot = $owned['rule'];
            $gateway = scopedGatewayDetails($root, $snapshot['gateway'], (string)$row->ipprotocol);
            if (!hash_equals($snapshot['digest'], $change['digest']) || $snapshot['gateway'] !== $change['gateway']
                || $gateway === null || $gateway['interfaceKey'] !== $change['interfaceKey'] || $gateway['device'] !== $change['device']
                || $gateway['nextHop'] !== $change['nextHop']) {
                return ['status' => 'rule-conflict'];
            }
            $snapshots[] = ['uuid' => $uuid, 'enabled' => $change['enabled']];
            if ($enabled === $change['enabled']) {
                $currentCount++;
            } else {
                $updates[] = [$row, "rules.rule.$uuid.enabled", $enabled, $change['enabled']];
            }
        }
        if ($updates === []) {
            return ['status' => 'already-current', 'rules' => $snapshots];
        }
        if ($currentCount !== 0) {
            return ['status' => 'rule-conflict'];
        }
        $model = new Filter();
        foreach ($updates as [, $reference, $previous, $next]) {
            $field = $model->getNodeByReference($reference);
            if ($field === null || $field->getValue() !== $previous || !$model->setNodeByReference($reference, $next)
                || $field->getValue() !== $next) {
                return ['status' => 'unsupported-rule'];
            }
        }
        if (count($model->performValidation()) !== 0) {
            return ['status' => 'unsupported-rule'];
        }
        foreach ($updates as [$row, , , $next]) {
            $row->enabled = $next;
        }
        $config->save();
        return ['status' => 'saved', 'rules' => $snapshots];
    } finally {
        $config->unlock();
    }
}

$probe = count($argv) === 2 && $argv[1] === 'probe';
$privileged = false;
try {
    // The supported image does not ship the PHP POSIX extension.
    $privileged = PHP_SAPI === 'cli' && PHP_OS_FAMILY === 'BSD'
        && trim((string)shell_exec('/usr/bin/id -u')) === '0';
    $version = trim((string)shell_exec('/usr/local/sbin/opnsense-version'));
    if (!$privileged || !in_array($version, ['OPNsense 26.1.11 (amd64)', 'OPNsense 26.1.11_10 (amd64)'], true)) {
        $result = ['status' => 'unsupported-platform'];
        // Only the read-only probe explains itself; the mutation paths keep
        // their exact reply shape.
        if ($probe) {
            $result['reason'] = !$privileged
                ? 'cli=' . PHP_SAPI . ' family=' . PHP_OS_FAMILY
                : 'version=' . $version;
        }
    } else {
        require_once('/usr/local/opnsense/mvc/script/load_phalcon.php');
        if ($probe) {
            $result = ['status' => 'supported', 'schema' => 'switchyard.opnsense-configd-gateway.v1'];
        } elseif (count($argv) === 3 && $argv[1] === 'apply-request') {
            $result = scopedApplyRequest($argv[2]);
        } elseif (count($argv) === 3 && $argv[1] === 'apply-guard-request') {
            $result = scopedApplyRequest($argv[2], true);
        } else {
            $result = scopedFilter($argv);
        }
    }
} catch (Throwable $error) {
    if ($privileged) {
        fwrite(STDERR, $error::class . ' at ' . basename($error->getFile()) . ':' . $error->getLine() . PHP_EOL);
    }
    $result = ['status' => 'unavailable'];
    if ($probe) {
        $result['reason'] = $error::class . ' at ' . basename($error->getFile()) . ':' . $error->getLine();
    }
}
echo json_encode($result, JSON_THROW_ON_ERROR) . PHP_EOL;
exit(in_array($result['status'], ['observed', 'prepared', 'saved', 'already-current', 'supported'], true) ? 0 : 1);
