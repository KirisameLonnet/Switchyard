<?php
// Native configd primitive for one explicitly registered automation-rule group.
// Authority, node locking, PF activation and rollback are enforced by the Go agent.
declare(strict_types=1);
use OPNsense\Core\Config;
use OPNsense\Firewall\Alias;
use OPNsense\Firewall\Filter;

function policyXML(SimpleXMLElement $x): string {
    $clean = simplexml_load_string($x->asXML(), SimpleXMLElement::class, LIBXML_NOBLANKS);
    if ($clean === false) throw new RuntimeException('invalid XML');
    return dom_import_simplexml($clean)->C14N();
}
function policyRows(SimpleXMLElement $root, string $lease): array {
    $rows = [];
    foreach ($root->OPNsense->Firewall->Filter->rules->rule as $row) {
        if (str_starts_with((string)$row->description, 'switchyard:' . $lease . ':')) $rows[(string)$row['uuid']] = policyXML($row);
    }
    ksort($rows, SORT_STRING);
    return array_values($rows);
}
function policyDigest(array $rows): string { return hash('sha256', json_encode($rows, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR)); }
function policyExternal(SimpleXMLElement $root, string $lease): string {
    $copy = simplexml_load_string($root->asXML(), SimpleXMLElement::class, LIBXML_NOBLANKS);
    foreach ($copy->xpath('./OPNsense/Firewall/Filter/rules/rule') as $row) if (str_starts_with((string)$row->description, 'switchyard:' . $lease . ':')) unset($row[0]);
    $selected = [];
    foreach ([$copy->interfaces, $copy->OPNsense->Firewall->Filter, $copy->filter, $copy->nat, $copy->OPNsense->Gateways, $copy->staticroutes] as $node) $selected[] = policyXML($node);
    return policyDigest($selected);
}
function policyReplace(SimpleXMLElement $root, string $lease, array $rows): void {
    foreach ($root->xpath('./OPNsense/Firewall/Filter/rules/rule') as $row) if (str_starts_with((string)$row->description, 'switchyard:' . $lease . ':')) unset($row[0]);
    $parent = dom_import_simplexml($root->OPNsense->Firewall->Filter->rules);
    foreach ($rows as $raw) {
        $node = simplexml_load_string($raw, SimpleXMLElement::class, LIBXML_NOBLANKS);
        if ($node === false || $node->getName() !== 'rule' || !str_starts_with((string)$node->description, 'switchyard:' . $lease . ':')) throw new RuntimeException('scope mismatch');
        $parent->appendChild($parent->ownerDocument->importNode(dom_import_simplexml($node), true));
    }
}
function policyGateway(SimpleXMLElement $root, array $g): bool {
    if (array_keys($g) !== ['name', 'interfaceKey', 'device', 'nextHop']) return false;
    if (!isset($root->interfaces->{$g['interfaceKey']}) || (string)$root->interfaces->{$g['interfaceKey']}->if !== $g['device']) return false;
    $found = 0;
    foreach ($root->OPNsense->Gateways->gateway_item as $row) if ((string)$row->name === $g['name']) {
        if ((string)$row->disabled === '1' || (string)$row->interface !== $g['interfaceKey'] || (string)$row->gateway !== $g['nextHop']) return false;
        $found++;
    }
    return $found === 1;
}
function policyCandidate(SimpleXMLElement $root, array $request, array $original): array {
    $model = $request['program']['model']; $lease = $model['lease']['id']; $anchor = $model['lease']['anchorUuid'];
    $rows = []; $found = 0;
    foreach ($original as $raw) { $row = simplexml_load_string($raw); if ((string)$row['uuid'] === $anchor && (string)$row->description === 'switchyard:' . $lease . ':lease' && (string)$row->enabled === '0') { $rows[] = $raw; $found++; } }
    if ($found !== 1 || !isset($request['rows']) || count($request['rows']) > 4096) throw new RuntimeException('missing explicit lease');
    foreach ($model['sources'] as $source) if (!isset($root->interfaces->{$source['interfaceKey']}) || (string)$root->interfaces->{$source['interfaceKey']}->if !== $source['device']) throw new RuntimeException('interface changed');
    foreach ($model['egresses'] as $egress) if (!policyGateway($root, $egress['gateway'])) throw new RuntimeException('gateway changed');
    $known = ['uuid', 'description', 'sequence', 'enabled', 'action', 'quick', 'interface', 'interfacenot', 'direction', 'ipprotocol', 'protocol', 'source_net', 'source_not', 'source_port', 'destination_net', 'destination_not', 'destination_port', 'gateway', 'statetype'];
    $seen = [$anchor => true];
    foreach ($request['rows'] as $fields) {
        if (array_diff($known, array_keys($fields)) !== [] || array_diff(array_keys($fields), [...$known, 'tag', 'tagged']) !== [] || !preg_match('/^[a-f0-9-]{36}$/D', $fields['uuid']) || isset($seen[$fields['uuid']]) || $fields['description'] !== 'switchyard:' . $lease . ':policy') throw new RuntimeException('invalid owned row');
        if (isset($fields['tag']) && (isset($fields['tagged']) || !preg_match('/^sy_dnsg_[a-f0-9]{24}$/D', $fields['tag']) || $fields['action'] !== 'block' || $fields['quick'] !== '0' || $fields['statetype'] !== 'none')) throw new RuntimeException('invalid scoped DNS tag');
        if (isset($fields['tagged']) && (!preg_match('/^sy_dnsg_[a-f0-9]{24}$/D', $fields['tagged']) || !preg_match('/^sy_dns_[a-f0-9]{24}$/D', $fields['destination_net']) || $fields['action'] !== 'pass' || $fields['quick'] !== '1' || $fields['statetype'] !== 'keep')) throw new RuntimeException('invalid scoped DNS match');
        $seen[$fields['uuid']] = true;
        $collision = $root->xpath("./OPNsense/Firewall/Filter/rules/rule[@uuid='" . $fields['uuid'] . "']");
        foreach ($collision as $row) if (!str_starts_with((string)$row->description, 'switchyard:' . $lease . ':')) throw new RuntimeException('UUID collision');
        $row = new SimpleXMLElement('<rule/>'); $row->addAttribute('uuid', $fields['uuid']);
        foreach ($fields as $key => $value) if ($key !== 'uuid') { if (!is_string($value)) throw new RuntimeException('invalid field'); $row->addChild($key, htmlspecialchars($value, ENT_XML1)); }
        $rows[] = policyXML($row);
    }
    policyReplace($root, $lease, $rows);
    $validation = (new Filter())->performValidation();
    if (count($validation) !== 0) throw new RuntimeException('native model validation: ' . (string)$validation[0]);
    $result = policyRows($root, $lease);
    policyReplace($root, $lease, $original);
    return $result;
}
// policyTableAliases declares the owned PF tables in the native alias model so
// a filter reload keeps them populated. Each alias is content-addressed and
// carries its exact member list; a restore removes only the named tables.
function policyTableAliases(SimpleXMLElement $root, array $tables, bool $restore): void {
    if ($tables === []) return;
    if (!array_is_list($tables) || count($tables) > 64) throw new RuntimeException('invalid table batch');
    new Alias();
    $parent = $root->OPNsense->Firewall->Alias->aliases;
    $last = '';
    foreach ($tables as $table) {
        if (array_keys($table) !== ['name', 'members', 'description']
            || !preg_match('/^sy_pt_([a-f0-9]{16})$/D', $table['name'])
            || $table['description'] !== 'switchyard:policy-table:v1:' . $table['name']
            || !is_array($table['members']) || $table['members'] === [] || count($table['members']) > 65536
            || strcmp($table['name'], $last) <= 0) {
            throw new RuntimeException('invalid policy table identity');
        }
        $last = $table['name'];
        $lastMember = '';
        foreach ($table['members'] as $member) {
            if (!is_string($member) || strcmp($member, $lastMember) <= 0) throw new RuntimeException('invalid policy table members');
            $lastMember = $member;
        }
        $digest = hash('sha256', 'switchyard:policy-table-uuid:v1:' . $table['name']);
        $uuid = substr($digest, 0, 8) . '-' . substr($digest, 8, 4) . '-5' . substr($digest, 13, 3)
            . '-a' . substr($digest, 17, 3) . '-' . substr($digest, 20, 12);
        $existing = $parent->xpath("./alias[name='{$table['name']}' or @uuid='$uuid']");
        if ($restore) {
            if (count($existing) === 0) continue;
            if (count($existing) !== 1 || (string)$existing[0]['uuid'] !== $uuid
                || (string)$existing[0]->name !== $table['name'] || (string)$existing[0]->description !== $table['description']
                || (string)$existing[0]->type !== 'network' || (string)$existing[0]->enabled !== '1') {
                throw new RuntimeException('policy table changed before rollback');
            }
            unset($existing[0][0]);
            continue;
        }
        if (count($existing) === 1) {
            // The name is stable for one rule source, so only the exact row
            // this helper created may be adopted, and its members are set to
            // the candidate's.
            if ((string)$existing[0]['uuid'] !== $uuid || (string)$existing[0]->type !== 'network'
                || (string)$existing[0]->enabled !== '1' || (string)$existing[0]->description !== $table['description']) {
                throw new RuntimeException('policy table identity in use');
            }
            $existing[0]->content = implode(' ', $table['members']);
            continue;
        }
        if (count($existing) !== 0) throw new RuntimeException('policy table identity in use');
        $row = $parent->addChild('alias');
        $row->addAttribute('uuid', $uuid);
        foreach (['name'=>$table['name'], 'description'=>$table['description'], 'enabled'=>'1', 'type'=>'network', 'content'=>implode(' ', $table['members'])] as $k=>$v) {
            $row->addChild($k, $v);
        }
    }
    if (count((new Alias())->performValidation()) !== 0) throw new RuntimeException('native policy table validation');
}

// policyPruneTableAliases removes every owned table alias the current program no
// longer references. An alias is owned only when its name and description both
// carry the content-addressed Switchyard identity, so an operator alias is never
// touched. The member set is content-addressed, so a member change installs a
// new alias and the previous one would otherwise leak on each list update.
function policyPruneTableAliases(SimpleXMLElement $root, array $tables, bool $restore): void {
    $parent = $root->OPNsense->Firewall->Alias->aliases;
    $kept = [];
    foreach ($tables as $table) $kept[(string)$table['name']] = true;
    foreach ($parent->xpath("./alias[starts-with(name, 'sy_pt_')]") as $alias) {
        $name = (string)$alias->name;
        if (!preg_match('/^sy_pt_([a-f0-9]{16})$/D', $name) || (string)$alias->description !== 'switchyard:policy-table:v1:' . $name) continue;
        if ($restore) {
            // A restore puts the approved table set back exactly; any owned
            // alias outside it predates the rollback and must go.
            if (isset($kept[$name])) continue;
        } elseif (isset($kept[$name])) {
            continue;
        }
        unset($alias[0]);
    }
    if (count((new Alias())->performValidation()) !== 0) throw new RuntimeException('native policy table validation');
}

// policyOwnedTables lists the owned table aliases with their exact members, so
// the agent can keep what a restore must put back.
function policyOwnedTables(SimpleXMLElement $root): array {
    $tables = [];
    if (!isset($root->OPNsense->Firewall->Alias->aliases)) return $tables;
    foreach ($root->OPNsense->Firewall->Alias->aliases->xpath("./alias[starts-with(name, 'sy_pt_')]") as $alias) {
        $name = (string)$alias->name;
        if (!preg_match('/^sy_pt_([a-f0-9]{16})$/D', $name) || (string)$alias->description !== 'switchyard:policy-table:v1:' . $name) continue;
        $members = preg_split('/\s+/', trim((string)$alias->content), -1, PREG_SPLIT_NO_EMPTY);
        $tables[$name] = ['name' => $name, 'members' => $members];
    }
    ksort($tables, SORT_STRING);
    return array_values($tables);
}

// policyRestoreTableAliases puts the owned table aliases back exactly as the
// agent recorded them before the change: it removes every owned alias outside
// the list and sets the listed ones to their recorded members.
function policyRestoreTableAliases(SimpleXMLElement $root, array $tables): void {
    if (!array_is_list($tables) || count($tables) > 64) throw new RuntimeException('invalid table batch');
    new Alias();
    $parent = $root->OPNsense->Firewall->Alias->aliases;
    $keep = [];
    foreach ($tables as $table) {
        if (array_keys($table) !== ['name', 'members'] || !preg_match('/^sy_pt_([a-f0-9]{16})$/D', $table['name'])
            || !is_array($table['members']) || count($table['members']) > 65536) throw new RuntimeException('invalid policy table identity');
        foreach ($table['members'] as $member) if (!is_string($member) || $member === '') throw new RuntimeException('invalid policy table members');
        $keep[$table['name']] = $table['members'];
    }
    foreach ($parent->xpath("./alias[starts-with(name, 'sy_pt_')]") as $alias) {
        $name = (string)$alias->name;
        if (!preg_match('/^sy_pt_([a-f0-9]{16})$/D', $name) || (string)$alias->description !== 'switchyard:policy-table:v1:' . $name) continue;
        if (isset($keep[$name])) continue;
        unset($alias[0]);
    }
    foreach ($keep as $name => $members) {
        $description = 'switchyard:policy-table:v1:' . $name;
        $digest = hash('sha256', 'switchyard:policy-table-uuid:v1:' . $name);
        $uuid = substr($digest, 0, 8) . '-' . substr($digest, 8, 4) . '-5' . substr($digest, 13, 3)
            . '-a' . substr($digest, 17, 3) . '-' . substr($digest, 20, 12);
        $existing = $parent->xpath("./alias[name='$name' or @uuid='$uuid']");
        if (count($existing) > 1) throw new RuntimeException('policy table identity in use');
        if (count($existing) === 1) {
            if ((string)$existing[0]['uuid'] !== $uuid || (string)$existing[0]->description !== $description) throw new RuntimeException('policy table identity in use');
            $existing[0]->content = implode(' ', $members);
            continue;
        }
        $row = $parent->addChild('alias');
        $row->addAttribute('uuid', $uuid);
        foreach (['name'=>$name, 'description'=>$description, 'enabled'=>'1', 'type'=>'network', 'content'=>implode(' ', $members)] as $k=>$v) $row->addChild($k, $v);
    }
    if (count((new Alias())->performValidation()) !== 0) throw new RuntimeException('native policy table validation');
}

function policyDNSAliases(SimpleXMLElement $root, array $aliases, bool $restore): void {
    if ($aliases === []) return;
    if (count($aliases) > 8 || !array_is_list($aliases)) throw new RuntimeException('invalid DNS alias batch');
    new Alias(); // Hydrate the native alias container before editing exact rows.
    $parent = $root->OPNsense->Firewall->Alias->aliases;
    $last = '';
    foreach ($aliases as $alias) {
        if (array_keys($alias) !== ['name', 'description', 'expire']
            || !preg_match('/^sy_dns_([a-f0-9]{24})$/D', $alias['name'], $short)
            || !preg_match('/^switchyard:dns-alias:v1:([a-f0-9]{64})$/D', $alias['description'], $full)
            || $short[1] !== substr($full[1], 0, 24) || strcmp($alias['name'], $last) <= 0
            || !is_int($alias['expire']) || $alias['expire'] < 60 || $alias['expire'] > 86400) {
            throw new RuntimeException('invalid DNS alias identity');
        }
        $last = $alias['name'];
        $digest = hash('sha256', 'switchyard:dns-alias-uuid:v1:' . $full[1]);
        $uuid = substr($digest, 0, 8) . '-' . substr($digest, 8, 4) . '-5' . substr($digest, 13, 3)
            . '-a' . substr($digest, 17, 3) . '-' . substr($digest, 20, 12);
        $existing = $parent->xpath("./alias[name='{$alias['name']}' or @uuid='$uuid']");
        if ($restore) {
            if (count($existing) === 0) continue;
            if (count($existing) !== 1 || (string)$existing[0]['uuid'] !== $uuid
                || (string)$existing[0]->name !== $alias['name'] || (string)$existing[0]->description !== $alias['description']
                || (string)$existing[0]->type !== 'external' || (string)$existing[0]->enabled !== '1'
                || (string)$existing[0]->content !== '' || (string)$existing[0]->expire !== (string)$alias['expire']) {
                throw new RuntimeException('DNS alias changed before rollback');
            }
            unset($existing[0][0]);
        } else {
            if (count($existing) !== 0) throw new RuntimeException('DNS alias identity in use');
            $row = $parent->addChild('alias');
            $row->addAttribute('uuid', $uuid);
            foreach (['name'=>$alias['name'], 'description'=>$alias['description'], 'enabled'=>'1', 'type'=>'external', 'expire'=>(string)$alias['expire']] as $k=>$v) {
                $row->addChild($k, $v);
            }
        }
    }
    if (count((new Alias())->performValidation()) !== 0) throw new RuntimeException('native DNS alias validation');
}

function policyRun(array $request): array {
    if (!isset($request['program']['model']['lease']['id'])) throw new RuntimeException('missing lease');
    $program = $request['program']; $model = $program['model']; $lease = $model['lease']['id']; $anchor = $model['lease']['anchorUuid'];
    if (!preg_match('/^[a-zA-Z0-9_-]{1,64}$/D', $lease) || !preg_match('/^[a-f0-9-]{36}$/D', $anchor) || $program['schemaVersion'] !== 'switchyard.opnsense-policy.v2') throw new RuntimeException('invalid lease');
    $config = Config::getInstance(); $config->lock();
    try {
        $root = $config->object();
        // Hydrate the native model structure without persisting defaults.
        $filter = new Filter();
        if (!isset($root->OPNsense->Firewall->Filter->rules)) $root->OPNsense->Firewall->Filter->addChild('rules');
        $original = policyRows($root, $lease); $external = policyExternal($root, $lease);
        if ($request['operation'] === 'register') {
            if (count($original) !== 0) return ['status' => 'already-registered'];
            $collision = $root->xpath("./OPNsense/Firewall/Filter/rules/rule[@uuid='$anchor']"); if (count($collision) !== 0) throw new RuntimeException('UUID collision');
            $source = $model['sources'][0]; $row = $root->OPNsense->Firewall->Filter->rules->addChild('rule'); $row->addAttribute('uuid', $anchor);
            foreach (['description'=>'switchyard:' . $lease . ':lease','sequence'=>(string)$model['lease']['sequence'],'enabled'=>'0','action'=>'block','quick'=>'1','interface'=>$source['interfaceKey'],'interfacenot'=>'0','direction'=>'in','ipprotocol'=>'inet','protocol'=>'any','source_net'=>$source['source'],'source_not'=>'0','destination_net'=>'any','destination_not'=>'0','statetype'=>'none'] as $k=>$v) $row->$k=$v;
            if (count((new Filter())->performValidation()) !== 0) throw new RuntimeException('native lease validation');
            $config->save(); return ['status'=>'registered'];
        }
        if (count($original) === 0) throw new RuntimeException('lease not registered');
        if ($request['operation'] === 'read') return ['status'=>'observed','rows'=>$original,'groupSha256'=>policyDigest($original),'externalSha256'=>$external,'tables'=>policyOwnedTables($root)];
        if (!hash_equals($request['externalSha256'], $external) || !in_array(policyDigest($original), $request['allowedGroupSha256'], true)) throw new RuntimeException('external configuration changed');
        if ($request['operation'] === 'restore') {
            $candidate = $request['restoreRows']; policyReplace($root, $lease, $candidate);
            if (count((new Filter())->performValidation()) !== 0) throw new RuntimeException('restore validation');
            policyDNSAliases($root, $request['dnsAliases'] ?? [], true);
            if (isset($request['restoreTables'])) {
                policyRestoreTableAliases($root, $request['restoreTables']);
            } else {
                policyTableAliases($root, $request['policyTables'] ?? [], true);
                policyPruneTableAliases($root, $request['policyTables'] ?? [], true);
            }
        } else {
            policyDNSAliases($root, $request['dnsAliases'] ?? [], false);
            policyTableAliases($root, $request['policyTables'] ?? [], false);
            policyPruneTableAliases($root, $request['policyTables'] ?? [], false);
            $candidate = policyCandidate($root, $request, $original);
        }
        if ($request['operation'] === 'prepare') return ['status'=>'prepared','groupSha256'=>policyDigest($candidate)];
        if (!in_array($request['operation'], ['write','restore'], true)) throw new RuntimeException('unknown operation');
        policyReplace($root, $lease, $candidate); $config->save(); return ['status'=>'saved','groupSha256'=>policyDigest($candidate)];
    } finally { $config->unlock(); }
}
try {
    $version = trim((string)shell_exec('/usr/local/sbin/opnsense-version'));
    if (PHP_SAPI !== 'cli' || PHP_OS_FAMILY !== 'BSD' || trim((string)shell_exec('/usr/bin/id -u')) !== '0' || !in_array($version, ['OPNsense 26.1.11 (amd64)', 'OPNsense 26.1.11_10 (amd64)'], true)) throw new RuntimeException('unsupported platform: detected ' . ($version !== '' ? $version : 'unknown version') . '; supported OPNsense 26.1.11 / 26.1.11_10 (amd64); see docs/zh-CN/compatibility.md#固件升级与回退');
    require_once('/usr/local/opnsense/mvc/script/load_phalcon.php');
    if (($argv[1] ?? '') === 'request' && preg_match('/^[a-f0-9]{48}$/D', $argv[2] ?? '')) {
        $file = '/conf/switchyard/gateway-request-' . $argv[2] . '.json'; $stat = lstat($file);
        if (!$stat || !is_file($file) || is_link($file) || $stat['uid'] !== 0 || ($stat['mode'] & 0777) !== 0600 || $stat['size'] > 4 * 1024 * 1024) throw new RuntimeException('invalid private request');
        $raw = file_get_contents($file);
    } elseif (($argv[1] ?? '') === 'stdin') $raw = stream_get_contents(STDIN, 4 * 1024 * 1024 + 1);
    else throw new RuntimeException('invalid entry point');
    if (!is_string($raw) || strlen($raw) > 4 * 1024 * 1024) throw new RuntimeException('request too large');
    $result = policyRun(json_decode($raw, true, 24, JSON_THROW_ON_ERROR));
} catch (Throwable $error) { $result = ['status'=>'conflict','reason'=>$error->getMessage()]; }
echo json_encode($result, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR), PHP_EOL;
exit(in_array($result['status'], ['registered','already-registered','observed','prepared','saved'], true) ? 0 : 1);
