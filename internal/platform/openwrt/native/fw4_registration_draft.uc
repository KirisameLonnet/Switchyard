import { fdopen } from 'fs';
import { connect, error } from 'ubus';

const input = json(fdopen(0, 'r').read('all'));
const bus = connect(null, 1);
if (bus == null)
	exit(1);

const session = bus.call('session', 'create', { timeout: 8 });
if (session == null || type(session.ubus_rpc_session) != 'string')
	exit(1);

const id = session.ubus_rpc_session;
const request = { config: 'firewall', ubus_rpc_session: id };
let staged;
try {
	bus.call('session', 'grant', {
		ubus_rpc_session: id,
		scope: 'uci',
		objects: [ [ 'firewall', 'read' ], [ 'firewall', 'write' ] ]
	});
	if (error(true) != null)
		die('native UCI draft scope could not be granted');
	const baseline = bus.call('uci', 'get', request);
	if (baseline == null || type(baseline.values) != 'object')
		die('native UCI draft could not be read');

	for (let section in input) {
		if (exists(baseline.values, section.name))
			die('native UCI draft contains a reserved section');
		const add = bus.call('uci', 'add', {
			...request,
			type: 'include',
			name: section.name,
			values: section.values
		});
		if (add == null || add.section != section.name)
			die('native UCI draft declaration was rejected');
	}
	staged = bus.call('uci', 'get', request);
}
catch (err) {
	staged = null;
}

bus.call('session', 'destroy', { ubus_rpc_session: id });
if (error(true) != null || staged == null)
	exit(1);
printf('%.J', staged);
