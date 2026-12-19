// wwand-simauth host tests: the plugin against a stand-in card and daemon.

'use strict';

import { eq, ok, done } from './lib/check.uc';

let mod = loadfile(sourcepath(0, true) + '/../plugins/simauth.uc')();
let T = mod._t;

const RAND = '00112233445566778899aabbccddeeff';
const AUTN = 'ffeeddccbbaa99887766554433221100';
const RES = '0102030405060708';

let rep = (h, n) => { let s = ''; for (let i = 0; i < n; i++) s += h; return s; };
let ck = rep('c1', 16), ik = rep('a5', 16), auts = rep('5a', 14);

// ---- pure helpers ----------------------------------------------------------

eq(T.cla(0), 0, 'cla: basic channel');
eq(T.cla(3), 3, 'cla: channel 3 in the low bits');
eq(T.cla(4), 0x40, 'cla: channel 4 in a further interindustry CLA');
eq(T.cla(20), null, 'cla: no channel 20');
eq(T.authenticate_apdu(1, RAND, AUTN), '0188008122' + '10' + RAND + '10' + AUTN + '00', 'AUTHENTICATE: P2 81, L RAND L AUTN, Le 00');
eq(T.followup(1, '01880081', '6135'), '01c0000035', 'followup: 61xx -> GET RESPONSE on the channel');
eq(T.followup(1, '01b0000004', '6c02'), '01b0000002', 'followup: 6Cxx -> again with Le xx');
eq(T.followup(1, 'x', '9000'), null, 'followup: 9000 is final');

let ans = 'db08' + RES + '10' + ck + '10' + ik;
eq(T.parse_authenticate(ans, '9000'), { res: RES, ck: ck, ik: ik }, 'parse: success');
eq(T.parse_authenticate('dc0e' + auts, '9000'), { sync: true, auts: auts }, 'parse: sync failure');
eq(T.parse_authenticate('', '9862'), { error: 'mac' }, 'parse: MAC failure');
eq(T.parse_authenticate('db04', '9000')?.error, 'sim_transport', 'parse: short answer');
eq(T.mnc_digits_of('00000003'), 3, 'EF_AD: 3-digit MNC');
eq(T.mnc_digits_of('00000102'), 2, 'EF_AD: 2-digit MNC, other bits ignored');
eq(T.mnc_digits_of('000000'), null, 'EF_AD: too short');
eq(T.lent_hold('rsim: its card is lent to wwmodem2'), true, 'lent: lent');
eq(T.lent_hold('rsim: it is the SIM sponsor of wwmodem2'), true, 'lent: sponsor');
eq(T.lent_hold('rsim: waiting for the remote SIM'), false, 'lent: own remote card is not lent');
eq(T.allowed({ simauth_user: [ 'asterisk' ] }, { session: true, user: 'asterisk' }), true, 'allowed: listed login');
eq(T.allowed({ simauth_user: 'asterisk' }, { session: true, user: 'other' }), false, 'allowed: other login');
eq(T.allowed({}, { session: true, user: null }), false, 'allowed: unknown session');
eq(T.allowed({}, { session: false, user: null }), true, 'allowed: local ubus call');

// ---- the plugin against a stand-in card ------------------------------------

let mk = (o) => {
	o ??= {};
	let world = {
		modem: { info: { iccid: '89490200001234567890', imsi: '262011234567890', imei: '356566810004580' } },
		ext: { simauth_user: [ 'asterisk' ] },
		hold: null,
		open: [], sent: [], closed: [], notes: [],
		card: o.card ?? ((apdu) => {
			if (match(apdu, /^0[0-3]a40004026fad$/)) return '9000';
			if (match(apdu, /^0[0-3]b0000004$/)) return '00000003' + '9000';
			if (match(apdu, /^0[0-3]880081/)) return '6116';
			if (match(apdu, /^0[0-3]c0000016$/)) return ans + '9000';
			return '6d00';
		}),
		defer: o.defer ?? false,
		pending: [], timers: [],
	};
	let deps = {
		log: () => null,
		now: () => world.t ?? 1000,
		modem_of: (ref) => ref == 'm0' ? { modem: world.modem, ext: world.ext } : null,
		radio_hold: () => world.hold,
		modem_apdu: (ref, op, a, cb) => {
			let run = () => {
				if (op == 'open') { push(world.open, a.aid); return o.open_fail ? cb({ error: 'sim_transport', detail: 'no logical channel' }) : cb(null, { channel: 1 }); }
				if (op == 'send') { push(world.sent, a.apdu); return cb(null, { response: world.card(a.apdu) }); }
				if (op == 'close') { push(world.closed, a.channel); return cb(null, {}); }
			};
			if (world.defer && op == 'open') push(world.pending, run);
			else if (o.silent && op == 'open') return;
			else if (o.twice && op == 'send') { run(); run(); }
			else if (o.throw_send && op == 'send') die('transport broke');
			else run();
		},
		modem_sim_auth: o.sim_auth,
		ubus_notify: (obj, ev, data) => { push(world.notes, [ obj, ev, data ]); return true; },
		timer: (ms, fn) => { let t; t = { fn: fn, cancelled: false }; t.cancel = () => (t.cancelled = true); push(world.timers, t); return t; },
	};
	world.inst = mod.create(deps);
	world.m = world.inst.ubus['wwand.simauth'];
	world.call = (m, args, ctx) => {
		let got = [];
		world.m[m].call(args, ctx ?? { session: true, user: 'asterisk' }, (e, r) => push(got, [ e, r ]));
		return got;
	};
	return world;
};

{
	let w = mk();
	w.inst.tick('m0', w.ext);
	let r = w.call('identity', { modem: 'm0' });
	eq(r, [ [ null, { imsi: '262011234567890', iccid: '89490200001234567890', mnc_digits: 3, imei: '356566810004580', generation: 1000 } ] ],
		'identity: IMSI, ICCID, MNC length from EF_AD, IMEI');
	eq([ length(w.open), length(w.closed) ], [ 1, 1 ], 'identity: EF_AD read on a channel that is closed again');
	w.call('identity', { modem: 'm0' });
	eq(length(w.open), 1, 'identity: EF_AD read once per card');

	r = w.call('aka', { modem: 'm0', rand: uc(RAND), autn: AUTN });
	eq(r, [ [ null, { res: RES, ck: ck, ik: ik, generation: 1000 } ] ], 'aka: RES/CK/IK after a GET RESPONSE');
	eq(w.open[1], 'a0000000871002', 'aka: the USIM on a channel of its own');
	eq(length(w.closed), 2, 'aka: channel closed');

	eq(w.call('aka', { modem: 'm0', rand: 'xx', autn: AUTN })[0][0].error, 'invalid_challenge', 'aka: bad RAND refused');
	eq(w.call('aka', { modem: 'm0', rand: RAND, autn: AUTN }, { session: true, user: 'mallory' })[0][0].error, 'not_allowed',
		'aka: a login not in simauth_user is refused');
	eq(w.call('aka', { modem: 'm9', rand: RAND, autn: AUTN })[0][0].error, 'no_such_modem', 'aka: unknown modem');
	eq(w.call('list', {}, { session: true, user: 'mallory' }), [ [ null, { modems: [] } ] ], 'list: nothing for a login without an entry');
	eq(w.call('list', {})[0][1].modems[0], { modem: 'm0', iccid: '89490200001234567890', present: true, state: 'ready', generation: 1000 },
		'list: the modem for its login');
}

// sync failure and MAC failure; the channel closes on every path
{
	let w = mk({ card: (a) => match(a, /880081/) ? 'dc0e' + auts + '9000' : '9000' });
	eq(w.call('aka', { modem: 'm0', rand: RAND, autn: AUTN })[0], [ null, { sync: true, auts: auts, generation: 1000 } ], 'aka: AUTS');
	w = mk({ card: (a) => '9862' });
	eq(w.call('aka', { modem: 'm0', rand: RAND, autn: AUTN })[0], [ { error: 'mac' }, null ], 'aka: MAC failure');
	eq(length(w.closed), 1, 'aka: channel closed after a failure');
}

// card states
{
	let w = mk();
	w.hold = 'rsim: its card is lent to wwmodem2';
	eq(w.call('aka', { modem: 'm0', rand: RAND, autn: AUTN })[0][0].error, 'card_lent', 'aka: lent card');
	w.hold = null;
	w.modem.info.imsi = null;
	eq(w.call('identity', { modem: 'm0' })[0][0].error, 'no_card', 'identity: no card');
	w.modem = null;
	eq(w.call('aka', { modem: 'm0', rand: RAND, autn: AUTN })[0][0].error, 'no_modem', 'aka: modem gone');
}

// queue and rate limit
{
	let w = mk({ defer: true });
	let got = [];
	for (let i = 0; i < 4; i++)
		w.m.aka.call({ modem: 'm0', rand: RAND, autn: AUTN }, { session: false }, (e, r) => push(got, e?.error ?? 'ok'));
	eq(got, [ 'busy' ], 'queue: one running, two waiting, the fourth busy');
	eq(length(w.pending), 1, 'queue: one run at a time');
	while (length(w.pending))
		shift(w.pending)();
	eq(got, [ 'busy', 'ok', 'ok', 'ok' ], 'queue: the waiting ones run in turn');

	w = mk();
	w.t = 1000;
	let errs = [];
	for (let i = 0; i < 11; i++)
		w.m.aka.call({ modem: 'm0', rand: RAND, autn: AUTN }, { session: false }, (e, r) => push(errs, e));
	eq([ errs[9], errs[10]?.error, errs[10]?.retry_after_ms ], [ null, 'rate_limited', 60000 ], 'rate: the 11th in a minute refused, with retry_after_ms');
	w.t = 1061;
	let late = w.call('aka', { modem: 'm0', rand: RAND, autn: AUTN }, { session: false });
	eq(late[0][0], null, 'rate: allowed again after the window');
}

// MBIM: no APDU channel opens -> the modem's own AKA, in the same shape
{
	let asked = [];
	let w = mk({ open_fail: true, sim_auth: (ref, p, cb) => { push(asked, p.type); cb(null, { res: uc(RES), ck: ck, ik: ik }); } });
	eq(w.call('aka', { modem: 'm0', rand: RAND, autn: AUTN })[0], [ null, { res: RES, ck: ck, ik: ik, generation: 1000 } ],
		'aka: the modem\'s own AKA when no channel opens');
	eq(asked, [ 'aka' ], 'aka: plain AKA asked of the modem');
	w = mk({ open_fail: true, sim_auth: (ref, p, cb) => cb(null, { error: 'amf' }) });
	eq(w.call('aka', { modem: 'm0', rand: RAND, autn: AUTN })[0][0].error, 'sim_transport', 'aka: the modem\'s amf answer is an error');
	w = mk({ open_fail: true });
	eq(w.call('aka', { modem: 'm0', rand: RAND, autn: AUTN })[0][0].error, 'sim_transport', 'aka: no channel, no modem AKA -> sim_transport');
}

// a transport that never answers: the client is answered after the answer
// timeout, the queue is freed only by the run timeout; a late transport: the
// client is answered in time, the next run waits until the late one closed
{
	let w = mk({ silent: true });
	let got = [];
	w.m.aka.call({ modem: 'm0', rand: RAND, autn: AUTN }, { session: false }, (e, r) => push(got, e?.error));
	w.m.aka.call({ modem: 'm0', rand: RAND, autn: AUTN }, { session: false }, (e, r) => push(got, e?.error));
	eq([ got, length(w.timers) ], [ [], 2 ], 'watchdog: nothing answered yet, two timers');
	w.timers[0].fn();
	eq([ got, length(w.timers) ], [ [ 'sim_transport' ], 2 ], 'watchdog: client answered, the next run still waits');
	w.timers[1].fn();
	eq(length(w.timers), 4, 'watchdog: the run timeout freed the queue, the next run started');

	w = mk({ defer: true });
	got = [];
	w.m.aka.call({ modem: 'm0', rand: RAND, autn: AUTN }, { session: false }, (e, r) => push(got, e?.error ?? 'ok'));
	w.m.aka.call({ modem: 'm0', rand: RAND, autn: AUTN }, { session: false }, (e, r) => push(got, e?.error ?? 'ok'));
	w.timers[0].fn();
	eq([ got, length(w.pending) ], [ [ 'sim_transport' ], 1 ], 'late: answered in time, the second run not started');
	shift(w.pending)();
	eq([ got, length(w.closed), length(w.pending) ], [ [ 'sim_transport' ], 1, 1 ],
		'late: the late run closed its channel, answered nobody twice, and only then the second started');
	shift(w.pending)();
	eq(got, [ 'sim_transport', 'ok' ], 'late: the second run answered');

	w = mk({ twice: true });
	let r = w.call('aka', { modem: 'm0', rand: RAND, autn: AUTN });
	eq([ length(r), length(w.closed) ], [ 1, 1 ], 'twice: one answer, one close');
	ok(w.timers[0].cancelled, 'twice: the watchdog cancelled');

	w = mk({ throw_send: true });
	r = w.call('aka', { modem: 'm0', rand: RAND, autn: AUTN });
	eq([ r[0][0]?.error, length(w.closed) ], [ 'sim_transport', 1 ], 'throw: answered, channel closed');
}

// change events
{
	let w = mk();
	w.inst.tick('m0', w.ext);
	eq(w.notes, [], 'changed: nothing on the first look');
	w.modem.info.iccid = '89490200009999999999';
	w.inst.tick('m0', w.ext);
	eq(w.notes[0], [ 'wwand.simauth', 'changed', { modem: 'm0', what: [ 'card' ], iccid: '89490200009999999999', generation: 1001 } ],
		'changed: another card -> card, generation 2');
	let saved = w.modem;
	w.modem = null;
	w.inst.tick('m0', w.ext);
	eq(w.notes[1][2].what, [ 'gone' ], 'changed: modem gone');
	w.modem = saved;
	w.inst.tick('m0', w.ext);
	eq([ w.notes[2][2].what, w.notes[2][2].generation ], [ [ 'card' ], 1003 ], 'changed: back -> card');
	w.inst.tick('m0', w.ext);
	eq(length(w.notes), 3, 'changed: nothing while nothing changes');
}

done('test_simauth');
