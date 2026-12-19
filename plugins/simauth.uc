// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 André Valentin <avalentin@marcant.net>
// wwand-simauth: a modem's SIM as an authentication token for another host.
//
// An IMS UE that runs elsewhere (an Asterisk host doing VoWiFi through the
// operator's ePDG) needs the card for two things only: who it is (IMSI, and
// the MNC length to build the NAI and the ePDG name from it, TS 23.003
// 19.3.2 / 19.4.2.9) and the AKA run (USIM AUTHENTICATE, TS 31.102 7.1.2).
// This plugin offers exactly that, as ubus object `wwand.simauth`, and no
// raw APDU access: a client that may authenticate with the card cannot read
// or write anything else on it.
//
//   list {}                       -> { modems: [ { modem, iccid, present, state,
//                                    generation } ] } (the modems wwand runs;
//                                    seen from the first tick on)
//   identity { modem }            -> { imsi, iccid, mnc_digits, imei, generation }
//   aka { modem, rand, autn }     -> { res, ck, ik, generation }
//                                    | { sync: true, auts, generation }
//   event `changed`               { modem, what: [ 'card' | 'gone' | 'lent' ],
//                                   iccid, generation }
//
// Errors: invalid_challenge, no_such_modem, not_allowed, no_modem, no_card,
// card_lent, mac (the card refused AUTN), busy / rate_limited (with
// retry_after_ms), sim_transport (the card answered nothing usable).
//
// Who may use a modem: an rpcd login named in its `list simauth_user`
// (wwand_modem section). A call without a session is a local ubus call and
// passes — ubusd's own ACL decides who may make those. A login without an
// entry gets nothing, and `list` shows it only the modems it may use.
//
// Every AKA is open / AUTHENTICATE / close on a logical channel of its own
// (wwand's modem_apdu: MBIM UICC, QMI UIM, AT, or MANAGE CHANNEL by hand over
// QMI Send APDU on a modem without logical-channel messages), so the modem's
// own session on the basic channel is not touched and a client that goes
// away mid-run leaves no channel open. The keys in the answer are secrets:
// nothing here logs them, nor the IMSI in full.

'use strict';

import * as uloop from 'uloop';

// partial AIDs (ISO 7816-4 selection by the first bytes of the DF name);
// RID A000000087 = 3GPP, application code 1002 = USIM (ETSI TS 101 220 Annex E)
const AID_USIM = 'a0000000871002';

// one AKA runs per card; this many more may wait for it. A VoWiFi client
// re-authenticates rarely (IKE rekey, SIP re-REGISTER); more than two waiting
// means a client in a loop, and the ePDG's EAP timeout (a few seconds) would
// be missed anyway behind a longer queue.
const QUEUE_MAX = 2;

// rate limit per card: AKA runs in a sliding window. Generous for a real UE
// (two per registration at most), tight enough that a runaway client cannot
// keep the card busy for the modem.
const RATE_MAX = 10;
const RATE_WINDOW_S = 60;

// how long a client should wait before asking again when the queue is full
const BUSY_RETRY_MS = 1000;

// T=0 follow-ups (61xx, 6Cxx) per command before giving up
const FOLLOWUP_MAX = 4;

// how long a client waits for a card run (open, a few APDUs, close) before
// it is answered sim_transport: an ePDG waits a few seconds for the EAP
// answer, so a later answer is of no use to it. The run itself goes on —
// its channel is still to be closed, and the next run must not use the card
// alongside it — and the queue moves on only when it has ended.
const ANSWER_TIMEOUT_MS = 8000;

// ...unless it never ends: wwand's own requests time out well before this
// (its APDU and AT requests answer within seconds), so a run still open now
// means a transport that dropped its callback, and the card's queue is
// freed rather than blocked for good
const RUN_TIMEOUT_MS = 60000;

// cb wrapped so it runs once: a transport that answers twice must not
// close a channel twice or answer the client twice
function once(cb)
{
	let fired = false;
	return (...a) => {
		if (fired)
			return;
		fired = true;
		cb(...a);
	};
}

function lc_hex(v, len)
{
	return (type(v) == 'string' && length(v) == 2 * len && !match(v, /[^0-9a-fA-F]/)) ? lc(v) : null;
}

// ISO 7816-4 5.4.1: channels 0-3 in the low bits of a first interindustry
// CLA, 4-19 in a further interindustry CLA (0x40 | ch - 4)
function cla(channel)
{
	channel = +(channel ?? 0);
	if (channel < 0 || channel > 19)
		return null;
	return channel < 4 ? channel : (0x40 | (channel - 4));
}

function split_sw(resp)
{
	resp = lc(resp ?? '');
	if (length(resp) < 4 || length(resp) % 2 || match(resp, /[^0-9a-f]/))
		return null;
	return { data: substr(resp, 0, length(resp) - 4), sw: substr(resp, -4) };
}

// the next APDU for a T=0 procedure answer, or null when the answer is final:
// 61xx = xx bytes ready (GET RESPONSE), 6Cxx = wrong Le, send again with xx
function followup(channel, last, sw)
{
	let sw1 = substr(sw, 0, 2), sw2 = substr(sw, 2, 2);

	if (sw1 == '61')
		return sprintf('%02xc00000%s', cla(channel), sw2);
	if (sw1 == '6c')
		return substr(last, 0, length(last) - 2) + sw2;
	return null;
}

// AUTHENTICATE, P2 0x81 = 3G security context (TS 31.102 7.1.2.1),
// data = L RAND || L AUTN, Le 00
function authenticate_apdu(channel, rand, autn)
{
	return sprintf('%02x880081%02x10%s10%s00', cla(channel), 2 + 32, rand, autn);
}

// the AUTHENTICATE answer (TS 31.102 7.1.2.1), all hex:
//   DB L RES L CK L IK [L Kc] -> { res, ck, ik }
//   DC L AUTS                 -> { sync: true, auts }
//   SW 9862                   -> { error: 'mac' } (AUTN's MAC is wrong)
function parse_authenticate(data, sw)
{
	if (sw == '9862')
		return { error: 'mac' };
	if (sw != '9000')
		return { error: 'sim_transport', detail: 'AUTHENTICATE answered ' + sw };

	let off = 2;
	let take = () => {
		if (off + 2 > length(data))
			return null;
		let n = hex(substr(data, off, 2));
		if (off + 2 + 2 * n > length(data))
			return null;
		let v = substr(data, off + 2, 2 * n);
		off += 2 + 2 * n;
		return v;
	};

	let tag = substr(data, 0, 2);

	if (tag == 'dc') {
		let auts = take();
		return (auts != null && length(auts) == 28) ? { sync: true, auts: auts }
			: { error: 'sim_transport', detail: 'short AUTS' };
	}

	if (tag != 'db')
		return { error: 'sim_transport', detail: 'unexpected tag ' + tag };

	let res = take(), ck = take(), ik = take();

	if (res == null || length(res) < 8 || length(res) > 32 || length(ck) != 32 || length(ik) != 32)
		return { error: 'sim_transport', detail: 'short answer' };

	return { res: res, ck: ck, ik: ik };
}

// EF_AD (TS 31.102 4.2.18): byte 4, low nibble = the MNC's length
function mnc_digits_of(ad)
{
	if (length(ad ?? '') < 8)
		return null;
	let n = hex(substr(ad, 6, 2)) & 0x0F;
	return (n == 2 || n == 3) ? n : null;
}

// the IMSI with all but the PLMN part hidden, for the log
function masked(imsi)
{
	return length(imsi ?? '') > 6 ? substr(imsi, 0, 5) + '…' : '?';
}

// a hold that means another modem uses this card now (wwand-rsim radio_hold:
// lent, being handed back, or set up as another modem's SIM source)
function lent_hold(reason)
{
	return type(reason) == 'string' && match(reason, /^rsim: .*(lent to|handed back|SIM sponsor)/) != null;
}

function users_of(ext)
{
	let u = ext?.simauth_user;

	if (type(u) == 'string')
		return length(u) ? [ u ] : [];
	return (type(u) == 'array') ? u : [];
}

function allowed(ext, ctx)
{
	if (!ctx?.session)
		return true;
	return ctx.user != null && index(users_of(ext), ctx.user) >= 0;
}

return {
	name: 'simauth',

	// the pure helpers, for the host tests (a plugin is a plain script and
	// cannot export)
	_t: { cla, split_sw, followup, authenticate_apdu, parse_authenticate, mnc_digits_of, lent_hold, allowed },
	options: [ 'simauth_user' ],

	create: function(deps) {
		let log = deps.log ?? (() => null);
		let now = deps.now ?? (() => time());
		let timer = deps.timer ?? ((ms, fn) => uloop.timer(ms, fn));

		// per modem: { gen, snap, queue: [ fn ], running, runs: [ t ], ad: { iccid, digits } }
		let st = {};
		// generation: starts at the daemon's start time and counts up, so it
		// only grows across a wwand restart too (a client compares it with
		// the last one it saw; a restart also ends every subscription, as
		// the object goes away and comes back)
		let gen0 = now();
		let state = (ref) => (st[ref] ??= { gen: gen0, snap: null, queue: [], running: false, runs: [], epoch: 0 });

		let ext_of = (ref) => deps.modem_of(ref)?.ext ?? {};

		// where the card stands: an error, or null and the modem
		let card_problem = (ref) => {
			let e = deps.modem_of(ref);

			if (!e)
				return { error: 'no_such_modem' };
			if (!e.modem)
				return { error: 'no_modem', detail: 'the modem is not there (unplugged, resetting, waiting for hotplug)' };
			if (lent_hold(deps.radio_hold ? deps.radio_hold(ref) : null))
				return { error: 'card_lent', detail: 'the card is lent to another modem' };
			if (!length(e.modem.info?.iccid ?? '') || !length(e.modem.info?.imsi ?? ''))
				return { error: 'no_card', detail: 'no card readable in this modem' };
			return null;
		};

		let gate = (args, ctx, cb) => {
			let ref = args?.modem ?? '';
			let e = deps.modem_of(ref);

			if (!e) {
				cb({ error: 'no_such_modem', modem: ref });
				return null;
			}
			if (!allowed(e.ext, ctx)) {
				cb({ error: 'not_allowed', detail: 'this login is not in the modem\'s simauth_user list' });
				return null;
			}
			return ref;
		};

		// the card's snapshot for the change events
		let snapshot = (ref) => {
			let p = card_problem(ref);

			if (p?.error == 'no_modem' || p?.error == 'no_card')
				return { kind: 'gone' };
			if (p?.error == 'card_lent')
				return { kind: 'lent' };
			if (p)
				return null;

			let i = deps.modem_of(ref).modem.info;
			return { kind: 'card', iccid: i.iccid, imsi: i.imsi };
		};

		// one APDU and its T=0 follow-ups; cb(err, { data, sw })
		let transceive = (ref, ch, apdu, cb) => {
			let rounds = 0, step;
			cb = once(cb);

			// a run the queue gave up on (RUN_TIMEOUT_MS) sends nothing more
			// but its close: the next run owns the card now
			let ep = state(ref).epoch;

			step = (cmd) => deps.modem_apdu(ref, 'send', { channel: ch, apdu: cmd }, once((err, r) => {
				if (err)
					return cb({ error: 'sim_transport', detail: err.detail ?? err.error ?? err });

				let s = split_sw(r?.response);

				if (!s)
					return cb({ error: 'sim_transport', detail: 'no status word' });

				let next = followup(ch, cmd, s.sw);

				if (next && state(ref).epoch != ep)
					return cb({ error: 'sim_transport', detail: 'abandoned' });
				if (next && ++rounds <= FOLLOWUP_MAX)
					return step(next);

				cb(null, s);
			}));

			step(apdu);
		};

		// open the USIM on a channel of its own, run fn(ch, done), close it
		// on every path; cb(err, res)
		let with_usim = (ref, fn, cb) => {
			cb = once(cb);

			deps.modem_apdu(ref, 'open', { aid: AID_USIM }, once((err, r) => {
				if (err || r?.channel == null)
					return cb({ error: 'sim_transport', detail: 'cannot open the USIM: ' + (err?.detail ?? err?.error ?? 'no channel') });

				let ch = r.channel;

				// closed exactly once, whatever fn does: answers, answers
				// twice, or throws
				let close = once((e, res) => {
					let closed = once((ce) => {
						if (ce)
							log('warn', sprintf('simauth: %s: closing channel %d failed (%s)', ref, ch, ce.detail ?? ce.error ?? ce));
						cb(e, res);
					});

					try { deps.modem_apdu(ref, 'close', { channel: ch }, closed); }
					catch (x) { closed({ error: 'sim_transport', detail: sprintf('%s', x) }); }
				});

				try { fn(ch, close); }
				catch (x) { close({ error: 'sim_transport', detail: sprintf('%s', x) }, null); }
			}));
		};

		// queued per card: one run at a time, QUEUE_MAX waiting
		// counted: an AKA run (rate-limited); an identity read is queued
		// but not counted
		let enqueue = (ref, job, cb, counted) => {
			let s = state(ref);

			if (s.running && length(s.queue) >= QUEUE_MAX)
				return cb({ error: 'busy', detail: 'card runs queued for this card', retry_after_ms: BUSY_RETRY_MS });

			let t = now();
			s.runs = filter(s.runs, (x) => x > t - RATE_WINDOW_S);

			if (counted && length(s.runs) >= RATE_MAX)
				return cb({ error: 'rate_limited', detail: sprintf('more than %d AKA runs in %d s', RATE_MAX, RATE_WINDOW_S),
					retry_after_ms: (s.runs[0] + RATE_WINDOW_S - t) * 1000 });

			if (counted)
				push(s.runs, t);

			let next;
			next = () => {
				if (!length(s.queue)) {
					s.running = false;
					return;
				}
				s.running = true;
				shift(s.queue)();
			};

			push(s.queue, () => {
				let answer_wd = null, run_wd = null;

				let answer = once((e, r) => {
					try { cb(e, r); } catch (x) { log('warn', sprintf('simauth: answer failed (%s)', x)); }
				});

				// the run has ended (its channel is closed): the next may start
				let release = once(() => {
					answer_wd?.cancel();
					run_wd?.cancel();
					next();
				});

				let finish = once((e, r) => {
					answer(e, r);
					release();
				});

				try {
					answer_wd = timer(ANSWER_TIMEOUT_MS, () => {
						log('warn', sprintf('simauth: %s: the card did not answer within %d ms', ref, ANSWER_TIMEOUT_MS));
						answer({ error: 'sim_transport', detail: 'the card did not answer in time' }, null);
					});

					run_wd = timer(RUN_TIMEOUT_MS, () => {
						log('err', sprintf('simauth: %s: a card run never ended; freeing the queue', ref));
						s.epoch++;
						answer({ error: 'sim_transport', detail: 'the card did not answer in time' }, null);
						release();
					});

					job(finish);
				}
				catch (x) { finish({ error: 'sim_transport', detail: sprintf('%s', x) }, null); }
			});

			if (!s.running)
				next();
		};

		// the MNC length, read once per card (it is on the card, not in the
		// IMSI: 3-digit MNCs exist within a country that mostly has 2)
		let mnc_digits = (ref, iccid, cb) => {
			let s = state(ref);

			if (s.ad?.iccid == iccid)
				return cb(s.ad.digits);

			enqueue(ref, (fin) => with_usim(ref, (ch, done) => {
				// SELECT EF_AD by file id under the current ADF, then READ BINARY 4
				transceive(ref, ch, sprintf('%02xa40004026fad', cla(ch)), (e, r) => {
					if (e || r.sw != '9000')
						return done(null, null);
					transceive(ref, ch, sprintf('%02xb0000004', cla(ch)), (e2, r2) =>
						done(null, (!e2 && r2.sw == '9000') ? mnc_digits_of(r2.data) : null));
				});
			}, fin), (e, d) => {
				if (d != null)
					s.ad = { iccid: iccid, digits: d };
				cb(d);
			}, false);
		};

		let aka_on_card = (ref, rand, autn, cb) => with_usim(ref, (ch, done) =>
			transceive(ref, ch, authenticate_apdu(ch, rand, autn), (e, r) => {
				if (e)
					return done(e, null);
				let p = parse_authenticate(r.data, r.sw);
				done(p.error ? p : null, p.error ? null : p);
			}), cb);

		// the modem's own AKA (MBIM Auth service) where no APDU channel
		// opens; answers in the same shape
		let aka_by_modem = (ref, rand, autn, cb) => deps.modem_sim_auth(ref, { type: 'aka', rand: rand, autn: autn }, (e, r) => {
			let fail = e ?? (r?.error ? r : null);

			if (fail)
				return cb(fail.error == 'mac' ? { error: 'mac' } : { error: 'sim_transport', detail: fail.detail ?? fail.error }, null);
			let hexlen = (v, lo, hi) => type(v) == 'string' && !match(v, /[^0-9a-fA-F]/) &&
				length(v) >= lo && length(v) <= hi && !(length(v) % 2);

			if (r?.sync)
				return hexlen(r.auts, 28, 28) ? cb(null, { sync: true, auts: lc(r.auts) })
					: cb({ error: 'sim_transport', detail: 'the modem answered no AUTS' }, null);
			if (!hexlen(r?.res, 8, 32) || !hexlen(r?.ck, 32, 32) || !hexlen(r?.ik, 32, 32))
				return cb({ error: 'sim_transport', detail: 'the modem answered no RES/CK/IK' }, null);
			cb(null, { res: lc(r.res), ck: lc(r.ck), ik: lc(r.ik) });
		});

		let methods = {
			list: {
				args: {},
				call: (args, ctx, cb) => {
					let out = [];
					for (let ref in sort(keys(st))) {
						let e = deps.modem_of(ref);
						if (!e || !allowed(e.ext, ctx))
							continue;
						let p = card_problem(ref);
						push(out, { modem: ref, iccid: p ? null : e.modem.info.iccid, present: !p,
							state: p?.error ?? 'ready', generation: state(ref).gen });
					}
					cb(null, { modems: out });
				},
			},

			identity: {
				args: { modem: '' },
				call: (args, ctx, cb) => {
					let ref = gate(args, ctx, cb);
					if (ref == null)
						return;
					let p = card_problem(ref);
					if (p)
						return cb(p);
					let i = deps.modem_of(ref).modem.info;
					mnc_digits(ref, i.iccid, (d) => cb(null, { imsi: i.imsi, iccid: i.iccid, mnc_digits: d,
						imei: length(i.imei ?? '') ? i.imei : null, generation: state(ref).gen }));
				},
			},

			aka: {
				args: { modem: '', rand: '', autn: '' },
				call: (args, ctx, cb) => {
					let ref = gate(args, ctx, cb);
					if (ref == null)
						return;
					let rand = lc_hex(args.rand, 16), autn = lc_hex(args.autn, 16);
					if (!rand || !autn)
						return cb({ error: 'invalid_challenge', detail: 'rand and autn are 16 bytes each, as 32 hex digits' });
					let p = card_problem(ref);
					if (p)
						return cb(p);

					enqueue(ref, (done) => {
						// the card may have gone while this waited
						let p2 = card_problem(ref);
						if (p2)
							return done(p2, null);
						aka_on_card(ref, rand, autn, (e, r) => {
							if (e && match(e.detail ?? '', /^cannot open the USIM/) && deps.modem_sim_auth)
								return aka_by_modem(ref, rand, autn, (e2, r2) =>
									done(e2, e2 ? null : { ...r2, generation: state(ref).gen }));
							if (e && e.error != 'mac')
								log('warn', sprintf('simauth: %s (%s): AKA failed: %s', ref,
									masked(deps.modem_of(ref)?.modem?.info?.imsi), e.detail ?? e.error));
							done(e, e ? null : { ...r, generation: state(ref).gen });
						});
					}, cb, true);
				},
			},
		};

		return {
			ubus: { 'wwand.simauth': methods },

			// the change events: compared every tick (10 s), a change sent
			// at once with a new generation
			tick: (ref, ext) => {
				let s = state(ref);
				let n = snapshot(ref);

				if (n == null)
					return;

				let o = s.snap;
				s.snap = n;

				if (o == null || (o.kind == n.kind && o.iccid == n.iccid && o.imsi == n.imsi))
					return;

				s.gen++;
				delete s.ad;
				log('info', sprintf('simauth: %s: %s (generation %d)', ref,
					{ card: 'card readable', gone: 'modem or card gone', lent: 'card lent' }[n.kind], s.gen));

				if (deps.ubus_notify)
					deps.ubus_notify('wwand.simauth', 'changed', { modem: ref, what: [ n.kind ],
						iccid: n.iccid ?? null, generation: s.gen });
			},

		};
	},
};
