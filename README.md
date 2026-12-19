# wwand-simauth

A modem's SIM as an authentication token for another host, as a
[wwand](https://github.com/ddimension/wwand) plugin.

An IMS UE that runs somewhere else — an Asterisk host doing VoWiFi through
the operator's ePDG, say — needs two things from the card and nothing more:
who it is, and the AKA run. This plugin offers exactly those, as the ubus
object `wwand.simauth`, reachable over HTTPS through uhttpd and rpcd. It
gives no raw APDU access: a client that may authenticate with the card cannot
read or write anything else on it. The modem keeps its data connection.

Not meant for upstream OpenWrt; it lives beside wwand like wwand-ipa and
wwand-qlog.

## What pure VoWiFi needs, and why that is all

- **ePDG and NAI** follow from the IMSI and the MNC length:
  `epdg.epc.mnc<MNC>.mcc<MCC>.pub.3gppnetwork.org` (TS 23.003 19.4.2.9) and
  `0<IMSI>@nai.epc.mnc<MNC>.mcc<MCC>.3gppnetwork.org` (19.3.2). The MNC length
  is on the card (EF_AD, TS 31.102 4.2.18), not in the IMSI.
- **EAP-AKA** towards an untrusted ePDG (TS 33.402 8.2) and IMS-AKA in the
  SIP REGISTER are plain AKA: RES, CK, IK, or AUTS on a sync failure. EAP-AKA'
  is not used there.
- **+sip.instance** takes the IMEI where there is one (TS 24.229 5.1.1.2.1);
  a UE without one uses a UUID URN.
- Network changes do not matter: the ePDG is the home network's. A card
  change does, and is announced (`changed`, below).

## Interface (`wwand.simauth`)

| Method | Arguments | Answer |
|---|---|---|
| `list` | — | `modems: [ { modem, iccid, present, state, generation } ]`, only the modems this login may use |
| `identity` | `modem` | `imsi`, `iccid`, `mnc_digits` (2/3, null if EF_AD is unreadable), `imei` (null without), `generation` |
| `aka` | `modem`, `rand`, `autn` (32 hex digits each) | `res`, `ck`, `ik` (hex), `generation` — or `sync: true`, `auts` |

Every answer has `ok`. Errors (`ok: false`, `error`):

| `error` | Meaning |
|---|---|
| `invalid_challenge` | rand/autn not 16 bytes as hex |
| `no_such_modem` | no such modem section |
| `not_allowed` | this login is not in the modem's `simauth_user` list |
| `no_modem` | the modem is not there (unplugged, resetting) |
| `no_card` | no readable card in it |
| `card_lent` | the card is lent to another modem (wwand-rsim) |
| `mac` | the card refused AUTN (wrong network key, or a forged challenge) |
| `busy` | two runs already wait for this card; `retry_after_ms` |
| `rate_limited` | more than 10 AKA runs in 60 s on this card; `retry_after_ms` |
| `sim_transport` | the card or the modem answered nothing usable, or not within 8 s |

**Event `changed`** `{ modem, what: [ 'card' | 'gone' | 'lent' ], iccid,
generation }`: the card became readable or another one is in (`card`), the
modem or its card went away (`gone`), the card was lent (`lent`). Checked on
wwand's 10 s tick. `generation` only grows, across a wwand restart too (it
starts at the daemon's start time); compare it with the last one seen. A
wwand restart ends every subscription (the object goes away and comes back):
reconnect when the stream ends.

### How a run uses the card

Each AKA is open / AUTHENTICATE / close on a logical channel of its own,
through wwand's APDU path (MBIM UICC, QMI UIM, AT, or MANAGE CHANNEL by hand
over QMI Send APDU on a modem without logical-channel messages, such as the
Huawei E392). The modem's own session on the basic channel is not touched, and
a client that goes away mid-run leaves no channel open. On an MBIM modem that
opens no channel, the modem's own AKA (MBIM Auth) is used instead, in the same
answer shape.

One run per card at a time, two more may wait. A client gets its answer
within 8 s; the run itself may finish later (its channel still has to be
closed), and the next one starts only then.

The keys are secrets: nothing logs them, nor the IMSI in full.

## Setup on the router

1. Install `wwand-simauth` (it pulls in `wwand`), and `uhttpd-mod-ubus` with
   TLS (`uhttpd` with its own certificate: the client pins its fingerprint).
2. Allow the login on the modem, in `/etc/config/network`:

       config wwand_modem 'wwmodem1'
           ...
           list simauth_user 'asterisk'

   A modem without the entry is not reachable for any login.
3. Create the rpcd login in `/etc/config/rpcd`, with the ACL group this
   package ships (`/usr/share/rpcd/acl.d/wwand-simauth.json`: `wwand.simauth`
   with `list`, `identity`, `aka` and `:subscribe`, nothing else):

       config login
           option username 'asterisk'
           option password '$p$asterisk'    # the system user's password, or a crypt hash
           list read 'wwand-simauth'

   then `/etc/init.d/rpcd reload`.

## Client side

- Log in: `session login { username, password, timeout }` over
  `POST /ubus` (JSON-RPC). rpcd puts no upper limit on `timeout`, and every
  call renews the session (rpcd session.c, 28faf640).
- Call: `call [ <sid>, "wwand.simauth", "aka", { modem, rand, autn } ]`.
- Events: `GET /ubus/subscribe/wwand.simauth` with
  `Authorization: Bearer <sid>` — an event stream. uhttpd checks the session
  only when the stream opens: log in again before the session would expire,
  and reopen the stream when it ends.

## Tests

    sh tests/run_tests.sh

Host tests against a stand-in card: the APDUs, the answer parsing, the
allowlist, the queue and its timeouts, the change events.

Hardware: J3455 with a Quectel RM500Q over QMI (2026-12-19): `identity`
(MNC length from EF_AD), `aka` with a dummy challenge (the card answered MAC
failure in 0.28 s, the data connection stayed up), a login without an entry
refused, the same over uhttpd's JSON-RPC, and the event stream opened (and
refused for an unknown session).

## License

GPL-2.0-only
