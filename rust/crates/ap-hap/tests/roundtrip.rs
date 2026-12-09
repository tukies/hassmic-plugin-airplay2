//! Full client <-> server runs: transient setup, PIN setup + verify, failures, then the encrypted channel.

use ap_hap::client::{ClientError, ClientStep, ControllerKeys, PairSetupClient, PairVerifyClient};
use ap_hap::tlv8::{self, errors, types};
use ap_hap::{Controller, Identity, PairOutcome, PairSetup, PairVerify, SecureChannel};

fn send(step: ClientStep) -> Vec<u8> {
    match step {
        ClientStep::Send(b) => b,
        other => panic!("expected a message to send, got {other:?}"),
    }
}

fn exchange_channels(server_secret: &[u8], client_secret: &[u8]) {
    let mut rx = SecureChannel::new(server_secret);
    let mut tx = SecureChannel::control_sender(client_secret);
    let req = b"SETUP rtsp://10.0.0.2/1 RTSP/1.0\r\nCSeq: 3\r\nContent-Length: 0\r\n\r\n";
    let mut wire = tx.encrypt(req);
    assert_eq!(rx.decrypt(&mut wire).unwrap(), req);
    let resp = vec![b'r'; 5000];
    let mut wire = rx.encrypt(&resp);
    assert_eq!(tx.decrypt(&mut wire).unwrap(), resp);

    let mut ev_rx = SecureChannel::events(server_secret);
    let mut ev_tx = SecureChannel::events_sender(client_secret);
    let mut wire = ev_rx.encrypt(b"event");
    assert_eq!(ev_tx.decrypt(&mut wire).unwrap(), b"event");
    let mut wire = ev_tx.encrypt(b"reply");
    assert_eq!(ev_rx.decrypt(&mut wire).unwrap(), b"reply");
}

#[test]
fn transient_setup() {
    let id = Identity::generate();
    let mut server = PairSetup::new();
    let mut client = PairSetupClient::transient();

    let m1 = client.start().unwrap();
    assert_eq!(tlv8::get(&tlv8::decode(&m1).unwrap(), types::FLAGS), Some(&[0x10u8][..]));
    let (m2, out) = server.handle(&id, &m1).unwrap();
    assert_eq!(out, PairOutcome::Continue);
    let m3 = send(client.handle(&m2).unwrap());
    let (m4, out) = server.handle(&id, &m3).unwrap();
    let server_secret = match out {
        PairOutcome::Done { shared_secret, transient: true } => shared_secret,
        other => panic!("{other:?}"),
    };
    assert_eq!(server_secret.len(), 64);
    let client_secret = match client.handle(&m4).unwrap() {
        ClientStep::TransientDone { shared_secret } => shared_secret,
        other => panic!("{other:?}"),
    };
    assert_eq!(server_secret, client_secret);
    exchange_channels(&server_secret, &client_secret);

    // the setup is over: more M3/M5 are out of sequence
    assert!(server.handle(&id, &m3).is_err());
}

#[test]
fn pin_setup_then_verify() {
    let id = Identity::generate();
    let keys = ControllerKeys::generate("8F3C6A1E-0D4B-4E8A-9C1F-2B7D5E6A4C3B").unwrap();

    let mut server = PairSetup::new();
    let mut client = PairSetupClient::with_pin("3939", keys.clone());
    let m1 = client.start().unwrap();
    assert!(tlv8::get(&tlv8::decode(&m1).unwrap(), types::FLAGS).is_none());
    let (m2, out) = server.handle(&id, &m1).unwrap();
    assert_eq!(out, PairOutcome::Continue);
    let m3 = send(client.handle(&m2).unwrap());
    let (m4, out) = server.handle(&id, &m3).unwrap();
    assert_eq!(out, PairOutcome::Continue);
    let m5 = send(client.handle(&m4).unwrap());
    let (m6, out) = server.handle(&id, &m5).unwrap();
    let controller = match out {
        PairOutcome::Paired(c) => c,
        other => panic!("{other:?}"),
    };
    assert_eq!(controller, Controller { id: keys.id.clone(), ltpk: keys.public_key() });
    match client.handle(&m6).unwrap() {
        ClientStep::Paired { accessory_id, accessory_ltpk } => {
            assert_eq!(accessory_id, id.device_id);
            assert_eq!(accessory_ltpk, id.public_key());
        }
        other => panic!("{other:?}"),
    }

    // pair-verify, with both sides checking signatures
    for strict in [true, false] {
        let mut server = if strict { PairVerify::with_controllers(vec![controller.clone()]) } else { PairVerify::new() };
        let mut client = PairVerifyClient::new(keys.clone(), Some(id.public_key()));
        let m1 = client.start().unwrap();
        let (m2, out) = server.handle(&id, &m1).unwrap();
        assert_eq!(out, PairOutcome::Continue);
        let m3 = send(client.handle(&m2).unwrap());
        let (m4, out) = server.handle(&id, &m3).unwrap();
        let server_secret = match out {
            PairOutcome::Done { shared_secret, transient: false } => shared_secret,
            other => panic!("{other:?}"),
        };
        let client_secret = match client.handle(&m4).unwrap() {
            ClientStep::Verified { shared_secret } => shared_secret,
            other => panic!("{other:?}"),
        };
        assert_eq!(server_secret.len(), 32);
        assert_eq!(server_secret, client_secret);
        exchange_channels(&server_secret, &client_secret);
    }
}

#[test]
fn custom_pin() {
    let id = Identity::generate();
    let keys = ControllerKeys::generate("ctrl").unwrap();
    let mut server = PairSetup::with_pin("1234");
    let mut client = PairSetupClient::with_pin("1234", keys);
    let (m2, _) = server.handle(&id, &client.start().unwrap()).unwrap();
    let (m4, _) = server.handle(&id, &send(client.handle(&m2).unwrap())).unwrap();
    let (m6, out) = server.handle(&id, &send(client.handle(&m4).unwrap())).unwrap();
    assert!(matches!(out, PairOutcome::Paired(_)));
    assert!(matches!(client.handle(&m6).unwrap(), ClientStep::Paired { .. }));
}

#[test]
fn wrong_pin_is_an_auth_failure_and_setup_can_restart() {
    let id = Identity::generate();
    let mut server = PairSetup::new();
    let mut client = PairSetupClient::with_pin("0000", ControllerKeys::generate("c").unwrap());
    let (m2, _) = server.handle(&id, &client.start().unwrap()).unwrap();
    let m3 = send(client.handle(&m2).unwrap());
    let (m4, out) = server.handle(&id, &m3).unwrap();
    assert_eq!(out, PairOutcome::AuthFailed);
    let items = tlv8::decode(&m4).unwrap();
    assert_eq!(tlv8::get(&items, types::STATE), Some(&[4u8][..]));
    assert_eq!(tlv8::get(&items, types::ERROR), Some(&[errors::AUTHENTICATION][..]));
    assert_eq!(client.handle(&m4), Err(ClientError::Rejected(errors::AUTHENTICATION)));
    // after a failure the server wants a new M1
    assert!(server.handle(&id, &m3).is_err());

    let mut client = PairSetupClient::transient();
    let (m2, _) = server.handle(&id, &client.start().unwrap()).unwrap();
    let (_, out) = server.handle(&id, &send(client.handle(&m2).unwrap())).unwrap();
    assert!(matches!(out, PairOutcome::Done { transient: true, .. }));
}

#[test]
fn tampered_m5_is_rejected() {
    let id = Identity::generate();
    let mut server = PairSetup::new();
    let mut client = PairSetupClient::with_pin("3939", ControllerKeys::generate("c").unwrap());
    let (m2, _) = server.handle(&id, &client.start().unwrap()).unwrap();
    let (m4, _) = server.handle(&id, &send(client.handle(&m2).unwrap())).unwrap();
    let m5 = send(client.handle(&m4).unwrap());
    let mut items = tlv8::decode(&m5).unwrap();
    for (t, v) in items.iter_mut() {
        if *t == types::ENCRYPTED_DATA {
            v[0] ^= 1;
        }
    }
    let tampered: Vec<(u8, &[u8])> = items.iter().map(|(t, v)| (*t, v.as_slice())).collect();
    let (m6, out) = server.handle(&id, &tlv8::encode(&tampered)).unwrap();
    assert_eq!(out, PairOutcome::AuthFailed);
    assert_eq!(tlv8::get(&tlv8::decode(&m6).unwrap(), types::ERROR), Some(&[errors::AUTHENTICATION][..]));
}

#[test]
fn verify_rejects_unknown_or_forged_controller() {
    let id = Identity::generate();
    let known = ControllerKeys::from_seed("known", [1; 32]);
    let forger = ControllerKeys::from_seed("known", [2; 32]); // same id, different key
    let stranger = ControllerKeys::from_seed("stranger", [3; 32]);
    let list = vec![Controller { id: known.id.clone(), ltpk: known.public_key() }];

    for keys in [forger, stranger] {
        let mut server = PairVerify::with_controllers(list.clone());
        let mut client = PairVerifyClient::new(keys, Some(id.public_key()));
        let (m2, _) = server.handle(&id, &client.start().unwrap()).unwrap();
        let (m4, out) = server.handle(&id, &send(client.handle(&m2).unwrap())).unwrap();
        assert_eq!(out, PairOutcome::AuthFailed);
        assert_eq!(client.handle(&m4), Err(ClientError::Rejected(errors::AUTHENTICATION)));
    }
}

#[test]
fn client_detects_wrong_accessory_key() {
    let id = Identity::generate();
    let other = Identity::generate();
    let mut server = PairVerify::new();
    let mut client = PairVerifyClient::new(ControllerKeys::from_seed("c", [5; 32]), Some(other.public_key()));
    let (m2, _) = server.handle(&id, &client.start().unwrap()).unwrap();
    assert_eq!(client.handle(&m2), Err(ClientError::BadServerSignature));
}

#[test]
fn identity_survives_storage_for_verify() {
    let id = Identity::generate();
    let stored = Identity::from_bytes(&id.to_bytes()).unwrap();
    let mut server = PairVerify::new();
    let mut client = PairVerifyClient::new(ControllerKeys::from_seed("c", [5; 32]), Some(id.public_key()));
    let (m2, _) = server.handle(&stored, &client.start().unwrap()).unwrap();
    let (m4, out) = server.handle(&stored, &send(client.handle(&m2).unwrap())).unwrap();
    assert!(matches!(out, PairOutcome::Done { .. }));
    assert!(matches!(client.handle(&m4).unwrap(), ClientStep::Verified { .. }));
}

#[test]
fn malformed_bodies_never_panic() {
    let id = Identity::generate();
    let mut x: u32 = 0x1234_5678;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        x
    };
    for i in 0..120u32 {
        let len = (next() % 600) as usize;
        let mut body: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        // often make it look like a real message
        if i % 2 == 0 && body.len() >= 3 {
            body[0] = types::STATE;
            body[1] = 1;
            body[2] = [1, 3, 5][(next() % 3) as usize];
        }
        let mut ps = PairSetup::new();
        if i % 4 == 0 {
            // put the server at M2 so that M3 bodies reach the SRP code
            let _ = ps.handle(&id, &tlv8::encode(&[(types::STATE, &[1]), (types::METHOD, &[0])]));
        }
        let _ = ps.handle(&id, &body);
        let mut pv = PairVerify::with_controllers(vec![]);
        let _ = pv.handle(&id, &body);
        let mut ch = SecureChannel::new(&body);
        let _ = ch.decrypt(&mut body.clone());
    }
}
