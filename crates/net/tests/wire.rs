//! The wire, against a fake meshly-web.
//!
//! [`Fake`] is a real HTTP/1.1 listener on `127.0.0.1:0` serving the five endpoints the client uses,
//! with a session cookie the client can earn, restore and drop. The tests drive the real
//! `Client` — its thread, its runtime, its jar — so what is checked is the contract and not a mock
//! of it: the browser handoff really opens a loopback connection, the exchange really sets a cookie,
//! and the cookie is what makes the next `get-session` answer with an account.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use meshly_net::{ApiError, Client, Endpoint, ReportedGroup, SignInPhase};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream as AsyncStream};

/// The NodeID the fake devices and grants carry (canonical 64-character lowercase hex).
const NODE_ID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
/// The session cookie a successful exchange sets.
const SESSION: &str = "better-auth.session_token=sess-1";

#[test]
fn sign_in_lands_the_session_cookie_and_the_lists() {
    let fake = Fake::start();
    let mut client = signed_in_client(&fake, "good");

    let account = client
        .session()
        .account()
        .expect("the probe reported an account");
    assert_eq!(account.name, "Ada");
    assert_eq!(account.email, "ada@example.com");

    let services = client.services();
    assert_eq!(services.len(), 1);
    assert_eq!(services[0].service, "web");
    assert_eq!(services[0].kind, "tcp");
    assert_eq!(services[0].device_id, "dev-1");
    assert_eq!(services[0].device_name, "macbook");
    assert_eq!(services[0].target_node_id, NODE_ID);
    assert_eq!(services[0].expires_at, None);

    let devices = client.devices();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].name, "my-macbook");
    assert_eq!(devices[0].node_id, NODE_ID);
    assert_eq!(devices[0].created_at, 1_765_000_000_000);
    assert_eq!(devices[0].last_seen_at, None);

    // The app persists this header in the keychain; a launch hands it back with `restore_cookie`.
    let cookie = take_cookie(&mut client).expect("the exchange left a cookie to persist");
    assert!(cookie.contains(SESSION), "{cookie}");

    // The exchange carried the token, and every request carried the origin better-auth checks.
    let requests = fake.requests();
    let exchange = requests
        .iter()
        .find(|row| row.path == "/api/auth/handoff/exchange")
        .expect("the handoff token was exchanged");
    assert_eq!(exchange.method, "POST");
    assert!(exchange.body.contains("\"good\""), "{}", exchange.body);
    let base = fake.base();
    for row in &requests {
        assert_eq!(
            row.origin.as_deref(),
            Some(base.as_str()),
            "{} {} lost its Origin",
            row.method,
            row.path
        );
    }
}

#[test]
fn a_self_hosted_client_sends_no_request_at_all() {
    let fake = Fake::start();
    let mut client = Client::new(Endpoint::new(fake.base()));
    // What a launch in self-hosted mode does before anything else.
    client.set_enabled(false);
    client.refresh();
    client.sign_in();
    client.restore_cookie(SESSION);
    client.register("macbook", NODE_ID);
    client.mint_token(NODE_ID);
    client.sign_out();
    // Give a request every chance to appear before concluding there was none: the thread, if one
    // had been created at all, would have answered by now.
    for _ in 0..50 {
        client.poll();
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        fake.requests().is_empty(),
        "self-hosted mode made {} official request(s): {:?}",
        fake.requests().len(),
        fake.requests().iter().map(|r| r.path.clone()).collect::<Vec<_>>()
    );
    assert!(client.session().account().is_none());
    assert!(client.devices().is_empty());

    // Switching back to official is what makes the first request happen, and only then.
    client.set_enabled(true);
    client.refresh();
    let deadline = Instant::now() + Duration::from_secs(15);
    while fake.requests().is_empty() {
        client.poll();
        assert!(
            Instant::now() < deadline,
            "official mode never probed the session"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn sign_out_drops_the_cookie_and_the_rows() {
    let fake = Fake::start();
    let mut client = signed_in_client(&fake, "good");
    let cookie = take_cookie(&mut client).expect("signed in");
    assert!(!client.services().is_empty());

    client.sign_out();
    wait_for(
        &mut client,
        |client| !client.session().signed_in() && client.services().is_empty(),
        "sign-out",
    );

    assert_eq!(
        client.devices().len(),
        0,
        "the devices list went with the session"
    );
    assert_eq!(
        take_cookie_event(&mut client),
        Some(None),
        "the app is told to forget the stored cookie"
    );
    assert!(
        fake.requests()
            .iter()
            .any(|row| row.path == "/api/auth/sign-out"),
        "the server was told too"
    );

    // A cookie that is no longer in the jar cannot sign back in: this is the jar, not a token file.
    client.restore_cookie(cookie);
    wait_for(
        &mut client,
        |client| !client.session().signed_in(),
        "restore",
    );
    assert!(
        client.services().is_empty(),
        "a dead cookie brings back no rows"
    );
}

#[test]
fn a_restored_cookie_signs_back_in_without_a_browser() {
    let fake = Fake::start();
    let mut client = signed_in_client(&fake, "good");
    let cookie = take_cookie(&mut client).expect("signed in");

    // A second launch: a fresh client, the same persisted cookie, no browser involved.
    let mut relaunched = Client::new(Endpoint::new(fake.base()));
    relaunched.restore_cookie(cookie);
    wait_for(
        &mut relaunched,
        |client| client.session().signed_in(),
        "restored session",
    );
    assert_eq!(
        relaunched
            .session()
            .account()
            .map(|account| account.email.as_str()),
        Some("ada@example.com")
    );
    assert_eq!(
        relaunched.services().len(),
        1,
        "a restored session fetches the lists too"
    );
}

#[test]
fn register_answers_with_the_id_and_a_refusal() {
    let fake = Fake::start();
    let mut client = signed_in_client(&fake, "good");

    client.register("second-mac", NODE_ID);
    wait_for(
        &mut client,
        |client| client.registered().is_some(),
        "registration",
    );
    assert_eq!(client.take_registered().as_deref(), Some("dev-2"));

    client.register("again", "dup");
    wait_for(
        &mut client,
        |client| client.error().is_some(),
        "the refusal",
    );
    assert_eq!(
        client.error(),
        Some(&ApiError::Refused {
            status: 409,
            reason: "duplicate-iroh-node-id".into()
        })
    );
}

#[test]
fn a_dead_handoff_token_leaves_a_phase_the_ui_can_explain() {
    let fake = Fake::start();
    let mut client = Client::new(Endpoint::new(fake.base()));
    client.opener(browser(fake.base(), "bad"));

    client.sign_in();
    wait_for(
        &mut client,
        |client| matches!(client.sign_in_phase(), SignInPhase::Failed(_)),
        "the failure",
    );
    assert!(!client.session().signed_in());
    assert_eq!(
        client.take_cookie(),
        None,
        "a refused exchange leaves no cookie"
    );
}

#[test]
fn changing_the_endpoint_drops_the_cookie() {
    let fake = Fake::start();
    let mut client = signed_in_client(&fake, "good");
    assert!(client.session().signed_in());
    let _ = take_cookie(&mut client);

    client.set_endpoint(Endpoint::new(fake.base()));
    wait_for(
        &mut client,
        |client| !client.session().signed_in(),
        "the dropped session",
    );
    assert_eq!(
        take_cookie_event(&mut client),
        Some(None),
        "a cookie for one origin is not for another"
    );
    assert!(client.services().is_empty());
}

#[test]
fn a_browser_that_never_comes_back_is_still_a_reported_failure() {
    let fake = Fake::start();
    let mut client = Client::new(Endpoint::new(fake.base()));
    // The opener records the URL and does nothing: no browser, no callback. Rather than waiting the
    // real 60 seconds, this test only asserts the phase reached `Waiting` with a usable URL.
    let seen = Arc::new(Mutex::new(None::<String>));
    let recorded = Arc::clone(&seen);
    client.opener(move |url| *recorded.lock().unwrap() = Some(url.to_owned()));

    client.sign_in();
    wait_for(
        &mut client,
        |client| matches!(client.sign_in_phase(), SignInPhase::Waiting { .. }),
        "the wait",
    );
    let url = seen
        .lock()
        .unwrap()
        .clone()
        .expect("the opener received the login URL");
    assert!(url.starts_with(&fake.base()), "{url}");
    assert!(url.contains("client=meshly-client"), "{url}");
    assert!(url.contains("callback_port="), "{url}");

    // Cancel is the escape hatch: it lands back in `Idle` and the loopback is dropped.
    client.cancel_sign_in();
    wait_for(
        &mut client,
        |client| matches!(client.sign_in_phase(), SignInPhase::Idle),
        "the cancel",
    );
}

#[test]
fn the_handoff_rejects_a_wrong_state_and_accepts_the_matching_one() {
    let fake = Fake::start();
    let mut client = Client::new(Endpoint::new(fake.base()));
    client.opener(browser_after_stray(fake.base(), "good"));
    client.sign_in();
    wait_for(
        &mut client,
        |client| client.session().signed_in(),
        "a sign-in after a stray callback",
    );
    assert_eq!(take_cookie(&mut client).as_deref(), Some(SESSION));
}

#[test]
fn groups_are_fetched_and_a_404_degrades_to_empty() {
    let fake = Fake::start();
    let mut client = signed_in_client(&fake, "good");
    wait_for(
        &mut client,
        |client| !client.groups().is_empty(),
        "the reported groups",
    );
    let group = &client.groups()[0];
    assert_eq!(group.name, "homelab");
    assert_eq!(group.scope_key_prefix, "g1:0123456");
    assert_eq!(group.updated_at, 1_765_000_000_000);

    let old = Fake::start_with(404);
    let client = signed_in_client(&old, "good");
    assert!(
        client.error().is_none(),
        "a 404 is compatibility, not a failure"
    );
    assert!(client.groups().is_empty());
}

#[test]
fn reporting_local_groups_sends_only_name_and_prefix() {
    let fake = Fake::start();
    let mut client = signed_in_client(&fake, "good");
    let _ = take_cookie(&mut client);

    client.report_groups(vec![
        ReportedGroup {
            name: "homelab".to_owned(),
            scope_key_prefix: "g1:0123456".to_owned(),
        },
        ReportedGroup {
            name: "lab".to_owned(),
            scope_key_prefix: "g1:abcdef0".to_owned(),
        },
    ]);
    wait_for(
        &mut client,
        |_| {
            fake.requests()
                .iter()
                .any(|row| row.method == "PUT" && row.path == "/api/groups/reported")
        },
        "the local-group report",
    );
    let report = fake
        .requests()
        .into_iter()
        .find(|row| row.method == "PUT" && row.path == "/api/groups/reported")
        .expect("the report was recorded");
    assert_eq!(
        report.body,
        r#"{"groups":[{"name":"homelab","scopeKeyPrefix":"g1:0123456"},{"name":"lab","scopeKeyPrefix":"g1:abcdef0"}]}"#
    );
    assert_eq!(report.origin.as_deref(), Some(fake.base().as_str()));
    assert!(
        report
            .cookie
            .as_deref()
            .is_some_and(|cookie| cookie.contains(SESSION))
    );
    assert!(client.error().is_none());
}

/// The web caps an account at 200 reported groups: the client drops anything past the cap rather
/// than asking the server to reject the whole report.
#[test]
fn reporting_groups_is_capped_at_two_hundred() {
    let fake = Fake::start();
    let mut client = signed_in_client(&fake, "good");
    let groups: Vec<ReportedGroup> = (0..205)
        .map(|index| ReportedGroup {
            name: format!("group-{index}"),
            scope_key_prefix: "g1:0123456".to_owned(),
        })
        .collect();
    client.report_groups(groups);
    wait_for(
        &mut client,
        |_| {
            fake.requests()
                .iter()
                .any(|row| row.method == "PUT" && row.path == "/api/groups/reported")
        },
        "the capped local-group report",
    );
    let report = fake
        .requests()
        .into_iter()
        .find(|row| row.method == "PUT" && row.path == "/api/groups/reported")
        .expect("the report was recorded");
    assert_eq!(report.body.matches("\"scopeKeyPrefix\"").count(), 200);
}

/// An older deployment without `PUT /api/groups/reported` answers 404; that is compatibility,
/// not an error banner and not a lost session.
#[test]
fn reporting_local_groups_ignores_a_404_from_an_older_deployment() {
    let old = Fake::start_with(404);
    let mut client = signed_in_client(&old, "good");
    let before = old.requests().len();
    client.report_groups(vec![ReportedGroup {
        name: "homelab".to_owned(),
        scope_key_prefix: "g1:0123456".to_owned(),
    }]);
    wait_for(
        &mut client,
        |_| {
            old.requests()
                .iter()
                .skip(before)
                .any(|row| row.method == "PUT" && row.path == "/api/groups/reported")
        },
        "the report against the old deployment",
    );
    for _ in 0..10 {
        client.poll();
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(client.error().is_none(), "404 is not a failure");
    assert!(client.session().signed_in());
    assert!(!client.session_expired());
}

/// A 401 on the report is the one answer the client already knows how to handle: the session is
/// gone, and the local groups remain untouched in the app's document.
#[test]
fn a_401_on_the_group_report_ends_the_session_cleanly() {
    let fake = Fake::start();
    let mut client = signed_in_client(&fake, "good");
    client.report_groups(vec![ReportedGroup {
        name: "expired".to_owned(),
        scope_key_prefix: "g1:0123456".to_owned(),
    }]);
    wait_for(
        &mut client,
        |client| client.session_expired(),
        "the expired session",
    );
    assert!(!client.session().signed_in());
    assert!(client.error().is_none());
}

#[test]
fn minting_a_token_uses_the_node_id_and_is_cleared_by_sign_out() {
    let fake = Fake::start();
    let mut client = signed_in_client(&fake, "good");
    client.mint_token(NODE_ID);
    wait_for(
        &mut client,
        |client| client.entitlement().is_some(),
        "the entitlement",
    );
    let entitlement = client.entitlement().expect("minted");
    assert_eq!(entitlement.plan, "pro");
    assert_eq!(entitlement.node_id, NODE_ID);
    assert_eq!(entitlement.expires_at, 1765003600);

    let mint = fake
        .requests()
        .into_iter()
        .find(|request| request.path == "/api/mesh/token")
        .expect("the token request was recorded");
    assert_eq!(json_field(&mint.body, "nodeId").as_deref(), Some(NODE_ID));
    assert_eq!(mint.method, "POST");
    assert_eq!(mint.origin.as_deref(), Some(fake.base().as_str()));
    assert!(
        mint.cookie
            .as_deref()
            .is_some_and(|cookie| cookie.contains(SESSION))
    );

    client.sign_out();
    wait_for(
        &mut client,
        |client| client.entitlement().is_none(),
        "the cleared entitlement",
    );
}

/// A minted token settles the attempt: the counter the app watches moves, and nothing about the
/// session changed.
#[test]
fn a_minted_token_settles_the_attempt() {
    let fake = Fake::start();
    let mut client = signed_in_client(&fake, "good");
    let before = client.mint_settled();
    client.mint_token(NODE_ID);
    wait_for(
        &mut client,
        |client| client.mint_settled() > before,
        "the mint to settle",
    );
    assert!(client.entitlement().is_some());
    assert!(!client.session_expired());
    assert!(client.error().is_none());
}

/// A deployment with no signing key answers 503 and mints nothing — which is still a settled
/// attempt (the app starts its retry cooldown), and still not a banner.
#[test]
fn an_unconfigured_signing_key_settles_without_a_token_or_a_banner() {
    let fake = Fake::start();
    let mut client = signed_in_client(&fake, "good");
    let before = client.mint_settled();
    client.mint_token("unsigned");
    wait_for(
        &mut client,
        |client| client.mint_settled() > before,
        "the empty mint to settle",
    );
    assert!(client.entitlement().is_none());
    assert!(client.error().is_none());
    assert!(!client.session_expired());
}

/// A renewal that fails in transit leaves the token in hand alone: the engine keeps running with
/// it, nothing tells the app to wipe it, and the attempt still settles so the retry can back off.
#[test]
fn a_transient_mint_failure_keeps_the_token_it_had() {
    let fake = Fake::start();
    let mut client = signed_in_client(&fake, "good");
    client.mint_token(NODE_ID);
    wait_for(
        &mut client,
        |client| client.entitlement().is_some(),
        "the first token",
    );
    let held = client.entitlement().expect("the token").token.clone();
    // The app takes the token to persist it; a later failure must not queue another write.
    assert_eq!(client.take_entitlement_update(), Some(Some(held.clone())));
    let before = client.mint_settled();

    client.mint_token("boom");
    wait_for(
        &mut client,
        |client| client.mint_settled() > before,
        "the failed renewal to settle",
    );
    assert_eq!(
        client.entitlement().map(|row| row.token.as_str()),
        Some(held.as_str()),
        "a 500 does not take a working token away"
    );
    assert_eq!(
        client.take_entitlement_update(),
        None,
        "and nothing is queued to wipe it from the keychain"
    );
    assert!(
        client.error().is_some(),
        "the failure is still reported, so the account card can say so"
    );
    assert!(!client.session_expired());
}

/// Every way a mint can end settles exactly one attempt, and nothing else settles one: the counter
/// is what the app's retry cooldown is armed from, so a double count would be a double wait and a
/// missing one would be a mint loop.
#[test]
fn every_mint_outcome_settles_exactly_one_attempt() {
    let fake = Fake::start();
    let mut client = signed_in_client(&fake, "good");

    // 200: a token.
    let before = client.mint_settled();
    client.mint_token(NODE_ID);
    wait_for(
        &mut client,
        |client| client.mint_settled() == before + 1,
        "the delivered mint to settle once",
    );
    assert!(client.entitlement().is_some());

    // 503: no signing key. Still one settled attempt, and no banner.
    let before = client.mint_settled();
    client.mint_token("unsigned");
    wait_for(
        &mut client,
        |client| client.mint_settled() == before + 1,
        "the unconfigured mint to settle once",
    );
    assert!(client.entitlement().is_none());
    assert!(client.error().is_none());

    // 500: a transient failure. One settled attempt and one banner.
    let before = client.mint_settled();
    client.mint_token("boom");
    wait_for(
        &mut client,
        |client| client.mint_settled() == before + 1,
        "the failed mint to settle once",
    );
    assert!(client.error().is_some());

    // 401: the session is over. Still exactly one settled attempt — `SessionExpired` is a reason,
    // not a second settlement.
    let before = client.mint_settled();
    client.mint_token("expired");
    wait_for(
        &mut client,
        |client| client.session_expired() && client.mint_settled() == before + 1,
        "the 401 mint to settle once",
    );

    // And no further frame moves it: the counter only moves on a `MintSettled` event.
    let settled = client.mint_settled();
    for _ in 0..20 {
        client.poll();
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        client.mint_settled(),
        settled,
        "draining the inbox again is not another settlement"
    );
}

/// A 401 on a mint is not a transient failure: the session is over, everything it stood for is
/// dropped in one batch, and the event says what happened instead of a generic banner.
#[test]
fn an_expired_session_on_mint_clears_everything_and_says_so() {
    let fake = Fake::start();
    let mut client = signed_in_client(&fake, "good");
    assert!(!client.session_expired());
    assert!(!client.services().is_empty(), "the session had rows");

    let before = client.mint_settled();
    client.mint_token("expired");
    wait_for(
        &mut client,
        |client| client.session_expired(),
        "the expired session",
    );
    assert!(client.mint_settled() > before, "and the attempt settled");

    // The cookie is forgotten (the app erases it from the keychain), and nothing the session
    // carried is left behind.
    assert_eq!(take_cookie_event(&mut client), Some(None));
    assert!(!client.session().signed_in());
    assert!(client.entitlement().is_none());
    assert!(client.services().is_empty());
    assert!(client.devices().is_empty());
    assert!(client.groups().is_empty());
    assert!(
        client.error().is_none(),
        "an expired session is its own event, not an error banner"
    );

    // A new sign-in is the cure.
    client.sign_in();
    wait_for(
        &mut client,
        |client| client.session().signed_in(),
        "a fresh session",
    );
    assert!(!client.session_expired());
}

/// Self-hosted mode has no account, so the cached token goes with it — and coming back to official
/// mints a fresh one rather than reusing a credential nobody is signed in for.
#[test]
fn a_mode_round_trip_drops_the_cached_token_and_mints_a_fresh_one() {
    let fake = Fake::start();
    let mut client = signed_in_client(&fake, "good");
    let cookie = take_cookie(&mut client).expect("the sign-in left a cookie to persist");
    client.mint_token(NODE_ID);
    wait_for(
        &mut client,
        |client| client.entitlement().is_some(),
        "the first token",
    );

    // Official -> self-hosted: the token is dropped locally and queued for erasure from the
    // keychain, in the same call that turns the account service off.
    client.set_enabled(false);
    assert!(
        client.entitlement().is_none(),
        "the mirror is cleared before the thread even answers"
    );
    assert_eq!(
        client.take_entitlement_update(),
        Some(None),
        "and the app is told to erase the keychain entry"
    );

    // Self-hosted -> official: the app restores the cookie it kept, and the next mint is a real
    // request rather than a cached token handed back.
    client.set_enabled(true);
    client.restore_cookie(cookie);
    wait_for(
        &mut client,
        |client| client.session().signed_in(),
        "the restored session",
    );
    assert!(
        client.entitlement().is_none(),
        "nothing came back by itself"
    );
    let before = client.mint_settled();
    client.mint_token(NODE_ID);
    wait_for(
        &mut client,
        |client| client.mint_settled() == before + 1,
        "the fresh mint to settle",
    );
    assert!(
        client.entitlement().is_some(),
        "a new token was minted after the round trip"
    );
}

/// A rename updates the row the server keeps, and the client reports it and then re-reads the
/// lists: the device name a view draws, and the device name on the services it shares, come from
/// one answer.
#[test]
fn a_rename_reaches_the_server_and_the_lists_follow() {
    let fake = Fake::start();
    let mut client = signed_in_client(&fake, "good");
    assert_eq!(client.devices()[0].name, "my-macbook");

    client.rename_device("dev-1", "  lab-box  ");
    wait_for(
        &mut client,
        |client| client.devices()[0].name == "lab-box",
        "the renamed device in a refreshed list",
    );
    assert_eq!(
        client.take_device_renamed(),
        Some(("dev-1".to_owned(), "lab-box".to_owned())),
        "the name that came back is the server's, trimmed"
    );

    let requests = fake.requests();
    let patch = requests
        .iter()
        .find(|row| row.method == "PATCH")
        .expect("the rename went out");
    assert_eq!(patch.path, "/api/devices/dev-1");
    assert!(patch.body.contains("lab-box"), "{}", patch.body);
    assert!(
        patch.cookie.as_deref().is_some_and(|c| c.contains(SESSION)),
        "the session cookie rode along"
    );
}

/// A refused name is the server's reason, not a status code: the row keeps the name it had, and
/// the refusal belongs to the Devices page rather than to the account banner every other call
/// shares.
#[test]
fn a_refused_rename_reports_the_reason_and_changes_nothing() {
    let fake = Fake::start();
    let mut client = signed_in_client(&fake, "good");

    client.rename_device("dev-1", "   ");
    wait_for(
        &mut client,
        |client| client.device_error().is_some(),
        "the refusal",
    );
    assert_eq!(
        client.device_error(),
        Some(&ApiError::Refused {
            status: 400,
            reason: "name".to_owned(),
        })
    );
    assert!(
        client.take_device_error().is_some(),
        "the Devices page is the reader that consumes it"
    );
    assert_eq!(client.device_error(), None);
    assert!(
        client.error().is_none(),
        "a device refusal is not the shared banner"
    );
    assert_eq!(client.devices()[0].name, "my-macbook");
    assert_eq!(client.take_device_renamed(), None);
    assert!(!client.session_expired());
}

/// A device that is not this account's is a 404, and the client says so without inventing a row.
#[test]
fn renaming_an_unknown_device_is_not_found() {
    let fake = Fake::start();
    let mut client = signed_in_client(&fake, "good");

    client.rename_device("dev-unknown", "whatever");
    wait_for(
        &mut client,
        |client| client.device_error().is_some(),
        "the not-found answer",
    );
    assert_eq!(
        client.device_error(),
        Some(&ApiError::Refused {
            status: 404,
            reason: "not-found".to_owned(),
        })
    );
    assert_eq!(client.take_device_renamed(), None);
}

/// A 401 on a rename means the session is over: the same teardown a failed mint does - and, unlike
/// a mint, it does not settle one, so the app's retry cooldown is not armed by it.
#[test]
fn an_expired_session_on_a_rename_clears_everything() {
    let fake = Fake::start();
    let mut client = signed_in_client(&fake, "good");
    let settled_before = client.mint_settled();

    client.rename_device("dev-expired", "lab-box");
    wait_for(
        &mut client,
        |client| client.session_expired(),
        "the expired session",
    );
    assert_eq!(take_cookie_event(&mut client), Some(None));
    assert!(!client.session().signed_in());
    assert!(client.devices().is_empty());
    assert!(client.services().is_empty());
    assert!(client.error().is_none());
    assert_eq!(
        client.take_device_error(),
        None,
        "a 401 is not a device failure"
    );
    assert_eq!(client.take_device_renamed(), None);
    assert_eq!(
        client.mint_settled(),
        settled_before,
        "a rename has nothing to do with a mint attempt"
    );
}

/// A delete removes the device and everything hanging off it; the refreshed list is what shows it,
/// and the report carries the id that went.
#[test]
fn a_delete_removes_the_device_and_the_list_follows() {
    let fake = Fake::start();
    let mut client = signed_in_client(&fake, "good");
    assert_eq!(client.devices().len(), 1);

    client.delete_device("dev-1");
    wait_for(
        &mut client,
        |client| client.devices().is_empty(),
        "the device to leave the list",
    );
    assert_eq!(client.take_device_deleted(), Some("dev-1".to_owned()));

    let requests = fake.requests();
    let delete = requests
        .iter()
        .find(|row| row.method == "DELETE")
        .expect("the delete went out");
    assert_eq!(delete.path, "/api/devices/dev-1");
}

#[test]
fn deleting_an_unknown_device_is_not_found() {
    let fake = Fake::start();
    let mut client = signed_in_client(&fake, "good");

    client.delete_device("dev-unknown");
    wait_for(
        &mut client,
        |client| client.device_error().is_some(),
        "the not-found answer",
    );
    assert_eq!(
        client.device_error(),
        Some(&ApiError::Refused {
            status: 404,
            reason: "not-found".to_owned(),
        })
    );
    assert!(client.error().is_none(), "and not the shared banner");
    assert_eq!(client.devices().len(), 1, "nothing was removed");
    assert_eq!(client.take_device_deleted(), None);
}

/// A 401 on a delete tears the session down — and leaves the mint counter alone, so a download that
/// happens to be running is not "settled" by an unrelated device call.
#[test]
fn an_expired_session_on_a_delete_clears_everything_without_settling_a_mint() {
    let fake = Fake::start();
    let mut client = signed_in_client(&fake, "good");
    let settled_before = client.mint_settled();

    client.delete_device("dev-expired");
    wait_for(
        &mut client,
        |client| client.session_expired(),
        "the expired session",
    );
    assert!(!client.session().signed_in());
    assert!(client.devices().is_empty());
    assert_eq!(client.take_device_deleted(), None);
    assert_eq!(
        client.mint_settled(),
        settled_before,
        "a 401 on a delete is not a settled mint"
    );
}

/// An id that is not one path segment is refused before anything is sent: a value from a
/// document must not be able to steer a request at another route. (`api::device_path` itself is
/// unit-tested where it lives; this is the claim that no request leaves the client.)
#[test]
fn a_device_id_that_is_not_a_path_segment_never_reaches_the_wire() {
    let fake = Fake::start();
    let mut client = signed_in_client(&fake, "good");

    client.rename_device("../admin", "lab-box");
    client.delete_device("a/b");

    // Give the thread every chance to send a mutation before concluding it sent none. Reads are
    // not counted: the sign-in flow may still have a list request in flight, and that is not what
    // this test is about.
    for _ in 0..50 {
        client.poll();
        std::thread::sleep(Duration::from_millis(10));
    }
    let mutations: Vec<String> = fake
        .requests()
        .iter()
        .filter(|row| row.method == "PATCH" || row.method == "DELETE")
        .map(|row| format!("{} {}", row.method, row.path))
        .collect();
    assert!(
        mutations.is_empty(),
        "a malformed device id reached the wire: {mutations:?}"
    );
    // The lists are still what they were: the refusals cost nothing. (That each one is reported as
    // an error is `api::device_path`'s own unit test — waiting for it here would make this test
    // depend on when the net thread happens to be scheduled, not on what was sent.)
    assert_eq!(client.devices()[0].name, "my-macbook");
}

/// A client that has really signed in through the fake: the handoff, the exchange, the probe and
/// both lists.
fn signed_in_client(fake: &Fake, token: &'static str) -> Client {
    let mut client = Client::new(Endpoint::new(fake.base()));
    client.opener(browser(fake.base(), token));
    client.sign_in();
    // All three arrive as separate events; a caller that reads them right away must not race them.
    wait_for(
        &mut client,
        |client| {
            client.session().signed_in()
                && !client.services().is_empty()
                && !client.devices().is_empty()
        },
        "sign-in, the service list and the device list",
    );
    client
}

/// Drains until the jar event arrives; `None` for "no event yet", `Some(None)` for "forget it".
fn take_cookie(client: &mut Client) -> Option<String> {
    take_cookie_event(client).flatten()
}

/// The cookie event itself, which is what the app acts on (persist or erase).
fn take_cookie_event(client: &mut Client) -> Option<Option<String>> {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        client.poll();
        if let Some(event) = client.take_cookie() {
            return Some(event);
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for a cookie event"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Polls `client` the way `AppSpec::poll` does until `ready` holds, or panics after 15 seconds.
fn wait_for(client: &mut Client, mut ready: impl FnMut(&Client) -> bool, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        client.poll();
        if ready(client) {
            return;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The "system browser": a thread that reads `callback_port` out of the login URL and lands on the
/// loopback exactly as meshly-web's `/auth/handoff/start` 302 would.
fn browser(base: String, token: &'static str) -> impl Fn(&str) + Send + Sync + 'static {
    move |url: &str| {
        let port: u16 = url
            .split("callback_port=")
            .nth(1)
            .and_then(|rest| rest.split('&').next())
            .and_then(|port| port.parse().ok())
            .unwrap_or_else(|| panic!("no callback_port in {url}"));
        let state = url
            .split("state=")
            .nth(1)
            .and_then(|rest| rest.split('&').next())
            .expect("the login URL carries a CSRF state")
            .to_owned();
        assert!(
            url.starts_with(&base),
            "the login URL is on the fake's origin: {url}"
        );
        std::thread::spawn(move || {
            // The client binds before it opens the browser, so a small delay is only politeness.
            std::thread::sleep(Duration::from_millis(50));
            let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("loopback is bound");
            write!(
                stream,
                "GET /auth/callback?token={token}&state={state} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
            )
            .expect("the callback is written");
            let mut reply = String::new();
            stream
                .read_to_string(&mut reply)
                .expect("the done page arrives");
            assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
        });
    }
}

/// Like [`browser`], but first hits the loopback with a wrong `state`, proving the server keeps
/// waiting instead of accepting the first request.
fn browser_after_stray(base: String, token: &'static str) -> impl Fn(&str) + Send + Sync + 'static {
    move |url: &str| {
        let port: u16 = url
            .split("callback_port=")
            .nth(1)
            .and_then(|rest| rest.split('&').next())
            .and_then(|port| port.parse().ok())
            .expect("callback_port");
        let state = url
            .split("state=")
            .nth(1)
            .and_then(|rest| rest.split('&').next())
            .expect("state")
            .to_owned();
        assert!(url.starts_with(&base));
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("loopback is bound");
            write!(
                stream,
                "GET /auth/callback?token=stolen&state=deadbeef HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
            )
            .expect("the stray callback is written");
            let mut reply = String::new();
            stream.read_to_string(&mut reply).expect("the 400 arrives");
            assert!(reply.starts_with("HTTP/1.1 400"), "{reply}");

            let mut stream =
                TcpStream::connect(("127.0.0.1", port)).expect("loopback is still bound");
            write!(
                stream,
                "GET /auth/callback?token={token}&state={state} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
            )
            .expect("the real callback is written");
            let mut reply = String::new();
            stream
                .read_to_string(&mut reply)
                .expect("the done page arrives");
            assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
        });
    }
}

// --- The fake meshly-web -----------------------------------------------------------------------

/// One request the fake served.
#[derive(Clone, Debug)]
struct Recorded {
    method: String,
    path: String,
    origin: Option<String>,
    cookie: Option<String>,
    body: String,
}

/// What the fake's one device currently is. A rename and a delete have to change the answer
/// `/api/me/devices` gives, or a test could not tell a refresh from a stale cache.
#[derive(Clone, Debug)]
struct FakeDevice {
    name: String,
    deleted: bool,
}

impl Default for FakeDevice {
    fn default() -> Self {
        FakeDevice {
            name: "my-macbook".to_owned(),
            deleted: false,
        }
    }
}

/// A real HTTP listener on `127.0.0.1:0`, serving the endpoints this client uses.
struct Fake {
    base: String,
    requests: Arc<Mutex<Vec<Recorded>>>,
}

impl Fake {
    fn start() -> Fake {
        Fake::start_with(200)
    }

    fn start_with(groups_status: u16) -> Fake {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let addr = listener.local_addr().expect("the bound address");
        listener.set_nonblocking(true).expect("non-blocking accept");
        let base = format!("http://127.0.0.1:{}", addr.port());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        let devices = Arc::new(Mutex::new(FakeDevice::default()));
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("a test runtime");
            runtime.block_on(async move {
                let listener =
                    TcpListener::from_std(listener).expect("the listener is Tokio's now");
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        return;
                    };
                    let recorded = Arc::clone(&recorded);
                    let devices = Arc::clone(&devices);
                    tokio::spawn(async move {
                        let _ = serve(stream, recorded, groups_status, devices).await;
                    });
                }
            });
        });
        Fake { base, requests }
    }

    fn base(&self) -> String {
        self.base.clone()
    }

    fn requests(&self) -> Vec<Recorded> {
        self.requests.lock().unwrap().clone()
    }
}

async fn serve(
    mut stream: AsyncStream,
    recorded: Arc<Mutex<Vec<Recorded>>>,
    groups_status: u16,
    devices: Arc<Mutex<FakeDevice>>,
) -> std::io::Result<()> {
    let mut buffer = Vec::new();
    loop {
        let mut chunk = [0u8; 2048];
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return Ok(());
        }
        buffer.extend_from_slice(&chunk[..read]);
        let Some(header_end) = find(&buffer, b"\r\n\r\n") else {
            continue;
        };
        let head = String::from_utf8_lossy(&buffer[..header_end]).to_string();
        let content_length = header(&head, "content-length")
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(0);
        let body_end = header_end + 4 + content_length;
        if buffer.len() < body_end {
            continue;
        }
        let body = String::from_utf8_lossy(&buffer[header_end + 4..body_end]).to_string();
        buffer.drain(..body_end);

        let mut parts = head.lines().next().unwrap_or_default().split_whitespace();
        let method = parts.next().unwrap_or_default().to_owned();
        let path = parts.next().unwrap_or_default().to_owned();
        let request = Recorded {
            method: method.clone(),
            path: path.clone(),
            origin: header(&head, "origin"),
            cookie: header(&head, "cookie"),
            body: body.clone(),
        };
        let signed_in = request
            .cookie
            .as_deref()
            .is_some_and(|cookie| cookie.contains(SESSION));
        recorded.lock().unwrap().push(request);

        let (status, extra, reply) =
            route(&method, &path, signed_in, &body, groups_status, &devices);
        let mut response = format!(
            "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
            reply.len()
        );
        for header in extra {
            response.push_str(&header);
            response.push_str("\r\n");
        }
        response.push_str("\r\n");
        response.push_str(&reply);
        stream.write_all(response.as_bytes()).await?;
        stream.shutdown().await?;
        return Ok(());
    }
}

fn route(
    method: &str,
    path: &str,
    signed_in: bool,
    body: &str,
    groups_status: u16,
    devices: &Mutex<FakeDevice>,
) -> (u16, Vec<String>, String) {
    match (method, path) {
        ("GET", "/api/auth/get-session") if signed_in => (
            200,
            Vec::new(),
            r#"{"session":{"id":"sess-1"},"user":{"name":"Ada","email":"ada@example.com"}}"#
                .to_owned(),
        ),
        ("GET", "/api/auth/get-session") => (200, Vec::new(), "null".to_owned()),
        ("GET", "/api/me/services") if signed_in => (
            200,
            Vec::new(),
            format!(
                r#"[{{"service":"web","kind":"tcp","deviceId":"dev-1","deviceName":"macbook","targetNodeId":"{NODE_ID}","grantedByUserId":"user-1","expiresAt":null,"grantedAt":"2026-12-01T00:00:00.000Z"}}]"#
            ),
        ),
        ("GET", "/api/me/devices") if signed_in => {
            let device = devices.lock().unwrap().clone();
            let rows = if device.deleted {
                "[]".to_owned()
            } else {
                format!(
                    r#"[{{"id":"dev-1","userId":"user-1","name":"{}","irohNodeId":"{NODE_ID}","createdAt":1765000000000,"lastSeenAt":null}}]"#,
                    device.name
                )
            };
            (200, Vec::new(), rows)
        }
        ("POST", "/api/devices/register") if signed_in => {
            if json_field(body, "irohNodeId").as_deref() == Some("dup") {
                (
                    409,
                    Vec::new(),
                    r#"{"ok":false,"reason":"duplicate-iroh-node-id"}"#.to_owned(),
                )
            } else {
                (200, Vec::new(), r#"{"ok":true,"id":"dev-2"}"#.to_owned())
            }
        }
        ("POST", "/api/auth/handoff/exchange") => {
            if json_field(body, "token").as_deref() == Some("good") {
                (
                    200,
                    vec![format!("Set-Cookie: {SESSION}; Path=/; HttpOnly")],
                    r#"{"ok":true}"#.to_owned(),
                )
            } else {
                (
                    401,
                    Vec::new(),
                    r#"{"message":"INVALID_OR_EXPIRED_HANDOFF_TOKEN"}"#.to_owned(),
                )
            }
        }
        ("GET", "/api/groups") if signed_in => {
            if groups_status == 404 {
                (404, Vec::new(), r#"{"message":"not found"}"#.to_owned())
            } else {
                (
                    200,
                    Vec::new(),
                    r#"{"ok":true,"groups":[{"name":"homelab","scopeKeyPrefix":"g1:0123456","updatedAt":1765000000000}]}"#.to_owned(),
                )
            }
        }
        ("PUT", "/api/groups/reported") if signed_in => {
            if groups_status == 404 {
                (404, Vec::new(), r#"{"message":"not found"}"#.to_owned())
            } else if body.contains("\"name\":\"expired\"") {
                (401, Vec::new(), r#"{"message":"NOT_AUTHENTICATED"}"#.to_owned())
            } else {
                (200, Vec::new(), r#"{"ok":true,"count":1}"#.to_owned())
            }
        }
        ("POST", "/api/mesh/token") if signed_in => {
            if json_field(body, "nodeId").as_deref() == Some("unsigned") {
                (
                    503,
                    Vec::new(),
                    r#"{"error":"token_signing_unconfigured"}"#.to_owned(),
                )
            } else if json_field(body, "nodeId").as_deref() == Some("boom") {
                // A deployment having a bad day: the session is fine, the mint is not.
                (
                    500,
                    Vec::new(),
                    r#"{"message":"internal error"}"#.to_owned(),
                )
            } else if json_field(body, "nodeId").as_deref() == Some("expired") {
                // The cookie the client still holds is one the server has already revoked.
                (
                    401,
                    Vec::new(),
                    r#"{"message":"NOT_AUTHENTICATED"}"#.to_owned(),
                )
            } else {
                (
                    200,
                    Vec::new(),
                    format!(
                        r#"{{"token":"header.payload.signature","expiresAt":1765003600,"nodeId":"{NODE_ID}","plan":"pro","scopes":["meshly.core.relay","meshly.core.publish"]}}"#
                    ),
                )
            }
        }
        ("PATCH", _) | ("DELETE", _) if path.starts_with("/api/devices/") && signed_in => {
            let id = path.trim_start_matches("/api/devices/");
            match id {
                // A cookie the server no longer honours, on a call that needs it.
                "dev-expired" => (
                    401,
                    Vec::new(),
                    r#"{"message":"NOT_AUTHENTICATED"}"#.to_owned(),
                ),
                "dev-1" if method == "DELETE" => {
                    devices.lock().unwrap().deleted = true;
                    (200, Vec::new(), r#"{"ok":true,"id":"dev-1"}"#.to_owned())
                }
                "dev-1" => {
                    let name = json_field(body, "name").unwrap_or_default();
                    if name.trim().is_empty() || name.trim().chars().count() > 64 {
                        (
                            400,
                            Vec::new(),
                            r#"{"ok":false,"reason":"name"}"#.to_owned(),
                        )
                    } else {
                        let name = name.trim().to_owned();
                        devices.lock().unwrap().name = name.clone();
                        (
                            200,
                            Vec::new(),
                            format!(r#"{{"ok":true,"id":"dev-1","name":"{name}"}}"#),
                        )
                    }
                }
                _ => (
                    404,
                    Vec::new(),
                    r#"{"ok":false,"reason":"not-found"}"#.to_owned(),
                ),
            }
        }
        ("POST", "/api/auth/sign-out") => (200, Vec::new(), r#"{"success":true}"#.to_owned()),
        ("GET", "/api/me/services")
        | ("GET", "/api/me/devices")
        | ("POST", "/api/devices/register") => (
            401,
            Vec::new(),
            r#"{"message":"NOT_AUTHENTICATED"}"#.to_owned(),
        ),
        ("GET", "/api/groups") | ("PUT", "/api/groups/reported") => (
            401,
            Vec::new(),
            r#"{"message":"NOT_AUTHENTICATED"}"#.to_owned(),
        ),
        ("POST", "/api/mesh/token") => (
            401,
            Vec::new(),
            r#"{"message":"NOT_AUTHENTICATED"}"#.to_owned(),
        ),
        ("PATCH", _) | ("DELETE", _) => (
            401,
            Vec::new(),
            r#"{"message":"NOT_AUTHENTICATED"}"#.to_owned(),
        ),
        _ => (404, Vec::new(), r#"{"message":"not found"}"#.to_owned()),
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn header(head: &str, name: &str) -> Option<String> {
    head.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim()
            .eq_ignore_ascii_case(name)
            .then(|| value.trim().to_owned())
    })
}

/// Pulls one string field out of a flat JSON body without a full parser.
fn json_field(body: &str, name: &str) -> Option<String> {
    let needle = format!("\"{name}\":\"");
    let start = body.find(&needle)? + needle.len();
    let rest = &body[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_owned())
}
