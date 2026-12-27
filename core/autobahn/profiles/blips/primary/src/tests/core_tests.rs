// Copyright(C) Facebook, Inc. and its affiliates.
use super::*;
use super::panic;
use crate::{common::{
    certificate, committee, committee_with_base_port, header, headers, keys, listener, votes, special_header, special_votes, header_from_cert,
}, proposer::Proposer, header_waiter::HeaderWaiter};
use config::Parameters;
use crypto::{Hash, Signature};
use std::{fs, time::Duration};
use tokio::{sync::mpsc::channel, time::sleep};
use serial_test::serial;

#[tokio::test]
#[serial]
async fn process_header() {
    let mut keys = keys();
    let _ = keys.pop().unwrap(); // Skip the header' author.
    let (name, secret) = keys.pop().unwrap();
    let mut signature_service = SignatureService::new(secret);

    let committee = committee_with_base_port(13_000);

    let (tx_sync_headers, _rx_sync_headers) = channel(1);
    let (tx_sync_certificates, _rx_sync_certificates) = channel(1);
    let (tx_primary_messages, rx_primary_messages) = channel(1);
    let (_tx_headers_loopback, rx_headers_loopback) = channel(1);
    let (_tx_headers, rx_headers) = channel(1);
    let (tx_parents, _rx_parents) = channel(1);

    let(tx_committer, _rx_committer) = channel(1);
    let(_tx_request_header_sync, rx_request_header_sync) = channel(1);
    let (tx_info, _rx_info) = channel(1);
    let (tx_header_waiter_instances, rx_header_waiter_instances) = channel(1);

    // Create a new test store.
    let path = ".db_test_process_header";
    let _ = fs::remove_dir_all(path);
    let mut store = Store::new(path).unwrap();

    // Make the vote we expect to receive.
    let expected = Vote::new(&header(), &name, &mut signature_service, Vec::new()).await;

    // Spawn a listener to receive the vote.
    let address = committee
        .primary(&header().author)
        .unwrap()
        .primary_to_primary;
    let handle = listener(address);

    // Make a synchronizer for the core.
    let parameters = Parameters::default();
    let synchronizer = Synchronizer::new(
        name,
        &committee,
        store.clone(),
        /* tx_header_waiter */ tx_sync_headers,
        /* tx_certificate_waiter */ tx_sync_certificates,
        parameters.use_fast_sync,
    );

    let leader_elector = LeaderElector::new(committee.clone());

    let (tx_async, _rx_async) = channel(1);
    let timeout_delay = 1000;

    // Spawn the core.
    Core::spawn(
        name,
        committee,
        store.clone(),
        synchronizer,
        signature_service,
        /* consensus_round */ Arc::new(AtomicU64::new(0)),
        /* gc_depth */ 50,
        /* rx_primaries */ rx_primary_messages,
        /* rx_header_waiter */ rx_headers_loopback,
        rx_header_waiter_instances,
        /* rx_proposer */ rx_headers,
        tx_committer,
        /* tx_proposer */ tx_parents,
        rx_request_header_sync,
        tx_info,
        leader_elector,
        parameters.timeout_delay,
        parameters.use_optimistic_tips,
        parameters.use_parallel_proposals,
        parameters.k,
        parameters.use_fast_path,
        parameters.fast_path_timeout,
        parameters.use_ride_share,
        parameters.car_timeout,
        parameters.simulate_asynchrony,
        parameters.asynchrony_type,
        parameters.asynchrony_start,
        parameters.asynchrony_duration,
        parameters.affected_nodes,
        parameters.egress_penalty,
        parameters.use_exponential_timeouts,
        tx_async,
    );

    // Send a header to the core.
    tx_primary_messages
        .send(PrimaryMessage::Header(header(), false))
        .await
        .unwrap();


    let received = handle.await.unwrap();
    match bincode::deserialize(&received).unwrap() {
        PrimaryMessage::Vote(x) => assert_eq!(x, expected),
        x => panic!("Unexpected message: {:?}", x),
    }

    // Ensure the header is correctly stored.
    let stored = store
        .read(header().id.to_vec())
        .await
        .unwrap()
        .map(|x| bincode::deserialize(&x).unwrap());
    assert_eq!(stored, Some(header()));
}

#[tokio::test]
#[serial]
async fn process_header_missing_parent() {
    let mut keys = keys();
    let _ = keys.pop().unwrap(); // Skip the header' author.
    let (name, secret) = keys.pop().unwrap();
    let mut signature_service = SignatureService::new(secret);

    let committee = committee_with_base_port(13_000);

    let (tx_sync_headers, _rx_sync_headers) = channel(1);
    let (tx_sync_certificates, _rx_sync_certificates) = channel(1);
    let (tx_primary_messages, rx_primary_messages) = channel(1);
    let (_tx_headers_loopback, rx_headers_loopback) = channel(1);
    let (_tx_headers, rx_headers) = channel(1);
    let (tx_parents, _rx_parents) = channel(1);

    let(tx_committer, _rx_committer) = channel(1);
    let(_tx_request_header_sync, rx_request_header_sync) = channel(1);
    let (tx_info, _rx_info) = channel(1);
    let (tx_header_waiter_instances, rx_header_waiter_instances) = channel(1);

    // Create a new test store.
    let path = ".db_test_process_header";
    let _ = fs::remove_dir_all(path);
    let mut store = Store::new(path).unwrap();

    // Make a synchronizer for the core.
    let parameters = Parameters::default();
    let synchronizer = Synchronizer::new(
        name,
        &committee,
        store.clone(),
        /* tx_header_waiter */ tx_sync_headers,
        /* tx_certificate_waiter */ tx_sync_certificates,
        parameters.use_fast_sync,
    );

    let leader_elector = LeaderElector::new(committee.clone());
    let timeout_delay = 1000;

    let (tx_async, _rx_async) = channel(1);

    // Spawn the core.
    Core::spawn(
        name,
        committee,
        store.clone(),
        synchronizer,
        signature_service,
        /* consensus_round */ Arc::new(AtomicU64::new(0)),
        /* gc_depth */ 50,
        /* rx_primaries */ rx_primary_messages,
        /* rx_header_waiter */ rx_headers_loopback,
        rx_header_waiter_instances,
        /* rx_proposer */ rx_headers,
        tx_committer,
        /* tx_proposer */ tx_parents,
        rx_request_header_sync,
        tx_info,
        leader_elector,
        parameters.timeout_delay,
        parameters.use_optimistic_tips,
        parameters.use_parallel_proposals,
        parameters.k,
        parameters.use_fast_path,
        parameters.fast_path_timeout,
        parameters.use_ride_share,
        parameters.car_timeout,
        parameters.simulate_asynchrony,
        parameters.asynchrony_type,
        parameters.asynchrony_start,
        parameters.asynchrony_duration,
        parameters.affected_nodes,
        parameters.egress_penalty,
        parameters.use_exponential_timeouts,
        tx_async,
    );

    let header_one = header();
    let cert_one = certificate(&header_one);
    let header_two: Header = Header { author: header_one.author, height: header_one.height + 1, payload: header_one.payload, 
        parent_cert: cert_one, id: header_one.id, signature: header_one.signature, consensus_messages: HashMap::new(), num_active_instances: 0, special: false};
    let id = header_two.digest().clone();

    // Send a header to the core.
    tx_primary_messages
        .send(PrimaryMessage::Header(header_two, false))
        .await
        .unwrap();

    // Ensure the header is not stored.
    assert!(store.read(id.to_vec()).await.unwrap().is_none());
}


#[tokio::test]
#[serial]
async fn process_header_invalid_height() {
    let (name, secret) = keys().pop().unwrap();
    let signature_service = SignatureService::new(secret);

    let (tx_sync_headers, _rx_sync_headers) = channel(1);
    let (tx_sync_certificates, _rx_sync_certificates) = channel(1);
    let (tx_primary_messages, rx_primary_messages) = channel(1);
    let (_tx_headers_loopback, rx_headers_loopback) = channel(1);
    let (_tx_headers, rx_headers) = channel(1);
    let (tx_parents, _rx_parents) = channel(1);

    let(tx_committer, _rx_committer) = channel(1);
    let(_tx_request_header_sync, rx_request_header_sync) = channel(1);
    let (tx_info, _rx_info) = channel(1);
    let (tx_header_waiter_instances, rx_header_waiter_instances) = channel(1);

    // Create a new test store.
    let path = ".db_test_process_header_missing_parent";
    let _ = fs::remove_dir_all(path);
    let mut store = Store::new(path).unwrap();

    // Make a synchronizer for the core.
    let parameters = Parameters::default();
    let synchronizer = Synchronizer::new(
        name,
        &committee(),
        store.clone(),
        /* tx_header_waiter */ tx_sync_headers,
        /* tx_certificate_waiter */ tx_sync_certificates,
        parameters.use_fast_sync,
    );

    let leader_elector = LeaderElector::new(committee().clone());
    let timeout_delay = 1000;

    let (tx_async, _rx_async) = channel(1);

    // Spawn the core.
    Core::spawn(
        name,
        committee(),
        store.clone(),
        synchronizer,
        signature_service,
        /* consensus_round */ Arc::new(AtomicU64::new(0)),
        /* gc_depth */ 50,
        /* rx_primaries */ rx_primary_messages,
        /* rx_header_waiter */ rx_headers_loopback,
        rx_header_waiter_instances,
        /* rx_proposer */ rx_headers,
        tx_committer,
        /* tx_proposer */ tx_parents,
        rx_request_header_sync,
        tx_info,
        leader_elector,
        parameters.timeout_delay,
        parameters.use_optimistic_tips,
        parameters.use_parallel_proposals,
        parameters.k,
        parameters.use_fast_path,
        parameters.fast_path_timeout,
        parameters.use_ride_share,
        parameters.car_timeout,
        parameters.simulate_asynchrony,
        parameters.asynchrony_type,
        parameters.asynchrony_start,
        parameters.asynchrony_duration,
        parameters.affected_nodes,
        parameters.egress_penalty,
        parameters.use_exponential_timeouts,
        tx_async,
    );

    // Send a header to the core.
    let header = Header {
        parent_cert: Certificate::genesis_cert(&committee()),//[Digest::default()].iter().cloned().collect(),
        height: 2,
        ..header()
    };
    let id = header.id.clone();
    tx_primary_messages
        .send(PrimaryMessage::Header(header, false))
        .await
        .unwrap();

    // Sleep to ensure header is processed
    sleep(Duration::from_millis(1000)).await;

    // Ensure the header is not stored.
    assert!(store.read(id.to_vec()).await.unwrap().is_none());
}

#[tokio::test]
#[serial]
async fn process_header_missing_payload() {
    let (name, secret) = keys().pop().unwrap();
    let signature_service = SignatureService::new(secret);

    let (tx_sync_headers, _rx_sync_headers) = channel(1);
    let (tx_sync_certificates, _rx_sync_certificates) = channel(1);
    let (tx_primary_messages, rx_primary_messages) = channel(1);
    let (_tx_headers_loopback, rx_headers_loopback) = channel(1);
    let (_tx_headers, rx_headers) = channel(1);
    let (tx_parents, _rx_parents) = channel(1);

    let(tx_committer, _rx_committer) = channel(1);
    let(_tx_request_header_sync, rx_request_header_sync) = channel(1);
    let (tx_info, _rx_info) = channel(1);
    let (tx_header_waiter_instances, rx_header_waiter_instances) = channel(1);


    // Create a new test store.
    let path = ".db_test_process_header_missing_payload";
    let _ = fs::remove_dir_all(path);
    let mut store = Store::new(path).unwrap();

    // Make a synchronizer for the core.
    let parameters = Parameters::default();
    let synchronizer = Synchronizer::new(
        name,
        &committee(),
        store.clone(),
        /* tx_header_waiter */ tx_sync_headers,
        /* tx_certificate_waiter */ tx_sync_certificates,
        parameters.use_fast_sync,
    );

    let leader_elector = LeaderElector::new(committee().clone());
    let timeout_delay = 1000;

    let (tx_async, _rx_async) = channel(1);

    // Spawn the core.
    Core::spawn(
        name,
        committee(),
        store.clone(),
        synchronizer,
        signature_service,
        /* consensus_round */ Arc::new(AtomicU64::new(0)),
        /* gc_depth */ 50,
        /* rx_primaries */ rx_primary_messages,
        /* rx_header_waiter */ rx_headers_loopback,
        rx_header_waiter_instances,
        /* rx_proposer */ rx_headers,
        tx_committer,
        /* tx_proposer */ tx_parents,
        rx_request_header_sync,
        tx_info,
        leader_elector,
        parameters.timeout_delay,
        parameters.use_optimistic_tips,
        parameters.use_parallel_proposals,
        parameters.k,
        parameters.use_fast_path,
        parameters.fast_path_timeout,
        parameters.use_ride_share,
        parameters.car_timeout,
        parameters.simulate_asynchrony,
        parameters.asynchrony_type,
        parameters.asynchrony_start,
        parameters.asynchrony_duration,
        parameters.affected_nodes,
        parameters.egress_penalty,
        parameters.use_exponential_timeouts,
        tx_async,
    );

    // Send a header to the core.
    let header = Header {
        payload: [(Digest::default(), 0)].iter().cloned().collect(),
        ..header()
    };
    let id = header.id.clone();
    tx_primary_messages
        .send(PrimaryMessage::Header(header, false))
        .await
        .unwrap();

    // Ensure the header is not stored.
    assert!(store.read(id.to_vec()).await.unwrap().is_none());
}

#[tokio::test]
#[serial]
async fn process_votes() {
    let (name, secret) = keys().pop().unwrap();
    let signature_service = SignatureService::new(secret);

    let committee = committee_with_base_port(13_100);

    let (tx_sync_headers, _rx_sync_headers) = channel(1);
    let (tx_sync_certificates, _rx_sync_certificates) = channel(1);
    let (tx_primary_messages, rx_primary_messages) = channel(1);
    let (_tx_headers_loopback, rx_headers_loopback) = channel(1);
    let (tx_headers, rx_headers) = channel(1);
    let (tx_parents, mut rx_parents) = channel(1);

    let(tx_committer, _rx_committer) = channel(1);
    let(_tx_request_header_sync, rx_request_header_sync) = channel(1);
    let (tx_info, mut rx_info) = channel(1);
    let (tx_header_waiter_instances, rx_header_waiter_instances) = channel(1);


    // Create a new test store.
    let path = ".db_test_process_vote";
    let _ = fs::remove_dir_all(path);
    let mut store = Store::new(path).unwrap();

    // Make a synchronizer for the core.
    let parameters = Parameters::default();
    let synchronizer = Synchronizer::new(
        name,
        &committee,
        store.clone(),
        /* tx_header_waiter */ tx_sync_headers,
        /* tx_certificate_waiter */ tx_sync_certificates,
        parameters.use_fast_sync,
    );

    let leader_elector = LeaderElector::new(committee.clone());
    let timeout_delay = 1000;

    let (tx_async, _rx_async) = channel(1);

    // Spawn the core.
    Core::spawn(
        name,
        committee.clone(),
        store.clone(),
        synchronizer,
        signature_service,
        /* consensus_round */ Arc::new(AtomicU64::new(0)),
        /* gc_depth */ 50,
        /* rx_primaries */ rx_primary_messages,
        /* rx_header_waiter */ rx_headers_loopback,
        rx_header_waiter_instances,
        /* rx_proposer */ rx_headers,
        tx_committer,
        /* tx_proposer */ tx_parents,
        rx_request_header_sync,
        tx_info,
        leader_elector,
        parameters.timeout_delay,
        parameters.use_optimistic_tips,
        parameters.use_parallel_proposals,
        parameters.k,
        parameters.use_fast_path,
        parameters.fast_path_timeout,
        parameters.use_ride_share,
        parameters.car_timeout,
        parameters.simulate_asynchrony,
        parameters.asynchrony_type,
        parameters.asynchrony_start,
        parameters.asynchrony_duration,
        parameters.affected_nodes,
        parameters.egress_penalty,
        parameters.use_exponential_timeouts,
        tx_async,
    );



    // Receive geneis parent cert from the proposer
    rx_parents.recv().await.unwrap();

    let header = header();
    // Make the certificate we expect to receive.
    let expected = certificate(&header);

    //Note: core uses Header::genesis instead of Header::default now
    tx_headers
        .send(header.clone())
        .await
        .unwrap();
    sleep(Duration::from_millis(500)).await;
    /*tx_primary_messages
        .send(PrimaryMessage::Header(header.clone()))
        .await
        .unwrap();*/

    // Send a votes to the core.
    for vote in votes(&header) {
        //println!("Vote origin is {:?}", vote.origin);
        tx_primary_messages
            .send(PrimaryMessage::Vote(vote))
            .await
            .unwrap();
    }

    let received_cert = rx_parents.recv().await.unwrap();
    assert_eq!(received_cert.height, expected.height);
    assert_eq!(received_cert.author, expected.author);
    assert_eq!(received_cert.header_digest, expected.header_digest);
    //println!("Expected cert is {:?}, {:?}", expected.header_digest, expected.height);

    // Ensure the listener received the certificate and stored it.
    /*let stored = store
        .read(expected.digest().to_vec())
        .await
        .unwrap()
        .map(|x| bincode::deserialize(&x).unwrap());
    assert_eq!(stored, Some(expected));*/
}

#[tokio::test]
#[serial]
async fn process_certificates() {
    let (name, secret) = keys().pop().unwrap();
    let signature_service = SignatureService::new(secret);

    let (tx_sync_headers, _rx_sync_headers) = channel(1);
    let (tx_sync_certificates, _rx_sync_certificates) = channel(1);
    let (tx_primary_messages, rx_primary_messages) = channel(3);
    let (_tx_headers_loopback, rx_headers_loopback) = channel(1);
    let (tx_headers, rx_headers) = channel(1);
    let (tx_parents, mut rx_parents) = channel(1);

    let(tx_committer, mut rx_committer) = channel(3);
    let(_tx_request_header_sync, rx_request_header_sync) = channel(1);
    let (tx_info, _rx_info) = channel(1);
    let (tx_header_waiter_instances, rx_header_waiter_instances) = channel(1);

    // Create a new test store.
    let path = ".db_test_process_certificates";
    let _ = fs::remove_dir_all(path);
    let mut store = Store::new(path).unwrap();

    // Make a synchronizer for the core.
    let parameters = Parameters::default();
    let synchronizer = Synchronizer::new(
        name,
        &committee(),
        store.clone(),
        /* tx_header_waiter */ tx_sync_headers,
        /* tx_certificate_waiter */ tx_sync_certificates,
        parameters.use_fast_sync,
    );

    let leader_elector = LeaderElector::new(committee().clone());
    let timeout_delay = 1000;

    let (tx_async, _rx_async) = channel(1);

    // Spawn the core.
    Core::spawn(
        name,
        committee(),
        store.clone(),
        synchronizer,
        signature_service,
        /* consensus_round */ Arc::new(AtomicU64::new(0)),
        /* gc_depth */ 50,
        /* rx_primaries */ rx_primary_messages,
        /* rx_header_waiter */ rx_headers_loopback,
        rx_header_waiter_instances,
        /* rx_proposer */ rx_headers,
        tx_committer,
        /* tx_proposer */ tx_parents,
        rx_request_header_sync,
        tx_info,
        leader_elector,
        parameters.timeout_delay,
        parameters.use_optimistic_tips,
        parameters.use_parallel_proposals,
        parameters.k,
        parameters.use_fast_path,
        parameters.fast_path_timeout,
        parameters.use_ride_share,
        parameters.car_timeout,
        parameters.simulate_asynchrony,
        parameters.asynchrony_type,
        parameters.asynchrony_start,
        parameters.asynchrony_duration,
        parameters.affected_nodes,
        parameters.egress_penalty,
        parameters.use_exponential_timeouts,
        tx_async,
    );


    // Send enough certificates to the core.
    let certificates: Vec<Certificate> = headers()
        .iter()
        .map(|header| certificate(header))
        .collect();

    // Send enough headers to the core.
    let headers_from_certs: Vec<Header> = certificates
        .iter()
        .map(|cert| header_from_cert(cert))
        .collect();


   
    for x in headers().iter() {
        //println!("author is {:?}", x.author);
        tx_primary_messages
            .send(PrimaryMessage::Header(x.clone(), false))
            .await
            .unwrap();
    }

   
    for x in headers_from_certs {
        //println!("Sending headers with author {:?}", x.author);
        tx_primary_messages
            .send(PrimaryMessage::Header(x, false))
            .await
            .unwrap();
    }

    // Ensure the certificates are stored.
    for x in &certificates {
        //println!("Cert digest is {:?}", x.digest());
        let stored = store.read(x.digest().to_vec()).await.unwrap();
        let serialized = bincode::serialize(x).unwrap();
        assert_eq!(stored, Some(serialized));
    }
}

#[tokio::test]
#[serial]
async fn process_prepare() {
    standalone::process_prepare(false).await;
}

#[tokio::test]
#[serial]
async fn generate_confirm() {
    standalone::quorum(false, false).await;
}

#[tokio::test]
#[serial]
async fn generate_commit() {
    standalone::quorum(false, true).await;
}

#[tokio::test]
#[serial]
async fn generate_pipelined_prepare() {
    standalone::pipelined().await;
}

#[tokio::test]
#[serial]
async fn local_timeout_view() {
    let mut keys = keys();
    let _ = keys.pop().unwrap(); // Skip the header' author.
    let (name, secret) = keys.pop().unwrap();
    let mut signature_service = SignatureService::new(secret);

    let committee = committee_with_base_port(13_000);

    let (tx_sync_headers, _rx_sync_headers) = channel(1);
    let (tx_sync_certificates, _rx_sync_certificates) = channel(1);
    let (tx_primary_messages, rx_primary_messages) = channel(1);
    let (_tx_headers_loopback, rx_headers_loopback) = channel(1);
    let (_tx_headers, rx_headers) = channel(1);
    let (tx_parents, _rx_parents) = channel(1);

    let(tx_committer, _rx_committer) = channel(1);
    let(_tx_request_header_sync, rx_request_header_sync) = channel(1);
    let (tx_info, mut rx_info) = channel(1);
    let (tx_header_waiter_instances, rx_header_waiter_instances) = channel(1);

    // Create a new test store.
    let path = ".db_test_process_header";
    let _ = fs::remove_dir_all(path);
    let mut store = Store::new(path).unwrap();

    // Spawn a listener to receive the vote.
    let address = committee
        .primary(&header().author)
        .unwrap()
        .primary_to_primary;
    let handle = listener(address);

    // Make a synchronizer for the core.
    let parameters = Parameters::default();
    let synchronizer = Synchronizer::new(
        name,
        &committee,
        store.clone(),
        /* tx_header_waiter */ tx_sync_headers,
        /* tx_certificate_waiter */ tx_sync_certificates,
        parameters.use_fast_sync,
    );

    let leader_elector = LeaderElector::new(committee.clone());
    let timeout_delay = 1000;

    let (tx_async, _rx_async) = channel(1);

    // Spawn the core.
    Core::spawn(
        name,
        committee.clone(),
        store.clone(),
        synchronizer,
        signature_service,
        /* consensus_round */ Arc::new(AtomicU64::new(0)),
        /* gc_depth */ 50,
        /* rx_primaries */ rx_primary_messages,
        /* rx_header_waiter */ rx_headers_loopback,
        rx_header_waiter_instances,
        /* rx_proposer */ rx_headers,
        tx_committer,
        /* tx_proposer */ tx_parents,
        rx_request_header_sync,
        tx_info,
        leader_elector,
        parameters.timeout_delay,
        parameters.use_optimistic_tips,
        parameters.use_parallel_proposals,
        parameters.k,
        parameters.use_fast_path,
        parameters.fast_path_timeout,
        parameters.use_ride_share,
        parameters.car_timeout,
        parameters.simulate_asynchrony,
        parameters.asynchrony_type,
        parameters.asynchrony_start,
        parameters.asynchrony_duration,
        parameters.affected_nodes,
        parameters.egress_penalty,
        parameters.use_exponential_timeouts,
        tx_async,
    );


    /*let message = handle.await.unwrap();

    match bincode::deserialize(&message).unwrap() {
         PrimaryMessage::Timeout(timeout) => {
             assert_eq!(timeout.slot, 1);
             assert_eq!(timeout.view, 1);
         }
         x => panic!("Unexpected message: {:?}", x),
     };*/
}

#[tokio::test]
#[serial]
async fn sync_missing_proposals() {
    standalone::process_prepare(true).await;
}





/*#[tokio::test]
#[serial]
async fn process_special_header() {
    let mut keys = keys();
    let _ = keys.pop().unwrap(); // Skip the header' author.
    let (name, secret) = keys.pop().unwrap();
    let mut signature_service = SignatureService::new(secret);

    let committee = committee_with_base_port(13_000);

    let (tx_sync_headers, _rx_sync_headers) = channel(1);
    let (tx_sync_certificates, _rx_sync_certificates) = channel(1);
    let (tx_primary_messages, rx_primary_messages) = channel(1);
    let (_tx_headers_loopback, rx_headers_loopback) = channel(1);
    let (_tx_certificates_loopback, rx_certificates_loopback) = channel(1);
    let (_tx_headers, rx_headers) = channel(1);
    let (tx_consensus, _rx_consensus) = channel(1);
    let (tx_parents, _rx_parents) = channel(1);

    let(tx_committer, _rx_committer) = channel(1);
    let(tx_validation, rx_validation) = channel(1);
    let(tx_sailfish, mut rx_special) = channel(1);
    let(_tx_pushdown_cert, rx_pushdown_cert) = channel(1);
    let(_tx_request_header_sync, rx_request_header_sync) = channel(1);

    // Create a new test store.
    let path = ".db_test_process_header";
    let _ = fs::remove_dir_all(path);
    let mut store = Store::new(path).unwrap();

    // Make the vote we expect to receive.
    //let expected = Vote::new(&header(), &name, &mut signature_service, 0u8, None, None).await;
    let special_expected = Vote::new(&special_header(), &name, &mut signature_service, true).await;

    // Spawn a listener to receive the vote.
    let address = committee
        .primary(&header().author)
        .unwrap()
        .primary_to_primary;
    let handle = listener(address.clone());
    

    // Make a synchronizer for the core.
    let synchronizer = Synchronizer::new(
        name,
        &committee,
        store.clone(),
        /* tx_header_waiter */ tx_sync_headers,
        /* tx_certificate_waiter */ tx_sync_certificates,
    );

    // Spawn the core.
    Core::spawn(
        name,
        committee,
        store.clone(),
        synchronizer,
        signature_service,
        /* consensus_round */ Arc::new(AtomicU64::new(0)),
        /* gc_depth */ 50,
        /* rx_primaries */ rx_primary_messages,
        /* rx_header_waiter */ rx_headers_loopback,
        /* rx_certificate_waiter */ rx_certificates_loopback,
        /* rx_proposer */ rx_headers,
        tx_consensus,
        tx_committer,
        /* tx_proposer */ tx_parents,
        rx_validation,
        tx_sailfish,
        rx_pushdown_cert,
        rx_request_header_sync
    );

//  // Send a normal header to the core. 
//     tx_primary_messages
//         .send(PrimaryMessage::Header(header()))
//         .await
//         .unwrap();

    
//     //Generates vote:
//     // Ensure the listener correctly received the vote.
//     let received = handle.await.unwrap();
//     match bincode::deserialize(&received).unwrap() {
//         PrimaryMessage::Vote(x) => assert_eq!(x, expected),
//         x => panic!("Unexpected message: {:?}", x),
//     }

//     // Ensure the header is correctly stored.
//     let stored = store
//         .read(header().id.to_vec())
//         .await
//         .unwrap()
//         .map(|x| bincode::deserialize(&x).unwrap());
//     assert_eq!(stored, Some(header()));

    
//     //// Start special header
//     ////////// once we confirm parent is stored.
//     let handle = listener(address.clone());

    //Send special header with special edge = previous header
    tx_primary_messages
        .send(PrimaryMessage::Header(special_header()))
        .await
        .unwrap();

   
    //TODO: create receiver for validation
    //send back val result = correct
    let val = rx_special.recv().await.unwrap();
    tx_validation.send((val, 1u8, None, None)).await.unwrap();
    

    // Ensure the listener correctly received the vote.
    
    let received = handle.await.unwrap();
    match bincode::deserialize(&received).unwrap() {
        PrimaryMessage::Vote(x) => assert_eq!(x, special_expected),
        x => panic!("Unexpected message: {:?}", x),
    }

    // Ensure the header is correctly stored.
    let stored = store
        .read(special_header().id.to_vec())
        .await
        .unwrap()
        .map(|x| bincode::deserialize(&x).unwrap());
    assert_eq!(stored, Some(special_header()));
}*/

//todo: process special vote




/*#[tokio::test]
#[serial]
async fn process_special_votes() { 
    let (name, secret) = keys().pop().unwrap();
    let signature_service = SignatureService::new(secret);

    let committee = committee_with_base_port(13_100);

    let (tx_sync_headers, _rx_sync_headers) = channel(1);
    let (tx_sync_certificates, _rx_sync_certificates) = channel(1);
    let (tx_primary_messages, rx_primary_messages) = channel(1);
    let (_tx_headers_loopback, rx_headers_loopback) = channel(1);
    let (_tx_certificates_loopback, rx_certificates_loopback) = channel(1);
    let (tx_headers, rx_headers) = channel(1);
    let (tx_consensus, _rx_consensus) = channel(1);
    let (tx_parents, _rx_parents) = channel(1);

    let(tx_committer, _rx_committer) = channel(1);
    let(tx_validation, rx_validation) = channel(1);
    let(tx_sailfish, mut rx_special) = channel(1);
    let(_tx_pushdown_cert, rx_pushdown_cert) = channel(1);
    let(_tx_request_header_sync, rx_request_header_sync) = channel(1);

    // Create a new test store.
    let path = ".db_test_process_vote";
    let _ = fs::remove_dir_all(path);
    let store = Store::new(path).unwrap();

    // Make a synchronizer for the core.
    let synchronizer = Synchronizer::new(
        name,
        &committee,
        store.clone(),
        /* tx_header_waiter */ tx_sync_headers,
        /* tx_certificate_waiter */ tx_sync_certificates,
    );

    // Spawn the core.
    Core::spawn(
        name,
        committee.clone(),
        store.clone(),
        synchronizer,
        signature_service,
        /* consensus_round */ Arc::new(AtomicU64::new(0)),
        /* gc_depth */ 50,
        /* rx_primaries */ rx_primary_messages,
        /* rx_header_waiter */ rx_headers_loopback,
        /* rx_certificate_waiter */ rx_certificates_loopback,
        /* rx_proposer */ rx_headers,
        tx_consensus,
        tx_committer,
        /* tx_proposer */ tx_parents,
        rx_validation,
        tx_sailfish,
        rx_pushdown_cert,
        rx_request_header_sync
    );

    // Spawn all listeners to receive our newly formed certificate.
    let vote_handles: Vec<_> = committee
        .others_primaries(&name)
        .iter()
        .map(|(_, address)| listener(address.clone().primary_to_primary))
        .collect();

    //Send new special header to core (to propose itself)

    let header = special_header();
    tx_headers
        .send(header)
        .await
        .unwrap();
    //will broadcast header and process own vote

    //Ensure special header is processed first and becomes "current_header"
    sleep(Duration::from_millis(100)).await;


      // Ensure all listeners got the header.
      for received in try_join_all(vote_handles).await.unwrap() {
        match bincode::deserialize(&received).unwrap() {
            PrimaryMessage::Header(x) => assert_eq!(x, special_header()),
            x => panic!("Unexpected message: {:?}", x),
        }
    }
    //println!("received all votes");
    // // Send a votes to the core. ==> Sending only 2 votes. Supplementing quorum with own vote (called as result of process_header).
    let mut count = 0;
    for vote in special_votes(&special_header()) {
        if vote.author == name {continue;}
        tx_primary_messages
            .send(PrimaryMessage::Vote(vote))
            .await
            .unwrap();
        count = count+1;
        if count == 2 { break;}
    }

    //println!("count {}", count); 

     //send back val result = correct ==> allows us to form our own vote.
     let val = rx_special.recv().await.unwrap();
     tx_validation.send((val, name.0[0] % 2, None, None)).await.unwrap();

    //Upon receiving all votes, will broadcast cert.

    // Make the certificate we expect to receive.
    let expected = special_certificate(&special_header());
    
    // let received = rx_committer.recv().await.unwrap();
    // assert_eq!(received, expected);

    //println!("expected num votes: {}", expected.votes.len());

     // Spawn all listeners to receive our newly formed certificate.
    let cert_handles: Vec<_> = committee
    .others_primaries(&name)
    .iter()
    .map(|(_, address)| listener(address.clone().primary_to_primary))
    .collect();

    // Ensure all listeners got the certificate.
    for received in try_join_all(cert_handles).await.unwrap() {
        match bincode::deserialize(&received).unwrap() {
            PrimaryMessage::Certificate(x) => {//println!{"received cert with {} votes", x.votes.len()}; assert_eq!(x, expected)},
            x => panic!("Unexpected message: {:?}", x),
        }
    }
}*/


/*#[tokio::test]
#[serial]
async fn process_special_certificate() {
    let (name, secret) = keys().pop().unwrap();
    let signature_service = SignatureService::new(secret);

    let (tx_sync_headers, _rx_sync_headers) = channel(1);
    let (tx_sync_certificates, _rx_sync_certificates) = channel(1);
    let (tx_primary_messages, rx_primary_messages) = channel(3);
    let (_tx_headers_loopback, rx_headers_loopback) = channel(1);
    let (_tx_certificates_loopback, rx_certificates_loopback) = channel(1);
    let (_tx_headers, rx_headers) = channel(1);
    let (tx_consensus, mut _rx_consensus) = channel(3);
    let (tx_parents, mut _rx_parents) = channel(1);

    let(tx_committer, mut rx_committer) = channel(2);
    let(_tx_validation, rx_validation) = channel(1);
    let(tx_sailfish, _rx_special) = channel(3);
    let(_tx_pushdown_cert, rx_pushdown_cert) = channel(1);
    let(_tx_request_header_sync, rx_request_header_sync) = channel(1);

    // Create a new test store.
    let path = ".db_test_process_certificates";
    let _ = fs::remove_dir_all(path);
    let mut store = Store::new(path).unwrap();

    // Make a synchronizer for the core.
    let synchronizer = Synchronizer::new(
        name,
        &committee(),
        store.clone(),
        /* tx_header_waiter */ tx_sync_headers,
        /* tx_certificate_waiter */ tx_sync_certificates,
    );

    // Spawn the core.
    Core::spawn(
        name,
        committee(),
        store.clone(),
        synchronizer,
        signature_service,
        /* consensus_round */ Arc::new(AtomicU64::new(0)),
        /* gc_depth */ 50,
        /* rx_primaries */ rx_primary_messages,
        /* rx_header_waiter */ rx_headers_loopback,
        /* rx_certificate_waiter */ rx_certificates_loopback,
        /* rx_proposer */ rx_headers,
        tx_consensus,
        tx_committer,
        /* tx_proposer */ tx_parents,
        rx_validation,
        tx_sailfish,
        rx_pushdown_cert,
        rx_request_header_sync
    );

    //Send one special cert to core
    let cert = special_certificate(&special_header());
    tx_primary_messages
            .send(PrimaryMessage::Certificate(cert.clone()))
            .await
            .unwrap();

    //Make sure cert is stored
    //Make sure committer receives two certs, one for parent, one for self.

    // Ensure the core sends the certificates to the consensus committer.
    let expected_parent_cert = Certificate {
        header_digest: Header::genesis(&committee()).,
        ..Certificate::default()
    };
    let parent = rx_committer.recv().await.unwrap(); //TODO: Receive special parent
    assert_eq!(parent, expected_parent_cert);

    let received = rx_committer.recv().await.unwrap();
    assert_eq!(received, cert);
    
    // Ensure the certificates are stored.
    let stored = store.read(cert.digest().to_vec()).await.unwrap();
    let serialized = bincode::serialize(&cert).unwrap();
    assert_eq!(stored, Some(serialized));
    
}*/

// These profiles sign stand-alone consensus requests. The upstream
// ride-share tests waited forever on a disconnected proposer channel.
#[path = "../../../../../standalone_tests.rs"]
mod standalone;

// Bind the shared recovery regression to the native profile's channel types.
pub(super) fn recovery_fixture(committee: Committee, store: Store) -> (Sender<PrimaryMessage>, Receiver<Header>) {
    scenario_fixture(committee, store, keys().pop().unwrap().0, true)
}

fn scenario_fixture(committee: Committee, store: Store, name: PublicKey, fast: bool)
    -> (Sender<PrimaryMessage>, Receiver<Header>) {
    let (_, secret) = keys().into_iter().find(|(pk, _)| *pk == name).unwrap();
    let p = Parameters::default();
    let (incoming, messages) = channel(16);
    let (to_commit, decisions) = channel(16);
    let (to_proposer, mut parents) = channel(16);
    let (to_output, output) = channel(16);
    let round = Arc::new(AtomicU64::new(0));
    let (tx_sync, rx_sync) = channel(16);
    let (tx_headers, rx_headers) = channel(16);
    let (tx_instances, rx_instances) = channel(16);
    HeaderWaiter::spawn(name, committee.clone(), store.clone(), round.clone(), p.gc_depth,
        p.sync_retry_delay, p.sync_retry_nodes, rx_sync, tx_headers, tx_instances, p.use_fast_sync, p.use_optimistic_tips);
    let sync = Synchronizer::new(name, &committee, store.clone(), tx_sync, channel(1).0, p.use_fast_sync);
    tokio::spawn(async move { while parents.recv().await.is_some() {} });
    crate::committer::Committer::spawn(committee.clone(), store.clone(), p.gc_depth,
        channel(1).1, channel(1).1, decisions, to_output, sync.clone());
    Core::spawn(name, committee.clone(), store, sync, SignatureService::new(secret),
        round, p.gc_depth, messages, rx_headers, rx_instances,
        channel(1).1, to_commit, to_proposer, channel(1).1, channel(1).0,
        LeaderElector::new(committee), 60_000, p.use_optimistic_tips, p.use_parallel_proposals,
        p.k, fast, p.fast_path_timeout, false, p.car_timeout, false,
        p.asynchrony_type, p.asynchrony_start, p.asynchrony_duration, p.affected_nodes,
        p.egress_penalty, p.use_exponential_timeouts, channel(1).0);
    (incoming, output)
}
