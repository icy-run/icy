//! Every way to tamper with a chain must show.

use ed25519_dalek::Signer;
use icy_receipt::{
    ChainChecker, DOMAIN, Details, Entry, Head, Problems, Receipt, ReceiptSigner, SigningKey,
};
use uuid::Uuid;

fn signer(seed: u8) -> ReceiptSigner {
    ReceiptSigner::new(SigningKey::from_bytes(&[seed; 32]))
}

fn chain(signer: &ReceiptSigner, count: usize) -> (Vec<Receipt>, Vec<Head>) {
    let (mut receipts, mut heads) = (Vec::new(), Vec::<Head>::new());
    for n in 0..count {
        let entry = Entry {
            kind: "decision".to_owned(),
            facts: [("n".to_owned(), n.into())].into(),
            ..Entry::default()
        };
        let (receipt, head) = signer
            .sign(heads.last(), "2026-12-25T00:00:00Z".to_owned(), entry)
            .expect("sign");
        receipts.push(receipt);
        heads.push(head);
    }
    (receipts, heads)
}

fn check_with(receipts: &[Receipt], copied: &[Head], known: &[Uuid]) -> Problems {
    let mut checker = ChainChecker::new(vec![signer(1).verifying_key()], copied.to_vec());
    let mut problems = Problems::default();
    for receipt in receipts {
        checker.next(receipt, &mut problems);
    }
    checker.finish(known, &mut problems);
    problems
}

fn check(receipts: &[Receipt]) -> Problems {
    check_with(receipts, &[], &[])
}

fn first(problems: &Problems) -> &str {
    problems.listed.first().map_or("", String::as_str)
}

#[test]
fn an_untouched_chain_passes() {
    let (receipts, heads) = chain(&signer(1), 5);
    assert!(check_with(&receipts, &heads, &[]).is_empty());
    assert!(check(&[]).is_empty());
}

#[test]
fn an_edit_shows_even_when_its_hash_is_fixed() {
    let (mut receipts, _) = chain(&signer(1), 5);
    receipts[2].body = receipts[2].body.replace("\"n\":2", "\"n\":9");
    assert_eq!(
        check(&receipts).listed,
        ["Receipt 3 was changed after it was signed."]
    );

    // The attacker works out the new hash, but can't sign it.
    let (mut other, _) = chain(&signer(1), 1);
    std::mem::swap(&mut other[0].sig, &mut receipts[2].sig);
    let body = receipts[2].body.clone();
    receipts[2].hash = {
        use sha2::Digest;
        hex::encode(sha2::Sha256::digest([DOMAIN, body.as_bytes()].concat()))
    };
    let problems = check(&receipts);
    assert_eq!(first(&problems), "Receipt 3 has a false signature.");
    assert_eq!(problems.total, 2, "the link to receipt 4 breaks too");
}

#[test]
fn a_removed_inserted_or_moved_receipt_shows() {
    let (receipts, heads) = chain(&signer(1), 5);

    let mut removed = receipts.clone();
    removed.remove(2);
    assert_eq!(first(&check(&removed)), "Receipt 3 is missing.");

    let mut moved = receipts.clone();
    moved.swap(1, 2);
    assert!(!check(&moved).is_empty());

    assert_eq!(first(&check(&receipts[1..])), "Receipt 1 is missing.");

    let mut doubled = receipts.clone();
    doubled.insert(2, receipts[1].clone());
    assert_eq!(
        first(&check(&doubled)),
        "Receipt 2 is where receipt 3 should be."
    );

    // Someone with the key replaces one in the middle, and the next one doesn't follow it.
    let (forged, _) = signer(1)
        .sign(
            Some(&heads[1]),
            "2027-01-01T00:00:00Z".to_owned(),
            Entry::default(),
        )
        .expect("sign");
    let mut replaced = receipts;
    replaced[2] = forged;
    assert_eq!(
        check(&replaced).listed,
        ["Receipt 4 doesn't follow receipt 3: one of them was replaced."]
    );
}

#[test]
fn only_an_outside_copy_shows_a_cut_or_a_rewrite() {
    let (receipts, heads) = chain(&signer(1), 5);
    let cut = &receipts[..3];
    assert!(
        check(cut).is_empty(),
        "nothing in the log itself can show it"
    );
    assert_eq!(
        check_with(cut, &heads[4..], &[]).listed,
        ["The log ends at receipt 3, but a copy kept outside it has receipt 5."]
    );

    // Someone with the key rewrites the end.
    let mut rewritten = receipts[..3].to_vec();
    let (forged, _) = signer(1)
        .sign(
            Some(&heads[2]),
            "2027-01-01T00:00:00Z".to_owned(),
            Entry::default(),
        )
        .expect("sign");
    rewritten.push(forged);
    assert!(check(&rewritten).is_empty());
    assert_eq!(
        check_with(&rewritten, &heads[3..4], &[]).listed,
        ["Receipt 4 differs from a copy kept outside the log."]
    );
}

#[test]
fn a_log_that_was_started_over_shows_unless_its_owner_says_so() {
    let (_, old) = chain(&signer(1), 5);
    // The new log is longer, so every old number is met on the way.
    let (receipts, heads) = chain(&signer(1), 9);
    let copied: Vec<Head> = old.iter().chain(&heads).cloned().collect();
    let problems = check_with(&receipts, &copied, &[]);
    assert_eq!(problems.total, 1);
    assert!(first(&problems).contains("deleted or replaced"));
    assert!(check_with(&receipts, &copied, &[old[0].chain]).is_empty());
}

#[test]
fn another_key_or_another_kind_of_signature_never_passes() {
    let (receipts, _) = chain(&signer(2), 1);
    assert!(first(&check(&receipts)).contains("a key you don't trust"));

    // The right key signed this text for something else, without the domain.
    let (mut receipts, _) = chain(&signer(1), 1);
    let sig = SigningKey::from_bytes(&[1; 32]).sign(receipts[0].body.as_bytes());
    receipts[0].sig = hex::encode(sig.to_bytes());
    assert_eq!(first(&check(&receipts)), "Receipt 1 has a false signature.");
}

#[test]
fn json_that_reads_two_ways_is_refused() {
    let (mut receipts, _) = chain(&signer(1), 1);
    receipts[0].body = receipts[0].body.replacen("{\"v\":1", "{ \"v\":1", 1);
    assert!(first(&check(&receipts)).contains("can't be read"));
}

#[test]
fn details_are_hidden_by_their_salt() {
    let (a, b) = (Details::new(), Details::new());
    assert_ne!(
        a.commitment("ana@example.com"),
        b.commitment("ana@example.com")
    );
    let stored = Details::from_hex(&a.to_hex()).expect("salt");
    assert_eq!(stored.commitment("x"), a.commitment("x"));
    assert!(!format!("{a:?}").contains(&a.to_hex()));
}

#[test]
fn the_signing_key_never_prints() {
    let shown = format!("{:?}", signer(7));
    assert!(shown.contains("REDACTED") && !shown.contains(&hex::encode([7u8; 32])));
}

/// Fixed bytes, so another program can be checked against this one.
#[test]
fn the_format_does_not_drift() {
    let last = Head {
        chain: Uuid::from_u128(7),
        seq: 41,
        hash: "ab".repeat(32),
    };
    let entry = Entry {
        kind: "result".to_owned(),
        call_id: Some(Uuid::from_u128(9)),
        facts: [("outcome".to_owned(), "succeeded".into())].into(),
        details: None,
    };
    let (receipt, _) = signer(1)
        .sign(Some(&last), "2026-12-25T00:00:00Z".to_owned(), entry)
        .expect("sign");
    assert_eq!(
        receipt.body,
        format!(
            "{{\"v\":1,\"chain\":\"00000000-0000-0000-0000-000000000007\",\"seq\":42,\
             \"prev\":\"{}\",\
             \"key\":\"8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c\",\
             \"at\":\"2026-12-25T00:00:00Z\",\"kind\":\"result\",\
             \"call_id\":\"00000000-0000-0000-0000-000000000009\",\
             \"facts\":{{\"outcome\":\"succeeded\"}},\"details\":null}}",
            "ab".repeat(32)
        )
    );
}
