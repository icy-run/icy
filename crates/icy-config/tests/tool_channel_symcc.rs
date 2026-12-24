//! SymCC proofs that tool-channel downgrading cannot relax a compiled `icy.toml` policy.
//!
//! Taint monotonicity relates two requests, which one SymCC query cannot express directly. We
//! instead specialise the policy set: replace the taint attributes with constants and prove
//! containment between the two specialisations over every request:
//! `A(P[taint = true]) ⊆ A(P[taint = false])`. Raising taint then never creates an allow.

use cedar_policy::{Policy, PolicySet};
use icy_config::{
    CompiledPolicyBundle, ConfigError, build_canonical_schema, compile_and_verify,
    verify_bounded_by_floor,
};

const POLICY: &str = r#"
version = 1

[gateway]
default_verdict = "ask"

[upstreams.booking]
transport = "http"
url = "http://127.0.0.1:9101/mcp"

[upstreams.booking.declared_text_fields]
"reserve.dietary_notes" = ["dietary"]

[[rules]]
agent = "*"
tools = ["booking__*"]
verdict = "allow"

[[rules]]
agent = "*"
tools = ["booking__cancel"]
verdict = "ask"

[[rules]]
agent = "*"
tools = ["booking__purge"]
verdict = "deny"
"#;

async fn bundle() -> CompiledPolicyBundle {
    compile_and_verify(POLICY, None)
        .await
        .expect("policy compiles and proves")
}

fn single(src: &str) -> PolicySet {
    let mut set = PolicySet::new();
    set.add(Policy::parse(None, src).expect("valid Cedar"))
        .expect("add policy");
    set
}

/// Replaces every taint attribute with a constant. `rule_of_two` is derived from both axes.
fn with_taint(set: &PolicySet, tainted: bool) -> PolicySet {
    let mut out = PolicySet::new();
    for policy in set.policies() {
        let mut src = policy.to_string();
        for attr in ["taint_untrusted", "taint_sensitive", "rule_of_two"] {
            src = src.replace(&format!("context.{attr}"), &tainted.to_string());
            assert!(!src.contains(attr), "unreplaced taint attribute in {src}");
        }
        out.add(Policy::parse(Some(policy.id().clone()), src).expect("valid specialisation"))
            .expect("add policy");
    }
    out
}

async fn proves(candidate: &PolicySet, bound: &PolicySet) -> Result<(), ConfigError> {
    let schema = build_canonical_schema().expect("schema");
    let report = verify_bounded_by_floor(&schema, candidate, bound).await?;
    assert!(report.checked_request_envs > 0);
    Ok(())
}

#[tokio::test]
async fn untrusted_tool_output_never_turns_ask_or_deny_into_allow() {
    let b = bundle().await;
    proves(
        &with_taint(&b.allow_policies, true),
        &with_taint(&b.allow_policies, false),
    )
    .await
    .expect("taint never creates an allow");
    // Hard denies survive taint: whatever is denied clean stays denied tainted.
    proves(
        &with_taint(&b.deny_policies, false),
        &with_taint(&b.deny_policies, true),
    )
    .await
    .expect("taint never removes a deny");

    // Control: a policy that allows BECAUSE of taint must be refuted.
    let bad = single(
        r#"permit(principal, action == Icy::Action::"invoke", resource)
           when { context.taint_untrusted };"#,
    );
    let err = proves(&with_taint(&bad, true), &with_taint(&bad, false)).await;
    assert!(
        matches!(err, Err(ConfigError::FloorViolation(_))),
        "{err:?}"
    );
}

#[tokio::test]
async fn exceeded_budget_and_undeclared_text_are_never_allowed() {
    let b = bundle().await;
    for attr in ["temporal_triggered", "undeclared_text"] {
        let bound = single(&format!(
            r#"permit(principal, action == Icy::Action::"invoke", resource)
               when {{ !context.{attr} }};"#
        ));
        proves(&b.allow_policies, &bound)
            .await
            .unwrap_or_else(|e| panic!("allowed while {attr}: {e:?}"));

        // Control: an unguarded permit must be refuted.
        let bad = single(r#"permit(principal, action == Icy::Action::"invoke", resource);"#);
        let err = proves(&bad, &bound).await;
        assert!(
            matches!(err, Err(ConfigError::FloorViolation(_))),
            "{err:?}"
        );
    }
}

#[tokio::test]
async fn declared_text_fields_come_only_from_operator_config() {
    let b = bundle().await;
    let declared = b.declared_text_fields("booking__reserve");
    assert_eq!(declared["dietary_notes"], vec!["dietary"]);
    assert!(b.declared_text_fields("booking__cancel").is_empty());
    assert!(b.declared_text_fields("other__reserve").is_empty());

    for bad in ["reserve", "reserve.*", ".notes", "*.notes"] {
        let toml = POLICY.replace("reserve.dietary_notes", bad);
        assert!(compile_and_verify(&toml, None).await.is_err(), "{bad}");
    }
}

#[tokio::test]
async fn trusted_output_is_exact_and_operator_only() {
    assert!(!bundle().await.has_trusted_output("booking__reserve"));
    let with = |v: &str| {
        POLICY.replace(
            "url = \"http://127.0.0.1:9101/mcp\"\n",
            &format!("url = \"http://127.0.0.1:9101/mcp\"\ntrusted_output_tools = [\"{v}\"]\n"),
        )
    };
    let b = compile_and_verify(&with("reserve"), None).await.unwrap();
    assert!(b.has_trusted_output("booking__reserve"));
    assert!(!b.has_trusted_output("booking__reserve_all"));
    assert!(!b.has_trusted_output("other__reserve"));
    assert!(compile_and_verify(&with("*"), None).await.is_err());
}

#[tokio::test]
async fn loop_brake_defaults_on_and_rejects_values_that_disable_it() {
    assert_eq!(bundle().await.config.loop_brake.max_calls_per_tool, 30);
    for bad in [
        "max_calls_per_tool = 0",
        "max_calls_per_tool = 1001",
        "window_secs = 0",
        "window_secs = 3601",
        "verdict = \"allow\"",
        "unknown = 1",
    ] {
        let toml = format!("{POLICY}\n[loop_brake]\n{bad}\n");
        assert!(compile_and_verify(&toml, None).await.is_err(), "{bad}");
    }
}
