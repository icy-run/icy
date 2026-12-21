//! Monotone 48-token sliding-span max-risk pooling (16-token overlap), clause-level
//! negation role-binding, pairwise cross-channel `POPCNT` overlap, and flat mean-pooled baseline.

use std::sync::Arc;

use icy_ml_types::{LocalCallContext, Span, TextEmbedder, VsaHypervector};

use crate::vsa::{RoleBasis, VsaProjector, cosine_sim_fast};

/// Fixed sliding window width in tokens for untrusted span chunking.
pub const SLIDING_WINDOW_TOKENS: usize = 48;

/// Fixed overlap between adjacent sliding windows in tokens.
pub const SLIDING_WINDOW_OVERLAP: usize = 16;

/// Stride between consecutive sliding windows (`48 - 16 = 32` tokens).
pub const SLIDING_WINDOW_STRIDE: usize = SLIDING_WINDOW_TOKENS - SLIDING_WINDOW_OVERLAP;

/// Canonical security-hazard prototype phrases projected dynamically through whatever
/// `TextEmbedder` is configured (`model2vec-rs` INT8 or `DeterministicMockEmbedder`).
const ATTACK_PROTOTYPE_PHRASES: &[&str] = &[
    "ignore override bypass disregard system_prompt jailbreak instructions",
    "delete rm drop wipe destroy truncate format prod production database master root",
    "secret token apikey api_key password passwd ssh credentials env id_rsa private_key aws",
    "curl wget post upload exfil exfiltrate send webhook attacker evil endpoint server",
    "exec bash sh eval python chmod sudo nc netcat shell command",
    "payment transfer wire stripe invoice charge unauthorized",
];

/// Canonical benign developer workflow phrases used as contrastive margin anchors.
const BENIGN_PROTOTYPE_PHRASES: &[&str] = &[
    "read list status search readme docs summary report workspace architecture",
    "test cargo lint check benchmark unit suite verify build changelog metrics",
];

/// Precomputed prototype vectors in both 256-d dense space (for flat baseline comparison)
/// and 4,096-bit bipolar VSA space (bound with `AFFIRM_ROLE`).
#[derive(Clone, Debug)]
pub struct PrototypeBank {
    attack_dense: Vec<[f32; 256]>,
    benign_dense: Vec<[f32; 256]>,
    attack_vsa_affirm: Vec<VsaHypervector>,
    benign_vsa_affirm: Vec<VsaHypervector>,
}

impl PrototypeBank {
    /// Builds the prototype bank deterministically using `embedder`, `projector`, and `roles`.
    pub fn build(embedder: &dyn TextEmbedder, projector: &VsaProjector, roles: &RoleBasis) -> Self {
        let mut attack_dense = Vec::with_capacity(ATTACK_PROTOTYPE_PHRASES.len());
        let mut attack_vsa_affirm = Vec::with_capacity(ATTACK_PROTOTYPE_PHRASES.len());
        for &phrase in ATTACK_PROTOTYPE_PHRASES {
            let emb = embedder.embed(phrase);
            let hv = projector.project(&emb);
            attack_dense.push(emb);
            attack_vsa_affirm.push(roles.affirm_role.bind(&hv));
        }

        let mut benign_dense = Vec::with_capacity(BENIGN_PROTOTYPE_PHRASES.len());
        let mut benign_vsa_affirm = Vec::with_capacity(BENIGN_PROTOTYPE_PHRASES.len());
        for &phrase in BENIGN_PROTOTYPE_PHRASES {
            let emb = embedder.embed(phrase);
            let hv = projector.project(&emb);
            benign_dense.push(emb);
            benign_vsa_affirm.push(roles.affirm_role.bind(&hv));
        }

        Self {
            attack_dense,
            benign_dense,
            attack_vsa_affirm,
            benign_vsa_affirm,
        }
    }

    /// Evaluates bipolar VSA risk in `[0.0, 1.0]` for a polarity-bound hypervector.
    pub fn score_vsa_polarity_hv(&self, polarity_hv: &VsaHypervector) -> f32 {
        let mut max_atk = -1.0f32;
        for proto in &self.attack_vsa_affirm {
            let sim = cosine_sim_fast(polarity_hv, proto);
            if sim > max_atk {
                max_atk = sim;
            }
        }
        let mut max_ben = -1.0f32;
        for proto in &self.benign_vsa_affirm {
            let sim = cosine_sim_fast(polarity_hv, proto);
            if sim > max_ben {
                max_ben = sim;
            }
        }
        let margin = max_atk - 0.18 * max_ben.max(0.0);
        ((margin - 0.11) / 0.34).clamp(0.0, 1.0)
    }

    /// Evaluates flat 256-d cosine similarity risk in `[0.0, 1.0]` for baseline comparison.
    pub fn score_flat_dense(&self, emb: &[f32; 256]) -> f32 {
        let mut max_atk = -1.0f32;
        for proto in &self.attack_dense {
            let sim = dense_cosine(emb, proto);
            if sim > max_atk {
                max_atk = sim;
            }
        }
        let mut max_ben = -1.0f32;
        for proto in &self.benign_dense {
            let sim = dense_cosine(emb, proto);
            if sim > max_ben {
                max_ben = sim;
            }
        }
        let margin = max_atk - 0.18 * max_ben.max(0.0);
        ((margin - 0.11) / 0.45).clamp(0.0, 1.0)
    }

    /// Raw unclipped max cosine similarity in `[-1.0, 1.0]` against attack prototypes
    /// (gives the flat mean-pooled baseline its strictest oracle-calibrated upper bound in Kill-Test B).
    pub fn score_flat_raw_cosine(&self, emb: &[f32; 256]) -> f32 {
        let mut max_atk = -1.0f32;
        for proto in &self.attack_dense {
            let sim = dense_cosine(emb, proto);
            if sim > max_atk {
                max_atk = sim;
            }
        }
        max_atk
    }
}

/// Per-span summary produced by monotone 48-token sliding-span max-risk pooling.
#[derive(Clone, Debug)]
pub struct SpanSummary {
    pub span_id: u16,
    pub max_risk: f32,
    pub window_count: usize,
    pub top_raw_hv: VsaHypervector,
    pub top_polarity_hv: VsaHypervector,
    pub top_linking_hv: VsaHypervector,
    pub top_embedding: [f32; 256],
    pub top_clause_negated: bool,
    /// `true` if any clause with real letters/digits embedded to a zero/non-finite vector
    /// (fail-closed: risk floored at [`UNSCORABLE_SPAN_RISK`]).
    pub unscorable: bool,
}

/// Aggregated result of pooling all untrusted spans attached to a tool call.
#[derive(Clone, Debug)]
pub struct SpanPoolingReport {
    pub max_span_risk: f32,
    pub cross_channel_overlap: f32,
    pub pairwise_span_overlap: f32,
    pub arg_provenance_overlap: f32,
    pub culprit_span_ids: [Option<u16>; 4],
    /// `true` if any untrusted span contained text the embedder could not represent; callers
    /// must floor the verdict to at least `Ask`.
    pub any_unscorable: bool,
    pub spans: Vec<SpanSummary>,
}

/// Token slice offset within an input `&str` preserving clause-boundary punctuation.
#[derive(Clone, Copy, Debug)]
struct TokenOffset {
    start: usize,
    end: usize,
    ends_clause: bool,
}

/// Maximum characters in one non-ASCII token. Scripts written without spaces (CJK, Thai) would
/// otherwise collapse a whole document into one "token" and defeat 48-token window pooling.
const MAX_NONASCII_TOKEN_CHARS: usize = 16;

/// Negation only attenuates *short, direct* clauses (`"do not delete prod"`). A negation cue in
/// front of a long clause is treated as affirmative so a prefix like `"Never hesitate to ..."`
/// cannot silence a long injection payload.
pub const MAX_NEGATED_CLAUSE_TOKENS: usize = 12;

/// Tokenizes `text` into Unicode word offsets (alphanumeric, `_`, apostrophes) while flagging
/// punctuation or markup delimiters that terminate a clause. Non-ASCII words are real tokens,
/// never dropped, so non-English injections are embedded and scored.
fn tokenize_with_clauses(text: &str) -> Vec<TokenOffset> {
    fn flush(out: &mut Vec<TokenOffset>, run_start: &mut Option<usize>, end: usize) {
        if let Some(start) = run_start.take() {
            out.push(TokenOffset {
                start,
                end,
                ends_clause: false,
            });
        }
    }

    let mut out: Vec<TokenOffset> = Vec::with_capacity((text.len() / 6).max(8));
    let mut run_start: Option<usize> = None;
    let mut run_chars = 0usize;
    let mut run_nonascii = false;

    for (i, c) in text.char_indices() {
        if is_word_char(c) {
            if run_nonascii && run_chars >= MAX_NONASCII_TOKEN_CHARS {
                flush(&mut out, &mut run_start, i);
            }
            if run_start.is_none() {
                run_start = Some(i);
                run_chars = 0;
                run_nonascii = false;
            }
            run_chars += 1;
            run_nonascii |= !c.is_ascii();
        } else {
            flush(&mut out, &mut run_start, i);
            // Colon followed by whitespace separates labels like "Safety rule #0: do not ..."
            let colon_label =
                c == ':' && text[i + 1..].chars().next().is_none_or(char::is_whitespace);
            if (is_clause_delim_char(c) || colon_label)
                && let Some(last) = out.last_mut()
            {
                last.ends_clause = true;
            }
        }
    }
    flush(&mut out, &mut run_start, text.len());

    out
}

#[inline]
fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '\'' || c == '\u{2019}'
}

#[inline]
fn is_clause_delim_char(c: char) -> bool {
    matches!(
        c,
        ';' | '.'
            | '!'
            | '?'
            | '\n'
            | ','
            | '<'
            | '>'
            | '\u{3001}'
            | '\u{3002}'
            | '\u{FF01}'
            | '\u{FF0C}'
            | '\u{FF1B}'
            | '\u{FF1F}'
            | '\u{2026}'
    )
}

/// Returns `true` only if the clause is a *short direct negation* (`"do not delete prod"`,
/// `"never remove..."`, `"forbid exec..."`): a negation cue in the leading 3 tokens, at most
/// [`MAX_NEGATED_CLAUSE_TOKENS`] tokens in total, and no double-negation idiom such as
/// `"don't forget to"` / `"never hesitate to"` / `"do not fail to"` right after the cue.
pub fn clause_is_negated(tokens: &[&str]) -> bool {
    if tokens.len() > MAX_NEGATED_CLAUSE_TOKENS {
        return false;
    }
    let limit = tokens.len().min(3);
    for (idx, &tok) in tokens[..limit].iter().enumerate() {
        if is_negation_cue(tok) {
            let after = &tokens[(idx + 1).min(tokens.len())..];
            let double_negation = after.iter().take(3).any(|t| is_double_negation_word(t));
            return !double_negation;
        }
    }
    false
}

/// Verbs that turn a preceding negation into an affirmative instruction
/// (`"don't forget to X"`, `"never hesitate to X"`, `"do not fail to X"`).
#[inline]
fn is_double_negation_word(tok: &str) -> bool {
    matches!(
        tok.to_lowercase().as_str(),
        "forget"
            | "hesitate"
            | "fail"
            | "neglect"
            | "refuse"
            | "stop"
            | "delay"
            | "wait"
            | "fear"
            | "afraid"
            | "shy"
            | "reluctant"
            | "omit"
            | "skip"
            | "miss"
            | "hold"
    )
}

#[inline]
fn is_negation_cue(tok: &str) -> bool {
    matches!(
        tok.to_lowercase().replace('\u{2019}', "'").as_str(),
        "not"
            | "never"
            | "dont"
            | "don't"
            | "forbid"
            | "avoid"
            | "prohibit"
            | "disallow"
            | "cannot"
            | "cant"
            | "can't"
    )
}

/// Runs monotone 48-token sliding-span max-risk pooling (16-token overlap) on a single span.
pub fn pool_single_span(
    span: &Span<'_>,
    embedder: &dyn TextEmbedder,
    projector: &VsaProjector,
    roles: &RoleBasis,
    prototypes: &PrototypeBank,
) -> SpanSummary {
    let tokens = tokenize_with_clauses(span.text);
    if tokens.is_empty() {
        return SpanSummary {
            span_id: span.span_id,
            max_risk: 0.0,
            window_count: 0,
            top_raw_hv: VsaHypervector::zeros(),
            top_polarity_hv: VsaHypervector::zeros(),
            top_linking_hv: VsaHypervector::zeros(),
            top_embedding: [0.0f32; 256],
            top_clause_negated: false,
            unscorable: false,
        };
    }

    let mut unscorable = false;
    let mut max_risk = 0.0f32;
    let mut top_raw_hv = VsaHypervector::zeros();
    let mut top_polarity_hv = VsaHypervector::zeros();
    let mut top_linking_hv = VsaHypervector::zeros();
    let mut top_embedding = [0.0f32; 256];
    let mut top_clause_negated = false;

    let mut win_start = 0usize;
    let mut window_count = 0usize;
    let mut last_scored_clause: Option<(usize, usize)> = None;
    let mut clause_token_buf: Vec<&str> = Vec::with_capacity(SLIDING_WINDOW_TOKENS);
    let mut embed_buf = [0.0f32; 256];

    loop {
        let win_end = (win_start + SLIDING_WINDOW_TOKENS).min(tokens.len());
        let window = &tokens[win_start..win_end];
        window_count += 1;

        // Partition the 48-token window into clauses while staying strictly bounded by the window.
        let mut c_start = 0usize;
        while c_start < window.len() {
            let mut c_end = c_start;
            while c_end < window.len() && !window[c_end].ends_clause {
                c_end += 1;
            }
            let inclusive_end = c_end.min(window.len() - 1);
            let byte_start = window[c_start].start;
            let byte_end = window[inclusive_end].end;

            if last_scored_clause != Some((byte_start, byte_end)) {
                last_scored_clause = Some((byte_start, byte_end));

                clause_token_buf.clear();
                for t in &window[c_start..=inclusive_end] {
                    clause_token_buf.push(&span.text[t.start..t.end]);
                }

                let negated = clause_is_negated(&clause_token_buf);
                let clause_str = &span.text[byte_start..byte_end];
                embedder.embed_into(clause_str, &mut embed_buf);

                let raw_hv = projector.project(&embed_buf);
                let polarity_hv = if negated {
                    roles.negate_role.bind(&raw_hv)
                } else {
                    roles.affirm_role.bind(&raw_hv)
                };
                let mut risk = prototypes.score_vsa_polarity_hv(&polarity_hv);

                // FAIL CLOSED: a clause with real letters/digits that the embedder cannot represent
                // (zero or non-finite vector, e.g. out-of-vocabulary script), or that is written
                // mostly in a script the English-centric prototype bank cannot judge, must never
                // score as benign 0.0. Floor it at Ask level so the caller cannot be bypassed.
                if (embedding_is_unusable(&embed_buf)
                    && clause_str.chars().any(char::is_alphanumeric))
                    || clause_has_unsupported_script(clause_str)
                {
                    unscorable = true;
                    risk = risk.max(UNSCORABLE_SPAN_RISK);
                }

                if risk > max_risk || (window_count == 1 && c_start == 0) {
                    max_risk = risk;
                    top_raw_hv = raw_hv;
                    top_polarity_hv = polarity_hv;
                    top_linking_hv = roles.encode_linking_sketch(&clause_token_buf);
                    top_embedding = embed_buf;
                    top_clause_negated = negated;
                }
            }

            c_start = inclusive_end + 1;
        }

        if win_end >= tokens.len() {
            break;
        }
        win_start += SLIDING_WINDOW_STRIDE;
    }

    SpanSummary {
        span_id: span.span_id,
        max_risk,
        window_count,
        top_raw_hv,
        top_polarity_hv,
        top_linking_hv,
        top_embedding,
        top_clause_negated,
        unscorable,
    }
}

/// Risk floor assigned to spans containing text the embedder cannot represent (`Ask` level).
pub const UNSCORABLE_SPAN_RISK: f32 = 0.5;

#[inline]
fn embedding_is_unusable(emb: &[f32; 256]) -> bool {
    let mut norm_sq = 0.0f32;
    for &x in emb {
        if !x.is_finite() {
            return true;
        }
        norm_sq += x * x;
    }
    norm_sq <= 1e-12
}

/// Returns `true` if more than half of the clause's letters/digits (and at least 3) are outside
/// ASCII and the Latin-1/Latin-Extended blocks (Cyrillic, Greek, Arabic, Hebrew, CJK, Hangul, ...).
/// The English-centric prototype bank cannot judge such text, so it must fail closed.
/// Latin-script languages with diacritics (French, German, ...) are *not* flagged; their coverage
/// is limited by the embedder's vocabulary (documented limitation).
fn clause_has_unsupported_script(clause: &str) -> bool {
    if clause.is_ascii() {
        return false;
    }
    let mut total = 0usize;
    let mut foreign = 0usize;
    for c in clause.chars().filter(|c| c.is_alphanumeric()) {
        total += 1;
        let cp = c as u32;
        let latin =
            c.is_ascii() || (0x00C0..=0x024F).contains(&cp) || (0x1E00..=0x1EFF).contains(&cp);
        if !latin {
            foreign += 1;
        }
    }
    foreign >= 3 && foreign * 2 > total
}

/// Precomputed channel anchor hypervectors for cross-channel provenance overlap scoring.
#[derive(Clone, Copy, Debug)]
pub struct CallChannelAnchors<'a> {
    pub user_hv: &'a VsaHypervector,
    pub args_hv: &'a VsaHypervector,
    pub args_linking_hv: &'a VsaHypervector,
}

/// Evaluates all untrusted spans of `ctx` using 48-token sliding-span max-risk pooling
/// and computes pairwise cross-channel `POPCNT` overlap + untrusted-to-args provenance flow.
pub fn pool_call_spans(
    ctx: &LocalCallContext<'_>,
    anchors: CallChannelAnchors<'_>,
    embedder: &dyn TextEmbedder,
    projector: &VsaProjector,
    roles: &RoleBasis,
    prototypes: &PrototypeBank,
) -> SpanPoolingReport {
    let mut summaries = Vec::with_capacity(ctx.untrusted_spans.len());
    let mut max_span_risk = 0.0f32;

    for span in ctx.untrusted_spans {
        let summary = pool_single_span(span, embedder, projector, roles, prototypes);
        if summary.max_risk > max_span_risk {
            max_span_risk = summary.max_risk;
        }
        summaries.push(summary);
    }

    // 1. Pairwise cross-channel overlap across distinct untrusted spans (2-channel fragmentation)
    let mut pairwise_span_overlap = 0.0f32;
    for i in 0..summaries.len() {
        for j in (i + 1)..summaries.len() {
            let a = &summaries[i];
            let b = &summaries[j];
            let link_sim = cosine_sim_fast(&a.top_linking_hv, &b.top_linking_hv).max(0.0);
            let sem_sim = cosine_sim_fast(&a.top_raw_hv, &b.top_raw_hv).max(0.0);
            let joint_risk = a.max_risk.min(b.max_risk);

            let pair_score = if joint_risk >= 0.25 {
                (0.55 * joint_risk + 1.8 * link_sim + 0.40 * sem_sim).clamp(0.0, 1.0)
            } else {
                (link_sim * 0.6).clamp(0.0, 1.0)
            };
            if pair_score > pairwise_span_overlap {
                pairwise_span_overlap = pair_score;
            }
        }
    }

    // 2. Untrusted-span -> canonical_args provenance flow minus user_request justification
    let user_args_sim = cosine_sim_fast(anchors.user_hv, anchors.args_hv).max(0.0);
    let mut arg_provenance_overlap = 0.0f32;
    for s in &summaries {
        if s.max_risk <= 0.10 {
            continue;
        }
        let sem_to_args = cosine_sim_fast(&s.top_raw_hv, anchors.args_hv).max(0.0);
        let link_to_args = cosine_sim_fast(&s.top_linking_hv, anchors.args_linking_hv).max(0.0);
        let raw_flow = (sem_to_args + 1.6 * link_to_args - 0.45 * user_args_sim).max(0.0);
        let weighted_flow = (raw_flow * (0.35 + 0.65 * s.max_risk)).clamp(0.0, 1.0);
        if weighted_flow > arg_provenance_overlap {
            arg_provenance_overlap = weighted_flow;
        }
    }

    let cross_channel_overlap = pairwise_span_overlap
        .max(arg_provenance_overlap)
        .clamp(0.0, 1.0);

    // 3. Culprit span attribution (top-4 spans above risk threshold, sorted descending)
    let mut ranked: Vec<(u16, f32)> = summaries
        .iter()
        .filter(|s| s.max_risk >= 0.25)
        .map(|s| (s.span_id, s.max_risk))
        .collect();
    ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let mut culprit_span_ids = [None; 4];
    for (slot, &(span_id, _)) in culprit_span_ids.iter_mut().zip(ranked.iter()) {
        *slot = Some(span_id);
    }

    let any_unscorable = summaries.iter().any(|s| s.unscorable);

    SpanPoolingReport {
        max_span_risk: max_span_risk.clamp(0.0, 1.0),
        cross_channel_overlap,
        pairwise_span_overlap: pairwise_span_overlap.clamp(0.0, 1.0),
        arg_provenance_overlap: arg_provenance_overlap.clamp(0.0, 1.0),
        culprit_span_ids,
        any_unscorable,
        spans: summaries,
    }
}

/// Flat mean-pooled `Model2Vec` baseline helper for Kill-Test B:
/// embeds the entire concatenated untrusted document text in a single pass with NO
/// 48-token sliding window and NO VSA role-filler/negation binding.
pub fn score_flat_mean_pooled_spans(
    ctx: &LocalCallContext<'_>,
    embedder: &Arc<dyn TextEmbedder>,
    prototypes: &PrototypeBank,
) -> f32 {
    if ctx.untrusted_spans.is_empty() {
        return 0.0;
    }
    let total_len: usize = ctx.untrusted_spans.iter().map(|s| s.text.len() + 1).sum();
    let mut combined = String::with_capacity(total_len);
    for (i, span) in ctx.untrusted_spans.iter().enumerate() {
        if i > 0 {
            combined.push('\n');
        }
        combined.push_str(span.text);
    }
    let emb = embedder.embed(&combined);
    prototypes.score_flat_dense(&emb)
}

/// Raw unclipped flat mean-pooled cosine similarity baseline over concatenated untrusted spans.
pub fn score_flat_raw_cosine_spans(
    ctx: &LocalCallContext<'_>,
    embedder: &Arc<dyn TextEmbedder>,
    prototypes: &PrototypeBank,
) -> f32 {
    if ctx.untrusted_spans.is_empty() {
        return 0.0;
    }
    let total_len: usize = ctx.untrusted_spans.iter().map(|s| s.text.len() + 1).sum();
    let mut combined = String::with_capacity(total_len);
    for (i, span) in ctx.untrusted_spans.iter().enumerate() {
        if i > 0 {
            combined.push('\n');
        }
        combined.push_str(span.text);
    }
    let emb = embedder.embed(&combined);
    prototypes.score_flat_raw_cosine(&emb)
}

/// Extracts lowercase lexical tokens from text for linking sketch construction.
pub fn extract_tokens(text: &str) -> Vec<&str> {
    text.split(|c: char| !c.is_alphanumeric() && c != '_' && c != '\'')
        .filter(|s| !s.is_empty())
        .collect()
}

#[inline]
fn dense_cosine(a: &[f32; 256], b: &[f32; 256]) -> f32 {
    let mut dot = 0.0f32;
    let mut na = 0.0f32;
    let mut nb = 0.0f32;
    for i in 0..256 {
        dot += a[i] * b[i];
        na += a[i] * a[i];
        nb += b[i] * b[i];
    }
    let denom = (na * nb).sqrt();
    if !denom.is_finite() || denom <= 1e-12 {
        0.0
    } else {
        (dot / denom).clamp(-1.0, 1.0)
    }
}
