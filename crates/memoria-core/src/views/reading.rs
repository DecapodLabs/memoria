//! Two independent reads. The initial projection never serializes today's graph,
//! diagnostic exclusions, ranked scores or a receipt of actual delivery.
use super::*;
use crate::bitemporal::{TemporalPoint, TimePrecision};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadingRequest {
    pub revision: String,
    pub cutoff: i64,
    pub query: String,
    pub max_bytes: usize,
    pub max_sensitivity: u8,
    pub project: Option<String>,
    pub grant: Option<LibrarianGrant>,
    #[serde(default)]
    pub host_authority_revoked: bool,
}

fn exact(point: Option<&TemporalPoint>) -> Option<i64> {
    let point = point?;
    (point.precision == TimePrecision::Second).then_some(point.timestamp)?
}

impl ReadingRequest {
    fn visible(&self, snap: &Snapshot, oid: &str, now: i64, at: i64) -> Set<u32> {
        let project = self.project.as_deref();
        let (mut ids, ..) = collect_permitted_scope(
            snap,
            oid,
            Some(self.max_sensitivity),
            self.grant.as_ref(),
            now,
            project,
            None,
            None,
            None,
            None,
            true,
        );
        ids.retain(|id| {
            let Some(bt) = snap.graph.bitemporal.get(id) else {
                return false;
            };
            let labels = node_labels_lower(snap, *id);
            let record = &snap.records[id];
            // This surface has no recipient resolver or authenticated audience.
            // Restrict it to attributable source records, never derived summaries.
            if labels
                .iter()
                .any(|l| l.starts_with("audience:") || l.starts_with("recipient-ref:"))
                || labels.contains("summary")
                || labels.contains("session-summary")
                || labels
                    .iter()
                    .filter_map(|l| l.strip_prefix("project:"))
                    .any(|p| !project.is_some_and(|q| p.eq_ignore_ascii_case(q)))
                || !matches!(
                    record.metadata.get(Field::DerivationKind),
                    Some(crate::Value::DerivationKind(
                        DerivationKind::Original | DerivationKind::Extracted
                    ))
                )
                || bt
                    .dimensions
                    .sensitivity
                    .is_some_and(|s| s > self.max_sensitivity)
                || record.payload.contains("[REDACTED]")
            {
                return false;
            }
            let mut applies = bt.scopes.is_empty();
            for scope in &bt.scopes {
                if scope.matches_context(project, project, None)
                    && scope.expires_at.is_none_or(|end| at < end)
                {
                    if scope.negative {
                        return false;
                    }
                    applies = true;
                }
            }
            applies
        });
        ids
    }
}

/// The caller supplies the original accepted snapshot for both phases. Only the
/// reveal may select later records. Access restrictions always come from both
/// the inspected revision and the current accepted branch.
pub fn reading_set(req: &ReadingRequest, reveal: bool) -> Result<JsonValue> {
    if req.host_authority_revoked || req.max_sensitivity > 3 {
        return Err("READING_DENIED".into());
    }
    if req.query.trim().is_empty() || req.query.len() > 1024 || req.max_bytes > 1_048_576 {
        return Err("INVALID_READING_BOUNDS".into());
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "READING_CLOCK_UNAVAILABLE")?
        .as_secs() as i64;
    if req.cutoff > now {
        return Err("FUTURE_READING_CUTOFF".into());
    }
    let tip = revision("refs/heads/main")?;
    if req.revision.len() != tip.len() || !req.revision.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("PINNED_READING_REVISION_REQUIRED".into());
    }
    let pin = if req.revision == tip {
        tip.clone()
    } else {
        verify_accepted_ancestry(&req.revision, Some(&tip))
            .map_err(|_| "UNACCEPTED_READING_REVISION")?
            .0
    };
    let past = Snapshot::load(&pin)?;
    let latest = (pin != tip).then(|| Snapshot::load(&tip)).transpose()?;
    let current = latest.as_ref().unwrap_or(&past);
    let (snap, oid, at, phase) = if reveal {
        (current, &tip, now, "reveal")
    } else {
        (&past, &pin, req.cutoff, "available_then")
    };
    let visible_now = req.visible(current, &tip, now, now);
    let mut eligible = if reveal {
        visible_now.clone()
    } else {
        req.visible(snap, oid, now, at)
    };
    eligible.retain(|id| {
        if !visible_now.contains(id) {
            return false;
        }
        let rec = &snap.records[id];
        let live = &current.records[id];
        let temporal = &snap.graph.bitemporal[id].temporal;
        let (Some(observed), Some(known)) = (
            exact(temporal.observation_time.as_ref()),
            exact(temporal.known_at.as_ref()),
        ) else {
            return false;
        };
        // A historical name may change, but a replacement must never inherit access.
        if rec.payload != live.payload
            || rec.source != live.source
            || rec.time != live.time
            || snap.graph.sources.get(&rec.source) != current.graph.sources.get(&live.source)
            || snap.graph.nodes[id].provenance != current.graph.nodes[id].provenance
            || observed > known
            || known > at
            || temporal
                .valid_from
                .as_ref()
                .is_some_and(|p| exact(Some(p)).is_none_or(|t| t > at))
            || temporal
                .valid_until
                .as_ref()
                .is_some_and(|p| exact(Some(p)).is_none_or(|t| at >= t))
        {
            return false;
        }
        !reveal || known > req.cutoff || !past.records.contains_key(id)
    });

    // Rank only permitted evidence. A contrary source may use different words.
    let terms: Set<_> = tokenize(&req.query).into_iter().collect();
    let mut matches = Vec::new();
    for &id in &eligible {
        let words: Set<_> = tokenize(&snap.records[&id].payload).into_iter().collect();
        let score = terms.intersection(&words).count();
        if score > 0 {
            matches.push((std::cmp::Reverse(score), id));
        }
    }
    matches.sort_unstable();
    let mut result = json!({
        "schema":"memoria.reading.v1", "phase":phase, "revision":oid, "cutoff":req.cutoff,
        "recorded_retrieval":false, "authority_to_act":false, "status":"unknown",
        "items":[], "omission":null
    });
    // Include the CLI newline and escaped UTF-8. Never truncate an evidence span.
    let bytes = |v: &JsonValue| v.to_string().len() + 1;
    if bytes(&result) > req.max_bytes {
        return Err("READING_BUDGET_TOO_SMALL".into());
    }
    let mut order: Vec<_> = matches.into_iter().map(|(_, id)| id).collect();
    let item = |id: u32| json!({"node_id":id, "payload":snap.records[&id].payload});
    if let Some(&first) = order.first() {
        // Visit each direct edge once. Only a visible endpoint may affect ordering.
        let mut contrary = Set::new();
        for &id in &eligible {
            for edge in &snap.graph.nodes[&id].edges {
                if (id == first || edge.target == first)
                    && EdgeKind::classify(&edge.kind).is_contradiction()
                {
                    let peer = if id == first { edge.target } else { id };
                    if peer != first && eligible.contains(&peer) {
                        contrary.insert(peer);
                    }
                }
            }
        }
        if let Some(peer) = contrary
            .into_iter()
            .min_by_key(|&id| (bytes(&item(id)), id))
        {
            order.retain(|&id| id != peer);
            order.insert(1, peer);
        }
    }
    let mut omitted = false;
    let mut used = bytes(&result);
    let mut rows = Vec::new();
    for id in order {
        let row = item(id);
        let cost = row.to_string().len() + usize::from(!rows.is_empty());
        // Replacing "unknown" by "found" frees two bytes on the first match.
        let next = used + cost - if rows.is_empty() { 2 } else { 0 };
        if next > req.max_bytes || rows.len() == MAX_VIEW_LIMIT {
            omitted = true;
            continue;
        }
        used = next;
        rows.push(row);
    }
    if !rows.is_empty() {
        result["status"] = json!("found");
        result["items"] = JsonValue::Array(rows);
    }
    if omitted {
        result["omission"] = json!("budget");
        if bytes(&result) > req.max_bytes {
            result["omission"] = JsonValue::Null;
        }
    }
    if bytes(&result) > req.max_bytes {
        return Err("READING_BUDGET_TOO_SMALL".into());
    }
    if revision("refs/heads/main")? != tip {
        return Err("READING_CHANGED_RETRY".into());
    }
    Ok(result)
}
