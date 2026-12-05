//! C2PA 2.3 Annex A.5 / 18.6 bounded non-Merkle BMFF binding.
//! All box boundaries are supplied by the C++ parser, not re-parsed here.
use super::*;
pub(super) const UUID: &str = "d8fec3d61b0e483c92975828877ec481";
#[derive(Clone)]
pub(super) struct RootBox {
    pub offset: u64,
    pub size: u64,
    pub header: u64,
    pub kind: String,
    pub uuid: Option<String>,
}
pub(super) fn roots(observations: &[NativeObservation]) -> Check<Vec<RootBox>> {
    let mut fields: BTreeMap<&str, BTreeMap<&str, &RawValue>> = BTreeMap::new();
    for o in observations {
        if o.namespace == "c2pa.container" && o.key == "bmff_unsupported_scope" {
            return Err("unsupported_bmff_update_or_merkle_carrier");
        }
        if o.namespace.starts_with("c2pa.bmff.box")
            && fields
                .entry(&o.namespace)
                .or_default()
                .insert(&o.key, &o.value)
                .is_some()
        {
            return Err("ambiguous_bmff_structure");
        }
    }
    if fields.len() > 10000 {
        return Err("resource_limit");
    }
    let mut roots = Vec::new();
    for f in fields.values() {
        roots.push(RootBox {
            offset: f
                .get("box_offset")
                .and_then(|v| number(v))
                .ok_or("missing_bmff_box_range")?,
            size: f
                .get("box_size")
                .and_then(|v| number(v))
                .ok_or("missing_bmff_box_range")?,
            header: f
                .get("box_header_size")
                .and_then(|v| number(v))
                .ok_or("missing_bmff_box_range")?,
            kind: f
                .get("box_type")
                .and_then(|v| text(v))
                .ok_or("missing_bmff_box_type")?
                .into(),
            uuid: f.get("box_uuid").and_then(|v| text(v)).map(str::to_owned),
        });
    }
    roots.sort_by_key(|b| b.offset);
    let mut end = 0;
    for b in &roots {
        if b.offset != end || !matches!(b.header, 8 | 16) || b.size < b.header {
            return Err("invalid_bmff_box_ranges");
        }
        end = b
            .offset
            .checked_add(b.size)
            .ok_or("invalid_bmff_box_ranges")?;
    }
    Ok(roots)
}
pub(super) fn binding(context: &mut BindingContext<'_>, value: &Value, claim: &Value) -> Check<()> {
    if context.bmff.is_empty() {
        return Err("bmff_asset_required");
    }
    if field(value, "merkle")?.is_some() {
        return Err("unsupported_bmff_merkle_binding");
    }
    // This strict policy never silently permits exclusions of media or metadata boxes.
    // More general XPath/FullBox/subset exclusion policies remain unverified.
    let exclusions = array(required(value, "exclusions")?)?;
    if exclusions.len() != 3 {
        return Err("unsupported_bmff_exclusion_policy");
    }
    let mut found = BTreeSet::new();
    for exclusion in exclusions {
        let xpath = txt(required(exclusion, "xpath")?)?;
        if !found.insert(xpath) {
            return Err("unsupported_bmff_exclusion_policy");
        }
        match xpath {
            "/ftyp" | "/mfra" if map(exclusion)?.len() == 1 => {}
            "/uuid" if map(exclusion)?.len() == 2 => {
                let entries = array(required(exclusion, "data")?)?;
                if entries.len() != 1
                    || map(&entries[0])?.len() != 2
                    || uint(required(&entries[0], "offset")?)? != 8
                    || hex(bytes(
                        required(&entries[0], "value")
                            .or_else(|_| required(&entries[0], "data"))?,
                    )?) != UUID
                {
                    return Err("unsupported_bmff_exclusion_policy");
                }
            }
            _ => return Err("unsupported_bmff_exclusion_policy"),
        }
    }
    if found != BTreeSet::from(["/ftyp", "/mfra", "/uuid"]) {
        return Err("unsupported_bmff_exclusion_policy");
    }
    let size = read_input(context.input, 0, 0)
        .map_err(|_| "source_read_failed")?
        .source_size;
    if context
        .bmff
        .last()
        .and_then(|b| b.offset.checked_add(b.size))
        != Some(size)
    {
        return Err("invalid_bmff_box_ranges");
    }
    let mut hasher =
        Hasher::new(digest(algorithm(value, claim)?)?).map_err(|_| "content_digest_failed")?;
    let mut hashed = false;
    for node in context.bmff {
        let excluded = matches!(node.kind.as_str(), "ftyp" | "mfra")
            || node.kind == "uuid" && node.header == 8 && node.uuid.as_deref() == Some(UUID);
        if excluded {
            continue;
        }
        hashed = true;
        hasher
            .update(&node.offset.to_be_bytes())
            .map_err(|_| "content_digest_failed")?;
        let mut at = node.offset;
        let end = node.offset + node.size;
        while at < end {
            if context.started.elapsed().as_millis() > u128::from(context.limits.max_wall_time_ms) {
                return Err("resource_limit");
            }
            let count = (end - at).min(65536) as u32;
            if u64::from(count)
                > context
                    .limits
                    .max_read_bytes
                    .saturating_sub(context.run.read_bytes)
            {
                return Err("resource_limit");
            }
            let read = read_input(context.input, at, count).map_err(|_| "source_read_failed")?;
            if read.bytes.len() != count as usize {
                return Err("source_read_failed");
            }
            context.run.read_bytes += u64::from(count);
            hasher
                .update(&read.bytes)
                .map_err(|_| "content_digest_failed")?;
            at += u64::from(count);
        }
    }
    if !hashed {
        return Err("missing_bmff_bound_content");
    }
    if hasher
        .finish()
        .map_err(|_| "content_digest_failed")?
        .as_ref()
        != bytes(required(value, "hash")?)?
    {
        return Err("invalid");
    }
    Ok(())
}
