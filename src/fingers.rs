//! Mapping between fprintd finger names and the WinBio finger subtypes stored on the chip.

pub const FINGERS: [(&str, u16); 10] = [
    ("right-thumb", 1),
    ("right-index-finger", 2),
    ("right-middle-finger", 3),
    ("right-ring-finger", 4),
    ("right-little-finger", 5),
    ("left-thumb", 6),
    ("left-index-finger", 7),
    ("left-middle-finger", 8),
    ("left-ring-finger", 9),
    ("left-little-finger", 10),
];

pub fn subtype(name: &str) -> Option<u16> {
    FINGERS.iter().find(|(n, _)| *n == name).map(|(_, s)| *s)
}

/// Name for a stored subtype. Fingers enrolled with "unspecified position" (0xf5..0xfe, as done
/// by python-validity's playground and the Windows driver) have no fprintd name; they are mapped
/// onto the finger names that are still free so that fprintd clients can list and delete them.
pub fn names_for(subtypes: &[u16]) -> Vec<(u16, &'static str)> {
    let mut used: Vec<&str> = Vec::new();
    let mut out = Vec::new();
    for &s in subtypes {
        if let Some((n, _)) = FINGERS.iter().find(|(_, st)| *st == s) {
            used.push(n);
            out.push((s, *n));
        }
    }
    for &s in subtypes {
        if FINGERS.iter().any(|(_, st)| *st == s) {
            continue;
        }
        // Prefer the index fingers for unnamed prints, they are the most likely.
        let order = [2u16, 7, 3, 8, 1, 6, 4, 9, 5, 10];
        if let Some(n) = order
            .iter()
            .filter_map(|o| FINGERS.iter().find(|(_, st)| st == o).map(|(n, _)| *n))
            .find(|n| !used.contains(n))
        {
            used.push(n);
            out.push((s, n));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unnamed_fingers_get_free_names() {
        let n = names_for(&[0xf5, 2]);
        assert_eq!(
            n,
            vec![(2, "right-index-finger"), (0xf5, "left-index-finger")]
        );
    }
}
