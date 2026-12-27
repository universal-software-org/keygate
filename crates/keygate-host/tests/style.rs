//! The colours of the design can be read, and the corners are smooth.

use keygate_host::style::*;

fn luminance(c: Rgb) -> f64 {
    let part = |v: u8| {
        let v = f64::from(v) / 255.0;
        if v <= 0.04045 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) }
    };
    0.2126 * part(c.0) + 0.7152 * part(c.1) + 0.0722 * part(c.2)
}

fn contrast(a: Rgb, b: Rgb) -> f64 {
    let (a, b) = (luminance(a), luminance(b));
    (a.max(b) + 0.05) / (a.min(b) + 0.05)
}

#[test]
fn text_reads_on_every_background_it_is_put_on() {
    for (name, p) in [("light", LIGHT), ("dark", DARK)] {
        let pairs = [
            ("text", p.ink, p.bg),
            ("text on a card", p.ink, p.card),
            ("text on the command box", p.ink, p.soft),
            ("text on the note", p.ink, p.accent_soft),
            ("faint", p.dim, p.bg),
            ("faint on a card", p.dim, p.card),
            ("faint on the command box", p.dim, p.soft),
            ("main button", p.on_accent, p.accent),
            ("warning title", p.warn, p.warn_bg),
            ("warning body", p.ink, p.warn_bg),
            ("red line", p.warn, p.bg),
            ("waiting for Hello", p.accent, p.bg),
        ];
        for (what, fore, back) in pairs {
            assert!(contrast(fore, back) >= 4.5, "{name}, {what}: {:.2}", contrast(fore, back));
        }
        // Where the edge is the only sign of a control: ticks, fields and the focus ring.
        for (what, edge) in [("tick", p.dim), ("focus", p.ink), ("ticked", p.accent)] {
            assert!(contrast(edge, p.bg) >= 3.0, "{name}, {what}");
        }
    }
}

#[test]
fn a_corner_fades_from_outside_to_inside() {
    // The far corner pixel of the square is outside, the one by the arc's centre is inside the border.
    assert_eq!(corner(0, 0, 10, 1), (0.0, 0.0));
    assert_eq!(corner(9, 9, 10, 1), (1.0, 1.0));
    // On the arc: part of a pixel, so that the edge is smooth.
    let partly = (0..10).flat_map(|x| (0..10).map(move |y| corner(x, y, 10, 1).0)).filter(|c| *c > 0.05 && *c < 0.95).count();
    assert!(partly >= 8, "{partly}");
    // The border lies between the two edges.
    for x in 0..10 {
        for y in 0..10 {
            let (outer, inner) = corner(x, y, 10, 2);
            assert!(inner <= outer, "{x} {y}");
            assert_eq!(corner(x, y, 10, 2), corner(y, x, 10, 2));
        }
    }
    assert_eq!(corner(2, 9, 10, 5), (1.0, 0.0), "in the border");
}

#[test]
fn colours_are_mixed_by_coverage() {
    let (black, white) = (Rgb(0, 0, 0), Rgb(255, 255, 255));
    assert_eq!(mix(black, white, 0.0), black);
    assert_eq!(mix(black, white, 1.0), white);
    assert_eq!(mix(black, white, 0.5), Rgb(128, 128, 128));
}
