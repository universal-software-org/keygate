//! The colours of the design and the arithmetic of its smooth corners. GDI draws jagged ones, so keygate works out how
//! much of each corner pixel is covered and mixes the colours itself.

/// Red, green, blue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rgb(pub u8, pub u8, pub u8);

#[derive(Clone, Copy, Debug)]
pub struct Palette {
    pub bg: Rgb,
    /// Buttons, fields and the vault's card.
    pub card: Rgb,
    pub ink: Rgb,
    pub dim: Rgb,
    pub line: Rgb,
    /// The command box and the chosen item of the menu.
    pub soft: Rgb,
    /// Red is only for danger.
    pub warn: Rgb,
    pub warn_bg: Rgb,
    pub accent: Rgb,
    pub on_accent: Rgb,
    pub accent_soft: Rgb,
}

pub const LIGHT: Palette = Palette {
    bg: Rgb(0xf7, 0xf8, 0xf9),
    card: Rgb(0xff, 0xff, 0xff),
    ink: Rgb(0x19, 0x1b, 0x1e),
    dim: Rgb(0x5a, 0x60, 0x68),
    line: Rgb(0xda, 0xdd, 0xe1),
    soft: Rgb(0xec, 0xee, 0xf1),
    warn: Rgb(0xa3, 0x20, 0x0f),
    warn_bg: Rgb(0xfd, 0xeb, 0xe7),
    accent: Rgb(0x1d, 0x5b, 0xc4),
    on_accent: Rgb(0xff, 0xff, 0xff),
    accent_soft: Rgb(0xe3, 0xec, 0xfb),
};

pub const DARK: Palette = Palette {
    bg: Rgb(0x20, 0x22, 0x25),
    card: Rgb(0x2a, 0x2d, 0x31),
    ink: Rgb(0xf1, 0xf2, 0xf4),
    dim: Rgb(0xae, 0xb4, 0xbc),
    line: Rgb(0x3f, 0x44, 0x4a),
    soft: Rgb(0x33, 0x37, 0x3c),
    warn: Rgb(0xff, 0xb4, 0xa5),
    warn_bg: Rgb(0x4a, 0x23, 0x1c),
    accent: Rgb(0x8a, 0xb6, 0xff),
    on_accent: Rgb(0x0b, 0x21, 0x49),
    accent_soft: Rgb(0x26, 0x36, 0x4f),
};

/// How much of the pixel `(x, y)` of the top left corner of a rounded box lies inside its outline, and inside its border
/// of this width. The other corners mirror it.
pub fn corner(x: i32, y: i32, radius: i32, border: i32) -> (f32, f32) {
    let (dx, dy) = ((radius - x) as f32 - 0.5, (radius - y) as f32 - 0.5);
    let distance = (dx * dx + dy * dy).sqrt();
    let cover = |r: i32| (r as f32 - distance + 0.5).clamp(0.0, 1.0);
    (cover(radius), cover(radius - border))
}

/// `front` over `back`, covering this much of it.
pub fn mix(back: Rgb, front: Rgb, cover: f32) -> Rgb {
    let part = |b: u8, f: u8| (f32::from(b) + (f32::from(f) - f32::from(b)) * cover).round() as u8;
    Rgb(part(back.0, front.0), part(back.1, front.1), part(back.2, front.2))
}
