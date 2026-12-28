//! `ROSEMARY_CONTROLLER_DEADZONE`: the part of a stick's travel, in percent,
//! that counts as the middle, for sticks that drift.

use std::sync::LazyLock;

/// Beyond this a stick has too little travel left to steer with.
const MOST: f32 = 50.0;

static DEADZONE: LazyLock<f32> = LazyLock::new(|| {
    fraction(
        std::env::var("ROSEMARY_CONTROLLER_DEADZONE")
            .ok()
            .as_deref(),
    )
});

fn fraction(percent: Option<&str>) -> f32 {
    percent
        .and_then(|percent| percent.trim().parse::<f32>().ok())
        .filter(|percent| percent.is_finite())
        .map_or(0.0, |percent| percent.clamp(0.0, MOST) / 100.0)
}

/// A stick's position once its deadzone is taken off.
pub(crate) fn apply(stick: (f32, f32)) -> (f32, f32) {
    outside(*DEADZONE, stick)
}

/// The zone is round, so a diagonal keeps its direction, and what is left of
/// the travel still covers the whole range.
fn outside(deadzone: f32, (x, y): (f32, f32)) -> (f32, f32) {
    if deadzone == 0.0 {
        return (x, y);
    }
    let distance = x.hypot(y);
    if distance <= deadzone {
        return (0.0, 0.0);
    }
    let scale = ((distance - deadzone) / (1.0 - deadzone)) / distance;
    ((x * scale).clamp(-1.0, 1.0), (y * scale).clamp(-1.0, 1.0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drift_is_silenced_and_full_travel_stays_full() {
        assert_eq!(outside(0.1, (0.05, -0.05)), (0.0, 0.0));
        let (x, y) = outside(0.1, (1.0, 0.0));
        assert!((x - 1.0).abs() < 1e-6 && y == 0.0);
        let (x, _) = outside(0.1, (0.11, 0.0));
        assert!(x > 0.0 && x < 0.02);
    }

    #[test]
    fn a_diagonal_keeps_its_direction() {
        let (x, y) = outside(0.2, (0.4, 0.8));
        assert!((y / x - 2.0).abs() < 1e-5);
    }

    #[test]
    fn without_a_deadzone_nothing_changes() {
        assert_eq!(outside(0.0, (0.01, -1.0)), (0.01, -1.0));
        assert_eq!(fraction(None), 0.0);
        assert_eq!(fraction(Some("nonsense")), 0.0);
        assert_eq!(fraction(Some("NaN")), 0.0);
        assert_eq!(fraction(Some("-5")), 0.0);
        assert_eq!(fraction(Some("12")), 0.12);
        assert_eq!(fraction(Some("90")), 0.5);
    }
}
