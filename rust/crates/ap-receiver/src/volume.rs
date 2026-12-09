//! The sender's volume. AirPlay gives it in dB: 0 is full, -30 the bottom of the slider, -144 mute
//! (shairport-sync rtsp.c:3246 reads `volume: <dB>` from SET_PARAMETER; common.c:1603 `vol2attn` maps -30..0 onto an
//! output range).
//!
//! - [`VolumeMode::Device`](crate::VolumeMode::Device): the slider's position becomes the device's volume percent
//!   ([`db_to_percent`]), so the Echo's own volume follows the iPhone's slider.
//! - [`VolumeMode::Software`](crate::VolumeMode::Software): the samples are scaled as shairport-sync's software
//!   mixer does with no hardware mixer and no `volume_range_db` set (player.c:5231-5285: a range of 0 to -96.3 dB,
//!   the "standard" profile of `vol2attn`, then `10^(attenuation/2000)` as the amplitude factor, player.c:5399).

/// AirPlay's mute.
pub const MUTE_DB: f64 = -144.0;
/// The bottom of AirPlay's slider.
pub const MIN_DB: f64 = -30.0;
/// shairport-sync's software mixer range with no hardware mixer, in hundredths of a dB (player.c:5231 `sw_min_db`).
pub const SOFTWARE_MIN_HUNDREDTHS_DB: i64 = -9630;

/// The device volume (percent) for an AirPlay volume: the slider's position, linear in dB from -30 (0 %) to 0
/// (100 %). Mute, anything at or below -30 and NaN give 0.
pub fn db_to_percent(db: f64) -> u8 {
    if !db.is_finite() || db <= MIN_DB {
        return 0;
    }
    if db >= 0.0 {
        return 100;
    }
    let p = ((db - MIN_DB) / -MIN_DB * 100.0).round();
    p.clamp(0.0, 100.0) as u8
}

/// The AirPlay volume for a device volume (percent): the inverse of [`db_to_percent`]; 0 % is mute.
pub fn percent_to_db(percent: u8) -> f64 {
    if percent == 0 {
        MUTE_DB
    } else {
        MIN_DB + f64::from(percent.min(100)) * (-MIN_DB / 100.0)
    }
}

/// shairport-sync's `vol2attn` (common.c:1603-1660, "standard" profile): the attenuation, in hundredths of a dB, for
/// AirPlay volume `vol` (-30..0) over the output range `min_db..max_db` (hundredths of a dB). Three straight lines:
/// gentle near the top, steeper below -5 and -17. Out of range (and mute) gives `min_db`.
pub fn vol2attn(vol: f64, max_db: i64, min_db: i64) -> f64 {
    if !(MIN_DB..=0.0).contains(&vol) {
        return min_db as f64;
    }
    let range_db = max_db.saturating_sub(min_db);
    // C: `double first_slope = -range_db / 2;` with range_db a long (integer division)
    let mut first_slope = (-range_db / 2) as f64;
    let range = range_db as f64;
    if -range > first_slope {
        first_slope = range;
    }
    let lines = [[0.0, first_slope], [-5.0, first_slope - (range + first_slope) / 2.0], [-17.0, -range]];
    let mut setting = 0.0f64;
    for [x0, y_end] in lines {
        if vol <= x0 {
            let t = y_end * (vol - x0) / (MIN_DB - x0);
            if t < setting {
                setting = t;
            }
        }
    }
    setting + max_db as f64
}

/// The amplitude factor of shairport-sync's software mixer for AirPlay volume `db`: 0 for mute.
pub fn software_gain(db: f64) -> f32 {
    if !db.is_finite() || db == MUTE_DB || db < MIN_DB {
        return 0.0;
    }
    let attn = vol2attn(db.min(0.0), 0, SOFTWARE_MIN_HUNDREDTHS_DB);
    10f64.powf(attn / 2000.0) as f32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_mapping() {
        assert_eq!(db_to_percent(0.0), 100);
        assert_eq!(db_to_percent(3.0), 100);
        assert_eq!(db_to_percent(-30.0), 0);
        assert_eq!(db_to_percent(-144.0), 0);
        assert_eq!(db_to_percent(f64::NAN), 0);
        assert_eq!(db_to_percent(-15.0), 50);
        assert_eq!(db_to_percent(-24.0), 20);
        assert_eq!(db_to_percent(-0.1), 100);
        assert_eq!(db_to_percent(-29.9), 0);
        for p in 1..=100u8 {
            assert_eq!(db_to_percent(percent_to_db(p)), p);
        }
        assert_eq!(percent_to_db(0), MUTE_DB);
        assert_eq!(percent_to_db(100), 0.0);
        assert_eq!(percent_to_db(200), 0.0);
    }

    #[test]
    fn vol2attn_known_values() {
        // worked by hand from common.c's three lines over the software range 0..-96.30 dB:
        // line 1 {0, -4815}, line 2 {-5, -7222.5}, line 3 {-17, -9630}
        assert_eq!(vol2attn(0.0, 0, -9630), 0.0);
        assert_eq!(vol2attn(-30.0, 0, -9630), -9630.0);
        assert!((vol2attn(-15.0, 0, -9630) - -2889.0).abs() < 1e-9);
        // -5: line 1 gives -802.5, line 2 is 0 there
        assert!((vol2attn(-5.0, 0, -9630) - -802.5).abs() < 1e-9);
        // -20: line 3 gives -9630 * 3/13
        assert!((vol2attn(-20.0, 0, -9630) - (-9630.0f64 * 3.0 / 13.0).min(-7222.5 * 15.0 / 25.0)).abs() < 1e-9);
        assert_eq!(vol2attn(-144.0, 0, -9630), -9630.0);
        assert_eq!(vol2attn(5.0, 0, -9630), -9630.0);
        assert_eq!(vol2attn(f64::NAN, 0, -9630), -9630.0);
        // a hardware range offsets by max_db
        assert_eq!(vol2attn(0.0, -200, -6200), -200.0);
        // monotonic over the slider
        let mut last = f64::INFINITY;
        for i in 0..=300 {
            let v = -(i as f64) / 10.0;
            let a = vol2attn(v, 0, -9630);
            assert!(a <= last, "{v}: {a} after {last}");
            last = a;
        }
    }

    #[test]
    fn software_gain_values() {
        assert_eq!(software_gain(0.0), 1.0);
        assert_eq!(software_gain(MUTE_DB), 0.0);
        assert_eq!(software_gain(f64::NAN), 0.0);
        let g = software_gain(-15.0);
        assert!((f64::from(g) - 10f64.powf(-2889.0 / 2000.0)).abs() < 1e-6, "{g}");
        assert!((software_gain(-30.0) - 10f32.powf(-9630.0 / 2000.0)).abs() < 1e-9);
    }
}
