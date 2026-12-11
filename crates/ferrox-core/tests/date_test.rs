use ferrox_core::date::current_http_date;
use std::thread;

fn is_valid_rfc7231_imf_fixdate(s: &str) -> bool {
    if s.len() != 29 || !s.is_ascii() || !s.ends_with(" GMT") {
        return false;
    }

    let bytes = s.as_bytes();
    let dow = &s[0..3];
    if !matches!(dow, "Mon" | "Tue" | "Wed" | "Thu" | "Fri" | "Sat" | "Sun") {
        return false;
    }
    if &s[3..5] != ", " {
        return false;
    }

    let Ok(day) = s[5..7].parse::<u8>() else {
        return false;
    };
    if !(1..=31).contains(&day) || bytes[7] != b' ' {
        return false;
    }

    let month = &s[8..11];
    if !matches!(
        month,
        "Jan"
            | "Feb"
            | "Mar"
            | "Apr"
            | "May"
            | "Jun"
            | "Jul"
            | "Aug"
            | "Sep"
            | "Oct"
            | "Nov"
            | "Dec"
    ) || bytes[11] != b' '
    {
        return false;
    }

    if !s[12..16].bytes().all(|b| b.is_ascii_digit()) || bytes[16] != b' ' {
        return false;
    }

    let Ok(hour) = s[17..19].parse::<u8>() else {
        return false;
    };
    let Ok(min) = s[20..22].parse::<u8>() else {
        return false;
    };
    let Ok(sec) = s[23..25].parse::<u8>() else {
        return false;
    };

    bytes[19] == b':' && bytes[22] == b':' && hour <= 23 && min <= 59 && sec <= 60
}

#[test]
fn date_valid_format_and_same_second_cache_hit() {
    // Allow up to 3 attempts in case the wall clock ticks across a second boundary between calls.
    let mut matched_same_second = false;
    for _ in 0..3 {
        let d1 = current_http_date(|s| s.to_string());
        let d2 = current_http_date(|s| s.to_string());
        assert_eq!(d1.len(), 29);
        assert!(d1.ends_with(" GMT"));
        assert!(is_valid_rfc7231_imf_fixdate(&d1), "invalid date: {d1}");
        assert!(is_valid_rfc7231_imf_fixdate(&d2), "invalid date: {d2}");
        if d1 == d2 {
            matched_same_second = true;
            break;
        }
    }
    assert!(
        matched_same_second,
        "expected cached date hit within the same second"
    );
}

#[test]
fn date_8_thread_concurrent_stress() {
    let mut handles = Vec::with_capacity(8);
    for _ in 0..8 {
        handles.push(thread::spawn(|| {
            for _ in 0..1000 {
                current_http_date(|s| {
                    assert_eq!(s.len(), 29);
                    assert!(s.ends_with(" GMT"));
                    assert!(is_valid_rfc7231_imf_fixdate(s), "invalid date: {s}");
                });
            }
        }));
    }

    for h in handles {
        h.join().expect("date worker thread panicked");
    }
}
