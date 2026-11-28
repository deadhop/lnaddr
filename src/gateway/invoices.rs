//! The node's invoice record as the gateway's admin sees it, on the command
//! line and in the web interface: the node's `list_invoices` and
//! `lookup_invoice` tools, called with the gateway's admin key.
//!
//! Everything in an answer is the node's, and a comment is the payer's own
//! text: the command line prints control characters escaped, so an invoice
//! is one line and a comment cannot move the terminal's cursor.

use std::io::Write;

use crate::proto::{InvoiceList, InvoiceView, ListInvoicesParams};

/// `secs` since the Unix epoch as a UTC date and time: `2026-11-28 14:05:09`.
pub fn utc(secs: u64) -> String {
    let (days, rest) = (secs / 86_400, secs % 86_400);
    // Days to a civil date (Howard Hinnant's algorithm), in unsigned arithmetic.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}",
        rest / 3600,
        rest / 60 % 60,
        rest % 60
    )
}

/// Whether `c` could move the cursor, recolour the terminal or reorder the
/// text around it.
fn unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            // Bidi marks, zero-width and other invisible formatting, line and paragraph separators.
            '\u{061c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
        )
}

/// `s` on one line, with every character that is not plain text escaped.
pub fn one_line(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        // A backslash too, so an escape in the output is always one made here.
        if c == '\\' || unsafe_char(c) {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

/// An amount in satoshis, with the millisatoshis when there are any.
pub fn sats(msat: u64) -> String {
    let s = msat / 1000;
    let digits = s.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    if !msat.is_multiple_of(1000) {
        out.push_str(&format!(".{:03}", msat % 1000));
    }
    out
}

/// The node's page size, unless asked for another, and its largest.
pub const DEFAULT_PAGE: u32 = 100;
pub const MAX_PAGE: u32 = 1000;

/// The time a list is in the order of: when the invoice was paid in a list
/// of paid ones (`by_payment`), or else when it was made.
pub fn when(v: &InvoiceView, by_payment: bool) -> u64 {
    match v.settled_at {
        Some(t) if by_payment => t,
        _ => v.created_at,
    }
}

/// Whether a list of `status` is in the order invoices were paid.
pub fn by_payment(status: Option<&str>) -> bool {
    status.is_none_or(|s| s == "settled")
}

/// The options of `node invoices`: `--status S`, `--since UNIX`,
/// `--limit N` and `--cursor C`.
pub fn list_params(args: &[String]) -> Result<ListInvoicesParams, String> {
    let mut p = ListInvoicesParams {
        status: None,
        since: None,
        cursor: None,
        limit: Some(DEFAULT_PAGE),
    };
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let mut value = || it.next().ok_or(format!("{flag} needs a value"));
        let whole = |v: &String| {
            v.parse::<u64>()
                .map_err(|_| format!("{flag}: {v:?} is not a whole number"))
        };
        match flag.as_str() {
            "--status" => p.status = Some(value()?.clone()),
            "--since" => p.since = Some(whole(value()?)?),
            "--limit" => p.limit = Some(whole(value()?)?.min(u64::from(u32::MAX)) as u32),
            "--cursor" => p.cursor = Some(value()?.clone()),
            other => return Err(format!("{other:?} is not an option of node invoices")),
        }
    }
    Ok(p)
}

/// If the node is not recording invoices, why; then one line per invoice
/// and, when the page asked for with `p` is full, the cursor for the next.
pub fn print_list(out: &mut dyn Write, list: &InvoiceList, p: &ListInvoicesParams) {
    let by_payment = by_payment(p.status.as_deref());
    let page = p.limit.unwrap_or(DEFAULT_PAGE).clamp(1, MAX_PAGE) as usize;
    if let Some(e) = &list.record_error {
        let _ = writeln!(out, "NOT RECORDING  {}", one_line(e));
    }
    for v in &list.invoices {
        let _ = writeln!(
            out,
            "{}  {}@{}  {} sat  {}  {}",
            utc(when(v, by_payment)),
            one_line(&v.name),
            one_line(&v.domain),
            sats(v.amount_msat),
            one_line(&v.state),
            one_line(v.comment.as_deref().unwrap_or(""))
        );
    }
    if list.invoices.is_empty() {
        let _ = writeln!(out, "no invoices");
    }
    if let Some(c) = list.next_cursor.as_ref().filter(|_| list.invoices.len() >= page) {
        let _ = writeln!(out, "next page: --cursor {}", one_line(c));
    }
}

/// Everything the node holds about one invoice.
pub fn print_one(out: &mut dyn Write, v: &InvoiceView) {
    let opt = |o: Option<&str>| one_line(o.unwrap_or("none"));
    let _ = writeln!(out, "hash      {}", one_line(&v.payment_hash));
    let _ = writeln!(out, "address   {}@{}", one_line(&v.name), one_line(&v.domain));
    let _ = writeln!(out, "amount    {} sat", sats(v.amount_msat));
    let _ = writeln!(out, "state     {}", one_line(&v.state));
    let _ = writeln!(out, "made      {}", utc(v.created_at));
    let _ = writeln!(out, "expires   {}", utc(v.expires_at));
    let _ = writeln!(out, "settled   {}", v.settled_at.map_or("no".into(), utc));
    let _ = writeln!(out, "comment   {}", opt(v.comment.as_deref()));
    let _ = writeln!(out, "invoice   {}", one_line(&v.pr));
    let _ = writeln!(out, "preimage  {}", opt(v.preimage.as_deref()));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view(comment: Option<&str>, settled_at: Option<u64>) -> InvoiceView {
        InvoiceView {
            payment_hash: "ab".repeat(32),
            name: "alice".into(),
            domain: "pay.example".into(),
            amount_msat: 21_000,
            comment: comment.map(str::to_string),
            pr: "lnbcrt1".into(),
            state: if settled_at.is_some() { "settled" } else { "pending" }.into(),
            created_at: 1_764_338_709,
            expires_at: 1_764_339_309,
            settled_at,
            preimage: settled_at.map(|_| "cd".repeat(32)),
        }
    }

    fn text(f: impl FnOnce(&mut dyn Write)) -> String {
        let mut out = Vec::new();
        f(&mut out);
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn times_are_utc_dates() {
        assert_eq!(utc(0), "1970-01-01 00:00:00");
        assert_eq!(utc(951_782_400), "2000-02-29 00:00:00");
        assert_eq!(utc(1_764_338_709), "2025-11-28 14:05:09");
        assert_eq!(utc(1_798_761_599), "2026-12-31 23:59:59");
        assert_eq!(utc(4_107_542_400), "2100-03-01 00:00:00");
    }

    #[test]
    fn payer_text_stays_on_one_line() {
        assert_eq!(one_line("order 42 · ünïcode"), "order 42 · ünïcode");
        assert_eq!(one_line("a\nb\r\tc"), "a\\nb\\r\\tc");
        assert_eq!(one_line("\u{1b}[2Jgone"), "\\u{1b}[2Jgone");
        assert_eq!(
            one_line("x\u{202e}y\u{2066}z\u{200f}"),
            "x\\u{202e}y\\u{2066}z\\u{200f}"
        );
        assert_eq!(
            one_line("\u{2028}\u{061c}\u{200b}\u{feff}"),
            "\\u{2028}\\u{61c}\\u{200b}\\u{feff}"
        );
        // A payer's own backslash cannot pass for an escape.
        assert_eq!(one_line("a\\nb"), "a\\\\nb");
        assert_eq!(sats(1_234_567_000), "1,234,567");
        assert_eq!(sats(1_500), "1.500");
    }

    #[test]
    fn options_are_read_or_refused() {
        let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let p = list_params(&args(&[
            "--status",
            "all",
            "--since",
            "100",
            "--limit",
            "99999999999",
            "--cursor",
            "7",
        ]))
        .unwrap();
        assert_eq!(
            (p.status.as_deref(), p.since, p.limit, p.cursor.as_deref()),
            (Some("all"), Some(100), Some(u32::MAX), Some("7"))
        );
        assert_eq!(
            list_params(&[]).unwrap(),
            ListInvoicesParams {
                status: None,
                since: None,
                cursor: None,
                limit: Some(DEFAULT_PAGE)
            }
        );
        for (bad, want) in [
            (&["--status"][..], "--status needs a value"),
            (&["--since", "yesterday"], "not a whole number"),
            (&["--limit", "-1"], "not a whole number"),
            (&["--colour", "red"], "not an option"),
        ] {
            assert!(list_params(&args(bad)).unwrap_err().contains(want), "{bad:?}");
        }
    }

    #[test]
    fn lists_and_invoices_print_as_text() {
        let list = InvoiceList {
            invoices: vec![
                view(Some("thanks\n\u{1b}[31mred"), Some(1_764_338_800)),
                view(None, None),
            ],
            next_cursor: Some("12".into()),
            record_error: Some("disk full".into()),
        };
        let mut p = list_params(&["--status".into(), "all".into(), "--limit".into(), "2".into()]).unwrap();
        let out = text(|o| print_list(o, &list, &p));
        // Listed by when they were made, and the page is full: a cursor for the next.
        assert_eq!(
            out,
            "NOT RECORDING  disk full\n\
2025-11-28 14:05:09  alice@pay.example  21 sat  settled  thanks\\n\\u{1b}[31mred\n\
2025-11-28 14:05:09  alice@pay.example  21 sat  pending  \n\
next page: --cursor 12\n"
        );
        // Paid ones by when they were paid; a short page is the last.
        p.status = None;
        p.limit = Some(5000);
        let out = text(|o| print_list(o, &list, &p));
        assert!(out.contains("14:06:40") && !out.contains("next page"), "{out}");
        let empty = InvoiceList {
            invoices: vec![],
            next_cursor: None,
            record_error: None,
        };
        assert_eq!(text(|o| print_list(o, &empty, &p)), "no invoices\n");
        let one = text(|o| print_one(o, &view(Some("hi"), Some(1_764_338_800))));
        assert!(
            one.contains("state     settled\n")
                && one.contains("settled   2025-11-28 14:06:40\n")
                && one.contains("comment   hi\n"),
            "{one}"
        );
        let open = text(|o| print_one(o, &view(None, None)));
        assert!(
            open.contains("settled   no\n") && open.contains("comment   none\n") && open.contains("preimage  none\n"),
            "{open}"
        );
    }
}
