//! The search page and the pages about devices and about what needs attention. Their files are part of the
//! program, and they load nothing from anywhere else.

use axum::body::Body;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::Response;

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; \
    base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

pub fn serve(path: &[String], accept: &str) -> Option<Response> {
    let p: Vec<&str> = path.iter().map(String::as_str).collect();
    let (kind, body) = match &p[..] {
        // A browser that opens the front page gets the search page.
        [] if accept.contains("text/html") => {
            let mut r = Response::new(Body::empty());
            *r.status_mut() = StatusCode::FOUND;
            r.headers_mut()
                .insert(header::LOCATION, HeaderValue::from_static("/_ui/"));
            return Some(r);
        }
        ["_ui"] => ("text/html; charset=UTF-8", include_str!("../ui/index.html")),
        ["_ui", "app.js"] => (
            "text/javascript; charset=UTF-8",
            include_str!("../ui/app.js"),
        ),
        ["_ui", "devices"] => (
            "text/html; charset=UTF-8",
            include_str!("../ui/devices.html"),
        ),
        ["_ui", "devices.js"] => (
            "text/javascript; charset=UTF-8",
            include_str!("../ui/devices.js"),
        ),
        ["_ui", "attention"] => (
            "text/html; charset=UTF-8",
            include_str!("../ui/attention.html"),
        ),
        ["_ui", "attention.js"] => (
            "text/javascript; charset=UTF-8",
            include_str!("../ui/attention.js"),
        ),
        // What both of these pages need, above all to show the text of a stranger.
        ["_ui", "common.js"] => (
            "text/javascript; charset=UTF-8",
            include_str!("../ui/common.js"),
        ),
        // The mark at the link to the page about attention, on the other pages.
        ["_ui", "mark.js"] => (
            "text/javascript; charset=UTF-8",
            include_str!("../ui/mark.js"),
        ),
        ["_ui", "style.css"] => ("text/css; charset=UTF-8", include_str!("../ui/style.css")),
        ["_ui", "icon.svg"] | ["favicon.ico"] => ("image/svg+xml", include_str!("../ui/icon.svg")),
        _ => return None,
    };
    let mut r = Response::new(Body::from(body));
    let h = r.headers_mut();
    for (k, v) in [
        (header::CONTENT_TYPE, kind),
        (header::CONTENT_SECURITY_POLICY, CSP),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::CACHE_CONTROL, "no-cache"),
    ] {
        h.insert(k, HeaderValue::from_static(v));
    }
    Some(r)
}
