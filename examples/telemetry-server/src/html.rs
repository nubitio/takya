//! Minimal server-rendered dashboard. No third-party assets.

use crate::store::{Stats, StoredEvent};

pub fn dashboard(stats: &Stats, recent: &[StoredEvent]) -> String {
    let mut out = String::from(
        "<!DOCTYPE html><html lang=\"es\"><head><meta charset=\"utf-8\"/>\
         <title>Takya telemetry</title>\
         <style>body{font-family:sans-serif;margin:2rem;max-width:960px}\
         table{border-collapse:collapse;width:100%;margin-bottom:1.5rem}\
         td,th{border:1px solid #ccc;padding:.35rem .5rem;text-align:left}\
         h1{margin-top:0}</style></head><body>",
    );
    out.push_str("<h1>Takya threat telemetry</h1>");
    out.push_str(
        "<p>Colector autoalojado. Los identificadores son seudónimos por instalación.</p>",
    );
    out.push_str(&format!(
        "<p>Eventos almacenados: <strong>{}</strong></p>",
        stats.total
    ));
    table(&mut out, "Por tipo", "Tipo", &stats.by_type);
    table(
        &mut out,
        "Por versión de la app",
        "Versión",
        &stats.by_app_version,
    );
    table(&mut out, "Por día", "Día", &stats.by_day);
    table(
        &mut out,
        "Instalaciones con más eventos",
        "installId",
        &stats.top_installs,
    );
    out.push_str("<h2>Eventos recientes</h2><table><thead><tr>\
                  <th>id</th><th>cuando</th><th>installId</th><th>tipo</th><th>detalle</th><th>app</th><th>SDK</th>\
                  </tr></thead><tbody>");
    for event in recent {
        out.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            event.id,
            event.received_at,
            escape(&event.install_id),
            escape(&event.event_type),
            escape(&event.detail),
            escape(&event.app_version),
            event.sdk_int
        ));
    }
    out.push_str("</tbody></table></body></html>");
    out
}

fn table(out: &mut String, title: &str, key: &str, rows: &[(String, i64)]) {
    out.push_str(&format!(
        "<h2>{}</h2><table><thead><tr><th>{}</th><th>n</th></tr></thead><tbody>",
        escape(title),
        escape(key)
    ));
    for (name, count) in rows {
        out.push_str(&format!(
            "<tr><td>{}</td><td>{}</td></tr>",
            escape(name),
            count
        ));
    }
    out.push_str("</tbody></table>");
}

fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
