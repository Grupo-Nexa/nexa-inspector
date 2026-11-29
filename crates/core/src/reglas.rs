// Nexa Inspector
// Copyright (C) 2026 Grupo Nexa Soluciones
// SPDX-License-Identifier: GPL-3.0-or-later
use crate::{Hallazgo, Remitente};

fn normalizar(texto: &str) -> String {
    texto
        .to_lowercase()
        .chars()
        .filter(|c| c.is_alphanumeric())
        .collect()
}

fn sin_confusos(texto: &str) -> String {
    texto
        .chars()
        .map(|c| match c {
            '0' => 'o',
            '1' => 'l',
            '3' => 'e',
            '4' => 'a',
            '5' => 's',
            otro => otro,
        })
        .collect()
}

pub fn dominio_parecido_al_nombre(r: &Remitente) -> Option<Hallazgo> {
    let nombre_original = r.nombre.as_deref()?;
    let direccion = r.direccion.as_deref()?;
    let dominio_original = direccion.rsplit('@').next()?;

    let nombre = normalizar(nombre_original);
    let dominio = normalizar(dominio_original);

    if nombre.len() < 4 || dominio.contains(&nombre) {
        return None;
    }

    if sin_confusos(&dominio).contains(&nombre) {
        Some(Hallazgo {
            regla: "dominio-parecido",
            puntos: 40,
            detalle: format!(
                "El nombre visible \"{nombre_original}\" imita al dominio \"{dominio_original}\" usando caracteres parecidos (por ejemplo 0 en lugar de o)"
            ),
        })
    } else {
        None
    }
}
fn buscar_inicio(texto: &str) -> Option<usize> {
    match (texto.find("http://"), texto.find("https://")) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

pub fn extraer_urls(texto: &str) -> Vec<String> {
    let mut urls: Vec<String> = Vec::new();
    let mut resto = texto;

    while let Some(pos) = buscar_inicio(resto) {
        let desde = &resto[pos..];
        let fin = desde
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']')
            })
            .unwrap_or(desde.len());
        let url = desde[..fin]
            .trim_end_matches(|c: char| matches!(c, '.' | ',' | ';'))
            .to_string();
        if !urls.contains(&url) {
            urls.push(url);
        }
        resto = &desde[fin..];
    }

    urls
}

fn host_de(url: &str) -> &str {
    let sin_esquema = url.split("://").nth(1).unwrap_or(url);
    let autoridad = sin_esquema
        .split(|c: char| matches!(c, '/' | '?' | '#'))
        .next()
        .unwrap_or("");
    let sin_usuario = autoridad.rsplit('@').next().unwrap_or(autoridad);
    sin_usuario.split(':').next().unwrap_or(sin_usuario)
}

pub fn revisar_enlaces(urls: &[String]) -> Vec<Hallazgo> {
    let mut hallazgos = Vec::new();

    let sin_cifrar: Vec<&String> = urls.iter().filter(|u| u.starts_with("http://")).collect();
    if let Some(primera) = sin_cifrar.first() {
        hallazgos.push(Hallazgo {
            regla: "enlace-sin-cifrar",
            puntos: 10,
            detalle: format!(
                "{} enlace(s) usan http:// sin cifrado, por ejemplo {}",
                sin_cifrar.len(),
                primera
            ),
        });
    }

    let con_ip: Vec<&String> = urls
        .iter()
        .filter(|u| host_de(u).parse::<std::net::Ipv4Addr>().is_ok())
        .collect();
    if let Some(primera) = con_ip.first() {
        hallazgos.push(Hallazgo {
            regla: "enlace-a-ip",
            puntos: 25,
            detalle: format!(
                "{} enlace(s) apuntan a una dirección IP en lugar de un dominio, por ejemplo {}",
                con_ip.len(),
                primera
            ),
        });
    }

    hallazgos
}

fn atributo_href(etiqueta: &str) -> Option<&str> {
    let minus = etiqueta.to_ascii_lowercase();
    let inicio = minus.find("href=")? + 5;
    let resto = &etiqueta[inicio..];
    let comilla = resto.chars().next()?;
    if comilla == '"' || comilla == '\'' {
        let interior = &resto[1..];
        let fin = interior.find(comilla)?;
        Some(&interior[..fin])
    } else {
        let fin = resto
            .find(|c: char| c.is_whitespace() || c == '>')
            .unwrap_or(resto.len());
        Some(&resto[..fin])
    }
}

fn quitar_etiquetas(html: &str) -> String {
    let mut salida = String::new();
    let mut dentro = false;
    for c in html.chars() {
        match c {
            '<' => dentro = true,
            '>' => dentro = false,
            _ if !dentro => salida.push(c),
            _ => {}
        }
    }
    salida
}

fn host_visible(texto: &str) -> Option<String> {
    let t = texto.trim();
    if t.is_empty() || t.contains(char::is_whitespace) {
        return None;
    }
    let host = if t.starts_with("http://") || t.starts_with("https://") {
        host_de(t).to_string()
    } else {
        t.split(|c: char| matches!(c, '/' | '?' | '#'))
            .next()
            .unwrap_or("")
            .to_string()
    };
    let host = host.to_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host).to_string();
    if host.contains('.') {
        Some(host)
    } else {
        None
    }
}

pub fn enlaces_enganosos(html: &str) -> Vec<Hallazgo> {
    let minus = html.to_ascii_lowercase();
    let mut pistas: Vec<String> = Vec::new();
    let mut pos = 0;

    while let Some(rel) = minus[pos..].find("<a ") {
        let ini = pos + rel;
        let Some(fin_rel) = minus[ini..].find('>') else { break };
        let fin_etiqueta = ini + fin_rel;
        let Some(cierre_rel) = minus[fin_etiqueta..].find("</a>") else { break };
        let cierre = fin_etiqueta + cierre_rel;

        let etiqueta = &html[ini..fin_etiqueta];
        let visible = quitar_etiquetas(&html[fin_etiqueta + 1..cierre]);

        if let Some(href) = atributo_href(etiqueta) {
            if href.starts_with("http") {
                if let Some(h_visible) = host_visible(&visible) {
                    let destino = host_de(href).to_lowercase();
                    let destino = destino.strip_prefix("www.").unwrap_or(&destino).to_string();
                    if h_visible != destino && !destino.ends_with(&format!(".{h_visible}")) {
                        pistas.push(format!(
                            "el texto muestra \"{h_visible}\" pero el enlace va a \"{destino}\""
                        ));
                    }
                }
            }
        }
        pos = cierre + 4;
    }

    if pistas.is_empty() {
        Vec::new()
    } else {
        vec![Hallazgo {
            regla: "enlace-enganoso",
            puntos: 35,
            detalle: pistas.join("; "),
        }]
    }
}
pub fn reply_to_distinto(de: &Remitente, reply_to: Option<&str>) -> Option<Hallazgo> {
    let origen = de.direccion.as_deref()?.rsplit('@').next()?.to_lowercase();
    let respuesta = reply_to?;
    let destino = respuesta.rsplit('@').next()?.to_lowercase();

    if origen == destino
        || origen.ends_with(&format!(".{destino}"))
        || destino.ends_with(&format!(".{origen}"))
    {
        return None;
    }

    Some(Hallazgo {
        regla: "reply-to-distinto",
        puntos: 20,
        detalle: format!(
            "Las respuestas irían a \"{respuesta}\", de un dominio distinto al del remitente (\"{origen}\")"
        ),
    })
}
const EXT_PELIGROSAS: &[&str] = &[
    "exe", "scr", "bat", "cmd", "com", "pif", "js", "jse", "vbs", "vbe", "wsf", "wsh", "ps1",
    "msi", "jar", "lnk", "hta", "cpl", "reg", "dll", "iso", "img",
];
const EXT_MACROS: &[&str] = &["docm", "xlsm", "pptm", "dotm", "xlam"];
const EXT_HTML: &[&str] = &["html", "htm", "shtml", "xhtml"];
const EXT_DOCUMENTO: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "jpg", "jpeg", "png", "gif",
];

fn ultimas_extensiones(nombre: &str) -> (Option<String>, Option<String>) {
    let minusculas = nombre.trim().to_lowercase();
    let partes: Vec<&str> = minusculas.split('.').collect();
    if partes.len() < 2 {
        return (None, None);
    }
    let ultima = partes[partes.len() - 1].trim().to_string();
    let penultima = if partes.len() >= 3 {
        Some(partes[partes.len() - 2].trim().to_string())
    } else {
        None
    };
    (Some(ultima), penultima)
}

pub fn revisar_adjuntos(nombres: &[String]) -> Vec<Hallazgo> {
    let mut peligrosos: Vec<&str> = Vec::new();
    let mut dobles: Vec<&str> = Vec::new();
    let mut con_macros: Vec<&str> = Vec::new();
    let mut htmls: Vec<&str> = Vec::new();

    for nombre in nombres {
        let (ultima, penultima) = ultimas_extensiones(nombre);
        let Some(ultima) = ultima else { continue };

        if EXT_PELIGROSAS.contains(&ultima.as_str()) {
            peligrosos.push(nombre.as_str());
            if let Some(p) = &penultima {
                if EXT_DOCUMENTO.contains(&p.as_str()) {
                    dobles.push(nombre.as_str());
                }
            }
        } else if EXT_MACROS.contains(&ultima.as_str()) {
            con_macros.push(nombre.as_str());
        } else if EXT_HTML.contains(&ultima.as_str()) {
            htmls.push(nombre.as_str());
        }
    }

    let mut hallazgos = Vec::new();

    if !peligrosos.is_empty() {
        hallazgos.push(Hallazgo {
            regla: "adjunto-peligroso",
            puntos: 40,
            detalle: format!(
                "Adjunto(s) ejecutable(s) o script(s): {}",
                peligrosos.join(", ")
            ),
        });
    }
    if !dobles.is_empty() {
        hallazgos.push(Hallazgo {
            regla: "adjunto-doble-extension",
            puntos: 30,
            detalle: format!(
                "Adjunto(s) que aparentan ser un documento pero terminan en otra extensión: {}",
                dobles.join(", ")
            ),
        });
    }
    if !con_macros.is_empty() {
        hallazgos.push(Hallazgo {
            regla: "adjunto-macros",
            puntos: 25,
            detalle: format!(
                "Documento(s) de Office que pueden contener macros: {}",
                con_macros.join(", ")
            ),
        });
    }
    if !htmls.is_empty() {
        hallazgos.push(Hallazgo {
            regla: "adjunto-html",
            puntos: 20,
            detalle: format!("Archivo(s) HTML adjunto(s): {}", htmls.join(", ")),
        });
    }

    hallazgos
}