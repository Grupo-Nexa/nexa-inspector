// Nexa Inspector
// Copyright (C) 2026 Grupo Nexa Soluciones
// SPDX-License-Identifier: GPL-3.0-or-later

use crate::{Hallazgo, Remitente};

// ---------------------------------------------------------------------------
// Remitente: nombre visible que imita al dominio
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// Enlaces: extracción de URL y reglas básicas (sin cifrar, a IP)
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// Enlaces engañosos: el texto visible muestra un dominio y el destino es otro
// ---------------------------------------------------------------------------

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

fn parece_dominio(texto: &str) -> bool {
    let partes: Vec<&str> = texto.split('.').collect();
    if partes.len() < 2 {
        return false;
    }
    let tld = partes[partes.len() - 1];
    if tld.len() < 2 || !tld.chars().all(|c| c.is_ascii_alphabetic()) {
        return false;
    }
    partes.iter().all(|p| {
        !p.is_empty()
            && !p.starts_with('-')
            && !p.ends_with('-')
            && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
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
    let host = host
        .trim_end_matches(|c: char| matches!(c, '.' | ',' | ';' | ':' | '!' | '?'))
        .to_string();
    let host = host.strip_prefix("www.").unwrap_or(&host).to_string();
    if parece_dominio(&host) {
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

/// Extrae los destinos reales de los enlaces `<a href="...">` de un HTML.
pub fn extraer_hrefs(html: &str) -> Vec<String> {
    let minus = html.to_ascii_lowercase();
    let mut urls: Vec<String> = Vec::new();
    let mut pos = 0;

    while let Some(rel) = minus[pos..].find("<a ") {
        let ini = pos + rel;
        let Some(fin_rel) = minus[ini..].find('>') else { break };
        let fin = ini + fin_rel;
        if let Some(href) = atributo_href(&html[ini..fin]) {
            let href = href.replace("&amp;", "&");
            let es_web = href.starts_with("http://") || href.starts_with("https://");
            if es_web && !urls.contains(&href) {
                urls.push(href);
            }
        }
        pos = fin + 1;
    }

    urls
}

// ---------------------------------------------------------------------------
// Enlaces a servicios abiertos (publicación anónima y acortadores)
// ---------------------------------------------------------------------------

const SERVICIOS_ABIERTOS: &[&str] = &[
    // Publicación gratuita y anónima de páginas y texto
    "telegra.ph", "graph.org", "pastebin.com", "paste.ee", "rentry.co",
    // Acortadores de enlaces
    "bit.ly", "tinyurl.com", "is.gd", "cutt.ly", "rb.gy", "t.ly", "shorturl.at", "s.id",
    "ow.ly", "buff.ly",
];

pub fn enlaces_a_servicios_abiertos(urls: &[String]) -> Option<Hallazgo> {
    let mut encontrados: Vec<String> = Vec::new();

    for u in urls {
        let host = host_de(u).to_lowercase();
        let coincide = SERVICIOS_ABIERTOS
            .iter()
            .any(|s| host == *s || host.ends_with(&format!(".{s}")));
        if coincide && !encontrados.contains(&host) {
            encontrados.push(host);
        }
    }

    if encontrados.is_empty() {
        return None;
    }

    Some(Hallazgo {
        regla: "enlace-servicio-abierto",
        puntos: 20,
        detalle: format!(
            "Enlace(s) a servicios donde cualquiera puede publicar contenido o que ocultan el destino real: {}",
            encontrados.join(", ")
        ),
    })
}

// ---------------------------------------------------------------------------
// Reply-To de otro dominio
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// Adjuntos peligrosos (por nombre)
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// Autenticación: SPF, DKIM y DMARC leídos de Authentication-Results
// ---------------------------------------------------------------------------

const PREFIJO_AUTH: &str = "authentication-results:";

fn es_auth_results(linea: &str) -> bool {
    linea
        .get(..PREFIJO_AUTH.len())
        .map(|p| p.eq_ignore_ascii_case(PREFIJO_AUTH))
        .unwrap_or(false)
}

/// Devuelve la primera cabecera Authentication-Results (la más reciente, añadida
/// por el último servidor receptor), con sus líneas ya unidas en una sola.
pub fn primera_authentication_results(contenido: &[u8]) -> Option<String> {
    let texto = String::from_utf8_lossy(contenido);
    let mut actual: Option<String> = None;

    for linea in texto.lines() {
        if linea.is_empty() {
            break;
        }
        if linea.starts_with(' ') || linea.starts_with('\t') {
            if let Some(a) = actual.as_mut() {
                a.push(' ');
                a.push_str(linea.trim());
            }
            continue;
        }
        if let Some(a) = actual.take() {
            if es_auth_results(&a) {
                return Some(a);
            }
        }
        actual = Some(linea.to_string());
    }

    actual.filter(|a| es_auth_results(a))
}

fn resultados_de(cabecera: &str, metodo: &str) -> Vec<String> {
    let minus = cabecera.to_lowercase();
    let patron = format!("{metodo}=");
    let mut resultados = Vec::new();
    let mut desde = 0;

    while let Some(pos) = minus[desde..].find(&patron) {
        let ini = desde + pos;
        let tras = ini + patron.len();
        let limpio = minus[..ini]
            .chars()
            .next_back()
            .map(|c| c.is_whitespace() || c == ';')
            .unwrap_or(true);
        if limpio {
            let valor: String = minus[tras..]
                .chars()
                .take_while(|c| c.is_ascii_alphabetic())
                .collect();
            if !valor.is_empty() {
                resultados.push(valor);
            }
        }
        desde = tras;
    }

    resultados
}

fn servidor_receptor(cabecera: &str) -> &str {
    cabecera[PREFIJO_AUTH.len()..]
        .split(';')
        .next()
        .unwrap_or("")
        .split_whitespace()
        .next()
        .unwrap_or("desconocido")
}

pub fn revisar_autenticacion(cabecera: Option<&str>) -> Vec<Hallazgo> {
    let Some(c) = cabecera else {
        return Vec::new();
    };
    let servidor = servidor_receptor(c);
    let mut hallazgos = Vec::new();

    if resultados_de(c, "dmarc").iter().any(|r| r == "fail") {
        hallazgos.push(Hallazgo {
            regla: "dmarc-fallo",
            puntos: 35,
            detalle: format!(
                "El servidor receptor ({servidor}) reporta que el correo falló la verificación DMARC: el remitente podría estar suplantado"
            ),
        });
    }

    let spf = resultados_de(c, "spf");
    if spf.iter().any(|r| r == "fail") {
        hallazgos.push(Hallazgo {
            regla: "spf-fallo",
            puntos: 25,
            detalle: format!(
                "El servidor receptor ({servidor}) reporta SPF fallido: el correo no salió de un servidor autorizado por el dominio"
            ),
        });
    } else if spf.iter().any(|r| r == "softfail") {
        hallazgos.push(Hallazgo {
            regla: "spf-softfail",
            puntos: 15,
            detalle: format!(
                "El servidor receptor ({servidor}) reporta SPF con fallo suave: el servidor de origen no está claramente autorizado"
            ),
        });
    }

    let dkim = resultados_de(c, "dkim");
    if dkim.iter().any(|r| r == "fail") && !dkim.iter().any(|r| r == "pass") {
        hallazgos.push(Hallazgo {
            regla: "dkim-fallo",
            puntos: 20,
            detalle: format!(
                "El servidor receptor ({servidor}) reporta que la firma DKIM no es válida: el contenido pudo alterarse o el remitente no es quien dice"
            ),
        });
    }

    hallazgos
}
// ---------------------------------------------------------------------------
// Sin autenticación y dominio de remitente inválido
// ---------------------------------------------------------------------------

/// SPF, DKIM y DMARC en "none" a la vez: el servidor receptor no pudo
/// verificar al remitente por ningún medio.
pub fn autenticacion_ausente(cabecera: Option<&str>) -> Option<Hallazgo> {
    let c = cabecera?;
    let todos_none = |metodo: &str| {
        let r = resultados_de(c, metodo);
        !r.is_empty() && r.iter().all(|v| v == "none")
    };

    if todos_none("spf") && todos_none("dkim") && todos_none("dmarc") {
        Some(Hallazgo {
            regla: "autenticacion-ausente",
            puntos: 25,
            detalle: format!(
                "El servidor receptor ({}) no pudo verificar al remitente: SPF, DKIM y DMARC aparecen como \"none\". Los remitentes legítimos suelen tener al menos uno",
                servidor_receptor(c)
            ),
        })
    } else {
        None
    }
}

/// El dominio del remitente no es válido: una parte vacía o que empieza o
/// termina con guion. Los remitentes legítimos no usan dominios así.
pub fn dominio_remitente_invalido(r: &Remitente) -> Option<Hallazgo> {
    let direccion = r.direccion.as_deref()?;
    let (_, dominio) = direccion.rsplit_once('@')?;

    let invalido = dominio
        .split('.')
        .any(|parte| parte.is_empty() || parte.starts_with('-') || parte.ends_with('-'));

    if invalido {
        Some(Hallazgo {
            regla: "dominio-remitente-invalido",
            puntos: 30,
            detalle: format!(
                "El dominio del remitente (\"{dominio}\") no es válido: alguna de sus partes está vacía o empieza o termina con guion"
            ),
        })
    } else {
        None
    }
}