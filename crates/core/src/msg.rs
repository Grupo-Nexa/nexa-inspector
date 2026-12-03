// Nexa Inspector
// Copyright (C) 2026 Grupo Nexa Soluciones
// SPDX-License-Identifier: GPL-3.0-or-later

//! Lectura de archivos .msg de Outlook.
//!
//! Un .msg se convierte en un correo equivalente en formato .eml (cabeceras
//! originales + cuerpo), de modo que el análisis es el mismo para ambos formatos.

use msg_parser::Outlook;

const FIRMA_OLE: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

/// Un .msg es un contenedor OLE: se reconoce por sus primeros bytes, no por la extensión.
pub fn es_msg(contenido: &[u8]) -> bool {
    contenido.starts_with(&FIRMA_OLE)
}

pub struct MsgConvertido {
    pub eml: Vec<u8>,
    pub adjuntos: Vec<String>,
}

fn limpiar(texto: &str) -> &str {
    texto.trim_end_matches('\0')
}

fn en_una_linea(texto: &str) -> String {
    limpiar(texto).replace(['\r', '\n'], " ")
}

/// ¿El texto es una cadena hexadecimal (pares de dígitos 0-9 a-f)?
fn parece_hex(texto: &str) -> bool {
    let t = texto.trim();
    t.len() >= 2 && t.len() % 2 == 0 && t.bytes().all(|b| b.is_ascii_hexdigit())
}

fn hex_a_bytes(texto: &str) -> Vec<u8> {
    texto
        .trim()
        .as_bytes()
        .chunks(2)
        .filter_map(|par| {
            let s = std::str::from_utf8(par).ok()?;
            u8::from_str_radix(s, 16).ok()
        })
        .collect()
}

/// `msg_parser` entrega el HTML de un .msg codificado en hexadecimal.
/// Se decodifica solo si realmente lo está: un HTML normal contiene `<`,
/// que no es un dígito hexadecimal, así que nunca se confunde.
fn texto_html(valor: &str) -> String {
    let limpio = limpiar(valor);
    if parece_hex(limpio) {
        let bytes = hex_a_bytes(limpio);
        String::from_utf8_lossy(&bytes)
            .trim_end_matches('\0')
            .to_string()
    } else {
        limpio.to_string()
    }
}

fn cabeceras_minimas(o: &Outlook) -> String {
    format!(
        "From: \"{}\" <{}>\r\nSubject: {}\r\n",
        en_una_linea(&o.sender.name).replace('"', ""),
        en_una_linea(&o.sender.email),
        en_una_linea(&o.subject)
    )
}

pub fn leer_msg(contenido: &[u8]) -> Result<MsgConvertido, String> {
    let o = Outlook::from_slice(contenido)
        .map_err(|e| format!("No se pudo leer el archivo .msg: {e:?}"))?;

    let crudas = limpiar(&o.headers.raw);
    let cabeceras = if crudas.trim().is_empty() {
        cabeceras_minimas(&o)
    } else {
        crudas.to_string()
    };

    let adjuntos: Vec<String> = o
        .attachments
        .iter()
        .map(|a| {
            let nombre = if a.long_file_name.is_empty() {
                &a.display_name
            } else {
                &a.long_file_name
            };
            limpiar(nombre).to_string()
        })
        .filter(|n| !n.is_empty())
        .collect();

    let html = texto_html(&o.html);

    Ok(MsgConvertido {
        eml: construir_eml(&cabeceras, limpiar(&o.body), &html),
        adjuntos,
    })
}

/// Quita las cabeceras que describen la estructura del cuerpo original
/// (y sus líneas de continuación), porque el cuerpo se reconstruye.
fn cabeceras_sin_contenido(crudas: &str) -> String {
    let mut salida = String::new();
    let mut omitiendo = false;

    for linea in crudas.lines() {
        let es_continuacion = linea.starts_with(' ') || linea.starts_with('\t');
        if !es_continuacion {
            let minus = linea.to_ascii_lowercase();
            omitiendo = minus.starts_with("content-type:")
                || minus.starts_with("content-transfer-encoding:")
                || minus.starts_with("mime-version:");
        }
        if !omitiendo && !linea.is_empty() {
            salida.push_str(linea);
            salida.push_str("\r\n");
        }
    }

    salida
}

pub fn construir_eml(cabeceras: &str, texto: &str, html: &str) -> Vec<u8> {
    let (tipo, cuerpo) = if !html.trim().is_empty() {
        ("text/html", html)
    } else {
        ("text/plain", texto)
    };

    let mut eml = cabeceras_sin_contenido(cabeceras);
    eml.push_str("MIME-Version: 1.0\r\n");
    eml.push_str(&format!("Content-Type: {tipo}; charset=UTF-8\r\n"));
    eml.push_str("Content-Transfer-Encoding: 8bit\r\n\r\n");
    eml.push_str(cuerpo);
    eml.into_bytes()
}

#[cfg(test)]
mod pruebas {
    use super::*;

    const CABECERAS: &str = "Authentication-Results: mx.receptor.example 1; spf=none (sender IP is\r\n 203.0.113.50) smtp.helo=envio.example; dkim=none (message not signed)\r\n header.d=none;dmarc=none action=none\r\n header.from=alerta.example;\r\nFrom: SECURITY ALERT <no-reply@alerta.example>\r\nReply-To: respuestas@otro-dominio.example\r\nSubject: Aviso importante\r\nContent-Type: multipart/alternative;\r\n boundary=\"limite-que-ya-no-existe\"\r\nMIME-Version: 1.0\r\n";

    fn a_hex(texto: &str) -> String {
        texto.bytes().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn reconoce_la_firma_de_los_msg_por_sus_bytes() {
        assert!(es_msg(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1, 0, 0]));
        assert!(!es_msg(b"From: alguien@ejemplo.example\r\n"));
    }

    #[test]
    fn se_quita_el_tipo_de_contenido_original_con_sus_continuaciones() {
        let limpias = cabeceras_sin_contenido(CABECERAS).to_lowercase();
        assert!(!limpias.contains("boundary"));
        assert!(!limpias.contains("multipart"));
        assert!(limpias.contains("from: security alert"));
        assert!(limpias.contains("authentication-results:"));
    }

    #[test]
    fn un_msg_convertido_se_analiza_como_un_eml() {
        let eml = construir_eml(CABECERAS, "", "<html><body><p>Hola</p></body></html>");
        let r = crate::analizar(&eml).expect("debe analizarse");

        assert_eq!(r.asunto.as_deref(), Some("Aviso importante"));
        let de = r.de.expect("debe tener remitente");
        assert_eq!(de.direccion.as_deref(), Some("no-reply@alerta.example"));
        assert!(r.hallazgos.iter().any(|h| h.regla == "reply-to-distinto"));
    }

    #[test]
    fn el_html_en_hexadecimal_se_decodifica() {
        let original = "<html><body><a href=\"http://sitio-ejemplo.example/entrar\">www.banco.example</a></body></html>";
        assert_eq!(texto_html(&a_hex(original)), original);
    }

    #[test]
    fn un_html_normal_no_se_toca() {
        let original = "<html><body>Hola</body></html>";
        assert_eq!(texto_html(original), original);
    }

    #[test]
    fn los_enlaces_de_un_html_en_hexadecimal_llegan_al_analisis() {
        let html = "<html><body><a href=\"http://sitio-ejemplo.example/entrar\">www.banco.example</a></body></html>";
        let eml = construir_eml(CABECERAS, "", &texto_html(&a_hex(html)));
        let r = crate::analizar(&eml).expect("debe analizarse");

        assert!(r.urls.iter().any(|u| u.contains("sitio-ejemplo.example")));
        assert!(r.hallazgos.iter().any(|h| h.regla == "enlace-enganoso"));
    }
}