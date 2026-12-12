// Nexa Inspector
// Copyright (C) 2026 Grupo Nexa Soluciones
// SPDX-License-Identifier: GPL-3.0-or-later

mod msg;
mod reglas;

use mail_parser::MessageParser;

#[derive(Debug)]
pub struct Remitente {
    pub nombre: Option<String>,
    pub direccion: Option<String>,
}

#[derive(Debug)]
pub struct Hallazgo {
    pub regla: &'static str,
    pub puntos: u32,
    pub detalle: String,
}

/// Lectura en palabras de la puntuación de riesgo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Veredicto {
    SinSenales,
    Bajo,
    Medio,
    Alto,
}

impl Veredicto {
    pub fn desde_puntuacion(puntuacion: u32) -> Self {
        match puntuacion {
            0..=14 => Veredicto::SinSenales,
            15..=39 => Veredicto::Bajo,
            40..=69 => Veredicto::Medio,
            _ => Veredicto::Alto,
        }
    }

    /// Identificador estable para programas (no cambia aunque cambie el texto).
    pub fn codigo(&self) -> &'static str {
        match self {
            Veredicto::SinSenales => "sin_senales",
            Veredicto::Bajo => "bajo",
            Veredicto::Medio => "medio",
            Veredicto::Alto => "alto",
        }
    }

    pub fn etiqueta(&self) -> &'static str {
        match self {
            Veredicto::SinSenales => "Sin señales de riesgo",
            Veredicto::Bajo => "Riesgo bajo",
            Veredicto::Medio => "Riesgo medio",
            Veredicto::Alto => "Riesgo alto",
        }
    }

    pub fn mensaje(&self) -> &'static str {
        match self {
            Veredicto::SinSenales => {
                "No se encontraron indicios, pero eso no garantiza que el correo sea seguro."
            }
            Veredicto::Bajo => {
                "Hay señales menores. Revisa el remitente antes de pulsar enlaces."
            }
            Veredicto::Medio => {
                "Hay señales claras de posible suplantación o engaño. No pulses enlaces ni abras adjuntos."
            }
            Veredicto::Alto => {
                "Probable phishing o malware. No interactúes con el mensaje."
            }
        }
    }
}

#[derive(Debug)]
pub struct Resumen {
    pub asunto: Option<String>,
    pub de: Option<Remitente>,
    pub urls: Vec<String>,
    pub adjuntos: Vec<String>,
    pub hallazgos: Vec<Hallazgo>,
    pub puntuacion: u32,
    pub veredicto: Veredicto,
}

impl Resumen {
    /// Resultado completo en JSON, pensado para que otros programas lo lean.
    pub fn a_json(&self) -> String {
        let hallazgos: Vec<serde_json::Value> = self
            .hallazgos
            .iter()
            .map(|h| {
                serde_json::json!({
                    "regla": h.regla,
                    "puntos": h.puntos,
                    "detalle": h.detalle,
                })
            })
            .collect();

        let remitente = self.de.as_ref().map(|d| {
            serde_json::json!({
                "nombre": d.nombre,
                "direccion": d.direccion,
            })
        });

        let valor = serde_json::json!({
            "version_formato": 1,
            "asunto": self.asunto,
            "remitente": remitente,
            "enlaces": self.urls,
            "adjuntos": self.adjuntos,
            "puntuacion": self.puntuacion,
            "veredicto": {
                "nivel": self.veredicto.codigo(),
                "etiqueta": self.veredicto.etiqueta(),
                "mensaje": self.veredicto.mensaje(),
            },
            "hallazgos": hallazgos,
        });

        serde_json::to_string_pretty(&valor).unwrap_or_default()
    }
}

/// Punto de entrada: reconoce el formato por el contenido del archivo
/// (.msg de Outlook o .eml) y analiza el correo.
pub fn analizar(contenido: &[u8]) -> Result<Resumen, String> {
    if msg::es_msg(contenido) {
        let convertido = msg::leer_msg(contenido)?;
        analizar_eml(&convertido.eml, convertido.adjuntos)
    } else {
        analizar_eml(contenido, Vec::new())
    }
}

fn analizar_eml(contenido: &[u8], adjuntos_extra: Vec<String>) -> Result<Resumen, String> {
    let mensaje = MessageParser::default()
        .parse(contenido)
        .ok_or("No se pudo leer el correo")?;

    let de = mensaje
        .from()
        .and_then(|lista| lista.mailboxes().next())
        .map(|m| Remitente {
            nombre: m.name().map(str::to_string),
            direccion: m.address().map(str::to_string),
        });

    let mut texto = String::new();
    for cuerpo in mensaje.text_bodies() {
        texto.push_str(&cuerpo.to_string());
        texto.push('\n');
    }
    let mut html = String::new();
    for parte in mensaje.html_body() {
        if let Some(t) = parte.text() {
            html.push_str(&t.to_string());
            html.push('\n');
        }
    }

    let mut urls = reglas::extraer_urls(&texto);
    for u in reglas::extraer_hrefs(&html) {
        if !urls.contains(&u) {
            urls.push(u);
        }
    }

    let mut hallazgos = Vec::new();

    let reply_to = mensaje
        .reply_to()
        .and_then(|lista| lista.mailboxes().next())
        .and_then(|m| m.address().map(str::to_string));

    if let Some(remitente) = &de {
        // Si el dominio ya se hace pasar por el nombre, no se cuenta también la marca.
        if let Some(h) = reglas::dominio_parecido_al_nombre(remitente) {
            hallazgos.push(h);
        } else if let Some(h) = reglas::marca_suplantada(remitente) {
            hallazgos.push(h);
        }
        if let Some(h) = reglas::reply_to_distinto(remitente, reply_to.as_deref()) {
            hallazgos.push(h);
        }
    }

    hallazgos.extend(reglas::revisar_enlaces(&urls));
    hallazgos.extend(reglas::enlaces_enganosos(&html));
    if let Some(h) = reglas::enlaces_a_servicios_abiertos(&urls) {
        hallazgos.push(h);
    }
    if let Some(h) = reglas::enlaces_html_en_almacenamiento(&urls) {
        hallazgos.push(h);
    }

    let mut adjuntos: Vec<String> = mensaje
        .attachments()
        .filter_map(|p| p.attachment_name().map(|n| n.to_string()))
        .collect();
    adjuntos.extend(adjuntos_extra);
    hallazgos.extend(reglas::revisar_adjuntos(&adjuntos));

    let cabecera_auth = reglas::primera_authentication_results(contenido);
    hallazgos.extend(reglas::revisar_autenticacion(cabecera_auth.as_deref()));
    if let Some(h) = reglas::autenticacion_ausente(cabecera_auth.as_deref()) {
        hallazgos.push(h);
    }
    if let Some(remitente) = &de {
        if let Some(h) = reglas::dominio_remitente_invalido(remitente) {
            hallazgos.push(h);
        }
    }

    let puntuacion = hallazgos.iter().map(|h| h.puntos).sum::<u32>().min(100);
    let veredicto = Veredicto::desde_puntuacion(puntuacion);

    Ok(Resumen {
        asunto: mensaje.subject().map(|s| s.to_string()),
        de,
        urls,
        adjuntos,
        hallazgos,
        puntuacion,
        veredicto,
    })
}