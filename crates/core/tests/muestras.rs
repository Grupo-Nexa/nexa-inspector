// Nexa Inspector
// Copyright (C) 2026 Grupo Nexa Soluciones
// SPDX-License-Identifier: GPL-3.0-or-later

use nexa_inspector_core::{analizar, Resumen, Veredicto};
use std::fs;
use std::path::Path;

fn analizar_muestra(archivo: &str) -> Resumen {
    let ruta = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../samples")
        .join(archivo);
    let contenido = fs::read(&ruta)
        .unwrap_or_else(|e| panic!("No se pudo leer {}: {e}", ruta.display()));
    analizar(&contenido).expect("el correo debe poder analizarse")
}

fn reglas(r: &Resumen) -> Vec<&'static str> {
    r.hallazgos.iter().map(|h| h.regla).collect()
}

#[test]
fn legitimo_texto_no_tiene_hallazgos() {
    let r = analizar_muestra("legitimo-ejemplo.eml");
    assert_eq!(r.puntuacion, 0);
    assert!(r.hallazgos.is_empty());
}

#[test]
fn legitimo_html_no_tiene_hallazgos() {
    let r = analizar_muestra("legitimo-html-ejemplo.eml");
    assert_eq!(r.puntuacion, 0);
    assert!(r.hallazgos.is_empty());
}

#[test]
fn phishing_detecta_dominio_parecido_y_enlace_sin_cifrar() {
    let r = analizar_muestra("phishing-ejemplo.eml");
    assert_eq!(r.puntuacion, 50);
    assert_eq!(reglas(&r), vec!["dominio-parecido", "enlace-sin-cifrar"]);
}

#[test]
fn enlace_a_ip_se_detecta() {
    let r = analizar_muestra("ip-ejemplo.eml");
    assert_eq!(r.puntuacion, 35);
    assert_eq!(reglas(&r), vec!["enlace-sin-cifrar", "enlace-a-ip"]);
}

#[test]
fn enlace_enganoso_se_detecta() {
    let r = analizar_muestra("enganoso-ejemplo.eml");
    assert_eq!(r.puntuacion, 35);
    assert_eq!(reglas(&r), vec!["enlace-enganoso"]);
}

#[test]
fn reply_to_distinto_se_detecta() {
    let r = analizar_muestra("replyto-ejemplo.eml");
    assert_eq!(r.puntuacion, 20);
    assert_eq!(reglas(&r), vec!["reply-to-distinto"]);
}

#[test]
fn adjunto_con_doble_extension_se_detecta() {
    let r = analizar_muestra("adjunto-doble-extension-ejemplo.eml");
    assert_eq!(r.puntuacion, 70);
    assert_eq!(reglas(&r), vec!["adjunto-peligroso", "adjunto-doble-extension"]);
}

#[test]
fn adjunto_pdf_legitimo_no_tiene_hallazgos() {
    let r = analizar_muestra("adjunto-pdf-legitimo-ejemplo.eml");
    assert_eq!(r.puntuacion, 0);
    assert!(r.hallazgos.is_empty());
}

#[test]
fn fallos_de_autenticacion_se_detectan_y_se_ignora_la_cabecera_falsa() {
    let r = analizar_muestra("autenticacion-fallo-ejemplo.eml");
    assert_eq!(r.puntuacion, 70);
    assert_eq!(reglas(&r), vec!["dmarc-fallo", "spf-softfail", "dkim-fallo"]);
}

#[test]
fn autenticacion_correcta_no_tiene_hallazgos() {
    let r = analizar_muestra("autenticacion-ok-ejemplo.eml");
    assert_eq!(r.puntuacion, 0);
    assert!(r.hallazgos.is_empty());
}

#[test]
fn correo_de_marketing_legitimo_no_genera_falsas_alarmas() {
    let r = analizar_muestra("marketing-legitimo-ejemplo.eml");
    assert_eq!(r.puntuacion, 0);
    assert!(r.hallazgos.is_empty());
}

#[test]
fn enlace_a_servicio_abierto_se_detecta_aunque_la_autenticacion_pase() {
    let r = analizar_muestra("servicio-abierto-ejemplo.eml");
    assert_eq!(r.puntuacion, 20);
    assert_eq!(reglas(&r), vec!["enlace-servicio-abierto"]);
}

#[test]
fn los_umbrales_del_veredicto_son_los_esperados() {
    assert_eq!(Veredicto::desde_puntuacion(0), Veredicto::SinSenales);
    assert_eq!(Veredicto::desde_puntuacion(14), Veredicto::SinSenales);
    assert_eq!(Veredicto::desde_puntuacion(15), Veredicto::Bajo);
    assert_eq!(Veredicto::desde_puntuacion(39), Veredicto::Bajo);
    assert_eq!(Veredicto::desde_puntuacion(40), Veredicto::Medio);
    assert_eq!(Veredicto::desde_puntuacion(69), Veredicto::Medio);
    assert_eq!(Veredicto::desde_puntuacion(70), Veredicto::Alto);
    assert_eq!(Veredicto::desde_puntuacion(100), Veredicto::Alto);
}

#[test]
fn el_veredicto_de_las_muestras_es_coherente() {
    assert_eq!(
        analizar_muestra("legitimo-ejemplo.eml").veredicto,
        Veredicto::SinSenales
    );
    assert_eq!(
        analizar_muestra("servicio-abierto-ejemplo.eml").veredicto,
        Veredicto::Bajo
    );
    assert_eq!(
        analizar_muestra("phishing-ejemplo.eml").veredicto,
        Veredicto::Medio
    );
    assert_eq!(
        analizar_muestra("autenticacion-fallo-ejemplo.eml").veredicto,
        Veredicto::Alto
    );
}
#[test]
fn la_salida_json_es_valida_y_tiene_la_estructura_esperada() {
    let r = analizar_muestra("phishing-ejemplo.eml");
    let json: serde_json::Value =
        serde_json::from_str(&r.a_json()).expect("la salida debe ser JSON válido");

    assert_eq!(json["version_formato"], 1);
    assert_eq!(json["puntuacion"], 50);
    assert_eq!(json["veredicto"]["nivel"], "medio");
    assert_eq!(json["remitente"]["nombre"], "Banco Seguro");
    assert_eq!(json["hallazgos"].as_array().map(|a| a.len()), Some(2));
    assert_eq!(json["hallazgos"][0]["regla"], "dominio-parecido");
    assert!(json["adjuntos"].as_array().map(|a| a.is_empty()).unwrap_or(false));
}
#[test]
fn autenticacion_ausente_se_detecta() {
    let r = analizar_muestra("autenticacion-ausente-ejemplo.eml");
    assert_eq!(r.puntuacion, 25);
    assert_eq!(reglas(&r), vec!["autenticacion-ausente"]);
}

#[test]
fn dominio_de_remitente_invalido_se_detecta() {
    let r = analizar_muestra("dominio-invalido-ejemplo.eml");
    assert_eq!(r.puntuacion, 30);
    assert_eq!(reglas(&r), vec!["dominio-remitente-invalido"]);
}

#[test]
fn una_campana_de_phishing_completa_llega_a_riesgo_alto() {
    let r = analizar_muestra("phishing-campana-ejemplo.eml");
    assert_eq!(r.puntuacion, 85);
    assert_eq!(
        reglas(&r),
        vec![
            "reply-to-distinto",
            "enlace-sin-cifrar",
            "autenticacion-ausente",
            "dominio-remitente-invalido"
        ]
    );
    assert_eq!(r.veredicto, Veredicto::Alto);
}
#[test]
fn una_marca_suplantada_con_pagina_en_almacenamiento_llega_a_riesgo_alto() {
    let r = analizar_muestra("marca-suplantada-ejemplo.eml");
    assert_eq!(r.puntuacion, 70);
    assert_eq!(
        reglas(&r),
        vec!["marca-suplantada", "enlace-html-en-almacenamiento"]
    );
    assert_eq!(r.veredicto, Veredicto::Alto);
}

#[test]
fn una_marca_con_su_dominio_y_recursos_en_almacenamiento_no_da_alarmas() {
    let r = analizar_muestra("marca-legitima-ejemplo.eml");
    assert_eq!(r.puntuacion, 0);
    assert!(r.hallazgos.is_empty());
}