// Nexa Inspector
// Copyright (C) 2026 Grupo Nexa Soluciones
// SPDX-License-Identifier: GPL-3.0-or-later

use nexa_inspector_core::analizar;
use std::{env, fs, process};

fn main() {
    let ruta = match env::args().nth(1) {
        Some(r) => r,
        None => {
            eprintln!("Uso: nexa-inspector <archivo.eml>");
            process::exit(1);
        }
    };

    let contenido = match fs::read(&ruta) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("No se pudo leer {ruta}: {e}");
            process::exit(1);
        }
    };

    match analizar(&contenido) {
        Ok(r) => {
            println!("Asunto: {}", r.asunto.unwrap_or_default());
            if let Some(de) = r.de {
                println!("Nombre visible: {}", de.nombre.unwrap_or_default());
                println!("Dirección: {}", de.direccion.unwrap_or_default());
            }
            println!();
            println!("Enlaces encontrados: {}", r.urls.len());
            for u in &r.urls {
                println!("  {u}");
            }
            println!();
            println!("Adjuntos encontrados: {}", r.adjuntos.len());
            for a in &r.adjuntos {
                println!("  {a}");
            }
            println!();
            println!("Puntuación de riesgo: {}/100", r.puntuacion);
            println!("Veredicto: {}", r.veredicto.etiqueta());
            println!("{}", r.veredicto.mensaje());
            for h in r.hallazgos {
                println!("- [{} puntos] {}: {}", h.puntos, h.regla, h.detalle);
            }
        }
        Err(e) => {
            eprintln!("Error: {e}");
            process::exit(1);
        }
    }
}