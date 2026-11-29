// Nexa Inspector
// Copyright (C) 2026 Grupo Nexa Soluciones
// SPDX-License-Identifier: GPL-3.0-or-later

use nexa_inspector_core::analizar;
use std::{env, fs, process};

const USO: &str = "Uso: nexa-inspector [--json] <archivo.eml>";

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();

    if let Some(desconocida) = args.iter().find(|a| a.starts_with("--") && *a != "--json") {
        eprintln!("Opción desconocida: {desconocida}");
        eprintln!("{USO}");
        process::exit(1);
    }

    let quiere_json = args.iter().any(|a| a == "--json");
    let ruta = match args.iter().find(|a| !a.starts_with("--")) {
        Some(r) => r.clone(),
        None => {
            eprintln!("{USO}");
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
            if quiere_json {
                println!("{}", r.a_json());
                return;
            }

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