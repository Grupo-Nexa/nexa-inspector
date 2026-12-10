// Nexa Inspector
// Copyright (C) 2026 Grupo Nexa Soluciones
// SPDX-License-Identifier: GPL-3.0-or-later

use std::fs;

/// Tamaño máximo de archivo que se acepta analizar (50 MiB).
/// Evita que un archivo enorme agote la memoria del equipo.
const TAMANO_MAXIMO: u64 = 50 * 1024 * 1024;

/// Analiza un correo (.eml o .msg) y devuelve el resultado en JSON.
/// Se ejecuta en un hilo aparte (`async`) para no congelar la ventana.
#[tauri::command(async)]
fn analizar_archivo(ruta: String) -> Result<String, String> {
    let metadatos =
        fs::metadata(&ruta).map_err(|e| format!("No se pudo acceder al archivo: {e}"))?;

    if !metadatos.is_file() {
        return Err("La ruta indicada no es un archivo".to_string());
    }
    if metadatos.len() > TAMANO_MAXIMO {
        return Err(format!(
            "El archivo es demasiado grande (el máximo es {} MB)",
            TAMANO_MAXIMO / (1024 * 1024)
        ));
    }

    let contenido = fs::read(&ruta).map_err(|e| format!("No se pudo leer el archivo: {e}"))?;
    let resumen = nexa_inspector_core::analizar(&contenido)?;
    Ok(resumen.a_json())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(tauri::generate_handler![analizar_archivo])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

#[cfg(test)]
mod pruebas {
    use super::*;

    #[test]
    fn analiza_una_muestra_y_devuelve_json() {
        let ruta = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../samples/phishing-ejemplo.eml"
        );
        let json = analizar_archivo(ruta.to_string()).expect("debe analizarse");
        let valor: serde_json::Value = serde_json::from_str(&json).expect("debe ser JSON válido");

        assert_eq!(valor["puntuacion"], 50);
        assert_eq!(valor["veredicto"]["nivel"], "medio");
    }

    #[test]
    fn rechaza_rutas_que_no_existen() {
        let error = analizar_archivo("/ruta/que/no/existe.eml".to_string())
            .expect_err("debe fallar");
        assert!(error.contains("No se pudo acceder"));
    }

    #[test]
    fn rechaza_carpetas() {
        let carpeta = env!("CARGO_MANIFEST_DIR").to_string();
        let error = analizar_archivo(carpeta).expect_err("debe fallar");
        assert!(error.contains("no es un archivo"));
    }
}