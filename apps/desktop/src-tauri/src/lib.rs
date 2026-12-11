// Nexa Inspector
// Copyright (C) 2026 Grupo Nexa Soluciones
// SPDX-License-Identifier: GPL-3.0-or-later

use std::fs;
use tauri_plugin_dialog::DialogExt;

// Tamaño máximo de archivo que se acepta analizar (50 MiB).
// Evita que un archivo enorme agote la memoria del equipo.
const TAMANO_MAXIMO: u64 = 50 * 1024 * 1024;

// Lee un correo (.eml o .msg), lo analiza y devuelve el resultado en JSON.
fn analizar_ruta(ruta: &str) -> Result<String, String> {
    let metadatos =
        fs::metadata(ruta).map_err(|e| format!("No se pudo acceder al archivo: {e}"))?;

    if !metadatos.is_file() {
        return Err("La ruta indicada no es un archivo".to_string());
    }
    if metadatos.len() > TAMANO_MAXIMO {
        return Err(format!(
            "El archivo es demasiado grande (el máximo es {} MB)",
            TAMANO_MAXIMO / (1024 * 1024)
        ));
    }

    let contenido = fs::read(ruta).map_err(|e| format!("No se pudo leer el archivo: {e}"))?;
    let resumen = nexa_inspector_core::analizar(&contenido)?;
    Ok(resumen.a_json())
}

// Comando que llama la ventana. El trabajo se hace en un hilo aparte
// para que la ventana no se congele mientras se analiza el archivo.
#[tauri::command]
async fn analizar_archivo(ruta: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || analizar_ruta(&ruta))
        .await
        .map_err(|e| format!("El análisis se interrumpió: {e}"))?
}

// Abre el selector de archivos del sistema y devuelve la ruta elegida,
// o nada si la persona cancela.
#[tauri::command]
async fn elegir_archivo(app: tauri::AppHandle) -> Result<Option<String>, String> {
    let elegido = app
        .dialog()
        .file()
        .add_filter("Correos", &["eml", "msg"])
        .blocking_pick_file();

    match elegido {
        None => Ok(None),
        Some(ruta) => {
            let ruta = ruta
                .into_path()
                .map_err(|e| format!("No se pudo leer la ruta elegida: {e}"))?;
            Ok(Some(ruta.to_string_lossy().into_owned()))
        }
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![analizar_archivo, elegir_archivo])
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
        let json = analizar_ruta(ruta).expect("debe analizarse");
        let valor: serde_json::Value = serde_json::from_str(&json).expect("debe ser JSON válido");

        assert_eq!(valor["puntuacion"], 50);
        assert_eq!(valor["veredicto"]["nivel"], "medio");
    }

    #[test]
    fn rechaza_rutas_que_no_existen() {
        let error = analizar_ruta("/ruta/que/no/existe.eml").expect_err("debe fallar");
        assert!(error.contains("No se pudo acceder"));
    }

    #[test]
    fn rechaza_carpetas() {
        let error = analizar_ruta(env!("CARGO_MANIFEST_DIR")).expect_err("debe fallar");
        assert!(error.contains("no es un archivo"));
    }
}