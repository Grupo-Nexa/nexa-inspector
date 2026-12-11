// Nexa Inspector
// Copyright (C) 2026 Grupo Nexa Soluciones
// SPDX-License-Identifier: GPL-3.0-or-later

import { invoke } from "@tauri-apps/api/core";
import { getCurrentWebview } from "@tauri-apps/api/webview";

type Nivel = "sin_senales" | "bajo" | "medio" | "alto";
type Tema = "sistema" | "claro" | "oscuro";

type Resultado = {
  asunto: string | null;
  remitente: { nombre: string | null; direccion: string | null } | null;
  enlaces: string[];
  adjuntos: string[];
  puntuacion: number;
  veredicto: { nivel: Nivel; etiqueta: string; mensaje: string };
  hallazgos: { regla: string; puntos: number; detalle: string }[];
};

const ESTILOS: Record<Nivel, { tarjeta: string; etiqueta: string; barra: string }> = {
  sin_senales: {
    tarjeta: "border-slate-300 bg-slate-100 dark:border-slate-600 dark:bg-slate-800/60",
    etiqueta: "text-slate-800 dark:text-slate-200",
    barra: "bg-slate-500 dark:bg-slate-400",
  },
  bajo: {
    tarjeta: "border-amber-400 bg-amber-50 dark:border-amber-500/60 dark:bg-amber-950/40",
    etiqueta: "text-amber-800 dark:text-amber-300",
    barra: "bg-amber-500 dark:bg-amber-400",
  },
  medio: {
    tarjeta: "border-orange-400 bg-orange-50 dark:border-orange-500/60 dark:bg-orange-950/40",
    etiqueta: "text-orange-800 dark:text-orange-300",
    barra: "bg-orange-500 dark:bg-orange-400",
  },
  alto: {
    tarjeta: "border-red-400 bg-red-50 dark:border-red-500/70 dark:bg-red-950/50",
    etiqueta: "text-red-800 dark:text-red-300",
    barra: "bg-red-500 dark:bg-red-400",
  },
};

const CLASES_REPOSO = [
  "border-slate-300",
  "bg-slate-50",
  "dark:border-slate-700",
  "dark:bg-slate-900/50",
];
const CLASES_ARRASTRE = [
  "border-sky-500",
  "bg-sky-50",
  "dark:border-sky-400",
  "dark:bg-sky-950/40",
];

const CAJA = "border border-slate-200 bg-slate-50 dark:border-slate-800 dark:bg-slate-900/60";
const TEXTO_SUAVE = "text-slate-600 dark:text-slate-400";
const TEXTO_CUERPO = "text-slate-700 dark:text-slate-300";

const zona = document.querySelector<HTMLElement>("#zona")!;
const resultado = document.querySelector<HTMLElement>("#resultado")!;
const selectorTema = document.querySelector<HTMLElement>("#tema")!;

let ocupado = false;

// ---------------------------------------------------------------------------
// Tema: sigue al sistema por defecto, con opción manual
// ---------------------------------------------------------------------------

const CLAVE_TEMA = "nexa-inspector-tema";
const consultaOscuro = window.matchMedia("(prefers-color-scheme: dark)");
let temaActual: Tema = leerTema();

function leerTema(): Tema {
  try {
    const guardado = localStorage.getItem(CLAVE_TEMA);
    if (guardado === "claro" || guardado === "oscuro" || guardado === "sistema") {
      return guardado;
    }
  } catch {
    // Sin almacenamiento disponible: se usa el tema del sistema.
  }
  return "sistema";
}

function aplicarTema() {
  const oscuro = temaActual === "oscuro" || (temaActual === "sistema" && consultaOscuro.matches);
  document.documentElement.classList.toggle("dark", oscuro);
  document.documentElement.style.colorScheme = oscuro ? "dark" : "light";
}

function elegirTema(tema: Tema) {
  temaActual = tema;
  try {
    localStorage.setItem(CLAVE_TEMA, tema);
  } catch {
    // Si no se puede guardar, el cambio vale solo para esta sesión.
  }
  aplicarTema();
  dibujarSelectorTema();
}

function dibujarSelectorTema() {
  const opciones: [Tema, string][] = [
    ["sistema", "Sistema"],
    ["claro", "Claro"],
    ["oscuro", "Oscuro"],
  ];
  const botones = opciones.map(([valor, texto]) => {
    const activo = temaActual === valor;
    const boton = el(
      "button",
      activo
        ? "rounded-md bg-slate-900 px-3 py-1 text-xs font-medium text-white dark:bg-slate-100 dark:text-slate-900"
        : "rounded-md bg-slate-100 px-3 py-1 text-xs text-slate-700 hover:bg-slate-200 dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700",
      texto,
    );
    boton.type = "button";
    boton.setAttribute("aria-pressed", String(activo));
    boton.addEventListener("click", () => elegirTema(valor));
    return boton;
  });
  selectorTema.replaceChildren(...botones);
}

consultaOscuro.addEventListener("change", () => {
  if (temaActual === "sistema") aplicarTema();
});

// ---------------------------------------------------------------------------
// Utilidades de pantalla
// ---------------------------------------------------------------------------

// Todo lo que viene del correo se escribe con textContent, nunca como HTML.
function el<K extends keyof HTMLElementTagNameMap>(
  etiqueta: K,
  clases = "",
  texto?: string,
): HTMLElementTagNameMap[K] {
  const nodo = document.createElement(etiqueta);
  if (clases) nodo.className = clases;
  if (texto !== undefined) nodo.textContent = texto;
  return nodo;
}

// Desactiva enlaces y dominios para que no se puedan pulsar por accidente.
function desactivar(texto: string): string {
  return texto.replace(/http/gi, "hxxp").replace(/(\w)\.(?=\w)/g, "$1[.]");
}

function abreviar(texto: string, max = 110): string {
  return texto.length > max ? `${texto.slice(0, max)}…` : texto;
}

function nombreDe(ruta: string): string {
  return ruta.split(/[\\/]/).pop() ?? ruta;
}

function seccion(titulo: string): HTMLElement {
  const bloque = el("section");
  bloque.append(
    el("h2", `mb-2 text-sm font-semibold uppercase tracking-wide ${TEXTO_SUAVE}`, titulo),
  );
  return bloque;
}

function marcarZona(activa: boolean) {
  zona.classList.remove(...(activa ? CLASES_REPOSO : CLASES_ARRASTRE));
  zona.classList.add(...(activa ? CLASES_ARRASTRE : CLASES_REPOSO));
}

function mostrarCargando() {
  resultado.replaceChildren(el("p", `text-sm ${TEXTO_SUAVE}`, "Analizando…"));
}

function mostrarError(mensaje: string) {
  resultado.replaceChildren(
    el(
      "div",
      "rounded-lg border border-red-300 bg-red-50 p-4 text-sm text-red-800 dark:border-red-500/60 dark:bg-red-950/40 dark:text-red-200",
      mensaje,
    ),
  );
}

function textoParaCopiar(r: Resultado, archivo: string): string {
  const l: string[] = [
    "Nexa Inspector - resultado del análisis",
    `Archivo: ${archivo}`,
    `Veredicto: ${r.veredicto.etiqueta} (${r.puntuacion}/100)`,
    r.veredicto.mensaje,
    "",
    `Asunto: ${r.asunto ?? ""}`,
    `Remitente: ${r.remitente?.nombre ?? ""} <${desactivar(r.remitente?.direccion ?? "")}>`,
    "",
    `Motivos (${r.hallazgos.length}):`,
  ];
  for (const h of r.hallazgos) {
    l.push(`- [+${h.puntos}] ${h.regla}: ${desactivar(h.detalle)}`);
  }
  l.push("", `Enlaces (${r.enlaces.length}):`);
  for (const u of r.enlaces) l.push(`- ${abreviar(desactivar(u), 200)}`);
  l.push("", `Adjuntos (${r.adjuntos.length}):`);
  for (const a of r.adjuntos) l.push(`- ${a}`);
  l.push("", "Este resultado indica señales de riesgo y no garantiza que el correo sea seguro.");
  return l.join("\n");
}

function mostrarResultado(r: Resultado, archivo: string) {
  const estilo = ESTILOS[r.veredicto.nivel] ?? ESTILOS.bajo;
  const contenedor = el("div", "space-y-6");

  // Veredicto
  const tarjeta = el("div", `rounded-xl border p-6 ${estilo.tarjeta}`);
  tarjeta.append(
    el("p", "text-xs text-slate-500 dark:text-slate-400", archivo),
    el("p", `mt-1 text-2xl font-semibold ${estilo.etiqueta}`, r.veredicto.etiqueta),
    el("p", "mt-1 text-sm text-slate-700 dark:text-slate-300", `Puntuación: ${r.puntuacion}/100`),
  );
  const pista = el(
    "div",
    "mt-3 h-2 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800",
  );
  const barra = el("div", `h-full rounded-full ${estilo.barra}`);
  barra.style.width = `${Math.min(100, Math.max(0, r.puntuacion))}%`;
  pista.append(barra);
  tarjeta.append(
    pista,
    el("p", "mt-4 text-sm text-slate-800 dark:text-slate-200", r.veredicto.mensaje),
  );
  contenedor.append(tarjeta);

  // Mensaje
  const datos = seccion("Mensaje");
  const lista = el("dl", "grid grid-cols-[7rem_1fr] gap-x-4 gap-y-2 text-sm");
  const fila = (clave: string, valor: string) => {
    lista.append(
      el("dt", "text-slate-500 dark:text-slate-400", clave),
      el("dd", "break-words text-slate-900 dark:text-slate-200", valor || "—"),
    );
  };
  fila("Asunto", r.asunto ?? "");
  fila("Remitente", r.remitente?.nombre ?? "");
  fila("Dirección", desactivar(r.remitente?.direccion ?? ""));
  datos.append(lista);
  contenedor.append(datos);

  // Motivos
  const motivos = seccion(`Motivos (${r.hallazgos.length})`);
  if (r.hallazgos.length === 0) {
    motivos.append(
      el(
        "p",
        `text-sm ${TEXTO_SUAVE}`,
        "No se encontraron señales con las reglas actuales. Eso no garantiza que el correo sea seguro.",
      ),
    );
  } else {
    const ul = el("ul", "space-y-2");
    for (const h of r.hallazgos) {
      const item = el("li", `rounded-lg p-3 ${CAJA}`);
      const cabecera = el("div", "flex items-center justify-between gap-3");
      cabecera.append(
        el("span", `font-mono text-xs ${TEXTO_CUERPO}`, h.regla),
        el(
          "span",
          "rounded bg-slate-200 px-2 py-0.5 text-xs text-slate-800 dark:bg-slate-800 dark:text-slate-200",
          `+${h.puntos}`,
        ),
      );
      item.append(cabecera, el("p", `mt-2 text-sm ${TEXTO_CUERPO}`, desactivar(h.detalle)));
      ul.append(item);
    }
    motivos.append(ul);
  }
  contenedor.append(motivos);

  // Enlaces
  const enlaces = seccion(`Enlaces (${r.enlaces.length})`);
  if (r.enlaces.length === 0) {
    enlaces.append(el("p", `text-sm ${TEXTO_SUAVE}`, "El correo no contiene enlaces."));
  } else {
    enlaces.append(
      el(
        "p",
        "mb-2 text-xs text-slate-500",
        "Se muestran desactivados (hxxps, [.]) para que no se pulsen por accidente.",
      ),
    );
    const ul = el("ul", `max-h-64 space-y-1 overflow-y-auto rounded-lg p-3 ${CAJA}`);
    for (const u of r.enlaces) {
      const li = el("li", `break-all font-mono text-xs ${TEXTO_CUERPO}`, abreviar(desactivar(u)));
      li.title = desactivar(u);
      ul.append(li);
    }
    enlaces.append(ul);
  }
  contenedor.append(enlaces);

  // Adjuntos
  const adjuntos = seccion(`Adjuntos (${r.adjuntos.length})`);
  if (r.adjuntos.length === 0) {
    adjuntos.append(el("p", `text-sm ${TEXTO_SUAVE}`, "El correo no tiene adjuntos."));
  } else {
    const ul = el("ul", "space-y-1");
    for (const a of r.adjuntos) ul.append(el("li", `font-mono text-sm ${TEXTO_CUERPO}`, a));
    adjuntos.append(ul);
  }
  contenedor.append(adjuntos);

  // Copiar resultado
  const texto = textoParaCopiar(r, archivo);
  const boton = el(
    "button",
    "rounded-lg bg-slate-200 px-4 py-2 text-sm text-slate-900 hover:bg-slate-300 dark:bg-slate-800 dark:text-slate-100 dark:hover:bg-slate-700",
    "Copiar resultado",
  );
  boton.type = "button";
  boton.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(texto);
      boton.textContent = "Copiado";
    } catch {
      boton.textContent = "No se pudo copiar";
    }
    setTimeout(() => {
      boton.textContent = "Copiar resultado";
    }, 2000);
  });
  contenedor.append(boton);

  resultado.replaceChildren(contenedor);
}

// ---------------------------------------------------------------------------
// Análisis y arrastrar y soltar
// ---------------------------------------------------------------------------

async function analizar(ruta: string) {
  if (ocupado) return;
  ocupado = true;
  mostrarCargando();
  try {
    const json = await invoke<string>("analizar_archivo", { ruta });
    mostrarResultado(JSON.parse(json) as Resultado, nombreDe(ruta));
  } catch (e) {
    mostrarError(typeof e === "string" ? e : "No se pudo analizar el archivo.");
  } finally {
    ocupado = false;
  }
}

function manejarSoltado(rutas: string[]) {
  const ruta = rutas[0];
  if (rutas.length !== 1 || !ruta) {
    mostrarError("Suelta un solo archivo a la vez.");
    return;
  }
  void analizar(ruta);
}

async function iniciar() {
  aplicarTema();
  dibujarSelectorTema();
  try {
    await getCurrentWebview().onDragDropEvent((evento) => {
      const p = evento.payload;
      if (p.type === "drop") {
        marcarZona(false);
        manejarSoltado(p.paths);
      } else if (p.type === "leave") {
        marcarZona(false);
      } else {
        marcarZona(true);
      }
    });
  } catch {
    mostrarError("No se pudo activar la zona para soltar archivos.");
  }
}
document.querySelector<HTMLButtonElement>("#elegir")!.addEventListener("click", async () => {
  if (ocupado) return;
  try {
    const ruta = await invoke<string | null>("elegir_archivo");
    if (ruta) void analizar(ruta);
  } catch (e) {
    mostrarError(typeof e === "string" ? e : "No se pudo abrir el selector de archivos.");
  }
});
void iniciar();