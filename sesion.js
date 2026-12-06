// =====================================================================
//  Casa Origen · sesión compartida (index.html, material.html, admin.html)
//
//  Cómo se protegen los datos:
//  - data.js trae el stock cifrado con AES-256 usando una "llave de datos".
//  - Cada usuario tiene esa llave guardada, cifrada con su propia contraseña
//    (PBKDF2 + AES-GCM). Sin una contraseña válida no se puede leer nada.
//  - En el celular se guarda la llave del USUARIO (no la de los datos): si un
//    administrador elimina la cuenta o cambia su contraseña, esa sesión deja
//    de funcionar.
// =====================================================================
const $ = s => document.querySelector(s);
const CLAVE_SESION = "co-sesion";
const te = new TextEncoder();
const b64d = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const b64e = b => { const a = new Uint8Array(b); let s = ""; for (let i = 0; i < a.length; i += 32768) s += String.fromCharCode(...a.subarray(i, i + 32768)); return btoa(s); };
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, "0")).join("");
const idUsuario = async u => hex(await crypto.subtle.digest("SHA-256", te.encode(u)));
const aleatorio = n => crypto.getRandomValues(new Uint8Array(n));

// data.js se descarga en paralelo (async) para no frenar la pantalla
const datosListos = new Promise((ok, mal) => {
  if (window.CIFRADO) return ok(window.CIFRADO);
  const s = document.getElementById("datajs");
  if (!s) return mal(new Error("red"));
  s.addEventListener("load", () => window.CIFRADO ? ok(window.CIFRADO) : mal(new Error("red")));
  s.addEventListener("error", () => mal(new Error("red")));
});

// ---------- Cifrado ----------
async function llaveDeClave(usuario, clave, sal, iter) {        // contraseña -> llave del usuario (bytes)
  const base = await crypto.subtle.importKey("raw", te.encode(usuario + ":" + clave), "PBKDF2", false, ["deriveBits"]);
  return crypto.subtle.deriveBits({ name: "PBKDF2", salt: sal, iterations: iter, hash: "SHA-256" }, base, 256);
}
const aesKey = (raw, uso) => crypto.subtle.importKey("raw", raw, "AES-GCM", false, uso);
async function descifrar(raw, iv, datos) { return crypto.subtle.decrypt({ name: "AES-GCM", iv }, await aesKey(raw, ["decrypt"]), datos); }
async function cifrar(raw, iv, datos) { return crypto.subtle.encrypt({ name: "AES-GCM", iv }, await aesKey(raw, ["encrypt"]), datos); }

async function abrirLlaveDatos(C, usuario, llaveUsuario) {      // llave del usuario -> llave de los datos
  const a = C.accesos[await idUsuario(usuario)];
  if (!a) throw new Error("usuario");
  return descifrar(llaveUsuario, b64d(a.iv), b64d(a.llave));
}
async function abrirPaquete(C, llaveDatos) {                    // llave de los datos -> stock
  const buf = await descifrar(llaveDatos, b64d(C.iv), b64d(C.datos));
  const txt = C.gz ? await new Response(new Blob([buf]).stream().pipeThrough(new DecompressionStream("gzip"))).text() : new TextDecoder().decode(buf);
  return JSON.parse(txt);
}

// ---------- Login y sesión ----------
async function iniciarSesion(usuario, clave, recordar) {
  const C = await datosListos;
  const a = C.accesos[await idUsuario(usuario)];
  const llaveUsuario = await llaveDeClave(usuario, clave, a ? b64d(a.sal) : new Uint8Array(16), C.iter);  // mismo tiempo exista o no
  if (!a) throw new Error("usuario");
  const llaveDatos = await abrirLlaveDatos(C, usuario, llaveUsuario);
  const datos = await abrirPaquete(C, llaveDatos);
  olvidarSesion();
  (recordar ? localStorage : sessionStorage).setItem(CLAVE_SESION, JSON.stringify({ u: usuario, ku: b64e(llaveUsuario) }));
  return { usuario, datos, llaveDatos, llaveUsuario };
}
// Devuelve la sesión guardada, null si no hay o ya no vale; lanza Error("red") sin conexión
async function sesionGuardada() {
  const g = localStorage.getItem(CLAVE_SESION) || sessionStorage.getItem(CLAVE_SESION);
  if (!g) return null;
  let s; try { s = JSON.parse(g); } catch (e) { olvidarSesion(); return null; }
  if (!s.u || !s.ku) { olvidarSesion(); return null; }              // sesiones del formato anterior
  const C = await datosListos;                                      // puede lanzar "red"
  try {
    const llaveDatos = await abrirLlaveDatos(C, s.u, b64d(s.ku));
    return { usuario: s.u, datos: await abrirPaquete(C, llaveDatos), llaveDatos, llaveUsuario: b64d(s.ku) };
  } catch (e) { olvidarSesion(); return null; }                     // cuenta eliminada o contraseña cambiada
}
function olvidarSesion() { localStorage.removeItem(CLAVE_SESION); sessionStorage.removeItem(CLAVE_SESION); }
const nombreDe = (datos, u) => (datos.nombres || {})[u] || u.charAt(0).toUpperCase() + u.slice(1);
const esAdmin = (datos, u) => (datos.admins || []).includes(u);

// ---------- Cabecera: nombre, menú del usuario y barra compacta ----------
function iniciarCabecera(datos, usuario, alSalir = "index.html") {
  const nombre = nombreDe(datos, usuario).trim();
  document.querySelectorAll(".yo-n").forEach(e => e.textContent = nombre);
  document.querySelectorAll("[data-yo]").forEach(b => b.hidden = false);
  $("#menu-nombre").textContent = nombre;
  $("#menu-usuario").textContent = "Usuario: " + usuario + (esAdmin(datos, usuario) ? " · Administrador" : "");
  const adm = $("#menu-admin"); if (adm) adm.hidden = !esAdmin(datos, usuario);
  $("#salir").onclick = () => { olvidarSesion(); location.replace(alSalir); };

  let botonMenu = null;
  const cerrarMenu = () => { $("#menu").hidden = true; botonMenu?.setAttribute("aria-expanded", "false"); botonMenu = null; };
  document.querySelectorAll("[data-yo]").forEach(b => b.onclick = e => {
    e.stopPropagation();
    if (botonMenu === b) return cerrarMenu();
    cerrarMenu();
    const r = b.getBoundingClientRect(), m = $("#menu");
    m.style.top = r.bottom + 8 + "px"; m.style.right = Math.max(8, innerWidth - r.right) + "px";
    m.hidden = false; b.setAttribute("aria-expanded", "true"); botonMenu = b;
  });
  document.addEventListener("click", e => { if (botonMenu && !e.target.closest("#menu")) cerrarMenu(); });
  document.addEventListener("keydown", e => { if (e.key === "Escape") cerrarMenu(); });
  addEventListener("scroll", () => { if (botonMenu) cerrarMenu(); }, { passive: true });
  new IntersectionObserver(([e]) => {
    const ver = !e.isIntersecting;
    $("#mini").classList.toggle("show", ver);
    $("#mini").setAttribute("aria-hidden", !ver);
    $("#mini [data-yo]").tabIndex = ver ? 0 : -1;
  }, { rootMargin: "-40px 0px 0px 0px" }).observe($("header"));
}

// =====================================================================
//  ADMINISTRACIÓN DE CUENTAS (solo admins). Guarda data.js en GitHub con un
//  token que se pega UNA sola vez: queda guardado dentro de data.js, cifrado
//  con la contraseña de cada administrador (los asesores no pueden leerlo).
// =====================================================================
const GH = { repo: "casaorigend/casaorigen", rama: "main", archivo: "data.js" };
let TOKEN_GH = "";
const ghToken = () => TOKEN_GH;
localStorage.removeItem("co-gh-token");                          // formato anterior: ya no se guarda suelto
async function tokenGuardado(C, usuario, llaveUsuario) {        // lee el token cifrado de este admin
  const t = (C.admin || {})[await idUsuario(usuario)];
  if (!t) return "";
  try { return new TextDecoder().decode(await descifrar(llaveUsuario, b64d(t.iv), b64d(t.token))); }
  catch (e) { return ""; }
}
async function guardarTokenPara(C, usuario, llaveUsuario, token) {
  const iv = aleatorio(12);
  C.admin = C.admin || {};
  C.admin[await idUsuario(usuario)] = { iv: b64e(iv), token: b64e(await cifrar(llaveUsuario, iv, te.encode(token))) };
}
async function gh(ruta, opciones = {}) {
  const r = await fetch("https://api.github.com/repos/" + GH.repo + ruta, {
    ...opciones, cache: "no-store",
    headers: { Accept: "application/vnd.github+json", Authorization: "Bearer " + ghToken(), "X-GitHub-Api-Version": "2022-11-28", ...(opciones.headers || {}) },
  });
  if (!r.ok) { const e = new Error("gh " + r.status); e.status = r.status; throw e; }
  return r.json();
}
async function probarToken() {
  const r = await gh("");
  if (!r.permissions?.push) { const e = new Error("sin permiso"); e.status = 403; throw e; }
  return r;
}
// Lee el data.js más reciente directamente de GitHub (no la copia publicada, que tarda en actualizarse)
async function leerDataJsDeGitHub(llaveDatos) {
  const r = await gh(`/contents/${GH.archivo}?ref=${GH.rama}&t=${Date.now()}`);
  const txt = new TextDecoder().decode(b64d(r.content.replace(/\s/g, "")));
  const C = JSON.parse(txt.slice(txt.indexOf("{"), txt.lastIndexOf("}") + 1));
  let datos;
  try { datos = await abrirPaquete(C, llaveDatos); }
  catch (e) { const x = new Error("llave"); throw x; }               // los datos se rehicieron con otra llave
  return { C, datos, sha: r.sha };
}
async function empaquetar(C, datos, llaveDatos) {               // stock -> comprimido -> cifrado
  const gz = await new Response(new Blob([JSON.stringify(datos)]).stream().pipeThrough(new CompressionStream("gzip"))).arrayBuffer();
  const iv = aleatorio(12);
  C.iv = b64e(iv); C.gz = 1; C.datos = b64e(await cifrar(llaveDatos, iv, gz));
  return "window.CIFRADO=" + JSON.stringify(C) + ";\n";
}
async function crearAcceso(C, usuario, clave, llaveDatos) {     // crea el acceso de un usuario (y devuelve su llave)
  const sal = aleatorio(16), iv = aleatorio(12);
  const ku = await llaveDeClave(usuario, clave, sal, C.iter);
  return { acceso: { sal: b64e(sal), iv: b64e(iv), llave: b64e(await cifrar(ku, iv, llaveDatos)) }, ku };
}
// Aplica un cambio sobre la versión más reciente de data.js y lo publica (reintenta si alguien guardó antes)
async function guardarCambio(llaveDatos, mensaje, cambio) {
  for (let intento = 0; intento < 3; intento++) {
    const { C, datos, sha } = await leerDataJsDeGitHub(llaveDatos);
    datos.nombres = datos.nombres || {}; datos.admins = datos.admins || [];
    await cambio(C, datos);
    const contenido = await empaquetar(C, datos, llaveDatos);
    try {
      await gh(`/contents/${GH.archivo}`, { method: "PUT", body: JSON.stringify({ message: mensaje, content: btoa(contenido), sha, branch: GH.rama }) });
      window.CIFRADO = C;
      return datos;
    } catch (e) { if (e.status !== 409 && e.status !== 422) throw e; }   // otro guardó al mismo tiempo: reintentar
  }
  throw new Error("conflicto");
}

// ---------- Guardar la web en el celular (solo publicada en internet) ----------
if ("serviceWorker" in navigator && (location.protocol === "https:" || location.hostname === "127.0.0.1"))
  addEventListener("load", () => navigator.serviceWorker.register("sw.js").catch(() => {}));
