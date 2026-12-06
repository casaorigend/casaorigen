// Service worker · Casa Origen
// Guarda la web en el celular para que abra al instante y funcione con mala señal.
// - Páginas, estilos y datos (data.js): primero internet (siempre lo último); si no hay señal, la copia guardada.
// - Tipografías, logo y fotos: desde la copia guardada (no cambian).
// - PDFs: no se guardan (son muy pesados), se abren directo.
// Cambiar VERSION obliga a todos los celulares a renovar su copia.
const VERSION = "co-v2";
const BASE = ["./", "index.html", "material.html", "admin.html", "estilos.css", "sesion.js", "data.js", "logo.jpg",
  "fonts/jost.woff2", "fonts/cinzel.woff2", "fonts/cormorant-italic.woff2"];

self.addEventListener("install", e => {
  e.waitUntil(caches.open(VERSION).then(c => c.addAll(BASE)).then(() => self.skipWaiting()));
});

self.addEventListener("activate", e => {
  e.waitUntil(caches.keys()
    .then(keys => Promise.all(keys.filter(k => k !== VERSION).map(k => caches.delete(k))))
    .then(() => self.clients.claim()));
});

const conTiempo = (p, ms) => Promise.race([p, new Promise((_, mal) => setTimeout(() => mal(new Error("lento")), ms))]);

async function primeroInternet(req) {
  const cache = await caches.open(VERSION);
  // data.js, estilos y scripts: preguntar siempre al servidor si cambiaron (no usar copias viejas del navegador)
  const red = fetch(req.mode === "navigate" ? req : new Request(req, { cache: "no-cache" })).then(r => { if (r.ok) cache.put(req, r.clone()); return r; });
  try {
    return await conTiempo(red, 4000);           // señal muy lenta: usar la copia guardada
  } catch (e) {
    const copia = await cache.match(req, { ignoreSearch: true });
    return copia || red;
  }
}

async function primeroGuardado(req) {
  const copia = await caches.match(req);
  if (copia) return copia;
  const r = await fetch(req);
  if (r.ok) (await caches.open(VERSION)).put(req, r.clone());
  return r;
}

self.addEventListener("fetch", e => {
  const req = e.request, url = new URL(req.url);
  if (req.method !== "GET" || url.origin !== location.origin) return;
  if (url.pathname.endsWith(".pdf")) return;
  if (/\.(woff2|webp|jpg|png)$/.test(url.pathname)) return e.respondWith(primeroGuardado(req));
  e.respondWith(primeroInternet(req));
});
