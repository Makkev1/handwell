"use strict";
/* Handwell webapp v2. Alles blijft op dit apparaat. Geen server, geen externe verzoeken.
   Versleuteling: PBKDF2-SHA256 (600.000 rondes) -> AES-GCM 256, via WebCrypto. */

// ---------- hulp ----------
const $ = s => document.querySelector(s);
const e = s => String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const nu = () => Date.now();
const id = () => Array.from(crypto.getRandomValues(new Uint8Array(8)), b => b.toString(16).padStart(2, "0")).join("");
const datum = t => t ? new Date(t).toLocaleDateString("nl-NL", {day:"numeric", month:"long", year:"numeric"}) : "";
const slug = s => String(s).toLowerCase().normalize("NFD").replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "iemand";
const normWoorden = s => String(s).toLowerCase().trim().split(/[\s,.;-]+/).filter(Boolean).join(" ");

// ---------- versleuteling ----------
const APPS = ["handwell", "vaulty"]; // oude bestanden (.vaulty) blijven leesbaar
const ITER = 600000, MIN_ITER = 100000, MAX_ITER = 5000000;
const TE = new TextEncoder(), TD = new TextDecoder();
function naarB64(buf){ const b = new Uint8Array(buf); let s = ""; for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000)); return btoa(s); }
function vanB64(s){ const bin = atob(s); const b = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) b[i] = bin.charCodeAt(i); return b; }
async function maakSleutel(geheim, salt, iter = ITER){
  const basis = await crypto.subtle.importKey("raw", TE.encode(geheim), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({name:"PBKDF2", salt, iterations:iter, hash:"SHA-256"}, basis, {name:"AES-GCM", length:256}, false, ["encrypt", "decrypt"]);
}
async function ontsleutel(p, geheim){
  if (!p || !APPS.includes(p.app) || p.kdf !== "PBKDF2-SHA256" || !(p.iter >= MIN_ITER && p.iter <= MAX_ITER)) throw new Error("geen-vaulty");
  const salt = vanB64(p.salt);
  const key = await maakSleutel(geheim, salt, p.iter);
  let pt;
  try { pt = await crypto.subtle.decrypt({name:"AES-GCM", iv:vanB64(p.iv)}, key, vanB64(p.ct)); }
  catch { throw new Error("verkeerd"); }
  return {data: JSON.parse(TD.decode(pt)), key, salt};
}
function kiesWoorden(n = 7){
  const L = WOORDEN.length, grens = Math.floor(4294967296 / L) * L, uit = [];
  while (uit.length < n){ const r = crypto.getRandomValues(new Uint32Array(1))[0]; if (r < grens) uit.push(WOORDEN[r % L]); }
  return uit.join(" ");
}

// ---------- opslag (IndexedDB) ----------
// localStorage houdt alleen nog afvinken bij; v1-gegevens daar worden bij het openen overgezet.
const K_KLUIS = "vaulty.kluis", K_ONTV = "vaulty.ontvangen", K_VINK = "vaulty.vink.";
const S = {view:"start", kluis:null, key:null, raw:null, rec:null, sel:{}, ontv:null, melding:null, bezig:null, heeft:false, ontvangen:[], urls:new Map()};
let dbP = null;
function db(){
  return dbP || (dbP = new Promise((ok, nee) => {
    const r = indexedDB.open("vaulty", 1);
    r.onupgradeneeded = () => ["kv", "bijlagen", "ontvangen"].forEach(n => r.result.objectStoreNames.contains(n) || r.result.createObjectStore(n));
    r.onsuccess = () => ok(r.result); r.onerror = () => nee(r.error);
  }));
}
async function idb(store, mode, fn){
  const d = await db();
  return new Promise((ok, nee) => {
    const tx = d.transaction(store, mode), req = fn(tx.objectStore(store));
    tx.oncomplete = () => ok(req && req.result); tx.onerror = tx.onabort = () => nee(tx.error || new Error("opslag"));
  });
}
const dbGet = (s, k) => idb(s, "readonly", st => st.get(k));
const dbPut = (s, k, v) => idb(s, "readwrite", st => st.put(v, k));
const dbDel = (s, k) => idb(s, "readwrite", st => st.delete(k));
const dbKeys = s => idb(s, "readonly", st => st.getAllKeys());
const dbAll = s => idb(s, "readonly", st => st.getAll());
const dbClear = s => idb(s, "readwrite", st => st.clear());
const heeftKluis = () => S.heeft;
const ontvangenLijst = () => S.ontvangen;
const vinkLijst = pid => { try { return JSON.parse(localStorage.getItem(K_VINK + pid)) || []; } catch { return []; } };
async function laadOntvangen(){ S.ontvangen = (await dbAll("ontvangen")).sort((a, b) => b.bewaard - a.bewaard); }

// Kluis: een willekeurige sleutel versleutelt alles; het wachtwoord versleutelt alleen die sleutel.
const rand = n => crypto.getRandomValues(new Uint8Array(n));
const importeer = raw => crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
async function gcmEnc(key, data){ const iv = rand(12); return {iv, ct:await crypto.subtle.encrypt({name:"AES-GCM", iv}, key, data)}; }
async function gcmDec(key, iv, ct){ try { return await crypto.subtle.decrypt({name:"AES-GCM", iv}, key, ct); } catch { throw new Error("verkeerd"); } }
async function wikkel(raw, pw){
  const salt = rand(16), w = await gcmEnc(await maakSleutel(pw, salt), raw);
  return {app:"handwell", v:2, soort:"kluis", kdf:"PBKDF2-SHA256", iter:ITER, salt:naarB64(salt), wiv:naarB64(w.iv), wct:naarB64(w.ct)};
}
async function nieuweKluis(data, pw){ const raw = rand(32); S.rec = await wikkel(raw, pw); S.key = await importeer(raw); S.raw = raw; S.kluis = data; await bewaar(); S.heeft = true; }
async function openKluis(rec, pw){
  if (!rec || !APPS.includes(rec.app) || !rec.wiv || !(rec.iter >= MIN_ITER && rec.iter <= MAX_ITER)) throw new Error("geen-vaulty");
  const raw = new Uint8Array(await gcmDec(await maakSleutel(pw, vanB64(rec.salt), rec.iter), vanB64(rec.wiv), vanB64(rec.wct)));
  const key = await importeer(raw);
  const kluis = JSON.parse(TD.decode(await gcmDec(key, vanB64(rec.iv), vanB64(rec.ct))));
  const {iv, ct, bijlagen, ...kaal} = rec;
  return {kluis, key, raw, rec:kaal};
}
async function bewaar(){
  S.kluis.gewijzigd = nu();
  if (S.kluis.klaarKaartWeg && Array.isArray(S.kluis.rubrieken) && !S.kluis.rubrieken.every(r => r.items.length)) S.kluis.klaarKaartWeg = false;
  const x = await gcmEnc(S.key, TE.encode(JSON.stringify(S.kluis)));
  await dbPut("kv", "kluis", {...S.rec, iv:naarB64(x.iv), ct:naarB64(x.ct)});
}
async function maakHerstel(){
  const woorden = kiesWoorden(8), salt = rand(16), w = await gcmEnc(await maakSleutel(woorden, salt), S.raw);
  S.rec = {...S.rec, hiter:ITER, hsalt:naarB64(salt), hiv:naarB64(w.iv), hct:naarB64(w.ct)};
  S.kluis.herstelwoorden = woorden; S.kluis.herstelGeprint = false; await bewaar();
}
async function openMetHerstel(rec, woorden){
  if (!rec || !rec.hiv || !(rec.hiter >= MIN_ITER && rec.hiter <= MAX_ITER)) throw new Error("geen-herstel");
  const raw = new Uint8Array(await gcmDec(await maakSleutel(woorden, vanB64(rec.hsalt), rec.hiter), vanB64(rec.hiv), vanB64(rec.hct)));
  const key = await importeer(raw);
  const kluis = JSON.parse(TD.decode(await gcmDec(key, vanB64(rec.iv), vanB64(rec.ct))));
  const {iv, ct, bijlagen, ...kaal} = rec;
  return {kluis, key, raw, rec:kaal};
}
async function opruimen(){
  if (!S.kluis) return;
  const inGebruik = new Set([...S.kluis.rubrieken.flatMap(r => r.items.flatMap(i => (i.bijlagen || []).map(b => b.id))), ...(S.sel.bijlagen || []).map(b => b.id)]);
  for (const k of await dbKeys("bijlagen")) if (!inGebruik.has(k)) await dbDel("bijlagen", k);
}

// ---------- bijlagen (foto's en pdf's) ----------
const MAX_BIJLAGE = 10 * 1024 * 1024;
const mb = n => n < 1e6 ? Math.max(1, Math.round(n / 1e3)) + " kB" : (n / 1e6).toFixed(1).replace(".", ",") + " MB";
const isFoto = b => String(b.type).startsWith("image/");
async function verklein(file){
  const url = URL.createObjectURL(file);
  try {
    const img = await new Promise((ok, nee) => { const i = new Image(); i.onload = () => ok(i); i.onerror = nee; i.src = url; });
    const f = Math.min(1, 1600 / Math.max(img.naturalWidth, img.naturalHeight));
    const c = document.createElement("canvas"); c.width = Math.round(img.naturalWidth * f); c.height = Math.round(img.naturalHeight * f);
    c.getContext("2d").drawImage(img, 0, 0, c.width, c.height);
    return await new Promise((ok, nee) => c.toBlob(b => b ? ok(b) : nee(new Error("foto")), "image/jpeg", 0.82));
  } catch { throw new Error("foto"); } finally { URL.revokeObjectURL(url); }
}
async function voegBijlageToe(file){
  let blob = file, type, naam = file.name || "bijlage";
  if ((file.type || "").startsWith("image/")){ blob = await verklein(file); type = "image/jpeg"; naam = naam.replace(/\.[^.]+$/, "") + ".jpg"; }
  else if (file.type === "application/pdf" || /\.pdf$/i.test(naam)) type = "application/pdf";
  else throw new Error("soort");
  if (blob.size > MAX_BIJLAGE) throw new Error("bijlage-groot");
  const bid = id(), x = await gcmEnc(S.key, await blob.arrayBuffer());
  await dbPut("bijlagen", bid, {iv:x.iv, ct:x.ct});
  return {id:bid, naam, type, grootte:blob.size};
}
function bijlageUrl(bid, bron, soort){
  const k = bron + ":" + bid;
  if (!S.urls.has(k)) S.urls.set(k, (async () => {
    let key, iv, ct;
    if (bron === "ontv"){
      const b = (Array.isArray(S.ontv.pakket.bijlagen) ? S.ontv.pakket.bijlagen : []).find(x => x.id === bid);
      if (!b) throw new Error("ontbreekt"); key = S.ontv.key; iv = vanB64(b.iv); ct = vanB64(b.ct);
    } else {
      const r = await dbGet("bijlagen", bid); if (!r) throw new Error("ontbreekt"); key = S.key; iv = r.iv; ct = r.ct;
    }
    return URL.createObjectURL(new Blob([await gcmDec(key, iv, ct)], {type:soort === "foto" ? "image/jpeg" : "application/pdf"}));
  })());
  return S.urls.get(k);
}
function laadBijlagen(){
  document.querySelectorAll("[data-bijlage]").forEach(async el => {
    try { const url = await bijlageUrl(el.dataset.bijlage, el.dataset.bron, el.dataset.soort); if (el.tagName === "IMG") el.src = url; else el.href = url; }
    catch { el.classList.add("kapot"); if (el.tagName === "IMG") el.alt = "Kon dit niet openen"; }
  });
}
function vergeetUrls(){ S.urls.forEach(p => p.then(u => URL.revokeObjectURL(u)).catch(() => {})); S.urls.clear(); }
const bijlagenHTML = (lijst, bron, bewerk) => {
  lijst = Array.isArray(lijst) ? lijst : [];
  if (!lijst.length) return "";
  return `<div class="bijlagen">${lijst.map(b => {
    const soort = isFoto(b) ? "foto" : "pdf", a = `data-bijlage="${e(b.id)}" data-bron="${bron}" data-soort="${soort}"`;
    return `<div class="bijlage"><a ${a} target="_blank" rel="noopener">${soort === "foto" ? `<img ${a} alt="${e(b.naam)}">` : '<span class="pdf">PDF</span>'}</a>
      <span class="klein">${e(b.naam)} · ${mb(+b.grootte || 0)}</span>${bewerk ? `<button type="button" class="link" data-act="bijlageWeg" data-id="${e(b.id)}">Weghalen</button>` : ""}</div>`;
  }).join("")}</div>`;
};

const START = [
  ["Eerste stappen", "Wat moet er als eerste gebeuren? Zet het als taak, dan kan de ander het afvinken."],
  ["Geld en bank", "Rekeningen, sparen, beleggen, en waar de afschriften staan."],
  ["Verzekeringen en pensioen", "Polissen, pensioenfondsen, en wie je dan belt."],
  ["Huis en vaste lasten", "Hypotheek of huur, energie, abonnementen die door moeten of stop kunnen."],
  ["Digitaal", "Telefoon, e-mail, wachtwoordmanager, foto's, en hoe je erin komt."],
  ["Wensen", "Wat je belangrijk vindt, en wie je het wilt laten weten."],
  ["Belangrijke mensen", "Notaris, adviseur, huisarts, en vrienden die het moeten weten."],
];

// ---------- afgeleiden ----------
const velden = i => (i && i.velden && typeof i.velden === "object" && !Array.isArray(i.velden)) ? i.velden : {};
const samenvatting = i => { const v = Object.values(velden(i)).filter(Boolean).join(" · "); return v || i.tekst || ""; };
const R = rid => S.kluis.rubrieken.find(r => r.id === rid);
const P = pid => S.kluis.mensen.find(p => p.id === pid);
function verouderd(p){
  if (!p.laatsteExport) return true;
  const laatste = Math.max(p.gewijzigd || 0, ...p.toegang.map(rid => (R(rid) || {}).gewijzigd || 0));
  return laatste > p.laatsteExport;
}
function status(p){
  if (p.wijze === "nu") return p.laatstePdf ? {t:"Pdf gemaakt op " + datum(p.laatstePdf), ok:true} : {t:"Nog geen pdf gemaakt", ok:false};
  if (!p.woorden) return {t:"Sleutelkaart nog niet gemaakt", ok:false};
  if (verouderd(p)) return {t:p.laatsteExport ? "Er is iets veranderd, sla het bestand opnieuw op" : "Bestand nog niet opgeslagen", ok:false};
  return {t:"Bijgewerkt op " + datum(p.laatsteExport), ok:true};
}
const inhoudVoor = p => S.kluis.rubrieken.filter(r => p.toegang.includes(r.id)).map(r => ({naam:r.naam, items:r.items.map(i => ({id:i.id, titel:i.titel, velden:velden(i), tekst:i.tekst, taak:!!i.taak, bijlagen:(i.bijlagen || []).map(b => ({id:b.id, naam:b.naam, type:b.type, grootte:b.grootte}))}))}));

// ---------- schermen ----------
const SV = d => `<svg viewBox="0 0 24 24" aria-hidden="true">${d}</svg>`;
const ICONEN = {
  "Eerste stappen": SV('<path d="M5 21V4"/><path d="M5 4h11l-2 4 2 4H5"/>'),
  "Geld en bank": SV('<path d="M3 10l9-6 9 6"/><path d="M5 10v8M9.5 10v8M14.5 10v8M19 10v8"/><path d="M3 21h18"/>'),
  "Verzekeringen en pensioen": SV('<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/><path d="M8.5 12l2.5 2.5 4.5-5"/>'),
  "Huis en vaste lasten": SV('<path d="M3 11l9-8 9 8"/><path d="M5 9.5V21h14V9.5"/><path d="M10 21v-6h4v6"/>'),
  "Digitaal": SV('<rect x="7" y="2.5" width="10" height="19" rx="2.5"/><path d="M11 18.5h2"/>'),
  "Wensen": SV('<path d="M12 20s-7-4.4-7-10a4 4 0 0 1 7-2.6A4 4 0 0 1 19 10c0 5.6-7 10-7 10z"/>'),
  "Belangrijke mensen": SV('<circle cx="9" cy="8" r="3.2"/><path d="M3 20c0-3.5 2.7-6 6-6s6 2.5 6 6"/><circle cx="17.5" cy="9" r="2.4"/><path d="M17 14.2c2.4.3 4 2.2 4 5.3"/>'),
};
const ICOON_STD = SV('<path d="M4 7a2 2 0 0 1 2-2h4l2 2.5h6a2 2 0 0 1 2 2V18a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2z"/>');
const icoon = naam => `<span class="ico">${ICONEN[naam] || ICOON_STD}</span>`;
const VINK = '<svg class="vink" viewBox="0 0 16 16" aria-hidden="true"><path d="M3 8.5l3.2 3.2L13 4.8" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg>';
const LOGO = '<svg viewBox="0 0 48 48" aria-hidden="true"><path d="M9 26c3 0 4 2 5 4 2 3 5 4 10 4s8-1 10-4c1-2 2-4 5-4" fill="none" stroke="#faf5ec" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/><path d="M14 30v3M34 30v3" fill="none" stroke="#faf5ec" stroke-width="4" stroke-linecap="round"/><path d="M24 22s-7-4-7-9a4 4 0 0 1 7-2.500 4 4 0 0 1 7 2.500c0 5-7 9-7 9z" fill="#e8946a"/></svg>';
const kop = (titel, sub, terug) => `${terug ? `<button class="terug noprint" data-act="go" data-v="${terug}">&larr; Terug</button>` : ""}<h1>${e(titel)}</h1>${sub ? `<p class="sub">${sub}</p>` : ""}`;
const V = {};

V.start = () => {
  const ontv = ontvangenLijst();
  return `<div class="hero"><div class="logo">${LOGO}</div><h1>Welkom bij Handwell</h1></div>
  <p class="intro">Stel dat er morgen iets met je gebeurt. Weten je naasten dan waar alles staat? Je bank, je verzekeringen, je wachtwoorden, je wensen?</p>
  <p class="intro">Met Handwell zet je het rustig op een rij. Zo hoeft niemand later te zoeken, en geef je het goed door.</p>
  <h2 class="stapkop">Zo werkt het</h2>
  <ol class="stappen">
    <li><span class="nr" aria-hidden="true">1</span><span>Je vult in wat je weet, stap voor stap. Bij elk onderdeel helpen we je.</span></li>
    <li><span class="nr" aria-hidden="true">2</span><span>Alles blijft versleuteld op deze telefoon. Niemand anders kan erbij, ook wij niet.</span></li>
    <li><span class="nr" aria-hidden="true">3</span><span>Als je wilt, maak je voor je naasten een eigen overzicht met een sleutelkaart.</span></li>
  </ol>
  <p class="intro">Je hoeft niet alles in één keer te doen. Elke stap telt.</p>
  <button class="btn" data-act="go" data-v="maak">Begin met mijn map</button>
  <button class="btn ghost" data-act="go" data-v="ontvOpen">Heb je een sleutelkaart gekregen? Open hier je overzicht</button>
  ${ontv.length ? `<p class="klein">Eerder geopend op dit apparaat: ${ontv.map(o => e("overzicht voor " + o.voor)).join(", ")}</p>` : ""}`;
};

const toonWw = () => '<label class="check klein"><input type="checkbox" data-act="toonWw"> Laat zien wat ik typ</label>';

V.maak = () => `${kop("Je eigen map", "Je map wordt versleuteld met een wachtwoord dat alleen jij kent.", "start")}
  <form data-form="maak">
    <label for="naam">Je voornaam</label><input id="naam" type="text" required autocomplete="given-name">
    <label for="ww1">Kies een wachtwoord (minstens 10 tekens)</label><input id="ww1" class="ww" type="password" required minlength="10" autocomplete="new-password">
    <p class="hulp">Tip: een korte zin onthoud je makkelijker, bijvoorbeeld "onze hond heet Max".</p>
    <label for="ww2">Nog een keer</label><input id="ww2" class="ww" type="password" required autocomplete="new-password">
    ${toonWw()}
    <div class="uitleg">Wij hebben je wachtwoord niet en kunnen het dus ook niet terughalen. Daarom krijg je zo meteen een <b>herstelkaart</b> om te printen. Ben je je wachtwoord kwijt, dan kom je daarmee weer in je map.</div>
    <label class="check"><input id="snap" type="checkbox" required> Ik begrijp dat alleen mijn wachtwoord of mijn herstelkaart de map opent.</label>
    <button class="btn">Map maken</button>
  </form>`;

V.slot = () => `<div class="hero"><div class="logo">${LOGO}</div><h1>Handwell</h1><p class="sub">Je map is vergrendeld.</p></div>
  <form data-form="slot"><label for="ww">Wachtwoord</label><input id="ww" class="ww" type="password" required autocomplete="current-password" autofocus>
  ${toonWw()}<button class="btn">Openen</button></form>
  <button class="link" data-act="go" data-v="herstelOpen">Wachtwoord kwijt? Gebruik je herstelkaart</button>
  <button class="btn ghost" data-act="go" data-v="ontvOpen">Ik heb een sleutelkaart gekregen</button>`;

V.herstelOpen = () => `${kop("Wachtwoord kwijt", "Pak je herstelkaart erbij en typ de acht woorden. Daarna kies je een nieuw wachtwoord.", "slot")}
  <form data-form="herstelOpen">
    <label for="hw8">De woorden van je herstelkaart</label><input id="hw8" type="text" required autocomplete="off" autocapitalize="none" spellcheck="false" placeholder="woord woord woord ...">
    <button class="btn">Verder</button></form>
  <p class="klein">Geen herstelkaart meer? Dan kan niemand de map openen, ook wij niet. Wie een sleutelkaart van je heeft gekregen, kan zijn eigen deel nog wel openen.</p>`;

V.nieuwWw = () => `${kop("Nieuw wachtwoord", "Je herstelkaart klopt. Kies nu een nieuw wachtwoord.")}
  <form data-form="nieuwWw">
    <label for="n1">Nieuw wachtwoord (minstens 10 tekens)</label><input id="n1" class="ww" type="password" required minlength="10" autocomplete="new-password">
    <label for="n2">Nog een keer</label><input id="n2" class="ww" type="password" required autocomplete="new-password">
    ${toonWw()}<button class="btn">Opslaan en openen</button></form>`;

V.herstelkaart = () => {
  const w = (S.kluis.herstelwoorden || "").split(" "), eerste = !S.kluis.herstelGeprint;
  return `<div class="noprint">${kop("Je herstelkaart", eerste ? "Print deze kaart of schrijf de woorden over. Daarna ga je verder." : "Hiermee kom je weer in je map als je je wachtwoord kwijt bent.", eerste ? "" : "meerHerstel")}</div>
  <div class="kaart">
    <p class="klein">HANDWELL · HERSTELKAART</p>
    <h2>Map van ${e(S.kluis.eigenaar)}</h2>
    <p>Wachtwoord kwijt? Open Handwell, kies "Wachtwoord kwijt" en typ deze woorden. Daarna kies je een nieuw wachtwoord.</p>
    <div class="woorden">${w.map((x, n) => `<span><i>${n + 1}</i>${e(x)}</span>`).join("")}</div>
    <p class="klein">Bewaar deze kaart bij je belangrijke papieren, niet bij je telefoon. Je mag hem ook aan iemand geven die je vertrouwt. Wie deze kaart en je telefoon of back-up heeft, kan je map openen.</p>
  </div>
  <button class="btn noprint" data-act="print">Printen</button>
  ${eerste ? '<button class="btn ghost noprint" data-act="herstelKlaar">Ik heb hem geprint of opgeschreven</button>' : ""}`;
};

V.map = () => {
  const k = S.kluis;
  const herinner = !k.herstelwoorden
    ? '<div class="uitleg">Je hebt nog geen herstelkaart. Daarmee kom je weer in je map als je je wachtwoord kwijt bent. <button class="link" data-act="nieuweHerstel">Herstelkaart maken</button></div>'
    : (!k.herstelGeprint ? '<div class="uitleg">Heb je je herstelkaart al geprint of opgeschreven? <button class="link" data-act="go" data-v="herstelkaart">Herstelkaart bekijken</button></div>' : "");
  return herinner + V._map();
};

V._map = () => {
  const k = S.kluis, gevuld = k.rubrieken.filter(r => r.items.length).length, tot = k.rubrieken.length, eerste = k.rubrieken.find(r => r.naam === "Eerste stappen");
  const klaar = tot > 0 && gevuld === tot;
  const mijlpaal = gevuld === 0 || klaar ? "" : gevuld < Math.ceil(tot / 2) ? "Mooi begin. Elke rubriek die je invult, scheelt je naasten zoeken." : "Je bent op de helft. Rustig aan, de rest komt wel.";
  return `${kop("Mijn map", `Hallo ${e(k.eigenaar)}. Zet hier op een rij wat je naasten later nodig hebben.`)}
  ${gevuld === 0 && eerste ? `<div class="eerstestap"><h2>Je eerste stap is gezet</h2><p>Goed dat je begint. Open Eerste stappen: daar zet je wat je naasten als eerste moeten doen. Vul in wat je weet, de rest kan later.</p><button class="btn" data-act="rubriek" data-id="${eerste.id}">Open Eerste stappen</button></div>` : gevuld === 0 ? '<div class="eerstestap"><h2>Je eerste stap is gezet</h2><p>Goed dat je begint. Open Eerste stappen: daar zet je wat je naasten als eerste moeten doen. Vul in wat je weet, de rest kan later.</p></div>' : ""}
  ${klaar ? (k.klaarKaartWeg ? `<p class="klaarregel">${VINK}<span>Alles staat op een rij.</span></p>` : `<div class="klaarkaart"><div class="logo groot">${LOGO}</div><h2>Alles staat op een rij</h2><p>Je naasten hoeven straks niets te zoeken. Dat is een mooi cadeau.</p><h3>Wat nu?</h3><button class="btn" data-act="tab" data-v="mensen">Maak een overzicht voor je naasten</button><button class="btn ghost" data-act="go" data-v="meerBackup">Maak een back-up</button><p class="klein">Kijk je map één keer per jaar na. Er verandert altijd wel iets.</p><button class="link" data-act="klaarWeg">Verberg deze kaart</button></div>`) : ""}
  <div class="voortgang"><b>${gevuld} van ${tot} rubrieken ingevuld</b><progress class="balk" max="${tot || 1}" value="${gevuld}" aria-label="Voortgang"></progress>${mijlpaal ? `<p class="mijlpaal">${mijlpaal}</p>` : ""}</div>
  ${k.rubrieken.map(r => {
    const taken = r.items.filter(i => i.taak).length, n = r.items.length;
    return `<button class="card rubriek" data-act="rubriek" data-id="${r.id}">${icoon(r.naam)}<span class="tekst"><b class="titel">${e(r.naam)}</b>
      <span class="status"><span class="badge${n ? " ok" : " warn"}">${n ? VINK + (n === 1 ? "1 onderdeel" : n + " onderdelen") : "nog leeg"}</span>${taken ? `<span class="klein">${taken} ${taken === 1 ? "taak" : "taken"}</span>` : ""}</span></span><span class="pijl" aria-hidden="true">&rsaquo;</span></button>`;
  }).join("")}
  <form data-form="nieuweRubriek" class="card"><label for="rn">Nieuwe rubriek</label><input id="rn" type="text" required placeholder="Bijvoorbeeld: Huisdieren"><button class="btn zacht">Toevoegen</button></form>`;
};

V.rubriek = () => {
  const r = R(S.sel.r); if (!r) return V.map();
  const wie = S.kluis.mensen.filter(p => p.toegang.includes(r.id)).map(p => e(p.naam));
  return `${kop(r.naam, e(r.uitleg || ""), "map")}
  ${r.items.length ? r.items.map(i => `<button class="card" data-act="item" data-id="${i.id}"><div class="rij"><b>${e(i.titel)}</b>${i.taak ? '<span class="badge">taak</span>' : ""}</div>
     <span class="klein">${e(samenvatting(i).slice(0, 90))}${samenvatting(i).length > 90 ? "..." : ""}${(i.bijlagen || []).length ? ` · ${i.bijlagen.length} ${i.bijlagen.length === 1 ? "bijlage" : "bijlagen"}` : ""}</span></button>`).join("") : '<p class="leeg">Nog niets ingevuld.</p>'}
  <button class="btn" data-act="item" data-id="nieuw">Onderdeel toevoegen</button>
  <p class="klein">Wie ziet dit later: ${wie.length ? wie.join(", ") : "nog niemand"}. Dat stel je in bij Mensen.</p>
  <h2>Rubriek aanpassen</h2>
  <form data-form="rubriekNaam"><input id="rnaam" type="text" required value="${e(r.naam)}"><button class="btn zacht">Naam opslaan</button></form>
  <button class="btn rood" data-act="rubriekWeg">Rubriek verwijderen</button>`;
};

V.item = () => {
  const r = R(S.sel.r); if (!r) return V.map();
  const nieuw = S.sel.i === "nieuw";
  const i = r.items.find(x => x.id === S.sel.i) || {titel:"", tekst:"", taak:false, velden:{}};
  const lijst = SJABLONEN[r.naam] || [];
  const soort = nieuw ? S.sel.soort : i.soort;
  const sj = lijst.find(x => x.naam === soort);
  const eigen = velden(i);
  const defs = sj ? sj.velden : Object.keys(eigen).map(l => [l]);
  const keuze = nieuw && lijst.length ? `<label for="soort">Wat wil je toevoegen?</label>
    <select id="soort" data-act="kiesSoort"><option value="" ${soort ? "" : "selected"} disabled>Kies uit de lijst</option>
    ${lijst.map(x => `<option ${x.naam === soort ? "selected" : ""}>${e(x.naam)}</option>`).join("")}
    <option value="__vrij" ${soort === "__vrij" ? "selected" : ""}>Iets anders (zelf invullen)</option></select>` : "";
  const toonForm = !nieuw || !lijst.length || soort;
  return `${kop(nieuw ? "Nieuw onderdeel" : (i.soort || "Onderdeel"), "In " + e(r.naam), "rubriek")}
  ${keuze}
  ${toonForm ? `<form data-form="item">
    <label for="it">Titel</label><input id="it" type="text" required value="${e(nieuw ? (sj ? sj.naam : "") : i.titel)}" placeholder="Bijvoorbeeld: Betaalrekening ING">
    ${defs.map(([l, vb, hulp], n) => `<label for="v${n}">${e(l)}</label><input id="v${n}" class="veld" data-label="${e(l)}" type="text" value="${e(eigen[l] || "")}" placeholder="${e(vb || "")}">${hulp ? `<p class="hulp">${e(hulp)}</p>` : ""}`).join("")}
    <label for="ix">${defs.length ? "Verder nog iets? (mag leeg)" : "Wat moet de ander weten?"}</label><textarea id="ix" placeholder="Bijvoorbeeld: waar de papieren liggen, of wie je belt">${e(i.tekst)}</textarea>
    <label>Foto's en documenten (mag leeg)</label>
    <p class="hulp">Bijvoorbeeld een foto van een polis of een pdf van een contract. Foto's worden kleiner gemaakt en alles wordt versleuteld.</p>
    <div id="bijlagenlijst">${bijlagenHTML(S.sel.bijlagen, "eigen", true)}</div>
    <label class="btn zacht" for="bf">Foto of document toevoegen</label><input id="bf" class="verborgen" type="file" accept="image/*,application/pdf" multiple data-act="bijlage">
    <label class="check"><input id="itaak" type="checkbox" ${(nieuw ? sj && sj.taak : i.taak) ? "checked" : ""}> Dit is een taak. De ander kan hem afvinken.</label>
    <button class="btn">Opslaan</button>
  </form>` : '<p class="klein">Kies wat je wilt toevoegen. Je krijgt dan de vragen die erbij horen, met een voorbeeld en waar je het kunt vinden.</p>'}
  ${!nieuw ? '<button class="btn rood" data-act="itemWeg">Verwijderen</button>' : ""}`;
};

V.mensen = () => `${kop("Mensen", "Kies per persoon wat diegene later mag zien, en hoe je het deelt.")}
  ${S.kluis.mensen.map(p => { const s = status(p); return `<button class="card" data-act="persoon" data-id="${p.id}">
     <div class="rij"><b>${e(p.naam)}</b><span class="klein">${e(p.relatie)}</span></div>
     <span class="klein">Ziet ${p.toegang.length} van ${S.kluis.rubrieken.length} rubrieken · ${p.wijze === "nu" ? "Nu, als pdf" : "Later, met sleutelkaart"}</span><br>
     <span class="badge${s.ok ? "" : " warn"}">${e(s.t)}</span></button>`; }).join("") || '<p class="leeg">Nog niemand toegevoegd.</p>'}
  <form data-form="nieuwPersoon" class="card"><label for="pn">Naam</label><input id="pn" type="text" required>
  <label for="pr">Wie is het voor je?</label><input id="pr" type="text" placeholder="Bijvoorbeeld: broer, partner, vriendin">
  <button class="btn zacht">Persoon toevoegen</button></form>`;

V.persoon = () => {
  const p = P(S.sel.p); if (!p) return V.mensen();
  const s = status(p);
  return `${kop(p.naam, e(p.relatie), "mensen")}
  <h2>Wat mag ${e(p.naam)} zien?</h2>
  <div class="card">${S.kluis.rubrieken.map(r => `<label class="check"><input type="checkbox" data-act="toegang" data-id="${r.id}" ${p.toegang.includes(r.id) ? "checked" : ""}> ${e(r.naam)}</label>`).join("")}</div>
  <h2>Hoe deel je het?</h2>
  <div class="keuze">
    <button data-act="wijze" data-v="nu" class="${p.wijze === "nu" ? "aan" : ""}"><b>Nu, als pdf</b><span class="klein">Een overzicht van vandaag om te geven of te bewaren.</span></button>
    <button data-act="wijze" data-v="later" class="${p.wijze === "later" ? "aan" : ""}"><b>Later, met sleutelkaart</b><span class="klein">Een kaart met woorden, en een versleuteld bestand.</span></button>
  </div>
  <p><span class="badge${s.ok ? "" : " warn"}">${e(s.t)}</span></p>
  ${p.wijze === "nu" ? `
    <div class="uitleg">Dit is een momentopname. Verander je later iets, maak dan een nieuwe pdf.</div>
    <button class="btn" data-act="go" data-v="pdf">Pdf maken</button>` : `
    <div class="uitleg"><b>Zo werkt het.</b> ${e(p.naam)} krijgt van jou een sleutelkaart met zeven woorden. Het versleutelde bestand zet je op een vaste plek, bijvoorbeeld in een gedeelde map of op een usb-stick. Verander je iets, sla het bestand dan opnieuw op dezelfde plek op. De kaart blijft hetzelfde.</div>
    <form data-form="bewaarplek"><label for="bp">Waar staat het bestand? Dit komt op de kaart.</label>
      <input id="bp" type="text" value="${e(p.bewaarplek || "")}" placeholder="Bijvoorbeeld: Google Drive, map Handwell"><button class="btn zacht">Opslaan</button></form>
    <p class="klein">Het bestand wordt ongeveer ${mb(5000 + 1.34 * inhoudVoor(p).flatMap(r => r.items.flatMap(i => i.bijlagen)).reduce((t, b) => t + (b.grootte || 0), 0))}.</p>
    <button class="btn" data-act="exporteer">${p.laatsteExport ? "Bestand opnieuw opslaan" : "Bestand opslaan"}</button>
    <button class="btn ghost" data-act="go" data-v="kaart">Sleutelkaart bekijken en printen</button>
    ${p.woorden ? '<button class="link" data-act="nieuweWoorden">Nieuwe woorden maken (de oude kaart werkt dan niet meer voor nieuwe bestanden)</button>' : ""}`}
  <h2>&nbsp;</h2><button class="btn rood" data-act="persoonWeg">${e(p.naam)} verwijderen</button>`;
};

V.kaart = () => {
  const p = P(S.sel.p); if (!p) return V.mensen();
  const w = p.woorden.split(" ");
  return `<div class="noprint">${kop("Sleutelkaart", "Print deze kaart of schrijf de woorden over. Geef hem aan " + e(p.naam) + " of leg hem bij je papieren.", "persoon")}</div>
  <div class="kaart">
    <p class="klein">HANDWELL · SLEUTELKAART</p>
    <h2>Voor ${e(p.naam)}</h2>
    <p>${e(S.kluis.eigenaar)} heeft voor jou op een rij gezet wat je nodig hebt als ${e(S.kluis.eigenaar)} het zelf niet meer kan regelen. Het staat versleuteld in een bestand. Met de woorden hieronder open je het.</p>
    <div class="woorden">${w.map((x, n) => `<span><i>${n + 1}</i>${e(x)}</span>`).join("")}</div>
    <p><b>Waar staat het bestand?</b><br>${e(p.bewaarplek || "........................................................")}<br><span class="klein">Bestandsnaam: handwell-voor-${e(slug(p.naam))}.handwell</span></p>
    <p><b>Zo open je het</b><br>1. Open de Handwell-app in je browser.<br>2. Kies "Ik heb een sleutelkaart gekregen".<br>3. Kies het bestand en typ de woorden.</p>
    <p class="klein">Wie deze kaart en het bestand heeft, kan het overzicht openen. Bewaar de kaart zoals je een sleutel bewaart.</p>
  </div>
  <button class="btn noprint" data-act="print">Printen</button>`;
};

const overzicht = (inhoud, vink, pid, bron) => inhoud.map(r => `<section class="card"><h2>${e(r.naam)}</h2>
  ${r.items.length ? r.items.map(i => `<div class="item">${i.taak
    ? `<label class="check"><input type="checkbox" ${pid ? `data-act="vink" data-id="${e(i.id)}"` : "disabled"} ${vink.includes(i.id) ? "checked" : ""}> <b>${e(i.titel)}</b></label>`
    : `<b>${e(i.titel)}</b>`}${Object.keys(velden(i)).length ? `<dl>${Object.entries(velden(i)).map(([k, v]) => `<dt>${e(k)}</dt><dd>${e(v)}</dd>`).join("")}</dl>` : ""}${i.tekst ? `<pre>${e(i.tekst)}</pre>` : ""}${bijlagenHTML(i.bijlagen, bron, false)}</div>`).join("") : '<p class="leeg">Niets ingevuld.</p>'}</section>`).join("");

V.pdf = () => {
  const p = P(S.sel.p); if (!p) return V.mensen();
  return `<div class="noprint">${kop("Pdf voor " + p.naam, "Kies Printen en dan Bewaar als pdf. Stand van " + datum(nu()) + ".", "persoon")}</div>
  <div class="print-kop"><p class="klein">HANDWELL · OVERZICHT</p></div>
  <h1>Voor ${e(p.naam)}</h1><p class="sub">Van ${e(S.kluis.eigenaar)}, stand van ${datum(nu())}. Bewaar dit op een veilige plek.</p>
  ${overzicht(inhoudVoor(p), [], null, "eigen") || '<p class="leeg">Je hebt nog geen rubrieken voor deze persoon aangezet.</p>'}
  <button class="btn noprint" data-act="printPdf">Printen of als pdf bewaren</button>`;
};

// ---------- Meer: instellingenmenu ----------
const MEER_ICO = {
  ww: SV('<rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>'),
  herstel: SV('<rect x="3" y="6" width="18" height="12" rx="2"/><path d="M7 10h6M7 14h10"/>'),
  backup: SV('<path d="M12 4v11"/><path d="M8 11l4 4 4-4"/><path d="M5 19h14"/>'),
  wis: SV('<path d="M5 7h14"/><path d="M9 7V4h6v3"/><path d="M7 7l1 13h8l1-13"/>'),
  vragen: SV('<circle cx="12" cy="12" r="9"/><path d="M9.500 9.500a2.500 2.500 0 1 1 3.500 2.300c-.700.400-1 .900-1 1.700"/><path d="M12 17h.01"/>'),
  privacy: SV('<path d="M12 3l7 3v5c0 4.500-3 8-7 10-4-2-7-5.500-7-10V6z"/><path d="M9 12l2 2 4-4"/>'),
  voorwaarden: SV('<path d="M7 3h7l4 4v14H7z"/><path d="M14 3v4h4"/><path d="M10 12h5M10 16h5"/>'),
  slot: SV('<rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 7.500-2"/>'),
  kaart: SV('<rect x="3" y="7" width="18" height="11" rx="2"/><circle cx="9" cy="12.500" r="2"/><path d="M14 11h4M14 14h3"/>'),
};
const meerRij = (ico, kleur, label, act, v, rood) => `<button class="instel${rood ? " rood" : ""}" data-act="${act}"${v ? ` data-v="${v}"` : ""}><span class="ico ${kleur}">${MEER_ICO[ico]}</span><span class="lbl">${label}</span><span class="pijl" aria-hidden="true">&rsaquo;</span></button>`;
const meerKop = (titel, sub) => kop(titel, sub, "meer");

V.meer = () => `${kop("Meer", "")}
  <h2 class="sectie">Instellingen</h2>
  <div class="lijst">
    ${meerRij("ww", "groen", "Wachtwoord wijzigen", "go", "meerWw")}
    ${meerRij("herstel", "terra", "Herstelkaart", "go", "meerHerstel")}
    ${meerRij("backup", "groen", "Back-up maken en terugzetten", "go", "meerBackup")}
    ${meerRij("wis", "terra", "Alles wissen", "go", "meerWis", true)}
  </div>
  <h2 class="sectie">Overig</h2>
  <div class="lijst">
    ${meerRij("vragen", "groen", "Veelgestelde vragen", "go", "faq")}
    ${meerRij("privacy", "terra", "Privacy", "go", "privacy")}
    ${meerRij("voorwaarden", "groen", "Voorwaarden", "go", "voorwaarden")}
    ${meerRij("kaart", "terra", "Een sleutelkaart openen", "go", "ontvOpen")}
    ${meerRij("slot", "groen", "Vergrendelen", "vergrendel")}
  </div>
  <div class="uitleg"><b>Hoe het werkt.</b> Je map staat versleuteld op dit apparaat. Er gaat niets naar ons of naar een server. Wat je deelt, versleutelt de app per persoon met de woorden op diens kaart.</div>
  <p class="klein midden">Handwell v2 · proefversie</p>`;

V.meerWw = () => `${meerKop("Wachtwoord wijzigen", "")}
  <form data-form="ww" class="card"><label for="w0">Huidig wachtwoord</label><input id="w0" class="ww" type="password" required>
    <label for="w1">Nieuw wachtwoord (minstens 10 tekens)</label><input id="w1" class="ww" type="password" required minlength="10">
    <label for="w2">Nog een keer</label><input id="w2" class="ww" type="password" required>${toonWw()}<button class="btn zacht">Wijzigen</button></form>`;

V.meerHerstel = () => `${meerKop("Herstelkaart", "")}
  <p class="klein">Ben je je wachtwoord kwijt, dan kom je met je herstelkaart weer in je map.</p>
  ${S.kluis.herstelwoorden ? '<button class="btn ghost" data-act="go" data-v="herstelkaart">Herstelkaart bekijken of printen</button><button class="link" data-act="nieuweHerstel">Nieuwe herstelkaart maken (de oude werkt dan niet meer)</button>' : '<button class="btn" data-act="nieuweHerstel">Herstelkaart maken</button>'}`;

V.meerBackup = () => `${meerKop("Back-up maken en terugzetten", "")}
  <p class="klein">Alles staat alleen op dit apparaat. Maak daarom af en toe een back-up en bewaar die ergens anders. Hij is versleuteld met je wachtwoord.</p>
  <button class="btn" data-act="backup">Back-up opslaan</button>
  <form data-form="herstel" class="card"><label for="hf">Back-up terugzetten</label><input id="hf" type="file" accept=".handwell,.vaulty,application/json" required>
    <label for="hw">Wachtwoord of herstelwoorden van die back-up</label><input id="hw" class="ww" type="password" required>${toonWw()}
    <p class="klein">Dit vervangt de map op dit apparaat.</p><button class="btn zacht">Terugzetten</button></form>`;

V.meerWis = () => `${meerKop("Alles wissen", "")}
  <div class="uitleg"><b>Let op.</b> Dit wist je map, je foto's en documenten en alle bewaarde sleutelkaart-bestanden op dit apparaat. Een back-up blijft bestaan. Zonder back-up kun je niets terughalen.</div>
  <button class="btn rood" data-act="wis">Alles wissen op dit apparaat</button>`;

const vraag = (v, a) => `<details><summary>${v}</summary><p>${a}</p></details>`;
V.faq = () => `${meerKop("Veelgestelde vragen", "")}
  ${vraag("Waar staan mijn gegevens?", "Alleen op deze telefoon of computer. Ze zijn versleuteld. De maker van Handwell ziet niets.")}
  ${vraag("Wat als ik mijn wachtwoord kwijt ben?", "Gebruik je herstelkaart met 8 woorden. Heb je geen wachtwoord en ook geen herstelkaart meer? Dan kan niemand in je map, wij ook niet.")}
  ${vraag("Wat als mijn telefoon kapot gaat of kwijt is?", "Maak een back-upbestand en bewaar dat op een veilige plek. Heb je geen back-up, dan is alles weg.")}
  ${vraag("Hoe krijgen mijn naasten toegang?", "Per persoon maak je een ontvangersbestand en een sleutelkaart met 7 woorden. Geef die twee apart van elkaar.")}
  ${vraag("Kan ik iets veranderen nadat ik het heb gedeeld?", "Ja. Pas je map aan en maak daarna een nieuw ontvangersbestand. Geef dat aan die persoon.")}
  ${vraag("Wat moet ik invullen?", "Volg de hulp bij elk onderdeel. Begin met Eerste stappen. Vul in wat je weet. De rest kan later.")}
  ${vraag("Kan ik foto's en documenten toevoegen?", "Ja. Je kunt foto's en pdf's toevoegen. Elk bestand mag maximaal 10 MB zijn.")}
  ${vraag("Wat kost het?", "Dit is een proefversie. Je gebruikt hem gratis.")}
  ${vraag("Is dit een testament?", "Nee. Dit is een overzicht voor je naasten. Voor een testament ga je naar de notaris.")}
  ${vraag("Wordt de map vanzelf vergrendeld?", "Ja. Na 10 minuten zonder gebruik gaat de map op slot.")}`;

V.privacy = () => `${meerKop("Privacy", "Concept, nog niet juridisch gecontroleerd.")}
  <h2>Wat de app opslaat</h2>
  <p>Alles wat je invult blijft op je eigen apparaat. Het staat in de opslag van je browser. Het is versleuteld met AES-256. De sleutel wordt gemaakt van je wachtwoord.</p>
  <h2>Wat wij ontvangen</h2>
  <p>Niets. Er is geen account en geen server. Er is geen analyse en geen tracking. Er zijn geen cookies van derden.</p>
  <h2>Delen</h2>
  <p>Je deelt alleen zelf iets, met bestanden die je zelf maakt en zelf doorgeeft.</p>
  <h2>Wissen</h2>
  <p>Gebruik Alles wissen in het menu Meer. Of wis de browsergegevens van deze website.</p>
  <h2>Contact</h2>
  <p>[contactadres volgt]</p>`;

V.voorwaarden = () => `${meerKop("Voorwaarden", "Concept, nog niet juridisch gecontroleerd.")}
  <ul class="voorw">
    <li>Je gebruikt Handwell op eigen risico.</li>
    <li>Jij zorgt voor je wachtwoord, je herstelkaart en je back-ups.</li>
    <li>Wij kunnen niets terughalen als je die kwijt bent.</li>
    <li>Handwell geeft geen juridisch of financieel advies. Het is ook geen testament.</li>
    <li>Dit is een proefversie. De app kan veranderen.</li>
    <li>Op deze voorwaarden is Nederlands recht van toepassing.</li>
  </ul>`;

V.ontvOpen = () => {
  const ontv = ontvangenLijst();
  return `${kop("Sleutelkaart", "Iemand heeft iets voor je op een rij gezet. Kies het bestand en typ de woorden van je kaart.", S.kluis ? "meer" : (heeftKluis() ? "slot" : "start"))}
  <form data-form="ontv">
    ${ontv.length ? `<label for="ob">Op dit apparaat bewaard</label>${ontv.map((o, n) => `<label class="check"><input type="radio" name="ob" value="${n}" ${n === 0 ? "checked" : ""}> Overzicht voor ${e(o.voor)}, opgeslagen ${datum(o.bewaard)}</label>`).join("")}
      <label class="check"><input type="radio" name="ob" value="nieuw"> Een ander bestand</label>` : ""}
    <label for="of">Bestand (eindigt op .handwell)</label><input id="of" type="file" accept=".handwell,.vaulty,application/json">
    <label for="ow">De woorden van je kaart</label><input id="ow" type="text" required autocomplete="off" autocapitalize="none" spellcheck="false" placeholder="kaars anker molen ...">
    <label class="check"><input id="obw" type="checkbox" checked> Bewaar het bestand op dit apparaat. Het blijft versleuteld.</label>
    <button class="btn">Openen</button>
  </form>`;
};

V.ontvMap = () => {
  const o = S.ontv; if (!o) return V.ontvOpen();
  const d = o.data;
  return `<div class="noprint"><button class="terug" data-act="sluitOntv">&larr; Sluiten</button></div>
  <h1>Voor ${e(d.voor)}</h1>
  <p class="sub">${e(d.van)} heeft dit voor je op een rij gezet. Stand van ${datum(d.gemaakt)}.</p>
  <div class="uitleg noprint">Neem de tijd. Begin bij wat je als taak ziet staan en vink af wat klaar is. Dat afvinken blijft alleen op dit apparaat.</div>
  ${overzicht(d.inhoud, vinkLijst(o.pid), o.pid, "ontv")}
  <button class="btn ghost noprint" data-act="print">Printen</button>`;
};

// ---------- tekenen ----------
const EIGEN = ["map", "rubriek", "item", "mensen", "persoon", "kaart", "pdf", "meer", "herstelkaart", "meerWw", "meerHerstel", "meerBackup", "meerWis", "faq", "privacy", "voorwaarden"];
function teken(){
  if ((EIGEN.includes(S.view) && !S.kluis) || (S.view === "nieuwWw" && !S.raw)) S.view = heeftKluis() ? "slot" : "start";
  const m = S.melding ? `<div class="melding noprint${S.melding.fout ? " fout" : ""}" role="status">${e(S.melding.t)}</div>` : "";
  $("#app").innerHTML = m + V[S.view]() + (S.bezig ? `<div class="bezig">${e(S.bezig)}</div>` : "");
  const tab = {rubriek:"map", item:"map", persoon:"mensen", kaart:"mensen", pdf:"mensen", herstelkaart:"meer", meerWw:"meer", meerHerstel:"meer", meerBackup:"meer", meerWis:"meer", faq:"meer", privacy:"meer", voorwaarden:"meer"}[S.view] || S.view;
  $("#nav").hidden = !EIGEN.includes(S.view);
  document.querySelectorAll("#nav button").forEach(b => b.classList.toggle("aan", b.dataset.v === tab));
  laadBijlagen();
}
function go(v){ S.view = v; S.melding = null; teken(); window.scrollTo(0, 0); }
const meld = (t, fout = false) => { S.melding = {t, fout}; teken(); window.scrollTo(0, 0); };
async function bezig(tekst, fn){
  S.bezig = tekst; teken();
  await new Promise(r => setTimeout(r, 30));
  try { return await fn(); } finally { S.bezig = null; }
}

// ---------- bestanden ----------
async function geefBestand(naam, obj){
  const blob = new Blob([JSON.stringify(obj)], {type:"application/octet-stream"});
  const file = new File([blob], naam, {type:"application/octet-stream"});
  if (navigator.canShare && matchMedia("(pointer:coarse)").matches && navigator.canShare({files:[file]})){
    try { await navigator.share({files:[file], title:naam}); return true; }
    catch (err) { if (err.name === "AbortError") return false; }
  }
  const url = URL.createObjectURL(blob), a = document.createElement("a");
  a.href = url; a.download = naam; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
  return true;
}
async function leesBestand(input){
  const f = input.files && input.files[0]; if (!f) return null;
  if (f.size > 300 * 1024 * 1024) throw new Error("te-groot");
  try { return JSON.parse(await f.text()); } catch { throw new Error("geen-vaulty"); }
}
const FOUT = {"verkeerd":"Dat klopt niet. Controleer het wachtwoord of de woorden.", "geen-vaulty":"Dit is geen Handwell-bestand.", "te-groot":"Dit bestand is te groot.", "geen-bestand":"Kies eerst een bestand.", "soort":"Alleen foto's en pdf's kunnen erbij.", "foto":"Deze foto kon niet worden gelezen.", "bijlage-groot":"Dit bestand is te groot. Maximaal 10 MB per bijlage.", "ontbreekt":"Deze bijlage ontbreekt.", "opslag":"Opslaan op dit apparaat lukte niet.", "geen-herstel":"Deze map heeft nog geen herstelkaart."};
const foutTekst = err => FOUT[err.message] || "Er ging iets mis: " + err.message;

// ---------- acties ----------
const toonBijlagen = () => { const el = $("#bijlagenlijst"); if (el){ el.innerHTML = bijlagenHTML(S.sel.bijlagen, "eigen", true); laadBijlagen(); } };
const A = {
  go: d => go(d.v),
  tab: d => { S.sel = {}; go(d.v); },
  rubriek: d => { S.sel.r = d.id; go("rubriek"); },
  item: d => {
    S.sel.i = d.id; delete S.sel.soort;
    const r = R(S.sel.r), it = r && r.items.find(x => x.id === d.id);
    S.sel.bijlagen = it && Array.isArray(it.bijlagen) ? [...it.bijlagen] : [];
    go("item");
  },
  kiesSoort: (d, el) => { S.sel.soort = el.value; teken(); },
  persoon: d => { S.sel.p = d.id; go("persoon"); },
  async bijlage(d, el){
    const files = [...el.files]; el.value = ""; S.sel.bijlagen = S.sel.bijlagen || [];
    const lijst = $("#bijlagenlijst"), fouten = [];
    for (const f of files){
      lijst.insertAdjacentHTML("beforeend", `<p class="klein">${e(f.name)} versleutelen...</p>`);
      try { S.sel.bijlagen.push(await voegBijlageToe(f)); } catch (err) { fouten.push(f.name + ": " + foutTekst(err)); }
    }
    toonBijlagen();
    if (fouten.length) lijst.insertAdjacentHTML("beforeend", fouten.map(t => `<p class="klein fouttekst">${e(t)}</p>`).join(""));
  },
  bijlageWeg(d){ S.sel.bijlagen = S.sel.bijlagen.filter(b => b.id !== d.id); toonBijlagen(); },
  async rubriekWeg(){
    const r = R(S.sel.r);
    if (!confirm(`"${r.naam}" met ${r.items.length} onderdelen verwijderen?`)) return;
    S.kluis.rubrieken = S.kluis.rubrieken.filter(x => x !== r);
    S.kluis.mensen.forEach(p => { if (p.toegang.includes(r.id)){ p.toegang = p.toegang.filter(x => x !== r.id); p.gewijzigd = nu(); } });
    await bewaar(); await opruimen(); go("map");
  },
  async itemWeg(){
    const r = R(S.sel.r); if (!confirm("Dit onderdeel verwijderen?")) return;
    r.items = r.items.filter(i => i.id !== S.sel.i); r.gewijzigd = nu(); S.sel.bijlagen = [];
    await bewaar(); await opruimen(); go("rubriek");
  },
  async toegang(d, el){
    const p = P(S.sel.p);
    p.toegang = el.checked ? [...new Set([...p.toegang, d.id])] : p.toegang.filter(x => x !== d.id);
    p.gewijzigd = nu(); await bewaar(); teken();
  },
  async wijze(d){ const p = P(S.sel.p); p.wijze = d.v; if (d.v === "later" && !p.woorden) p.woorden = kiesWoorden(); await bewaar(); teken(); },
  async exporteer(){
    const p = P(S.sel.p);
    if (!p.woorden) p.woorden = kiesWoorden();
    if (!p.bestandId) p.bestandId = id();
    const pakket = await bezig("Bestand versleutelen...", async () => {
      const salt = rand(16), key = await maakSleutel(p.woorden, salt), inhoud = inhoudVoor(p);
      const kern = await gcmEnc(key, TE.encode(JSON.stringify({voor:p.naam, van:S.kluis.eigenaar, gemaakt:nu(), inhoud})));
      const bijlagen = [];
      for (const b of inhoud.flatMap(r => r.items.flatMap(i => i.bijlagen))){
        const r = await dbGet("bijlagen", b.id); if (!r) continue;
        const x = await gcmEnc(key, await gcmDec(S.key, r.iv, r.ct));
        bijlagen.push({id:b.id, iv:naarB64(x.iv), ct:naarB64(x.ct)});
      }
      return {app:"handwell", v:2, soort:"ontvanger", id:p.bestandId, voor:p.naam, kdf:"PBKDF2-SHA256", iter:ITER, salt:naarB64(salt), iv:naarB64(kern.iv), ct:naarB64(kern.ct), bijlagen};
    });
    if (await geefBestand(`handwell-voor-${slug(p.naam)}.handwell`, pakket)){
      p.laatsteExport = nu(); await bewaar();
      meld(`Bestand voor ${p.naam} gemaakt. Zet het op de plek die op de kaart staat. Staat er al een oude versie, vervang die.`);
    } else teken();
  },
  async nieuweWoorden(){
    const p = P(S.sel.p);
    if (!confirm(`Nieuwe woorden maken? Daarna print je een nieuwe kaart voor ${p.naam} en sla je het bestand opnieuw op.`)) return;
    p.woorden = kiesWoorden(); p.laatsteExport = null; await bewaar(); go("kaart");
  },
  async persoonWeg(){
    const p = P(S.sel.p); if (!confirm(`${p.naam} verwijderen? Een bestand dat je al hebt gegeven, blijft met de oude kaart te openen. Haal het dus ook weg van de plek waar het staat.`)) return;
    S.kluis.mensen = S.kluis.mensen.filter(x => x !== p); await bewaar(); go("mensen");
  },
  print: () => window.print(),
  async printPdf(){ const p = P(S.sel.p); p.laatstePdf = nu(); await bewaar(); window.print(); },
  async backup(){
    const pakket = await bezig("Back-up maken...", async () => {
      const rec = await dbGet("kv", "kluis"), keys = await dbKeys("bijlagen"), alle = await dbAll("bijlagen");
      return {...rec, bijlagen:keys.map((k, n) => ({id:k, iv:naarB64(alle[n].iv), ct:naarB64(alle[n].ct)}))};
    });
    if (await geefBestand(`handwell-backup-${new Date().toISOString().slice(0, 10)}.handwell`, pakket)) meld("Back-up gemaakt. Bewaar hem op een andere plek dan dit apparaat.");
    else teken();
  },
  toonWw: (d, el) => el.closest("form").querySelectorAll("input.ww").forEach(i => { i.type = el.checked ? "text" : "password"; }),
  async klaarWeg(){ S.kluis.klaarKaartWeg = true; await bewaar(); teken(); },
  async herstelKlaar(){ S.kluis.herstelGeprint = true; await bewaar(); go("map"); },
  async nieuweHerstel(){
    if (S.kluis.herstelwoorden && !confirm("Nieuwe herstelkaart maken? De oude kaart werkt dan niet meer voor deze map. Oude back-ups openen nog wel met de oude kaart.")) return;
    await bezig("Herstelkaart maken...", maakHerstel); go("herstelkaart");
  },
  vergrendel(){ vergeetUrls(); S.kluis = S.key = S.rec = S.raw = null; S.sel = {}; go("slot"); },
  async wis(){
    const t = prompt("Dit wist je map, je foto's en documenten en alle bewaarde sleutelkaart-bestanden op dit apparaat. Een back-up blijft bestaan. Typ WISSEN om door te gaan.");
    if (t !== "WISSEN") return;
    vergeetUrls();
    for (const s of ["kv", "bijlagen", "ontvangen"]) await dbClear(s);
    Object.keys(localStorage).filter(k => k.startsWith("vaulty.")).forEach(k => localStorage.removeItem(k));
    Object.assign(S, {kluis:null, key:null, rec:null, raw:null, ontv:null, sel:{}, heeft:false, ontvangen:[]}); go("start");
  },
  async vink(d, el){
    const pid = S.ontv.pid, lijst = vinkLijst(pid);
    const nieuw = el.checked ? [...new Set([...lijst, d.id])] : lijst.filter(x => x !== d.id);
    localStorage.setItem(K_VINK + pid, JSON.stringify(nieuw));
  },
  sluitOntv(){ vergeetUrls(); S.ontv = null; go(S.kluis ? "meer" : (heeftKluis() ? "slot" : "start")); },
};

const F = {
  async maak(f){
    const naam = f.naam.value.trim(), w1 = f.ww1.value, w2 = f.ww2.value;
    if (w1 !== w2) return meld("De wachtwoorden zijn niet hetzelfde.", true);
    await bezig("Map versleutelen...", async () => {
      const t = nu();
      await nieuweKluis({eigenaar:naam, gemaakt:t, rubrieken:START.map(([n, u]) => ({id:id(), naam:n, uitleg:u, items:[], gewijzigd:t})), mensen:[]}, w1);
      await maakHerstel();
    });
    if (navigator.storage && navigator.storage.persist) navigator.storage.persist();
    go("herstelkaart");
  },
  async slot(f){
    try {
      await bezig("Openen...", async () => {
        const rec = await dbGet("kv", "kluis");
        if (rec){ const r = await openKluis(rec, f.ww.value); Object.assign(S, {kluis:r.kluis, key:r.key, raw:r.raw, rec:r.rec}); }
        else { // v1: kluis stond in localStorage; zet hem over naar de nieuwe opslag
          const r = await ontsleutel(JSON.parse(localStorage.getItem(K_KLUIS)), f.ww.value);
          await nieuweKluis(r.data, f.ww.value); localStorage.removeItem(K_KLUIS);
        }
      });
      opruimen(); go("map");
    } catch (err) { meld(foutTekst(err), true); }
  },
  async herstelOpen(f){
    try {
      const r = await bezig("Herstelkaart controleren...", async () => openMetHerstel(await dbGet("kv", "kluis"), normWoorden(f.hw8.value)));
      Object.assign(S, {kluis:r.kluis, key:r.key, raw:r.raw, rec:r.rec}); go("nieuwWw");
    } catch (err) { meld(err.message === "verkeerd" ? "Die woorden kloppen niet. Kijk ze nog eens na, de volgorde telt mee." : foutTekst(err), true); }
  },
  async nieuwWw(f){
    if (f.n1.value !== f.n2.value) return meld("De wachtwoorden zijn niet hetzelfde.", true);
    await bezig("Opslaan...", async () => { S.rec = {...S.rec, ...await wikkel(S.raw, f.n1.value)}; await bewaar(); });
    opruimen(); S.view = "map"; meld("Nieuw wachtwoord opgeslagen. Je herstelkaart blijft gewoon werken.");
  },
  async nieuweRubriek(f){ S.kluis.rubrieken.push({id:id(), naam:f.rn.value.trim(), uitleg:"", items:[], gewijzigd:nu()}); await bewaar(); go("map"); },
  async rubriekNaam(f){ const r = R(S.sel.r); r.naam = f.rnaam.value.trim(); r.gewijzigd = nu(); await bewaar(); meld("Naam opgeslagen."); },
  async item(f){
    const r = R(S.sel.r), v = {};
    f.querySelectorAll(".veld").forEach(x => { if (x.value.trim()) v[x.dataset.label] = x.value.trim(); });
    const data = {titel:f.it.value.trim(), velden:v, tekst:f.ix.value, taak:f.itaak.checked, bijlagen:[...(S.sel.bijlagen || [])]};
    if (S.sel.i === "nieuw") r.items.push({id:id(), soort:(S.sel.soort && S.sel.soort !== "__vrij") ? S.sel.soort : null, ...data}); else Object.assign(r.items.find(i => i.id === S.sel.i), data);
    r.gewijzigd = nu(); S.sel.bijlagen = []; await bewaar(); await opruimen(); go("rubriek");
  },
  async nieuwPersoon(f){
    const p = {id:id(), naam:f.pn.value.trim(), relatie:f.pr.value.trim(), toegang:[], wijze:"later", woorden:kiesWoorden(), bewaarplek:"", gewijzigd:nu(), laatsteExport:null, laatstePdf:null};
    S.kluis.mensen.push(p); await bewaar(); S.sel.p = p.id; go("persoon");
  },
  async bewaarplek(f){ const p = P(S.sel.p); p.bewaarplek = f.bp.value.trim(); await bewaar(); meld("Opgeslagen. Dit staat nu op de kaart."); },
  async herstel(f){
    try {
      const pakket = await leesBestand(f.hf); if (!pakket) throw new Error("geen-bestand");
      if (pakket.soort !== "kluis") throw new Error("geen-vaulty");
      let viaHerstel = false;
      const r = await bezig("Back-up openen...", async () => {
        if (!pakket.wiv) return ontsleutel(pakket, f.hw.value);
        try { return await openKluis(pakket, f.hw.value); }
        catch (err) { if (err.message !== "verkeerd" || !pakket.hiv) throw err; viaHerstel = true; return openMetHerstel(pakket, normWoorden(f.hw.value)); }
      });
      if (!confirm("De back-up is geopend. De map op dit apparaat vervangen door deze back-up?")) return teken();
      await bezig("Terugzetten...", async () => {
        vergeetUrls(); await dbClear("bijlagen");
        if (pakket.wiv){
          for (const b of Array.isArray(pakket.bijlagen) ? pakket.bijlagen : []) if (typeof b.id === "string") await dbPut("bijlagen", b.id, {iv:vanB64(b.iv), ct:vanB64(b.ct)});
          Object.assign(S, {kluis:r.kluis, key:r.key, raw:r.raw, rec:r.rec, heeft:true}); await bewaar();
        } else await nieuweKluis(r.data, f.hw.value);
      });
      S.sel = {}; if (viaHerstel) return go("nieuwWw"); S.view = "map"; meld("Back-up teruggezet.");
    } catch (err) { meld(foutTekst(err), true); }
  },
  async ww(f){
    if (f.w1.value !== f.w2.value) return meld("De nieuwe wachtwoorden zijn niet hetzelfde.", true);
    try {
      await bezig("Wachtwoord wijzigen...", async () => {
        const r = await openKluis(await dbGet("kv", "kluis"), f.w0.value);
        S.rec = {...S.rec, ...await wikkel(r.raw, f.w1.value)}; S.raw = r.raw; await bewaar();
      });
      meld("Wachtwoord gewijzigd. Maak ook een nieuwe back-up: oude back-ups openen nog met het oude wachtwoord.");
    } catch (err) { meld(foutTekst(err), true); }
  },
  async ontv(f){
    try {
      const keuze = f.ob ? f.ob.value : "nieuw";
      let pakket;
      if (keuze !== "nieuw" && !(f.of.files && f.of.files[0])) pakket = S.ontvangen[+keuze].pakket;
      else pakket = await leesBestand(f.of);
      if (!pakket) throw new Error("geen-bestand");
      if (pakket.soort !== "ontvanger") throw new Error("geen-vaulty");
      const r = await bezig("Openen...", () => ontsleutel(pakket, normWoorden(f.ow.value)));
      if (f.obw.checked){ await dbPut("ontvangen", String(pakket.id), {voor:String(r.data.voor), bewaard:nu(), pakket}); await laadOntvangen(); }
      vergeetUrls();
      S.ontv = {data:r.data, pid:String(pakket.id), key:r.key, pakket}; go("ontvMap");
    } catch (err) { meld(foutTekst(err), true); }
  },
};

// ---------- gebeurtenissen ----------
document.addEventListener("click", ev => {
  const el = ev.target.closest("[data-act]"); if (!el || el.type === "checkbox" || el.type === "file" || el.tagName === "SELECT") return;
  const fn = A[el.dataset.act]; if (fn){ ev.preventDefault(); Promise.resolve(fn(el.dataset, el)).catch(err => meld(foutTekst(err), true)); }
});
document.addEventListener("change", ev => {
  const el = ev.target; if (!(el.type === "checkbox" || el.type === "file" || el.tagName === "SELECT") || !el.dataset.act) return;
  const fn = A[el.dataset.act]; if (fn) Promise.resolve(fn(el.dataset, el)).catch(err => meld(foutTekst(err), true));
});
document.addEventListener("submit", ev => {
  const f = ev.target.closest("[data-form]"); if (!f) return;
  ev.preventDefault();
  Promise.resolve(F[f.dataset.form](f)).catch(err => meld(foutTekst(err), true));
});

// Na 10 minuten zonder gebruik vergrendelt de map vanzelf.
let slotTimer;
const wekker = () => { clearTimeout(slotTimer); slotTimer = setTimeout(() => { if (S.kluis){ A.vergrendel(); meld("Je map is vergrendeld omdat hij een tijdje niet gebruikt is."); } }, 10 * 60 * 1000); };
["click", "keydown", "touchstart"].forEach(t => document.addEventListener(t, wekker, {passive:true}));

if ("serviceWorker" in navigator && isSecureContext) navigator.serviceWorker.register("sw.js").catch(() => {});
(async () => {
  try {
    let oud = []; try { oud = JSON.parse(localStorage.getItem(K_ONTV)) || []; } catch {}
    for (const o of oud) if (o && o.pakket) await dbPut("ontvangen", String(o.pakket.id), o);
    localStorage.removeItem(K_ONTV);
    S.heeft = !!(await dbGet("kv", "kluis")) || !!localStorage.getItem(K_KLUIS);
    await laadOntvangen();
  } catch { S.melding = {t:"Deze browser laat Handwell niets bewaren. Gebruik geen privévenster.", fout:true}; }
  S.view = S.heeft ? "slot" : "start";
  teken();
})();
