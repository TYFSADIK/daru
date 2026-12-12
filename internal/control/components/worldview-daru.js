/**
 * Daru's additions to the embedded God's Eye View globe. Daru's worldview.sh
 * copies this file into the globe as src/app/daruOverlays.js and hooks it
 * into embed mode (src/app/embed.js); it is not part of the upstream project.
 *
 * - Map layers over the base map: place names, roads and road names, street
 *   names, railways, sea marks, relief, and whole map styles (street maps,
 *   topographic, dark, newer satellite photos, NASA's daily picture...).
 * - The camera and clicked points, reported to the page that frames the
 *   globe, so Daru can show details for what is on screen.
 *
 * Messages from the framing page:
 *   { type: 'gev:overlays', id, style: {id, opacity} | null,
 *     overlays: [{id, opacity}], pick: bool }
 * Answers and reports:
 *   { type: 'gev:overlays-applied', id, ok, unknown: [] }
 *   { type: 'gev:camera', lat, lon, alt, heading, pitch, center: {lat, lon} | null }
 *   { type: 'gev:click', lat, lon }
 */
import * as Cesium from 'cesium';
import { viewerBehind } from '../render/cesium/viewers.js';

const esri = (service) =>
  `https://server.arcgisonline.com/ArcGIS/rest/services/${service}/MapServer/tile/{z}/{y}/{x}`;
const carto = (style) =>
  `https://{s}.basemaps.cartocdn.com/rastertiles/${style}/{z}/{x}/{y}.png`;
const OSM = '© OpenStreetMap contributors';
const CARTO = `${OSM} © CARTO`;
const ESRI = 'Esri, HERE, Garmin, FAO, NOAA, USGS, © OpenStreetMap contributors';

/** NASA's daily picture: yesterday (UTC), the last whole day. */
const nasaDay = () =>
  new Date(Date.now() - 86400000).toISOString().slice(0, 10);

/** Every layer Daru can ask for. `max` is the deepest zoom the server has. */
const TILES = {
  // Drawn over the map, mostly transparent.
  places: { url: esri('Reference/World_Boundaries_and_Places'), max: 19, credit: `Places: ${ESRI}` },
  roads: { url: esri('Reference/World_Transportation'), max: 19, credit: `Roads: ${ESRI}` },
  streets: { url: carto('voyager_only_labels'), sub: 'abcd', max: 20, credit: `Street names: ${CARTO}` },
  'dark-labels': { url: carto('dark_only_labels'), sub: 'abcd', max: 20, credit: `Labels: ${CARTO}` },
  rail: { url: 'https://{s}.tiles.openrailwaymap.org/standard/{z}/{x}/{y}.png', sub: 'abc', max: 19, credit: `OpenRailwayMap, ${OSM}` },
  sea: { url: 'https://tiles.openseamap.org/seamark/{z}/{x}/{y}.png', max: 18, credit: `OpenSeaMap, ${OSM}` },
  hillshade: { url: esri('Elevation/World_Hillshade'), max: 16, credit: 'Relief: Esri, USGS, NGA, NASA' },
  // Whole map styles, drawn over the base map.
  clarity: { url: 'https://clarity.maptiles.arcgis.com/arcgis/rest/services/World_Imagery/MapServer/tile/{z}/{y}/{x}', max: 19, credit: 'Esri, Maxar, Earthstar Geographics' },
  s2: { url: 'https://tiles.maps.eox.at/wmts/1.0.0/s2cloudless-2023_3857/default/GoogleMapsCompatible/{z}/{y}/{x}.jpg', max: 15, credit: 'Sentinel-2 cloudless 2023 by EOX (contains modified Copernicus Sentinel data 2023)' },
  nasa: { url: () => `https://gibs.earthdata.nasa.gov/wmts/epsg3857/best/VIIRS_NOAA20_CorrectedReflectance_TrueColor/default/${nasaDay()}/GoogleMapsCompatible_Level9/{z}/{y}/{x}.jpg`, max: 9, credit: 'NASA EOSDIS GIBS, VIIRS NOAA-20' },
  night: { url: 'https://gibs.earthdata.nasa.gov/wmts/epsg3857/best/VIIRS_Black_Marble/default/2016-01-01/GoogleMapsCompatible_Level8/{z}/{y}/{x}.png', max: 8, credit: 'NASA Black Marble' },
  'esri-streets': { url: esri('World_Street_Map'), max: 19, credit: ESRI },
  'esri-topo': { url: esri('World_Topo_Map'), max: 19, credit: ESRI },
  'esri-natgeo': { url: esri('NatGeo_World_Map'), max: 16, credit: 'National Geographic, Esri, Garmin, HERE' },
  'esri-ocean': { url: esri('Ocean/World_Ocean_Base'), max: 13, credit: 'Esri, GEBCO, NOAA, Garmin' },
  voyager: { url: carto('voyager'), sub: 'abcd', max: 20, credit: CARTO },
  light: { url: 'https://{s}.basemaps.cartocdn.com/light_all/{z}/{x}/{y}.png', sub: 'abcd', max: 20, credit: CARTO },
  dark: { url: 'https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}.png', sub: 'abcd', max: 20, credit: CARTO },
  osm: { url: 'https://tile.openstreetmap.org/{z}/{x}/{y}.png', max: 19, credit: OSM },
  hot: { url: 'https://{s}.tile.openstreetmap.fr/hot/{z}/{x}/{y}.png', sub: 'abc', max: 19, credit: `${OSM}, Humanitarian OSM Team` },
  cyclosm: { url: 'https://{s}.tile-cyclosm.openstreetmap.fr/cyclosm/{z}/{x}/{y}.png', sub: 'abc', max: 20, credit: `CyclOSM, ${OSM}` },
  opentopo: { url: 'https://{s}.tile.opentopomap.org/{z}/{x}/{y}.png', sub: 'abc', max: 17, credit: `OpenTopoMap (CC-BY-SA), ${OSM}` },
};

const clamp01 = (v, d = 1) => {
  const n = Number(v);
  return Number.isFinite(n) ? Math.min(1, Math.max(0, n)) : d;
};

function makeLayer(def) {
  const url = typeof def.url === 'function' ? def.url() : def.url;
  const provider = new Cesium.UrlTemplateImageryProvider({
    url,
    ...(def.sub ? { subdomains: def.sub } : {}),
    maximumLevel: def.max,
    credit: new Cesium.Credit(def.credit, false),
  });
  return new Cesium.ImageryLayer(provider);
}

/**
 * Hook Daru's map layers and reports into embed mode. `peer` is the window
 * that frames the globe.
 */
export function installDaruOverlays({ viewer: host, windowRef, peer }) {
  const viewer = viewerBehind(host);
  if (!viewer?.imageryLayers || !peer || peer === windowRef) return () => {};
  const layers = viewer.imageryLayers;
  let style = null; // { id, layer }
  const overlays = new Map(); // id -> layer
  let pick = true;
  // Nothing is reported until the framing page has spoken, and then only
  // to its origin.
  let origin = null;
  const post = (message) => {
    if (!origin) return;
    try {
      peer.postMessage(message, origin);
    } catch {
      /* the frame went away */
    }
  };
  const render = () => viewer.scene?.requestRender?.();

  const apply = (msg) => {
    const unknown = [];
    // The style sits right above the base map, under every other layer.
    const wantStyle = msg.style && TILES[msg.style.id] ? msg.style : null;
    if (msg.style && !wantStyle) unknown.push(msg.style.id);
    if (style && (!wantStyle || wantStyle.id !== style.id)) {
      layers.remove(style.layer, true);
      style = null;
    }
    if (wantStyle && !style) {
      style = { id: wantStyle.id, layer: makeLayer(TILES[wantStyle.id]) };
      layers.add(style.layer, Math.min(1, layers.length));
    }
    if (style) style.layer.alpha = clamp01(wantStyle.opacity);
    // Labels and the rest go on top, in the order asked.
    const want = new Map();
    for (const o of Array.isArray(msg.overlays) ? msg.overlays : []) {
      if (!o || !TILES[o.id]) {
        if (o?.id) unknown.push(o.id);
        continue;
      }
      want.set(o.id, clamp01(o.opacity));
    }
    for (const [id, layer] of overlays)
      if (!want.has(id)) {
        layers.remove(layer, true);
        overlays.delete(id);
      }
    for (const [id, alpha] of want) {
      let layer = overlays.get(id);
      if (!layer) {
        layer = makeLayer(TILES[id]);
        overlays.set(id, layer);
        layers.add(layer);
      }
      layer.alpha = alpha;
      layers.raiseToTop(layer);
    }
    if (typeof msg.pick === 'boolean') pick = msg.pick;
    render();
    return unknown;
  };

  // The point on the ground at a place on the screen, or null for the sky.
  const groundAt = (position) => {
    const scene = viewer.scene;
    let cartesian = null;
    const ray = viewer.camera.getPickRay(position);
    if (ray && scene.globe?.show) cartesian = scene.globe.pick(ray, scene);
    if (!cartesian) cartesian = viewer.camera.pickEllipsoid(position, scene.globe?.ellipsoid);
    if (!cartesian) return null;
    const c = Cesium.Cartographic.fromCartesian(cartesian);
    return { lat: Cesium.Math.toDegrees(c.latitude), lon: Cesium.Math.toDegrees(c.longitude) };
  };

  const reportCamera = () => {
    const cam = viewer.camera;
    const c = cam.positionCartographic;
    if (!c) return;
    const canvas = viewer.scene.canvas;
    const center = groundAt(new Cesium.Cartesian2(canvas.clientWidth / 2, canvas.clientHeight / 2));
    post({
      type: 'gev:camera',
      lat: Cesium.Math.toDegrees(c.latitude),
      lon: Cesium.Math.toDegrees(c.longitude),
      alt: c.height,
      heading: Cesium.Math.toDegrees(cam.heading),
      pitch: Cesium.Math.toDegrees(cam.pitch),
      center,
    });
  };
  let camTimer = null;
  const onMoveEnd = () => {
    clearTimeout(camTimer);
    camTimer = setTimeout(reportCamera, 250);
  };
  const removeMoveEnd = viewer.camera.moveEnd.addEventListener(onMoveEnd);

  // A click (not a drag) on the ground is reported, beside whatever the
  // globe itself does with it.
  const clicks = new Cesium.ScreenSpaceEventHandler(viewer.scene.canvas);
  clicks.setInputAction((event) => {
    if (!pick) return;
    const point = groundAt(event.position);
    if (point) post({ type: 'gev:click', ...point });
  }, Cesium.ScreenSpaceEventType.LEFT_CLICK);

  const onMessage = (event) => {
    if (event.source !== peer || event.data?.type !== 'gev:overlays') return;
    origin = event.origin && event.origin !== 'null' ? event.origin : '*';
    let unknown = [];
    let ok = true;
    try {
      unknown = apply(event.data);
    } catch (error) {
      ok = false;
      unknown = [String(error?.message || error)];
    }
    post({ type: 'gev:overlays-applied', id: event.data.id ?? null, ok, unknown });
    reportCamera();
  };
  windowRef.addEventListener('message', onMessage);
  return () => {
    windowRef.removeEventListener('message', onMessage);
    removeMoveEnd();
    clicks.destroy();
    clearTimeout(camTimer);
  };
}
