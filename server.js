const express = require("express");
const cors = require("cors");

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json({ limit: "15mb" }));

// Hifadhi ya kumbukumbu (kwa uzalishaji mkubwa unaweza kuunganisha PostgreSQL/SQLite)
const devices = new Map();
const deviceHistory = new Map();
const intruderPhotos = new Map();

app.post("/api/update-location", (req, res) => {
  const { id, jina_la_kifaa, latitude, longitude, accuracy } = req.body || {};

  if (!id || typeof latitude !== "number" || typeof longitude !== "number") {
    return res.status(400).json({ error: "id, latitude, na longitude zinahitajika." });
  }

  const muda_wa_sasa = new Date().toISOString();
  const record = {
    id,
    jina_la_kifaa: jina_la_kifaa || "Kifaa",
    latitude,
    longitude,
    accuracy: typeof accuracy === "number" ? accuracy : 25,
    muda_wa_sasa
  };

  devices.set(id, record);

  const hist = deviceHistory.get(id) || [];
  hist.push({ latitude, longitude, accuracy: record.accuracy, muda_wa_sasa });
  if (hist.length > 200) hist.shift();
  deviceHistory.set(id, hist);

  return res.json({ status: "ok", device: record });
});

app.get("/api/get-all-devices", (req, res) => {
  const vifaa = Array.from(devices.values());
  return res.json({ vifaa });
});

app.get("/api/get-location/:id", (req, res) => {
  const { id } = req.params;
  const device = devices.get(id);
  if (!device) {
    return res.status(404).json({ error: "Kifaa hakijapatikana." });
  }
  return res.json({
    ...device,
    history: deviceHistory.get(id) || []
  });
});

app.post("/api/upload-intruder-photo", (req, res) => {
  const { id, jina_la_kifaa, sababu, image_base64 } = req.body || {};

  if (!id || !image_base64) {
    return res.status(400).json({ error: "id na image_base64 zinahitajika." });
  }

  const photoRecord = {
    id,
    jina_la_kifaa: jina_la_kifaa || "Kifaa",
    sababu: sababu || "Makosa ya nenosiri",
    image_base64,
    muda_wa_sasa: new Date().toISOString()
  };

  const list = intruderPhotos.get(id) || [];
  list.unshift(photoRecord);
  if (list.length > 20) list.pop();
  intruderPhotos.set(id, list);

  return res.json({ status: "ok", photo: { id, muda_wa_sasa: photoRecord.muda_wa_sasa } });
});

app.get("/api/get-intruder-photos/:id", (req, res) => {
  const { id } = req.params;
  const photos = intruderPhotos.get(id) || [];
  return res.json({ photos });
});

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});