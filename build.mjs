// The site ships ready to serve. Recover omitted files without fetching or overwriting local edits.
import {
  existsSync,
  readFileSync,
  writeFileSync,
  mkdirSync,
  statSync,
  rmSync,
} from "node:fs";
import { fileURLToPath } from "node:url";
import { gzipSync, gunzipSync } from "node:zlib";
process.chdir(fileURLToPath(new URL(".", import.meta.url)));
// The iPhone upload package is flat, without an extracted directory tree.
// Unpack only deployable front-end assets, migrations and tests from the source.
// Never unpack the desktop runtime, models or project credentials into public/.
if (existsSync("FRAME-Source.zip")) {
  const { unzipSync } = await import("fflate");
  const safe =
    /^(?:public\/[a-zA-Z0-9_.-]+|migrations\/\d+\.sql|tests\/[a-zA-Z0-9_-]+\.mjs)$/;
  const bundle = unzipSync(readFileSync("FRAME-Source.zip"), {
    filter: (file) => safe.test(file.name) && file.originalSize < 25000000,
  });
  for (const [file, bytes] of Object.entries(bundle)) {
    if (!safe.test(file) || existsSync(file)) continue;
    mkdirSync(file.split("/")[0], { recursive: true });
    writeFileSync(file, bytes, { flag: "wx" });
  }
}
const list = [
  "index.html",
  "account.js",
  "motion.js",
  "styles.css",
  "font.css",
  "mark.svg",
  "before.png",
  "scene.png",
  "ar400.ttf",
  "ar700.ttf",
  "OFL.txt",
  "Alexandria-OFL.txt",
];
const name = "public-backup.gz";
const read = (path) => readFileSync("public/" + path);
if (
  process.argv.includes("--pack") ||
  (!existsSync(name) && list.every((file) => existsSync("public/" + file)))
) {
  const archive = Object.fromEntries(
    list.map((path) => [path, read(path).toString("base64")]),
  );
  writeFileSync(name, gzipSync(JSON.stringify(archive), { level: 8 }));
}
mkdirSync("public", { recursive: true });
const missing = list.filter((file) => !existsSync("public/" + file));
if (missing.length) {
  if (!existsSync(name))
    throw Error(
      "Missing public files and public-backup.gz. Extract the Cloudflare package in the Worker root.",
    );
  const archive = JSON.parse(gunzipSync(readFileSync(name)));
  for (const p of missing)
    writeFileSync("public/" + p, Buffer.from(archive[p], "base64"), {
      flag: "wx",
    });
  console.log("Restored", missing.length, "omitted files from", name);
}
for (const file of list)
  if (!statSync("public/" + file).size) throw new Error("Empty file " + file);
const html = read("index.html").toString();
if (!html.includes("FRAME Studio") || !existsSync("worker.mjs"))
  throw Error("Check the build root and worker.mjs");
// Optional high-resolution artwork can be supplied next to wrangler.jsonc.
// Only copy a named image with a matching file signature. Never re-encode it.
let ready = html;
for (const stem of ["cover", "before"]) {
  const candidates = ["jpg", "jpeg", "png", "webp"].map(
    (ext) => stem + "." + ext,
  );
  const supplied = candidates.filter((path) => existsSync(path));
  if (supplied.length > 1)
    throw Error("ضع ملف غلاف واحدًا فقط بجانب wrangler.jsonc");
  let asset = stem === "cover" ? "scene.png" : "before.png";
  if (supplied.length) {
    const source = supplied[0];
    if (statSync(source).size > 25 * 1024 * 1024)
      throw Error("الحد الأقصى للغلاف في ملفات النشر 25 ميغابايت");
    const bytes = readFileSync(source);
    const sig = bytes.subarray(0, 12).toString("hex");
    const valid = source.endsWith(".png")
      ? sig.startsWith("89504e470d0a1a0a")
      : source.endsWith(".webp")
        ? /^52494646.{8}57454250$/.test(sig)
        : sig.startsWith("ffd8ff");
    if (!valid) throw Error("تأكد أن صيغة الصورة تطابق امتداد الملف");
    asset = "frame-" + source;
    writeFileSync("public/" + asset, bytes);
  }
  for (const name of candidates)
    if ("frame-" + name !== asset)
      rmSync("public/frame-" + name, { force: true });
  ready = ready.replace(
    stem === "before"
      ? /src="(?:before\.png|frame-before\.(?:jpe?g|png|webp))"/
      : /src="(?:scene\.png|frame-cover\.(?:jpe?g|png|webp))"/,
    'src="' + asset + '"',
  );
}
if (ready !== html) writeFileSync("public/index.html", ready);
console.log("FRAME landing and account assets ready in ./public");
// Each part fits the GitHub web uploader and Workers' 25 MiB per-asset limit.
// The iPhone bundle needs no separate API token or R2 bucket.
const releases = {
  windows: [
    "FRAME-Vision-Windows.zip",
    242658286,
    "8deebd72231d93012968eeed56f98cba97ce8aa91fa9f8c19ea780ecfdd48ad1",
  ],
  android: [
    "FRAME-Vision.apk",
    15931075,
    "23863c6cae69d90ff8c509b485ef92ce2e111aa2f5155df3b702c278ab778b6b",
  ],
};
const partSize = 20_000_000;
const split = process.argv.indexOf("--split");
const staging =
  existsSync("FRAME-Source.zip") ||
  split > 0 ||
  existsSync("windows-01.bin") ||
  existsSync("android-01.bin");
if (
  !staging &&
  !process.argv.includes("--pack") &&
  !process.env.FRAME_EXTERNAL_RELEASES &&
  !existsSync("public/packages/index.json")
)
  throw Error(
    "Upload all 14 original .bin files. Set FRAME_EXTERNAL_RELEASES=1 only for verified R2 or external releases.",
  );
if (staging) {
  const { createHash } = await import("node:crypto");
  const { openSync, readSync, closeSync, linkSync, copyFileSync } =
    await import("node:fs");
  const { join } = await import("node:path");
  const listing = {};
  mkdirSync("public/packages", { recursive: true });
  for (const [os, [filename, size, hash]] of Object.entries(releases)) {
    const input =
      split > 0 ? openSync(join(process.argv[split + 1], filename), "r") : null;
    const check = createHash("sha256");
    const files = [];
    try {
      for (let offset = 0; offset < size; offset += partSize) {
        const file =
          os + "-" + String(1 + offset / partSize).padStart(2, "0") + ".bin";
        const length = Math.min(partSize, size - offset);
        if (input !== null) {
          const part = Buffer.alloc(length);
          if (readSync(input, part, 0, length, offset) !== length)
            throw Error(filename + " is incomplete");
          writeFileSync(file, part);
        }
        if (!existsSync(file) || statSync(file).size !== length)
          throw Error("Missing or truncated upload: " + file);
        check.update(readFileSync(file));
        files.push(file);
      }
      if (check.digest("hex") !== hash)
        throw Error(
          filename + " checksum mismatch. Upload the original parts again.",
        );
    } finally {
      if (input !== null) closeSync(input);
    }
    for (const file of files) {
      const dest = "public/packages/" + file;
      rmSync(dest, { force: true });
      try {
        linkSync(file, dest);
      } catch {
        copyFileSync(file, dest);
      }
    }
    listing[os] = { filename, size, hash, files, partSize };
    console.log("Verified SHA-256", filename, files.length, "parts");
  }
  writeFileSync("public/packages/index.json", JSON.stringify(listing));
}
