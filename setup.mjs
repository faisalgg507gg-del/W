/** Run on the domain owner's computer. No keys are stored in source. */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  readFileSync,
  createReadStream,
  existsSync,
  writeFileSync,
} from "node:fs";
import { resolve, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createInterface } from "node:readline/promises";
const binaries = resolve(process.argv[3] || ".");
process.chdir(fileURLToPath(new URL(".", import.meta.url)));
const task = process.argv[2] || "check";
const cli = "node_modules/wrangler/bin/wrangler.js";
if (!existsSync(cli)) throw Error("شغّل npm ci أولًا");
process.env.WRANGLER_SEND_METRICS = "false";
process.env.WRANGLER_HIDE_BANNER = "true";
function execute(args, { capture = false, input } = {}) {
  const r = spawnSync(process.execPath, args, {
    encoding: "utf8",
    input,
    stdio: [
      input ? "pipe" : "inherit",
      capture ? "pipe" : "inherit",
      "inherit",
    ],
  });
  if (r.status !== 0) throw Error("تعذر التنفيذ " + args.join(" "));
  return r.stdout;
}
const cf = (args, options) => execute([cli, ...args], options);
const files = [];
for (const line of readFileSync("RELEASES.sha256", "utf8")
  .trim()
  .split(/\r?\n/)) {
  const [sum, name] = line.split(/\s+/);
  if (!["FRAME-Vision.apk", "FRAME-Vision-Windows.zip"].includes(name))
    throw Error("اسم غير متوقع");
  const file = join(binaries, name);
  if (task === "upload" || task === "verify") {
    const hash = createHash("sha256");
    for await (const chunk of createReadStream(file)) hash.update(chunk);
    if (hash.digest("hex") !== sum) throw Error("البصمة غير مطابقة " + name);
    console.log("PASS", name);
    files.push({ file, name });
  }
}
const config = "wrangler.jsonc";
const raw = readFileSync(config, "utf8");
const bucket = "frame-releases-7lm";
switch (task) {
  case "check":
    execute(["build.mjs"]);
    for (const name of ["service", "runtime", "page"])
      execute(["tests/" + name + ".mjs"]);
    cf(["deploy", "--dry-run"]);
    break;
  case "verify":
    break;
  case "bucket":
    cf(["r2", "bucket", "create", bucket, "--update-config=false"]);
    break;
  case "bind-bucket": {
    const cfg = JSON.parse(raw);
    cfg.r2_buckets = [{ binding: "BUCKET", bucket_name: bucket }];
    writeFileSync(config, JSON.stringify(cfg, null, 2) + "\n");
    break;
  }
  case "bind": {
    const cfg = JSON.parse(raw);
    const rows = JSON.parse(cf(["d1", "list", "--json"], { capture: true }));
    const id = rows.find((r) => r.name === "frame-licenses")?.uuid;
    if (!id) throw Error("قاعدة frame-licenses غير موجودة في هذا الحساب");
    cfg.d1_databases[0].database_id = id;
    writeFileSync(config, JSON.stringify(cfg, null, 2) + "\n");
    break;
  }
  case "upload":
    for (const { name, file } of files)
      cf([
        "r2",
        "object",
        "put",
        bucket + "/" + name,
        "--file",
        file,
        "--remote",
      ]);
    break;
  case "deploy": {
    execute(["build.mjs"]);
    const rl = createInterface({
      input: process.stdin,
      output: process.stdout,
    });
    const domain = await rl.question(
      "لتأكيد نشر الموقع على النطاق اكتب 7lm.online ثم اضغط Enter\n",
    );
    rl.close();
    if (domain !== "7lm.online") throw Error("لم يتم النشر");
    cf(["deploy"]);
    break;
  }
  case "secrets":
    cf(["secret", "put", "OWNER_PASSWORD"]);
    break;
  default:
    throw Error(
      "check | bucket | bind-bucket | bind | verify | upload | deploy | secrets",
    );
}
