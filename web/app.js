const $ = (id) => document.getElementById(id);
const MAX_FILES = 300, MAX_TOTAL = 5 * 1024 * 1024;
const PKG = ["__init__.py", "rules.py", "scanner.py", "report.py", "cli.py"];
const SEV = ["info", "low", "medium", "high", "critical"];
let py = null, files = [], last = null;

async function boot() {
  try {
    if (typeof loadPyodide !== "function") throw new Error("Could not load Pyodide from the CDN. Check your connection and reload.");
    py = await loadPyodide();
    py.FS.mkdirTree("/home/pyodide/skill_safety_scanner");
    for (const f of PKG) py.FS.writeFile("/home/pyodide/skill_safety_scanner/" + f, await (await fetch("skill_safety_scanner/" + f)).text());
    py.runPython("import sys; sys.path.insert(0,'/home/pyodide')\nimport skill_safety_scanner");
    py.runPython(`
import json, shutil, os
from skill_safety_scanner.scanner import scan_path
from skill_safety_scanner.report import render_json, render_text
def run_scan(root, min_sev):
    res = scan_path(root, max_files=300, max_bytes=1000000)
    return json.dumps({"data": json.loads(render_json(res)), "text": render_text(res, False, min_sev)})
`);
    $("run").disabled = false; $("run").textContent = "Scan this skill";
  } catch (e) {
    $("run").textContent = "Python failed to load"; $("status").textContent = e.message; $("status").className = "note err";
  }
}

function safePath(p) {
  const parts = p.replace(/\\/g, "/").split("/").filter((x) => x && x !== ".");
  if (!parts.length || parts.includes("..")) return null;
  return parts.join("/");
}

function setFiles(list) {
  files = list; $("files").textContent = "";
  for (const f of files.slice(0, 40)) { const c = document.createElement("span"); c.className = "chip"; c.textContent = f.path; $("files").appendChild(c); }
  if (files.length > 40) { const c = document.createElement("span"); c.className = "chip"; c.textContent = `and ${files.length - 40} more`; $("files").appendChild(c); }
}

async function addFiles(fl, fromDir) {
  const out = []; let total = 0;
  const arr = [...fl];
  let strip = "";
  if (fromDir && arr.length && arr[0].webkitRelativePath) strip = arr[0].webkitRelativePath.split("/")[0] + "/";
  for (const f of arr) {
    if (out.length >= MAX_FILES) { say(`Only the first ${MAX_FILES} files were added.`); break; }
    total += f.size;
    if (total > MAX_TOTAL) { say("Stopped at 5 MB in total. The rest was not added."); break; }
    let rel = f.webkitRelativePath || f.name;
    if (strip && rel.startsWith(strip)) rel = rel.slice(strip.length);
    if (/(^|\/)(\.git|node_modules)\//.test(rel)) continue;
    const p = safePath(rel); if (!p) continue;
    out.push({ path: p, data: new Uint8Array(await f.arrayBuffer()) });
  }
  setFiles(out); $("text").value = ""; if (out.length) say(`${out.length} file(s) added.`);
}

function say(m, err) { $("status").textContent = m; $("status").className = "note" + (err ? " err" : ""); }

function clearTree(root) { try { for (const n of py.FS.readdir(root)) { if (n === "." || n === "..") continue; const p = root + "/" + n; const st = py.FS.stat(p); if (py.FS.isDir(st.mode)) { clearTree(p); py.FS.rmdir(p); } else py.FS.unlink(p); } } catch (e) { /* none */ } }

function scan() {
  let list = files;
  if (!list.length) {
    const t = $("text").value;
    if (!t.trim()) { say("Paste a SKILL.md or add skill files first.", true); return; }
    list = [{ path: "SKILL.md", data: new TextEncoder().encode(t) }];
  }
  const root = "/home/pyodide/skill";
  py.FS.mkdirTree(root); clearTree(root);
  for (const f of list) {
    const full = root + "/" + f.path, dir = full.slice(0, full.lastIndexOf("/"));
    py.FS.mkdirTree(dir); py.FS.writeFile(full, f.data);
  }
  say("Scanning...");
  try {
    py.globals.set("_root", root); py.globals.set("_min", $("minsev").value);
    last = JSON.parse(py.runPython("run_scan(_root, _min)"));
    render(last.data); say("Done.");
  } catch (e) { say("The scan failed: " + e.message, true); }
}

function el(tag, cls, text) { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; }

const SUMMARY = {
  "CRITICAL": "Do not use this skill unless you have read and understood every flagged line.",
  "HIGH": "Serious patterns found. Read every flagged line before using this skill.",
  "MEDIUM": "Some patterns need a human look before you use this skill.",
  "LOW": "Minor patterns found. Check them, then decide.",
  "NOTHING FLAGGED": "No known risk patterns were found. This does not mean the skill is safe."
};

function render(d) {
  $("result").classList.remove("hid");
  const l = $("lvl"); l.textContent = d.risk_level; l.className = "lvl " + d.risk_level.split(" ")[0];
  $("sum").textContent = SUMMARY[d.risk_level];
  const counts = {}; for (const f of d.findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
  $("chips").textContent = "";
  for (const s of [...SEV].reverse()) { const c = el("span", "chip"); c.append(el("b", "", String(counts[s] || 0)), s); $("chips").appendChild(c); }
  $("scanned").textContent = `Files read: ${d.files_scanned}.` + (d.files_skipped.length ? ` Not scanned: ${d.files_skipped.join("; ")}.` : "") + (d.notes.length ? " " + d.notes.join(" ") : "");
  const floor = SEV.indexOf($("minsev").value);
  const shown = d.findings.filter((f) => SEV.indexOf(f.severity) >= floor && f.rule_id !== "LK000");
  const box = $("finds"); box.textContent = "";
  if (!shown.length) box.appendChild(el("p", "note", "No findings at this level. This is not a statement that the skill is safe."));
  for (const f of shown) {
    const row = el("div", "f");
    const top = el("div"); top.append(el("span", "sev " + f.severity, f.severity), el("span", "id", `${f.rule_id}  ${f.file}${f.line ? ":" + f.line : ""}`));
    row.append(top, el("div", "m", f.message));
    if (f.snippet) row.appendChild(el("code", "", f.snippet));
    box.appendChild(row);
  }
  const doms = Object.entries(d.domains).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  $("domcard").classList.toggle("hid", !doms.length); $("doms").textContent = "";
  for (const [h, n] of doms) { const c = el("span", "chip"); c.append(el("b", "", String(n)), h); $("doms").appendChild(c); }
  $("limits").textContent = d.limits;
  $("result").scrollIntoView({ behavior: "smooth", block: "start" });
}

function sample(name) {
  setFiles(Object.entries(SAMPLES[name]).map(([p, t]) => ({ path: p, data: new TextEncoder().encode(t) })));
  $("text").value = ""; say(`Loaded the ${name === "safe" ? "harmless" : "deliberately bad"} sample. Press Scan.`);
}

$("run").onclick = scan;
$("pickf").onclick = () => $("file").click(); $("pickd").onclick = () => $("dir").click();
$("file").onchange = (e) => { addFiles(e.target.files, false); e.target.value = ""; };
$("dir").onchange = (e) => { addFiles(e.target.files, true); e.target.value = ""; };
$("s1").onclick = () => sample("safe"); $("s2").onclick = () => sample("bad");
$("clear").onclick = () => { setFiles([]); $("text").value = ""; $("result").classList.add("hid"); say(""); last = null; };
$("text").oninput = () => { if ($("text").value && files.length) setFiles([]); };
$("minsev").onchange = () => { if (last) { py.globals.set("_min", $("minsev").value); if (!$("result").classList.contains("hid")) scan(); } };
$("tog").onclick = () => { document.body.dataset.t = document.body.dataset.t === "dark" ? "light" : "dark"; };
const dr = $("drop");
dr.ondragover = (e) => { e.preventDefault(); dr.classList.add("over"); };
dr.ondragleave = () => dr.classList.remove("over");
dr.ondrop = (e) => { e.preventDefault(); dr.classList.remove("over"); addFiles(e.dataTransfer.files, false); };
$("copy").onclick = async () => { if (!last) return; try { await navigator.clipboard.writeText(last.text); say("Report copied."); } catch { say("Copy was blocked by the browser.", true); } };
$("dl").onclick = () => { if (!last) return; const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([JSON.stringify(last.data, null, 2)], { type: "application/json" })); a.download = "skill-scan-report.json"; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 2000); };
boot();
