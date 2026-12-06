"""Generate a self-contained offline cyberpunk network dashboard."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def _safe_json(value: Any) -> str:
    """Serialize data safely for an inline script block."""
    return (
        json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )


def build_dashboard_data(
    *,
    version: str,
    run_tag: str,
    interface: str,
    scopes: list[str],
    hosts: list[str],
    records: list[dict[str, Any]],
    packet_summary: dict[str, Any] | None = None,
    findings: list[dict[str, Any]] | None = None,
    selected_hosts: list[str] | None = None,
    scan_coverage: dict[str, dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Create a normalized, JSON-safe asset and traffic model."""
    packet_summary = packet_summary or {}
    findings = findings or []
    selected = set(selected_hosts or [])
    coverage = scan_coverage or {}
    by_address: dict[str, dict[str, Any]] = {}

    for address in hosts:
        by_address[address] = {
            "address": address, "hostname": "", "mac": "", "vendor": "",
            "os_guess": "", "status": "discovered", "services": [],
        }

    for record in records:
        address = str(record.get("address") or "")
        if not address:
            continue
        item = by_address.setdefault(address, {
            "address": address, "hostname": "", "mac": "", "vendor": "",
            "os_guess": "", "status": "discovered", "services": [],
        })
        for key in ("hostname", "mac", "vendor", "os_guess"):
            value = str(record.get(key) or "")
            if value:
                item[key] = value
        item["status"] = str(record.get("status") or item["status"])
        known = {
            (s.get("protocol"), s.get("port"), s.get("state"))
            for s in item["services"]
        }
        for service in record.get("services", []):
            key = (
                service.get("protocol"), service.get("port"), service.get("state")
            )
            if key not in known:
                item["services"].append({
                    "protocol": str(service.get("protocol") or "tcp"),
                    "port": int(service.get("port") or 0),
                    "state": str(service.get("state") or "unknown"),
                    "name": str(service.get("name") or ""),
                    "product": str(service.get("product") or ""),
                    "version": str(service.get("version") or ""),
                })
                known.add(key)

    assets = []
    for address, item in sorted(by_address.items()):
        item["services"].sort(
            key=lambda s: (s["protocol"], s["port"], s["state"])
        )
        item["open_services"] = sum(s["state"] == "open" for s in item["services"])
        item["selected"] = address in selected
        item["scan"] = dict(coverage.get(address, {}))
        assets.append(item)

    protocols = [
        {"name": str(name), "count": int(count)}
        for name, count in packet_summary.get("protocols", [])
    ]
    classes = [
        {"name": str(name), "count": int(count)}
        for name, count in packet_summary.get("classes", [])
    ]
    flows = []
    for item in packet_summary.get("top_flows", [])[:30]:
        flows.append({
            "source": str(item.get("source") or ""),
            "source_port": item.get("source_port"),
            "destination": str(item.get("destination") or ""),
            "destination_port": item.get("destination_port"),
            "protocol": str(item.get("protocol") or "unknown"),
            "classification": str(item.get("classification") or ""),
            "packets": int(item.get("packets") or 0),
            "bytes": int(item.get("bytes") or 0),
        })

    open_count = sum(item["open_services"] for item in assets)
    return {
        "version": version,
        "run_tag": run_tag,
        "interface": interface,
        "scopes": scopes,
        "assets": assets,
        "selected_hosts": sorted(selected),
        "stats": {
            "hosts": len(assets),
            "packets": int(packet_summary.get("packets") or 0),
            "bytes": int(packet_summary.get("bytes") or 0),
            "open_services": open_count,
            "findings": len(findings),
        },
        "protocols": protocols,
        "classes": classes,
        "flows": flows,
        "findings": [
            {
                "severity": str(item.get("severity") or "info"),
                "title": str(item.get("title") or ""),
                "evidence": str(item.get("evidence") or ""),
                "recommendation": str(item.get("recommendation") or ""),
                "confidence": str(item.get("confidence") or ""),
                "subject": str(item.get("subject") or ""),
            }
            for item in findings[:100]
        ],
    }


def render_dashboard(data: dict[str, Any]) -> str:
    """Render a standalone dark neon dashboard with no CDN or network dependency."""
    payload = _safe_json(data)
    return r'''<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark">
<title>NETRA // Network Intelligence Grid</title>
<style>
:root{--bg:#05090b;--panel:#0a1417;--panel2:#0d1c20;--line:#15383b;--green:#72ff9b;--cyan:#38e8ff;--amber:#ffc66d;--red:#ff657a;--muted:#78969a;--text:#d9f4ec;--violet:#ba9cff}
*{box-sizing:border-box}html{background:var(--bg)}body{margin:0;color:var(--text);font:14px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:radial-gradient(ellipse at 18% 0%,#092126 0,transparent 35%),radial-gradient(ellipse at 95% 16%,#15112a 0,transparent 28%),var(--bg);min-height:100vh}
body:before{content:"";position:fixed;inset:0;pointer-events:none;opacity:.12;background-image:linear-gradient(rgba(56,232,255,.10) 1px,transparent 1px),linear-gradient(90deg,rgba(56,232,255,.10) 1px,transparent 1px);background-size:34px 34px;mask-image:linear-gradient(to bottom,#000,transparent 85%)}
header{position:relative;padding:26px clamp(16px,4vw,54px) 20px;border-bottom:1px solid var(--line);background:rgba(4,12,15,.82);box-shadow:0 12px 50px #0008}
.brand{display:flex;gap:18px;align-items:center;flex-wrap:wrap}.sigil{width:52px;height:52px;border:1px solid var(--green);display:grid;place-items:center;color:var(--green);font-size:23px;text-shadow:0 0 16px #72ff9b88;box-shadow:inset 0 0 18px #72ff9b18,0 0 20px #72ff9b18;clip-path:polygon(0 0,80% 0,100% 20%,100% 100%,20% 100%,0 80%)}
h1{font-size:clamp(22px,3vw,34px);letter-spacing:.12em;margin:0;color:var(--green);text-shadow:0 0 18px #72ff9b44} .subtitle{color:var(--muted);letter-spacing:.12em;font-size:11px;text-transform:uppercase}
.status{margin-left:auto;border:1px solid #286344;color:var(--green);padding:6px 11px;font-size:11px;letter-spacing:.12em;background:#0b2319}
.meta{margin-top:17px;display:flex;gap:12px 24px;flex-wrap:wrap;color:var(--muted);font-size:11px}.meta b{color:var(--cyan);font-weight:500}
main{position:relative;max-width:1600px;margin:auto;padding:24px clamp(12px,3vw,44px) 60px}
.section-title{font-size:12px;letter-spacing:.16em;text-transform:uppercase;color:var(--cyan);margin:0 0 14px;display:flex;align-items:center;gap:10px}.section-title:before{content:"";width:20px;height:1px;background:var(--green);box-shadow:0 0 9px var(--green)}
.metrics{display:grid;grid-template-columns:repeat(5,minmax(130px,1fr));gap:12px;margin-bottom:24px}.metric,.panel{background:linear-gradient(145deg,#0b191d,#071013);border:1px solid var(--line);box-shadow:0 8px 30px #0005;position:relative;overflow:hidden}.metric{padding:16px 18px}.metric:after{content:"";position:absolute;right:-22px;top:-22px;width:75px;height:75px;border:1px solid #38e8ff22;transform:rotate(45deg)}.metric small{display:block;color:var(--muted);font-size:10px;letter-spacing:.12em;text-transform:uppercase}.metric strong{display:block;color:var(--green);font-size:26px;margin-top:5px;font-weight:600;text-shadow:0 0 18px #72ff9b30}.metric:nth-child(2) strong,.metric:nth-child(4) strong{color:var(--cyan)}
.grid{display:grid;grid-template-columns:minmax(0,1.3fr) minmax(320px,.7fr);gap:14px;margin-bottom:14px}.panel{padding:18px;min-width:0}.map-wrap{height:390px;position:relative;background:radial-gradient(ellipse at center,#0d2829 0,transparent 65%);border:1px solid #15383b55}.map-wrap svg{width:100%;height:100%;display:block}.map-note{color:var(--muted);font-size:10px;margin-top:9px}.legend{display:flex;gap:15px;flex-wrap:wrap;font-size:10px;color:var(--muted);margin-top:12px}.dot{display:inline-block;width:7px;height:7px;border-radius:50%;margin-right:5px;background:var(--green);box-shadow:0 0 8px currentColor}.dot.selected{background:var(--amber)}.dot.unknown{background:var(--muted)}
.host-node{cursor:pointer}.host-node circle{fill:#0a2425;stroke:var(--green);stroke-width:1.5;filter:drop-shadow(0 0 6px #72ff9b66)}.host-node.selected circle{stroke:var(--amber);fill:#30200b;filter:drop-shadow(0 0 8px #ffc66d88)}.host-node text{fill:var(--text);font:11px ui-monospace,monospace;text-anchor:middle}.host-node .ip{fill:var(--cyan);font-size:10px}.hub circle{fill:#0d2229;stroke:var(--cyan);stroke-width:2;filter:drop-shadow(0 0 12px #38e8ff88)}.hub text{fill:var(--cyan);font:12px ui-monospace,monospace;text-anchor:middle}.edge{stroke:#28747a;stroke-width:1;stroke-dasharray:4 6;opacity:.8}
.chart-row{display:grid;grid-template-columns:82px 1fr 48px;gap:8px;align-items:center;margin:10px 0;font-size:11px}.chart-label{color:#a7c7c4;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.bar-bg{height:8px;background:#102328;border:1px solid #1c4448}.bar{height:100%;background:linear-gradient(90deg,var(--cyan),var(--green));box-shadow:0 0 10px #38e8ff55}.chart-value{text-align:right;color:var(--green)}
.toolbar{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin:0 0 12px}.search{flex:1;min-width:190px;background:#050d10;border:1px solid #245056;color:var(--text);padding:10px 12px;font:inherit;outline:none}.search:focus{border-color:var(--cyan);box-shadow:0 0 0 2px #38e8ff18}.count{color:var(--muted);font-size:11px}
.table-wrap{overflow:auto;border:1px solid #17383d}table{border-collapse:collapse;width:100%;min-width:820px;font-size:11px}th{text-align:left;color:var(--cyan);font-weight:500;letter-spacing:.1em;text-transform:uppercase;background:#0c1c20;padding:11px 12px;position:sticky;top:0}td{padding:10px 12px;border-top:1px solid #153338;color:#bdd4d0}tbody tr{cursor:pointer;background:#071114}tbody tr:hover,tbody tr.active{background:#102429}td.ip{color:var(--green);font-weight:600}td.muted{color:var(--muted)}.pill{display:inline-block;padding:2px 6px;border:1px solid #286344;color:var(--green);font-size:10px}.pill.selected{border-color:#77552b;color:var(--amber)}.pill.pending{border-color:#344c54;color:var(--muted)}.detail{margin-top:13px;padding:14px;background:#050d10;border:1px solid #21454a;min-height:70px}.detail h3{margin:0 0 8px;color:var(--green);font-size:13px}.detail p{margin:4px 0;color:#a8c2bf;font-size:11px;overflow-wrap:anywhere}
.flow-list,.finding-list{display:grid;gap:8px}.flow,.finding{padding:10px 12px;background:#071114;border-left:2px solid var(--cyan);font-size:11px;overflow-wrap:anywhere}.flow b{color:var(--green);font-weight:500}.flow small,.finding small{display:block;color:var(--muted);margin-top:3px}.finding{border-left-color:var(--amber)}.finding.critical{border-left-color:var(--red)}.finding h4{font-size:12px;margin:0;color:#f5d7a5}.finding p{margin:5px 0;color:#aec5c0}
.footer{color:#567277;text-align:center;font-size:10px;letter-spacing:.12em;padding:22px 0 0}.empty{color:var(--muted);padding:14px;font-size:11px}
@media(max-width:1000px){.metrics{grid-template-columns:repeat(3,1fr)}.grid{grid-template-columns:1fr}}@media(max-width:600px){.metrics{grid-template-columns:repeat(2,1fr)}.status{margin-left:0}.metric{padding:12px}.metric strong{font-size:22px}.map-wrap{height:300px}}
</style>
</head>
<body>
<header>
  <div class="brand">
    <div class="sigil">N//</div>
    <div><h1>NETRA</h1><div class="subtitle">Network Environment // Reconnaissance Archive</div></div>
    <div class="status">● OFFLINE INTELLIGENCE GRID</div>
  </div>
  <div class="meta"><span>BUILD <b id="version"></b></span><span>RUN <b id="run"></b></span><span>INTERFACE <b id="interface"></b></span><span>SCOPES <b id="scopes"></b></span></div>
</header>
<main>
  <section><h2 class="section-title">SYSTEM OVERVIEW // СВОДКА</h2><div class="metrics">
    <div class="metric"><small>Обнаружено узлов</small><strong id="m-hosts">0</strong></div>
    <div class="metric"><small>Пакетов</small><strong id="m-packets">0</strong></div>
    <div class="metric"><small>Трафик, байт</small><strong id="m-bytes">0</strong></div>
    <div class="metric"><small>Открытые службы</small><strong id="m-services">0</strong></div>
    <div class="metric"><small>Находки</small><strong id="m-findings">0</strong></div>
  </div></section>
  <div class="grid">
    <section class="panel"><h2 class="section-title">NETWORK MAP // КАРТА УЗЛОВ</h2><div class="map-wrap"><svg id="network-map" viewBox="0 0 760 390" role="img" aria-label="Логическая карта обнаруженных узлов"></svg></div><div class="map-note">Линии показывают принадлежность к обнаруженной подсети, а не физические соединения или фактическую топологию маршрутизации.</div><div class="legend"><span><i class="dot"></i>Обнаружен</span><span><i class="dot selected"></i>Выбран для расширенного аудита</span></div></section>
    <section class="panel"><h2 class="section-title">PROTOCOL MATRIX // ПРОТОКОЛЫ</h2><div id="protocols"></div><h2 class="section-title" style="margin-top:24px">TRAFFIC CLASS // КЛАССЫ</h2><div id="classes"></div></section>
  </div>
  <section class="panel" style="margin-bottom:14px"><h2 class="section-title">ASSET INVENTORY // СПИСОК УСТРОЙСТВ</h2><div class="toolbar"><input id="search" class="search" placeholder="Фильтр: IP, hostname, MAC, vendor, service..." autocomplete="off"><span class="count" id="asset-count"></span></div><div class="table-wrap"><table><thead><tr><th>№</th><th>IP / HOSTNAME</th><th>MAC / VENDOR</th><th>OS</th><th>Открыто TCP/UDP</th><th>TCP AUDIT</th><th>UDP AUDIT</th></tr></thead><tbody id="assets"></tbody></table></div><div class="detail" id="asset-detail"><span class="empty">Выберите узел на карте или в таблице для просмотра служб и сведений.</span></div></section>
  <div class="grid">
    <section class="panel"><h2 class="section-title">TRAFFIC FLOWS // СЕТЕВЫЕ ПОТОКИ</h2><div class="flow-list" id="flows"></div></section>
    <section class="panel"><h2 class="section-title">FINDINGS // НАХОДКИ</h2><div class="finding-list" id="findings"></div></section>
  </div>
  <div class="footer">NETRA // DETERMINISTIC ANALYSIS · NO CLOUD · NO AI MODEL · DATA EMBEDDED LOCALLY</div>
</main>
<script>
const DATA = __DATA__;
const $ = (id) => document.getElementById(id);
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const fmt = (v) => new Intl.NumberFormat("ru-RU").format(Number(v || 0));
$("version").textContent = DATA.version;
$("run").textContent = DATA.run_tag;
$("interface").textContent = DATA.interface;
$("scopes").textContent = DATA.scopes.join(", ") || "—";
$("m-hosts").textContent = fmt(DATA.stats.hosts);
$("m-packets").textContent = fmt(DATA.stats.packets);
$("m-bytes").textContent = fmt(DATA.stats.bytes);
$("m-services").textContent = fmt(DATA.stats.open_services);
$("m-findings").textContent = fmt(DATA.stats.findings);

function renderBars(target, rows) {
  const max = Math.max(1, ...rows.map(x => x.count));
  $(target).innerHTML = rows.length ? rows.slice(0,12).map(x =>
    '<div class="chart-row"><span class="chart-label" title="'+esc(x.name)+'">'+esc(x.name)+'</span><div class="bar-bg"><div class="bar" style="width:'+Math.max(1,x.count/max*100)+'%"></div></div><span class="chart-value">'+fmt(x.count)+'</span></div>'
  ).join("") : '<div class="empty">Данные не собраны.</div>';
}
renderBars("protocols", DATA.protocols);
renderBars("classes", DATA.classes);

function renderMap() {
  const svg = $("network-map");
  const ns = "http://www.w3.org/2000/svg";
  const make = (name, attrs, parent=svg) => {
    const node = document.createElementNS(ns,name);
    for (const [k,v] of Object.entries(attrs || {})) node.setAttribute(k,String(v));
    parent.appendChild(node); return node;
  };
  const center = {x:380,y:185};
  const ring = make("circle",{cx:center.x,cy:center.y,r:120,fill:"none",stroke:"#174247","stroke-dasharray":"2 8"});
  const core = make("g",{class:"hub"});
  make("circle",{cx:center.x,cy:center.y,r:53},core);
  const hub1=make("text",{x:center.x,y:center.y-4},core); hub1.textContent="LOCAL SCOPE";
  const hub2=make("text",{x:center.x,y:center.y+15},core); hub2.textContent=DATA.scopes[0] || "UNKNOWN";
  if (!DATA.assets.length) { const t=make("text",{x:center.x,y:350,fill:"#78969a","text-anchor":"middle"});t.textContent="NO DISCOVERED HOSTS";return; }
  const radius = Math.min(165, Math.max(95, 55 + DATA.assets.length*8));
  DATA.assets.forEach((asset,i)=>{
    const angle = -Math.PI/2 + (2*Math.PI*i/DATA.assets.length);
    const x=center.x+Math.cos(angle)*radius, y=center.y+Math.sin(angle)*radius;
    make("line",{x1:center.x,y1:center.y,x2:x,y2:y,class:"edge"});
    const g=make("g",{class:"host-node"+(asset.selected?" selected":""),tabindex:"0",role:"button","aria-label":asset.address});
    make("circle",{cx:x,cy:y,r:26},g);
    const n=make("text",{x,y:y+4},g);n.textContent=String(i+1).padStart(2,"0");
    const label=make("text",{x,y:y+43,class:"ip"},g);label.textContent=asset.address;
    g.addEventListener("click",()=>selectAsset(asset.address));
    g.addEventListener("keydown",e=>{if(e.key==="Enter"||e.key===" "){e.preventDefault();selectAsset(asset.address);}});
  });
}
renderMap();

function scanLabel(value) {
  if (!value || value==="not scanned") return '<span class="pill pending">не запускался</span>';
  const text=String(value).replaceAll("_"," ");
  const ok=/full|top-100|65535/i.test(text);
  return '<span class="pill '+(ok?"":"pending")+'">'+esc(text)+'</span>';
}
function renderAssets(filter="") {
  const q=filter.toLowerCase();
  const list=DATA.assets.filter(a=>[
    a.address,a.hostname,a.mac,a.vendor,a.os_guess,
    ...a.services.map(s=>[s.protocol,s.port,s.name,s.product,s.version].join(" "))
  ].join(" ").toLowerCase().includes(q));
  $("asset-count").textContent=fmt(list.length)+" / "+fmt(DATA.assets.length);
  $("assets").innerHTML=list.map((a)=>{
    const idx=DATA.assets.findIndex(x=>x.address===a.address);
    return '<tr data-ip="'+esc(a.address)+'"><td>'+(idx+1)+'</td><td class="ip">'+esc(a.address)+'<br><span class="muted">'+esc(a.hostname||"—")+'</span></td><td>'+esc(a.mac||"—")+'<br><span class="muted">'+esc(a.vendor||"—")+'</span></td><td>'+esc(a.os_guess||"—")+'</td><td>'+fmt(a.open_services)+'</td><td>'+scanLabel(a.scan.tcp)+'</td><td>'+scanLabel(a.scan.udp)+'</td></tr>';
  }).join("") || '<tr><td colspan="7" class="empty">Совпадений нет.</td></tr>';
  $("assets").querySelectorAll("tr[data-ip]").forEach(row=>row.addEventListener("click",()=>selectAsset(row.dataset.ip)));
}
function selectAsset(address) {
  const a=DATA.assets.find(x=>x.address===address); if(!a)return;
  $("assets").querySelectorAll("tr").forEach(r=>r.classList.toggle("active",r.dataset.ip===address));
  const services=a.services.length?a.services.map(s=>'<p><b>'+esc(s.protocol.toUpperCase())+'/'+fmt(s.port)+'</b> · '+esc(s.state)+' · '+esc([s.name,s.product,s.version].filter(Boolean).join(" ")||"служба не идентифицирована")+'</p>').join(""):'<p>Службы не подтверждены быстрым сканированием или расширенный скан не запускался.</p>';
  $("asset-detail").innerHTML='<h3>// '+esc(a.address)+' '+(a.selected?'[SELECTED]':'')+'</h3><p>MAC: '+esc(a.mac||"—")+' · Vendor: '+esc(a.vendor||"—")+' · Hostname: '+esc(a.hostname||"—")+' · OS: '+esc(a.os_guess||"—")+'</p><p>TCP audit: '+esc(a.scan.tcp||"not scanned")+' · UDP audit: '+esc(a.scan.udp||"not scanned")+'</p>'+services;
}
renderAssets();
$("search").addEventListener("input",e=>renderAssets(e.target.value));

$("flows").innerHTML=DATA.flows.length?DATA.flows.slice(0,20).map(f=>'<div class="flow"><b>'+esc(f.source)+':'+esc(f.source_port??"?")+'</b> → <b>'+esc(f.destination)+':'+esc(f.destination_port??"?")+'</b><small>'+esc(f.protocol)+' / '+esc(f.classification)+' · '+fmt(f.packets)+' pkt · '+fmt(f.bytes)+' B</small></div>').join(""):'<div class="empty">Потоки не выделены из захвата.</div>';
$("findings").innerHTML=DATA.findings.length?DATA.findings.map(f=>'<div class="finding '+(f.severity.toLowerCase().includes("high")||f.severity.toLowerCase().includes("выс")?"critical":"")+'"><h4>'+esc(f.severity)+' · '+esc(f.title)+'</h4><p>'+esc(f.evidence)+'</p><small>'+esc(f.recommendation)+'</small></div>').join(""):'<div class="empty">Автоматические правила не сформировали находок. Это не доказывает отсутствие уязвимостей.</div>';
</script>
</body>
</html>'''.replace("__DATA__", payload)


def write_dashboard(path: Path, **kwargs: Any) -> dict[str, int]:
    """Write the dashboard atomically and return basic export statistics."""
    data = build_dashboard_data(**kwargs)
    html = render_dashboard(data)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(html, encoding="utf-8")
    temporary.replace(path)
    return {
        "bytes": path.stat().st_size,
        "hosts": len(data["assets"]),
        "flows": len(data["flows"]),
        "findings": len(data["findings"]),
    }
